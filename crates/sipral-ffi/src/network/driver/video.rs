// SPDX-License-Identifier: AGPL-3.0-only OR LicenseRef-Sipral-Commercial
// Copyright (c) 2026 Sipral

//! A call's video on a media socket of the component's: what `sipral_video_poll_transmit` has a
//! thread of the application's do, done by the loop.
//!
//! The loop is the one sender of every video it carries, so that a video's packets leave in order.
//! The pacer spreads them over time: the loop comes back when the first of them is due, and a
//! thread that gives a video something to send wakes it ([`super::wake`]).

use std::ffi::c_char;
use std::net::SocketAddr;
use std::ptr;
use std::time::{Duration, Instant};

use sipral_net::Network;

use super::{
    Clock, Driver, Leaving, Naming, Shared, driver_now, early, find, locked, no_socket,
    once_closed, send_from, written_address,
};
use crate::error::{Fail, fail};
use crate::handle::{SIPRAL_HANDLE_NONE, SipralHandle};
use crate::media::SIPRAL_ADDRESS_BYTES;
use crate::stack::with_stack;
use crate::status::SipralStatus;
use crate::video::{
    SipralVideoPacket, sipral_stack_poll_video_farewell, sipral_video_poll_transmit,
    sipral_video_receive,
};

/// How long nothing has to arrive on a socket its video moved away from before it closes: the far
/// end sends there until it has read the re-INVITE that says otherwise.
const QUIET: Duration = Duration::from_secs(1);

/// What a media socket is to a call's video.
#[derive(Clone, Copy)]
pub(super) struct Carried {
    pub(super) call: SipralHandle,
    /// The handle, until its video is over. Another may take its place on the same socket
    /// (`SIPRAL_VIDEO_CHANGE_ENDED`).
    video: Option<SipralHandle>,
    /// Whether the call has described its video on the socket.
    pub(super) described: bool,
    /// Since when it no longer does.
    left: Option<Instant>,
    /// When something last arrived.
    heard: Instant,
}

pub(in crate::network) fn attach(
    stack: SipralHandle,
    local: SocketAddr,
    call: SipralHandle,
    video: SipralHandle,
) -> Result<(), Fail> {
    let shared = find(stack)?;
    crate::video::running(video)?;
    let mut driver = driver_now(&shared);
    let socket = driver.media.get(&local).ok_or_else(|| no_socket(local))?;
    if socket.attached.is_some() {
        return Err(fail(
            SipralStatus::InvalidArgument,
            format!("the socket at {local} carries a call's audio, and a video has one of its own"),
        ));
    }
    let mut rtcp = socket.rtcp;
    if rtcp.is_none()
        && let Some(port) = local.port().checked_add(1)
    {
        // it was not free when the media socket was opened, or an ended call's was closing there
        let opened;
        (driver, opened) = once_closed(
            &shared,
            driver,
            SocketAddr::new(local.ip(), port),
            Network::open_media,
        );
        rtcp = Some(opened.map_err(|error| {
            fail(
                SipralStatus::TransportDown,
                format!("the port after {local}, which is its RTCP's, could not be bound: {error}"),
            )
        })?);
    }
    let Some(socket) = driver.media.get_mut(&local) else {
        // closed by another thread meanwhile
        if let Some(rtcp) = rtcp {
            driver.network.close_media(rtcp);
        }
        return Err(no_socket(local));
    };
    socket.rtcp = rtcp;
    socket.video = Some(Carried {
        call,
        video: Some(video),
        described: false,
        left: None,
        heard: Instant::now(),
    });
    // a call described before its socket was named has no mapping to wait for
    if socket.named == Naming::Asking {
        socket.named = Naming::Never;
    }
    drop(driver);
    // the checks and the handshake start with this end's first packet
    shared.waker.wake();
    Ok(())
}

/// The transmit record over the driver's buffers.
fn packet(out: &mut [u8], destination: &mut [c_char]) -> SipralVideoPacket {
    SipralVideoPacket {
        size: size_of::<SipralVideoPacket>(),
        data: out.as_mut_ptr(),
        capacity: out.len(),
        len: 0,
        destination: destination.as_mut_ptr(),
        destination_capacity: destination.len(),
        destination_len: 0,
        next_poll_in_ms: 0,
        has_deadline: 0,
        control: 0,
        has_news: 0,
        poll_stack: 0,
        protocol: 0,
        from_port: 0,
    }
}

/// Send what `packet` holds from the socket it names: the video's, the one after it, or one the
/// video has left.
fn send_packet(
    shared: &Shared,
    driver: &mut Driver,
    packet: &SipralVideoPacket,
    destination: &[c_char],
    clock: &Clock,
) {
    let (Some(to), Ok(port)) = (
        written_address(destination, packet.destination_len),
        u16::try_from(packet.from_port),
    ) else {
        return;
    };
    let leaving = Leaving {
        local: SocketAddr::new(driver.local.ip(), port),
        to,
        protocol: packet.protocol,
        len: packet.len,
    };
    send_from(shared, driver, leaving, clock);
}

/// Send what is due of every attached video, and note those that are over; how long until one is
/// due again.
pub(super) fn send(shared: &Shared, driver: &mut Driver, clock: &Clock) -> Duration {
    let mut due = Duration::MAX;
    // a video that moves is on two sockets under one handle
    let mut videos: Vec<SipralHandle> = driver
        .media
        .values()
        .filter_map(|media| media.video.and_then(|carried| carried.video))
        .collect();
    videos.sort_unstable();
    videos.dedup();
    let mut destination = [0 as c_char; SIPRAL_ADDRESS_BYTES];
    for video in videos {
        loop {
            let mut out = std::mem::take(&mut driver.out);
            let mut polled = packet(&mut out, &mut destination);
            let status = unsafe { sipral_video_poll_transmit(video, clock.now(), &raw mut polled) };
            driver.out = out;
            if status != SipralStatus::Ok {
                // it ended, or the application let the handle go
                for media in driver.media.values_mut() {
                    if let Some(carried) = media.video.as_mut() {
                        carried.video.take_if(|of| *of == video);
                    }
                }
                break;
            }
            if polled.poll_stack != 0 {
                // the stack has something to do for it that its own deadline did not say: a
                // keyframe to ask for by SIP INFO, a path that failed
                due = Duration::ZERO;
            }
            if polled.len == 0 {
                if polled.has_deadline != 0 {
                    due = due.min(Duration::from_millis(polled.next_poll_in_ms));
                }
                break;
            }
            send_packet(shared, driver, &polled, &destination, clock);
        }
    }
    due
}

/// The last packets of the videos that ended: their RTCP goodbyes, and their relays given back.
pub(super) fn farewells(shared: &Shared, driver: &mut Driver, clock: &Clock) {
    let mut destination = [0 as c_char; SIPRAL_ADDRESS_BYTES];
    loop {
        let mut call = SIPRAL_HANDLE_NONE;
        let mut out = std::mem::take(&mut driver.out);
        let mut polled = packet(&mut out, &mut destination);
        let status = unsafe {
            sipral_stack_poll_video_farewell(shared.stack, &raw mut call, &raw mut polled)
        };
        driver.out = out;
        if status != SipralStatus::Ok || polled.len == 0 {
            return;
        }
        send_packet(shared, driver, &polled, &destination, clock);
    }
}

/// The sockets whose video is over or moved away, found so at an earlier turn, so that this one's
/// poll had their last packets.
pub(super) fn left(driver: &Driver) -> Vec<SocketAddr> {
    let gone = |carried: &Carried| {
        let since = carried.left?.max(carried.heard);
        (carried.video.is_none() || since.elapsed() >= QUIET).then_some(())
    };
    driver
        .media
        .iter()
        .filter(|(_, media)| media.video.as_ref().and_then(gone).is_some())
        .map(|(local, _)| *local)
        .collect()
}

/// Note which sockets a call still describes its video on. One whose video ended keeps it while
/// the call does, for the video that takes its place there.
pub(super) fn look(shared: &Shared, driver: &mut Driver) {
    if driver.media.values().all(|media| media.video.is_none()) {
        return;
    }
    let looked = with_stack(shared.stack, |state| {
        for (local, media) in &mut driver.media {
            let Some(carried) = media.video.as_mut() else {
                continue;
            };
            if state.engine.describes(*local) {
                carried.described = true;
                carried.left = None;
                // a port a call took comes back with it
                media.reserved = None;
            } else if carried.described && carried.left.is_none() {
                carried.left = Some(Instant::now());
            }
        }
        Ok(())
    });
    // another thread is inside the stack: at the next turn
    drop(looked);
}

/// Hand a packet to the video on the socket it came to, or to the one before it, RTCP's. False when
/// that carries no video.
pub(super) fn arrived(
    shared: &Shared,
    local: SocketAddr,
    from: SocketAddr,
    data: &[u8],
    clock: &Clock,
) -> bool {
    let (video, moved) = {
        let mut driver = locked(&shared.driver);
        let Some(carried) = driver
            .media
            .iter_mut()
            .find(|(at, media)| **at == local || media.rtcp == Some(local))
            .and_then(|(_, media)| media.video.as_mut())
        else {
            return false;
        };
        carried.heard = Instant::now();
        (carried.video, carried.left.is_some())
    };
    // the answers about a relay the video left behind are the stack's
    if moved && early(shared, local, from, data, clock) == SipralStatus::Ok {
        return true;
    }
    let sent_by = from.to_string();
    let read = video.is_some_and(|video| {
        let status = unsafe {
            sipral_video_receive(
                video,
                data.as_ptr(),
                data.len(),
                sent_by.as_ptr().cast(),
                sent_by.len(),
                clock.now(),
                ptr::null_mut(),
            )
        };
        status == SipralStatus::Ok
    });
    if !read && !moved {
        // between a video that ended and the one that takes its place
        let _ = early(shared, local, from, data, clock);
    }
    true
}
