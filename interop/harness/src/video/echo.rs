// SPDX-License-Identifier: AGPL-3.0-only OR LicenseRef-Sipral-Commercial
// Copyright (c) 2026 Sipral

//! A far end for an application's video: every call is answered, and every
//! picture goes back as it came, encoded anew into packets but never decoded.
//! Audio gets silence. It runs until it is stopped, one line a
//! second for each call that carries pictures.

use std::collections::HashMap;
use std::io::Write as _;
use std::net::SocketAddr;
use std::process::ExitCode;
use std::time::{Duration, Instant};

use sipral::{
    Account, CallHandle, CallMedia, CallVideo, Event, MediaConfig, MediaEvent, UaEvent, VideoEvent,
};

use super::{BIT_RATE, Kind, Sockets};
use crate::{Endpoint, catalog, run_folded, uri};

/// This tool's own endpoint identity
/// (`main.rs`'s `tests::endpoint_identity_constants_are_distinct`).
pub(crate) const SEED: u8 = 108;
pub(crate) const MEDIA_SEED: u8 = 110;

/// How long a call without video waits before this end adds some, when it is
/// told to.
const ADDING: Duration = Duration::from_secs(3);

/// One call's video socket and what has gone through it.
struct Line {
    sockets: Sockets,
    answered: Instant,
    /// Whether this end is still to add video.
    adding: bool,
    said: Instant,
    seen: Seen,
}

#[derive(Clone, Copy, Default, PartialEq, Eq)]
struct Seen {
    came: u32,
    octets: usize,
    keyframes: u32,
    refused: u32,
    /// Keyframes the application asked this end for, passed back to it.
    asked: u32,
}

/// `--video-echo <address:port> [--offers]`: answer calls there; with
/// `--offers`, add video to those that come without.
pub(crate) fn run(args: &[String]) -> ExitCode {
    let offers = args.iter().any(|arg| arg == "--offers");
    let Some(address) = args.first().and_then(|arg| arg.parse().ok()) else {
        eprintln!("--video-echo <address:port> [--offers]");
        return ExitCode::from(2);
    };
    match serve(address, offers) {
        Ok(()) => ExitCode::SUCCESS,
        Err(why) => {
            eprintln!("{why}");
            ExitCode::FAILURE
        }
    }
}

fn serve(address: SocketAddr, offers: bool) -> Result<(), String> {
    let mut endpoint = Endpoint::bind(
        run_folded([SEED; 32]),
        run_folded([MEDIA_SEED; 32]),
        address,
        catalog(),
        Instant::now(),
    )?;
    let identity = uri(&format!("sip:echo@{address}"))?;
    // the outbound proxy of an account that never registers nor calls
    endpoint.agent.add_account(Account::unregistered(
        identity.clone(),
        identity,
        endpoint.transport,
        address,
    ));
    say(&format!("echoing pictures at sip:echo@{address}"));
    let mut lines = HashMap::new();
    loop {
        let now = Instant::now();
        for event in endpoint.pump(now) {
            on_event(&mut endpoint, &mut lines, &event, address, now)?;
        }
        endpoint.run_media(now);
        endpoint.timers(now);
        endpoint.flush();
        for line in lines.values_mut() {
            line.sockets.read(|local, from, datagram| {
                endpoint.engine.receive_video(local, from, datagram, now);
            });
        }
        while let Some((call, sent)) = endpoint.engine.poll_video(now) {
            if let Some(line) = lines.get(&call) {
                line.sockets
                    .write(sent.local, sent.destination, &sent.payload);
            }
        }
        for (call, line) in &mut lines {
            reflect(&endpoint, *call, line, now);
            if offers && line.adding && now.duration_since(line.answered) >= ADDING {
                line.adding = false;
                let added = endpoint.engine.add_video(
                    &mut endpoint.agent,
                    *call,
                    video(line.sockets.local),
                    now,
                );
                say(&format!("{call:?}: adding video: {added:?}"));
            }
        }
        if !endpoint.read_sip(Instant::now()) {
            std::thread::sleep(Duration::from_millis(1));
        }
    }
}

fn video(at: SocketAddr) -> CallVideo {
    CallVideo::new(at, vec![Kind::H264.format(), Kind::Vp8.format()])
}

fn on_event(
    endpoint: &mut Endpoint,
    lines: &mut HashMap<CallHandle, Line>,
    event: &Event,
    here: SocketAddr,
    now: Instant,
) -> Result<(), String> {
    match event {
        Event::Signalling(UaEvent::IncomingCall { call, .. }) => {
            let with_video = endpoint.engine.far_end_offers_video(*call);
            let sockets = Sockets::bind(here.ip())?;
            let local = endpoint.open_media(*call, here, now)?;
            if let Some(media) = endpoint.media.get_mut(call) {
                media.hush();
            }
            let mut media = CallMedia::new(catalog(), MediaConfig::default());
            if with_video {
                media = media.video(video(sockets.local));
            }
            let answered =
                endpoint
                    .engine
                    .answer_with(&mut endpoint.agent, *call, local, media, now);
            say(&format!(
                "{call:?}: a call {} video: {answered:?}",
                if with_video { "with" } else { "without" }
            ));
            lines.insert(
                *call,
                Line {
                    sockets,
                    answered: now,
                    adding: !with_video,
                    said: now,
                    seen: Seen::default(),
                },
            );
        }
        Event::Signalling(UaEvent::CallEnded { call, reason, .. }) => {
            // the video's farewell goes out first
            while let Some((from, sent)) = endpoint.engine.poll_video(now) {
                if let Some(line) = lines.get(&from) {
                    line.sockets
                        .write(sent.local, sent.destination, &sent.payload);
                }
            }
            lines.remove(call);
            endpoint.media.remove(call);
            say(&format!("{call:?}: ended {reason}"));
        }
        Event::Media { call, event } => match event {
            MediaEvent::VideoOffered => {
                if let Some(line) = lines.get_mut(call) {
                    line.adding = false;
                    let added = endpoint.engine.add_video(
                        &mut endpoint.agent,
                        *call,
                        video(line.sockets.local),
                        now,
                    );
                    say(&format!("{call:?}: video offered, offered back: {added:?}"));
                }
            }
            MediaEvent::VideoStarted { .. } => {
                if let Some(share) = endpoint.engine.video(*call) {
                    let _ = share.with(|stream| stream.set_bit_rate(BIT_RATE, now));
                }
                say(&format!("{call:?}: {event:?}"));
            }
            MediaEvent::VideoChanged { .. }
            | MediaEvent::VideoEnded
            | MediaEvent::VideoRefused
            | MediaEvent::VideoFailed(_) => say(&format!("{call:?}: {event:?}")),
            _ => {}
        },
        _ => {}
    }
    Ok(())
}

/// Send back whatever pictures came, and pass keyframe requests on.
fn reflect(endpoint: &Endpoint, call: CallHandle, line: &mut Line, now: Instant) {
    let Some(share) = endpoint.engine.video(call) else {
        return;
    };
    let seen = &mut line.seen;
    let _ = share.with(|stream| {
        while let Some(event) = stream.poll_event() {
            match event {
                VideoEvent::Frame { frame, .. } => {
                    seen.came += 1;
                    seen.octets += frame.data.len();
                    seen.keyframes += u32::from(frame.keyframe);
                    if stream.send_frame(&frame.data, now).is_err() {
                        seen.refused += 1;
                    }
                }
                VideoEvent::KeyframeRequested => {
                    seen.asked += 1;
                    stream.request_keyframe(now);
                }
                _ => {}
            }
        }
    });
    if now.duration_since(line.said) >= Duration::from_secs(1) {
        if line.seen != Seen::default() {
            say(&format!(
                "{call:?}: {} pictures back, {} of them keyframes, {} KB, {} not taken, {} asked for",
                line.seen.came,
                line.seen.keyframes,
                line.seen.octets / 1000,
                line.seen.refused,
                line.seen.asked,
            ));
        }
        line.seen = Seen::default();
        line.said = now;
    }
}

fn say(line: &str) {
    println!("{line}");
    let _ = std::io::stdout().flush();
}

#[cfg(test)]
mod tests {
    use std::net::UdpSocket;

    use sipral::OutgoingCall;

    use super::*;
    use crate::place_call;

    /// A call with video to the echo, over the loopback: every picture comes back as it left.
    #[test]
    fn pictures_sent_to_the_echo_come_back() {
        let spare = UdpSocket::bind("127.0.0.1:0").unwrap();
        let there = spare.local_addr().unwrap();
        drop(spare);
        std::thread::spawn(move || serve(there, false));

        let start = Instant::now();
        let mut endpoint = Endpoint::bind(
            [1; 32],
            [2; 32],
            "127.0.0.1:0".parse().unwrap(),
            catalog(),
            start,
        )
        .unwrap();
        let identity = uri(&format!("sip:caller@{}", endpoint.local)).unwrap();
        let account = endpoint.agent.add_account(Account::unregistered(
            identity.clone(),
            identity,
            endpoint.transport,
            there,
        ));
        let mut sockets = Sockets::bind(there.ip()).unwrap();
        let media = CallMedia::new(catalog(), MediaConfig::default()).video(video(sockets.local));
        let target = uri(&format!("sip:echo@{there}")).unwrap();
        let outgoing = OutgoingCall::new(target).to_address(endpoint.transport, there);
        let call = place_call(&mut endpoint, account, outgoing, media, there, start).unwrap();

        // parameter sets, and an IDR slice in enough octets for three packets
        let picture = |at: u8| {
            [
                &[0, 0, 0, 1, 0x67, 0x42, 0xe0, 0x1f][..],
                &[0, 0, 0, 1, 0x68, 0xce, 0x06],
                &[0, 0, 0, 1, 0x65],
                &[at | 0x80; 3000],
            ]
            .concat()
        };
        let (mut sent, mut back) = (0, Vec::new());
        while back.len() < 5 {
            let now = Instant::now();
            assert!(now < start + Duration::from_secs(20), "{} back", back.len());
            endpoint.pump(now);
            endpoint.timers(now);
            endpoint.flush();
            sockets.read(|local, from, datagram| {
                endpoint.engine.receive_video(local, from, datagram, now);
            });
            while let Some((_, packet)) = endpoint.engine.poll_video(now) {
                sockets.write(packet.local, packet.destination, &packet.payload);
            }
            if let Some(share) = endpoint.engine.video(call) {
                share
                    .with(|stream| {
                        if sent < 5 && usize::from(sent) == back.len() {
                            stream.send_frame(&picture(sent), now).unwrap();
                            sent += 1;
                        }
                        while let Some(event) = stream.poll_event() {
                            if let VideoEvent::Frame { frame, .. } = event {
                                back.push(frame.data);
                            }
                        }
                    })
                    .unwrap();
            }
            endpoint.read_sip(now);
            std::thread::sleep(Duration::from_millis(1));
        }
        assert_eq!(back, (0..5).map(picture).collect::<Vec<_>>());
    }
}
