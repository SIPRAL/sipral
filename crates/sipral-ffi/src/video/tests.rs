// SPDX-License-Identifier: AGPL-3.0-only OR LicenseRef-Sipral-Commercial
// Copyright (c) 2026 Sipral

//! A call's video through the C ABI, against a far end written out here.

use std::ptr;

use super::{
    SipralVideoChange, SipralVideoCodec, SipralVideoConfig, SipralVideoEvent, SipralVideoFrame,
    SipralVideoInfo, SipralVideoNews, SipralVideoPacket, SipralVideoStats, sipral_call_add_video,
    sipral_call_answer_with_video, sipral_call_direct_video, sipral_call_move_video,
    sipral_call_offers_video, sipral_call_place_with_video, sipral_call_remove_video,
    sipral_call_ring_media_with_video, sipral_call_video, sipral_stack_poll_video_event,
    sipral_stack_poll_video_farewell, sipral_video_adapt_bit_rate, sipral_video_info,
    sipral_video_next, sipral_video_parameter_sets, sipral_video_poll_transmit,
    sipral_video_receive, sipral_video_release, sipral_video_request_keyframe,
    sipral_video_send_frame, sipral_video_set_bit_rate, sipral_video_statistics,
};
use crate::call::tests::{
    accepted, acknowledged, as_text, body, call_config, called, deliver, invitation,
    managed_config, media_call, media_line, one, ring_media_config, sent, start_line,
};
use crate::call::{SipralCallConfig, sipral_call_answer_with, sipral_call_ring_media};
use crate::error::last_error_text;
use crate::handle::{SIPRAL_HANDLE_NONE, SipralHandle};
use crate::media::{SIPRAL_ADDRESS_BYTES, SIPRAL_MEDIA_PACKET_BYTES, SipralDirection};
use crate::stack::tests::{Observed, poll};
use crate::stack::{SipralTransport, sipral_stack_destroy};
use crate::status::SipralStatus;

#[cfg(feature = "ice")]
mod ice_tests;

const VIDEO_ADDRESS: &str = "192.0.2.10:40004";
const PEER_VIDEO: &str = "203.0.113.5:41004";
const PEER_CONTROL: &str = "203.0.113.5:41005";

/// Audio, and a video line the far end writes itself.
fn description(video: &str) -> Vec<u8> {
    format!(
        "v=0\r\n\
         o=bob 1 1 IN IP4 203.0.113.5\r\n\
         s=-\r\n\
         c=IN IP4 203.0.113.5\r\n\
         t=0 0\r\n\
         m=audio 41000 RTP/AVP 0\r\n\
         a=rtpmap:0 PCMU/8000\r\n\
         a=sendrecv\r\n{video}"
    )
    .into_bytes()
}

/// H.264 with a PLI agreed, and parameter sets said out of band.
fn h264_line(version_attributes: &str) -> String {
    format!(
        "m=video 41004 RTP/AVP 97\r\n\
         a=rtpmap:97 H264/90000\r\n\
         a=fmtp:97 profile-level-id=42e01f;packetization-mode=1;\
         sprop-parameter-sets=Z0LgHw==,aM4G4g==\r\n\
         a=rtcp-fb:97 nack pli\r\n{version_attributes}"
    )
}

pub(crate) fn video_config() -> SipralVideoConfig {
    let (address, address_len) = as_text(VIDEO_ADDRESS);
    SipralVideoConfig {
        size: size_of::<SipralVideoConfig>(),
        address,
        address_len,
        codecs: ptr::null(),
        codecs_len: 0,
        h264_profile_level_id: 0,
        h264_input: 0,
        direction: 0,
        reserved: 0,
    }
}

pub(crate) fn place(
    stack: SipralHandle,
    account: SipralHandle,
    config: &SipralCallConfig,
    video: &SipralVideoConfig,
) -> (SipralStatus, SipralHandle) {
    let mut call = SIPRAL_HANDLE_NONE;
    let status = unsafe {
        sipral_call_place_with_video(
            stack,
            account,
            ptr::from_ref(config),
            ptr::from_ref(video),
            &raw mut call,
            1_000,
        )
    };
    (status, call)
}

/// What the stack says became of its calls' videos.
fn changes(stack: SipralHandle) -> Vec<(SipralHandle, u32)> {
    let mut all = Vec::new();
    loop {
        let mut event = SipralVideoEvent {
            size: size_of::<SipralVideoEvent>(),
            call: SIPRAL_HANDLE_NONE,
            change: 0,
            fault: 0,
        };
        let status = unsafe { sipral_stack_poll_video_event(stack, &raw mut event) };
        assert_eq!(status, SipralStatus::Ok, "{}", last_error_text());
        if event.change == SipralVideoChange::None as u32 {
            return all;
        }
        all.push((event.call, event.change));
    }
}

fn video_of(stack: SipralHandle, call: SipralHandle) -> SipralHandle {
    let mut video = SIPRAL_HANDLE_NONE;
    let status = unsafe { sipral_call_video(stack, call, &raw mut video) };
    assert_eq!(status, SipralStatus::Ok, "{}", last_error_text());
    video
}

fn info(video: SipralHandle) -> SipralVideoInfo {
    let mut out = SipralVideoInfo {
        size: size_of::<SipralVideoInfo>(),
        codec: u32::MAX,
        direction: 0,
        sending: 0,
        encrypted: 0,
        h264_profile_level_id: 0,
        h264_send_level: 0,
        vp8_max_frame_rate: 0,
        vp8_max_macroblocks: 0,
        has_round_trip: 0,
        reserved: 0,
        round_trip_us: 0,
    };
    let status = unsafe { sipral_video_info(video, &raw mut out) };
    assert_eq!(status, SipralStatus::Ok, "{}", last_error_text());
    out
}

fn statistics(video: SipralHandle) -> SipralVideoStats {
    // Safety: integers, and zero is a valid value of each
    let mut out: SipralVideoStats = unsafe { std::mem::zeroed() };
    out.size = size_of::<SipralVideoStats>();
    let status = unsafe { sipral_video_statistics(video, &raw mut out) };
    assert_eq!(status, SipralStatus::Ok, "{}", last_error_text());
    out
}

/// A packet's bytes, where it goes, and whether from the RTCP port.
type Sent = (Vec<u8>, String, bool);

/// One packet of `poll`, or how long until the next.
fn polled(poll: impl FnOnce(*mut SipralVideoPacket) -> SipralStatus) -> Result<Sent, Option<u64>> {
    polled_marked(poll).map(|(sent, protocol)| {
        assert_eq!(protocol, SipralTransport::Udp as u32);
        sent
    })
}

/// The same, with the protocol it leaves by.
fn polled_marked(
    poll: impl FnOnce(*mut SipralVideoPacket) -> SipralStatus,
) -> Result<(Sent, u32), Option<u64>> {
    let mut data = vec![0_u8; SIPRAL_MEDIA_PACKET_BYTES];
    let mut destination = [0; SIPRAL_ADDRESS_BYTES];
    let mut packet = SipralVideoPacket {
        size: size_of::<SipralVideoPacket>(),
        data: data.as_mut_ptr(),
        capacity: data.len(),
        len: usize::MAX,
        destination: destination.as_mut_ptr(),
        destination_capacity: destination.len(),
        destination_len: 0,
        next_poll_in_ms: 0,
        has_deadline: 0,
        control: 0,
        has_news: 0,
        poll_stack: 0,
        protocol: u32::MAX,
        from_port: u32::MAX,
    };
    let status = poll(&raw mut packet);
    assert_eq!(status, SipralStatus::Ok, "{}", last_error_text());
    if packet.len == 0 {
        return Err((packet.has_deadline == 1).then_some(packet.next_poll_in_ms));
    }
    // every video of these tests has an even port, and the next one for RTCP
    assert_eq!(packet.from_port % 2, packet.control, "{}", packet.from_port);
    assert_ne!(packet.from_port, 0);
    data.truncate(packet.len);
    let destination = destination[..packet.destination_len]
        .iter()
        .map(|byte| char::from(byte.to_ne_bytes()[0]))
        .collect();
    Ok(((data, destination, packet.control == 1), packet.protocol))
}

/// Every packet due from `at` for `span` milliseconds, coming back when told to.
fn drained(video: SipralHandle, mut at: u64, span: u64) -> Vec<Sent> {
    let end = at + span;
    let mut all = Vec::new();
    while at < end {
        match polled(|packet| unsafe { sipral_video_poll_transmit(video, at, packet) }) {
            Ok(sent) => all.push(sent),
            Err(Some(wait)) => {
                assert_ne!(wait, 0, "a caller told to come back at once would spin");
                at += wait;
            }
            Err(None) => return all,
        }
    }
    all
}

fn receive(video: SipralHandle, datagram: &[u8], from: &str, now_ms: u64) -> (SipralStatus, u32) {
    let mut taken = u32::MAX;
    let (from, from_len) = as_text(from);
    let status = unsafe {
        sipral_video_receive(
            video,
            datagram.as_ptr(),
            datagram.len(),
            from,
            from_len,
            now_ms,
            &raw mut taken,
        )
    };
    (status, taken)
}

/// `sipral_video_next` into a buffer of `room` bytes.
fn next(video: SipralHandle, room: usize) -> (SipralStatus, SipralVideoFrame, Vec<u8>) {
    let mut data = vec![0_u8; room];
    let mut out = SipralVideoFrame {
        size: size_of::<SipralVideoFrame>(),
        data: if room == 0 {
            ptr::null_mut()
        } else {
            data.as_mut_ptr()
        },
        capacity: room,
        len: usize::MAX,
        arrived_ms: 0,
        show_at_ms: 0,
        kind: u32::MAX,
        codec: 0,
        keyframe: 0,
        timestamp: 0,
        after_loss: 0,
        bit_rate: 0,
    };
    let status = unsafe { sipral_video_next(video, &raw mut out) };
    data.truncate(out.len);
    (status, out, data)
}

fn send(video: SipralHandle, frame: &[u8], at: u64) -> (SipralStatus, u32) {
    let mut packets = 0;
    let status = unsafe {
        sipral_video_send_frame(video, frame.as_ptr(), frame.len(), at, &raw mut packets)
    };
    (status, packets)
}

/// An H.264 keyframe with its parameter sets in front, `len` bytes of picture.
fn keyframe(len: usize) -> Vec<u8> {
    let mut frame = vec![0, 0, 0, 1, 0x67, 0x42, 0xe0, 0x1f];
    frame.extend_from_slice(&[0, 0, 0, 1, 0x68, 0xce, 0x06, 0xe2]);
    frame.extend_from_slice(&[0, 0, 0, 1, 0x65]);
    frame.extend((0..len).map(|at| u8::try_from(at % 250 + 3).expect("a byte")));
    frame
}

/// A packet this end sent, as if the far end had: its own source.
fn echoed(mut packet: Vec<u8>) -> Vec<u8> {
    packet[8..12].copy_from_slice(&0x0102_0304_u32.to_be_bytes());
    packet
}

/// A call placed with video and answered with `answer`.
fn video_call(
    observed: &mut Observed,
    video: &SipralVideoConfig,
    answer: &str,
) -> (SipralHandle, SipralHandle, String) {
    let (handle, account) = media_line(observed, |_| {});
    let (status, call) = place(handle, account, &managed_config(), video);
    assert_eq!(status, SipralStatus::Ok, "{}", last_error_text());
    let invite = one(handle);
    deliver(
        handle,
        &accepted(&invite, &description(answer), true),
        1_100,
    );
    poll(handle, 1_100);
    let _ = sent(handle);
    (
        handle,
        call,
        String::from_utf8(body(&invite)).expect("UTF-8"),
    )
}

#[test]
fn a_call_placed_with_video_carries_whole_frames_both_ways() {
    let mut observed = Observed::default();
    let (handle, call, offer) = video_call(&mut observed, &video_config(), &h264_line(""));
    assert!(offer.contains("m=video 40004 RTP/AVP 97 96\r\n"), "{offer}");
    assert!(offer.contains("profile-level-id=42e01f"), "{offer}");
    assert_eq!(changes(handle), [(call, SipralVideoChange::Started as u32)]);
    let video = video_of(handle, call);
    let runs = info(video);
    assert_eq!(runs.codec, SipralVideoCodec::H264 as u32);
    assert_eq!(runs.direction, SipralDirection::SendRecv as u32);
    assert_eq!((runs.sending, runs.encrypted), (1, 0));
    assert_eq!(runs.h264_profile_level_id, 0x42_e01f);
    assert_eq!(runs.h264_send_level, 31);

    // the encoder starts with a picture that stands alone
    let (status, said, _) = next(video, 0);
    assert_eq!(status, SipralStatus::Ok);
    assert_eq!(said.kind, SipralVideoNews::KeyframeRequested as u32);
    assert_eq!(next(video, 0).1.kind, SipralVideoNews::None as u32);

    let status = unsafe { sipral_video_set_bit_rate(video, 1_000_000, 1_200) };
    assert_eq!(status, SipralStatus::Ok, "{}", last_error_text());
    let frame = keyframe(20_000);
    let (status, packets) = send(video, &frame, 1_200);
    assert_eq!(status, SipralStatus::Ok, "{}", last_error_text());
    let out: Vec<Sent> = drained(video, 1_200, 1_000)
        .into_iter()
        .filter(|(_, _, control)| !control)
        .collect();
    assert_eq!(out.len(), usize::try_from(packets).expect("a count"));
    assert!(out.iter().all(|(_, to, _)| to == PEER_VIDEO), "{out:?}");

    let mut last = Vec::new();
    for (packet, _, _) in out {
        let packet = echoed(packet);
        assert_eq!(
            receive(video, &packet, PEER_VIDEO, 2_300),
            (SipralStatus::Ok, 1)
        );
        last = packet;
    }
    // latched to the far end's socket, as audio is
    assert_eq!(
        receive(video, &last, "198.51.100.7:9", 2_300),
        (SipralStatus::Ok, 0)
    );
    // a frame too long for its buffer waits for one that holds it
    let (status, short, _) = next(video, 100);
    assert_eq!(status, SipralStatus::BufferTooSmall);
    assert_eq!(short.len, frame.len());
    assert_eq!(short.kind, SipralVideoNews::Frame as u32);
    let (status, whole, data) = next(video, short.len);
    assert_eq!(status, SipralStatus::Ok, "{}", last_error_text());
    assert_eq!((whole.keyframe, whole.after_loss), (1, 0));
    assert_eq!(whole.arrived_ms, 2_300);
    assert_eq!(data, frame);
    assert_eq!(next(video, 0).1.kind, SipralVideoNews::None as u32);

    let mut sets = [0_u8; 64];
    let mut len = 0;
    let status =
        unsafe { sipral_video_parameter_sets(video, sets.as_mut_ptr(), sets.len(), &raw mut len) };
    assert_eq!(status, SipralStatus::Ok, "{}", last_error_text());
    assert_eq!(sets[..len], frame[..16], "the two the answer carried");

    let counted = statistics(video);
    assert_eq!(counted.packets_sent, u64::from(packets));
    assert_eq!(counted.packets_received, u64::from(packets));
    assert!(counted.bytes_sent > 20_000, "{}", counted.bytes_sent);
    assert_eq!((counted.frames_sent, counted.keyframes_sent), (1, 1));
    assert_eq!((counted.frames_received, counted.frames_dropped), (1, 0));
    assert_eq!((counted.packets_lost, counted.has_far_lost), (0, 0));
    assert_eq!(counted.keyframes_requested, 1);

    // an ended video still says what it had counted
    assert_eq!(unsafe { sipral_stack_destroy(handle) }, SipralStatus::Ok);
    assert_eq!(send(video, &frame, 2_400).0, SipralStatus::WrongState);
    let last = statistics(video);
    assert_eq!(last.packets_sent, counted.packets_sent);
    assert_eq!(last.frames_received, counted.frames_received);
    assert_eq!(unsafe { sipral_video_release(video) }, SipralStatus::Ok);
}

/// Hundreds of packets a second are the video thread's: the stack is not asked back for them.
#[test]
fn a_frame_waiting_for_the_pacer_does_not_wake_the_stack() {
    let mut observed = Observed::default();
    let (handle, call, _) = video_call(&mut observed, &video_config(), &h264_line(""));
    let video = video_of(handle, call);
    let before = poll(handle, 1_200);
    let status = unsafe { sipral_video_set_bit_rate(video, 200_000, 1_200) };
    assert_eq!(status, SipralStatus::Ok);
    assert_eq!(send(video, &keyframe(12_000), 1_200).0, SipralStatus::Ok);
    let first = polled(|packet| unsafe { sipral_video_poll_transmit(video, 1_200, packet) });
    assert!(first.is_ok(), "{first:?}");
    let after = poll(handle, 1_200);
    assert_eq!(after.next_poll_in_ms, before.next_poll_in_ms);
    assert!(
        drained(video, 1_200, 2_000).len() > 5,
        "the thread has them"
    );
    assert_eq!(unsafe { sipral_video_release(video) }, SipralStatus::Ok);
    assert_eq!(unsafe { sipral_stack_destroy(handle) }, SipralStatus::Ok);
}

#[test]
fn a_far_end_without_video_takes_the_call_and_this_end_is_told() {
    let mut observed = Observed::default();
    let refused = "m=video 0 RTP/AVP 97\r\n";
    let (handle, call, _) = video_call(&mut observed, &video_config(), refused);
    assert_eq!(changes(handle), [(call, SipralVideoChange::Refused as u32)]);
    let mut video = SIPRAL_HANDLE_NONE;
    let status = unsafe { sipral_call_video(handle, call, &raw mut video) };
    assert_eq!(status, SipralStatus::WrongState);
    assert_eq!(unsafe { sipral_stack_destroy(handle) }, SipralStatus::Ok);
}

/// The invitation, with `offer` as its body.
fn invitation_offering(offer: &[u8]) -> Vec<u8> {
    let whole = String::from_utf8(invitation()).expect("text");
    let head = whole.split("Content-Length:").next().expect("a head");
    let mut out = head.as_bytes().to_vec();
    out.extend_from_slice(format!("Content-Length: {}\r\n\r\n", offer.len()).as_bytes());
    out.extend_from_slice(offer);
    out
}

/// A call that came in offering video, and whether it says so.
fn offered(observed: &mut Observed, offer: &[u8]) -> (SipralHandle, SipralHandle, u32) {
    let (handle, _) = media_line(observed, |_| {});
    deliver(handle, &invitation_offering(offer), 1_000);
    poll(handle, 1_000);
    let call = called(observed);
    let _ = sent(handle);
    let mut offers = u32::MAX;
    let status = unsafe { sipral_call_offers_video(handle, call, &raw mut offers) };
    assert_eq!(status, SipralStatus::Ok, "{}", last_error_text());
    (handle, call, offers)
}

#[test]
fn a_call_that_offers_video_is_answered_with_it_only_when_given_a_socket() {
    let offer = description(&h264_line(""));
    let mut observed = Observed::default();
    let (handle, call, offers) = offered(&mut observed, &offer);
    assert_eq!(offers, 1);
    let (config, video) = (ring_media_config(), video_config());
    let (config, video) = (&raw const config, &raw const video);
    let status = unsafe { sipral_call_answer_with_video(handle, call, config, video, 1_100) };
    assert_eq!(status, SipralStatus::Ok, "{}", last_error_text());
    let response = one(handle);
    assert!(start_line(&response).starts_with("SIP/2.0 200"));
    let answer = String::from_utf8(body(&response)).expect("UTF-8");
    assert!(answer.contains("m=video 40004 RTP/AVP 97\r\n"), "{answer}");
    deliver(handle, &acknowledged(&response), 1_150);
    poll(handle, 1_150);
    assert_eq!(changes(handle), [(call, SipralVideoChange::Started as u32)]);
    assert_eq!(unsafe { sipral_stack_destroy(handle) }, SipralStatus::Ok);

    let mut observed = Observed::default();
    let (handle, call, _) = offered(&mut observed, &offer);
    let config = ring_media_config();
    let status = unsafe {
        crate::call::sipral_call_answer_with(handle, call, ptr::from_ref(&config), 1_100)
    };
    assert_eq!(status, SipralStatus::Ok, "{}", last_error_text());
    let answer = String::from_utf8(body(&one(handle))).expect("UTF-8");
    assert!(answer.contains("m=video 0 RTP/AVP 97\r\n"), "{answer}");
    assert_eq!(unsafe { sipral_stack_destroy(handle) }, SipralStatus::Ok);

    let mut observed = Observed::default();
    let (handle, _, offers) = offered(&mut observed, &description(""));
    assert_eq!(offers, 0);
    assert_eq!(unsafe { sipral_stack_destroy(handle) }, SipralStatus::Ok);
}

/// Answer the re-INVITE just sent with `video` as its video line.
fn agree(stack: SipralHandle, video: &str, now_ms: u64) -> String {
    let reinvite = one(stack);
    assert!(start_line(&reinvite).starts_with("INVITE "));
    deliver(
        stack,
        &accepted(&reinvite, &description(video), false),
        now_ms,
    );
    poll(stack, now_ms);
    let _ = sent(stack);
    String::from_utf8(body(&reinvite)).expect("UTF-8")
}

/// Added to a running call, its camera turned off, moved, and taken out again.
#[test]
fn video_joins_a_call_and_leaves_it_and_its_handle_says_so() {
    let mut observed = Observed::default();
    let (handle, call) = media_call(&mut observed);
    let config = video_config();
    let status = unsafe { sipral_call_add_video(handle, call, &raw const config, 1_300) };
    assert_eq!(status, SipralStatus::Ok, "{}", last_error_text());
    // the far end has not answered the last change yet
    let status = unsafe { sipral_call_add_video(handle, call, &raw const config, 1_310) };
    assert_ne!(status, SipralStatus::Ok);
    let offer = agree(handle, &h264_line(""), 1_320);
    assert!(offer.contains("m=video 40004 "), "{offer}");
    assert_eq!(changes(handle), [(call, SipralVideoChange::Started as u32)]);
    let video = video_of(handle, call);
    assert_eq!(send(video, &keyframe(500), 1_400).0, SipralStatus::Ok);
    assert!(!drained(video, 1_400, 100).is_empty());

    let (moved, moved_len) = as_text("198.51.100.8:40104");
    // no public address, as a binding whose empty string has a place in memory says it
    for none in [ptr::null(), moved] {
        let status = unsafe { sipral_call_move_video(handle, call, moved, moved_len, none, 0) };
        assert_eq!(status, SipralStatus::Ok, "{}", last_error_text());
    }

    let off = SipralDirection::RecvOnly as u32;
    let status = unsafe { sipral_call_direct_video(handle, call, off, 1_500) };
    assert_eq!(status, SipralStatus::Ok, "{}", last_error_text());
    let offer = agree(handle, &h264_line("a=sendonly\r\n"), 1_520);
    assert!(offer.ends_with("a=recvonly\r\n"), "{offer}");
    assert_eq!(changes(handle), [(call, SipralVideoChange::Changed as u32)]);
    assert_eq!(info(video).sending, 0);
    assert_eq!(
        send(video, &keyframe(500), 1_530).0,
        SipralStatus::WrongState,
        "the camera is off"
    );

    let status = unsafe { sipral_call_remove_video(handle, call, 1_600) };
    assert_eq!(status, SipralStatus::Ok, "{}", last_error_text());
    let offer = agree(handle, "m=video 0 RTP/AVP 97\r\n", 1_620);
    assert!(offer.contains("m=video 0 "), "{offer}");
    assert_eq!(changes(handle), [(call, SipralVideoChange::Ended as u32)]);
    let mut ended = SIPRAL_HANDLE_NONE;
    let bye = polled(|packet| unsafe {
        sipral_stack_poll_video_farewell(handle, &raw mut ended, packet)
    });
    let (bytes, to, control) = bye.expect("a goodbye");
    assert_eq!((ended, to.as_str(), control), (call, PEER_CONTROL, true));
    assert!(holds(&bytes, 203), "{bytes:?}");
    let none = polled(|packet| unsafe {
        sipral_stack_poll_video_farewell(handle, &raw mut ended, packet)
    });
    assert_eq!((none, ended), (Err(None), SIPRAL_HANDLE_NONE));

    assert_eq!(
        send(video, &keyframe(500), 1_700).0,
        SipralStatus::WrongState,
        "the video ended"
    );
    assert_eq!(unsafe { sipral_video_release(video) }, SipralStatus::Ok);
    assert_eq!(
        unsafe { sipral_video_release(video) },
        SipralStatus::StaleHandle
    );
    assert_eq!(unsafe { sipral_stack_destroy(handle) }, SipralStatus::Ok);
}

#[test]
fn a_keyframe_is_asked_for_both_ways() {
    let mut observed = Observed::default();
    let (handle, call, _) = video_call(&mut observed, &video_config(), &h264_line(""));
    let video = video_of(handle, call);
    let _ = next(video, 0);
    // a picture first, for there to be a source to ask
    assert_eq!(send(video, &keyframe(200), 1_200).0, SipralStatus::Ok);
    assert_eq!(send(video, &keyframe(200), 1_233).0, SipralStatus::Ok);
    let mut ssrc = Vec::new();
    for (packet, _, control) in drained(video, 1_233, 50) {
        if !control {
            ssrc = packet[8..12].to_vec();
            assert_eq!(receive(video, &echoed(packet), PEER_VIDEO, 1_290).1, 1);
        }
    }
    assert_eq!(next(video, 4_096).1.kind, SipralVideoNews::Frame as u32);
    assert_eq!(next(video, 4_096).1.kind, SipralVideoNews::Frame as u32);
    assert_eq!(
        unsafe { sipral_video_request_keyframe(video, 1_300) },
        SipralStatus::Ok
    );
    let asked = drained(video, 1_300, 6_000);
    assert!(
        asked
            .iter()
            .any(|(bytes, to, control)| { *control && to == PEER_CONTROL && holds(bytes, 206) }),
        "{asked:?}"
    );

    // RFC 4585 §6.3.1: the far end's own
    let mut pli = vec![0x81, 206, 0, 2, 1, 2, 3, 4];
    pli.extend_from_slice(&ssrc);
    assert_eq!(
        receive(video, &pli, PEER_CONTROL, 8_000),
        (SipralStatus::Ok, 1)
    );
    assert_eq!(
        next(video, 0).1.kind,
        SipralVideoNews::KeyframeRequested as u32
    );
    assert_eq!(unsafe { sipral_video_release(video) }, SipralStatus::Ok);
    assert_eq!(unsafe { sipral_stack_destroy(handle) }, SipralStatus::Ok);
}

/// Whether a compound packet holds one of type `wanted`: 203 is a BYE, 206 picture feedback, of
/// which only a PLI was agreed.
fn holds(mut compound: &[u8], wanted: u8) -> bool {
    while let [_, kind, high, low, ..] = *compound {
        let len = 4 * (usize::from(u16::from_be_bytes([high, low])) + 1);
        if kind == wanted {
            return true;
        }
        compound = compound.get(len..).unwrap_or_default();
    }
    false
}

/// An RTP packet of the far end's, a picture whole.
fn picture(payload_type: u8, sequence: u16, timestamp: u32, payload: &[u8]) -> Vec<u8> {
    let mut packet = vec![0x80, 0x80 | payload_type];
    packet.extend_from_slice(&sequence.to_be_bytes());
    packet.extend_from_slice(&timestamp.to_be_bytes());
    packet.extend_from_slice(&[1, 2, 3, 4]);
    packet.extend_from_slice(payload);
    packet
}

const H264_PICTURE: &[u8] = &[0x65, 0x88, 1, 2, 3];
/// The descriptor of a frame's first packet, and a key frame.
const VP8_PICTURE: &[u8] = &[0x10, 0x10, 0, 0, 0x9d, 0x01, 0x2a, 64, 0, 64, 0];

/// A far end that agreed to both codecs may send either, with no word of it in the signalling.
#[test]
fn each_frame_says_which_codec_it_is_in() {
    let mut observed = Observed::default();
    let both = "m=video 41004 RTP/AVP 97 96\r\n\
                a=rtpmap:97 H264/90000\r\n\
                a=fmtp:97 profile-level-id=42e01f;packetization-mode=1\r\n\
                a=rtpmap:96 VP8/90000\r\n";
    let (handle, call, _) = video_call(&mut observed, &video_config(), both);
    let video = video_of(handle, call);
    let _ = next(video, 0);
    for packet in [
        picture(97, 1, 0, H264_PICTURE),
        picture(97, 2, 3_000, H264_PICTURE),
        picture(96, 3, 6_000, VP8_PICTURE),
        picture(96, 4, 9_000, VP8_PICTURE),
    ] {
        assert_eq!(
            receive(video, &packet, PEER_VIDEO, 1_200).0,
            SipralStatus::Ok
        );
    }
    let mut codecs = Vec::new();
    loop {
        let (status, frame, _) = next(video, 4_096);
        assert_eq!(status, SipralStatus::Ok, "{}", last_error_text());
        if frame.kind != SipralVideoNews::Frame as u32 {
            break;
        }
        assert!(frame.show_at_ms >= frame.arrived_ms);
        codecs.push(frame.codec);
    }
    let (h264, vp8) = (SipralVideoCodec::H264 as u32, SipralVideoCodec::Vp8 as u32);
    assert_eq!(codecs.first(), Some(&h264));
    assert_eq!(codecs.last(), Some(&vp8));
    assert_eq!(unsafe { sipral_stack_destroy(handle) }, SipralStatus::Ok);
}

#[test]
fn a_frame_one_handle_had_no_room_for_is_there_for_another() {
    let mut observed = Observed::default();
    let (handle, call, _) = video_call(&mut observed, &video_config(), &h264_line(""));
    let (first, second) = (video_of(handle, call), video_of(handle, call));
    let _ = next(first, 0);
    for sequence in 1..=2 {
        let packet = picture(97, sequence, u32::from(sequence) * 3_000, H264_PICTURE);
        receive(first, &packet, PEER_VIDEO, 1_200);
    }
    let (status, frame, _) = next(first, 0);
    assert_eq!(status, SipralStatus::BufferTooSmall);
    assert_eq!(unsafe { sipral_video_release(first) }, SipralStatus::Ok);
    let (status, again, _) = next(second, 4_096);
    assert_eq!(status, SipralStatus::Ok);
    assert_eq!((again.timestamp, again.len), (frame.timestamp, frame.len));
    assert_eq!(unsafe { sipral_stack_destroy(handle) }, SipralStatus::Ok);
}

/// A far end that agreed no RTCP message to be asked with: the stack asks, and the thread that
/// drives the video is told to wake it.
#[test]
fn a_keyframe_asked_for_by_sip_needs_the_stack_and_says_so_once() {
    let mut observed = Observed::default();
    let plain = "m=video 41004 RTP/AVP 97\r\n\
                 a=rtpmap:97 H264/90000\r\n\
                 a=fmtp:97 profile-level-id=42e01f;packetization-mode=1\r\n";
    let (handle, call, _) = video_call(&mut observed, &video_config(), plain);
    let video = video_of(handle, call);
    let told = |at| {
        let mut flags = (0, 0);
        let _ = polled(|packet| unsafe {
            let status = sipral_video_poll_transmit(video, at, packet);
            flags = ((*packet).has_news, (*packet).poll_stack);
            status
        });
        flags
    };
    assert_eq!(told(1_200), (1, 0), "the encoder's first keyframe");
    let _ = next(video, 0);
    assert_eq!(told(1_205), (0, 0));
    assert_eq!(
        unsafe { sipral_video_request_keyframe(video, 1_210) },
        SipralStatus::Ok
    );
    assert_eq!(told(1_210), (0, 1));
    assert_eq!(told(1_211), (0, 0));
    poll(handle, 1_212);
    let info = one(handle);
    assert!(start_line(&info).starts_with("INFO "));
    assert_eq!(unsafe { sipral_stack_destroy(handle) }, SipralStatus::Ok);
}

#[test]
fn an_encoder_that_adapts_is_told_what_to_aim_for() {
    let mut observed = Observed::default();
    let (handle, call, _) = video_call(&mut observed, &video_config(), &h264_line(""));
    let video = video_of(handle, call);
    let _ = next(video, 0);
    let adapt = |most| unsafe { sipral_video_adapt_bit_rate(video, most, 1_200) };
    assert_eq!(adapt(0), SipralStatus::InvalidArgument);
    for (most, aim) in [(2_000_000, 300_000), (200_000, 200_000)] {
        assert_eq!(adapt(most), SipralStatus::Ok);
        let (_, news, _) = next(video, 0);
        assert_eq!(news.kind, SipralVideoNews::BitRate as u32);
        assert_eq!(news.bit_rate, aim);
        assert_eq!(next(video, 0).1.kind, SipralVideoNews::None as u32);
    }
    assert_eq!(unsafe { sipral_stack_destroy(handle) }, SipralStatus::Ok);
}

#[test]
fn a_call_that_rang_without_video_is_not_answered_with_it() {
    for filmed in [false, true] {
        let mut observed = Observed::default();
        let (handle, call, _) = offered(&mut observed, &description(&h264_line("")));
        let (config, video) = (ring_media_config(), video_config());
        let (config, video) = (&raw const config, &raw const video);
        let status = if filmed {
            unsafe { sipral_call_ring_media_with_video(handle, call, config, video, 1_050) }
        } else {
            unsafe { sipral_call_ring_media(handle, call, config, 1_050) }
        };
        assert_eq!(status, SipralStatus::Ok, "{}", last_error_text());
        let _ = sent(handle);
        let status = unsafe { sipral_call_answer_with_video(handle, call, config, video, 1_100) };
        if filmed {
            assert_eq!(status, SipralStatus::Ok, "{}", last_error_text());
            let answer = String::from_utf8(body(&one(handle))).expect("UTF-8");
            assert!(answer.contains("m=video 40004 "), "{answer}");
        } else {
            assert_eq!(status, SipralStatus::WrongState);
            assert!(sent(handle).is_empty(), "nothing went out");
        }
        assert_eq!(unsafe { sipral_stack_destroy(handle) }, SipralStatus::Ok);
    }
}

#[test]
fn a_call_rung_with_video_keeps_it_answered_with_or_without_naming_it() {
    for named in [true, false] {
        let mut observed = Observed::default();
        let (handle, call, _) = offered(&mut observed, &description(&h264_line("")));
        let (config, video) = (ring_media_config(), video_config());
        let (config, video) = (&raw const config, &raw const video);
        let status =
            unsafe { sipral_call_ring_media_with_video(handle, call, config, video, 1_050) };
        assert_eq!(status, SipralStatus::Ok, "{}", last_error_text());
        let rang = String::from_utf8(body(&one(handle))).expect("UTF-8");
        assert!(rang.contains("m=video 40004 "), "{rang}");
        let status = if named {
            unsafe { sipral_call_answer_with_video(handle, call, config, video, 1_100) }
        } else {
            unsafe { sipral_call_answer_with(handle, call, config, 1_100) }
        };
        assert_eq!(status, SipralStatus::Ok, "{}", last_error_text());
        let mut stream = SIPRAL_HANDLE_NONE;
        assert_eq!(
            unsafe { sipral_call_video(handle, call, &raw mut stream) },
            SipralStatus::Ok,
            "{}",
            last_error_text()
        );
        assert_eq!(unsafe { sipral_stack_destroy(handle) }, SipralStatus::Ok);
    }
}

#[test]
fn a_configuration_that_says_nothing_usable_is_refused_before_anything_goes_out() {
    let mut observed = Observed::default();
    let (handle, account) = media_line(&mut observed, |_| {});
    let refused = |tune: fn(&mut SipralVideoConfig), status| {
        let mut config = video_config();
        tune(&mut config);
        let said = place(handle, account, &managed_config(), &config);
        assert_eq!(said, (status, SIPRAL_HANDLE_NONE), "{}", last_error_text());
    };
    let bad = SipralStatus::InvalidArgument;
    refused(|config| config.address_len = 0, bad);
    refused(|config| config.direction = 9, bad);
    refused(|config| config.h264_input = 9, bad);
    refused(|config| config.h264_profile_level_id = 0x0142_e01f, bad);
    refused(|config| config.size = 8, SipralStatus::UnsupportedVersion);
    refused(
        |config| (config.codecs, config.codecs_len) = as_text("H264,h264"),
        bad,
    );
    refused(
        |config| (config.codecs, config.codecs_len) = as_text("AV1"),
        SipralStatus::NotSupported,
    );
    // the application writes this call's description itself
    let said = place(handle, account, &call_config(), &video_config());
    assert_eq!(said, (bad, SIPRAL_HANDLE_NONE), "{}", last_error_text());
    assert!(sent(handle).is_empty(), "nothing went out");
    assert_eq!(unsafe { sipral_stack_destroy(handle) }, SipralStatus::Ok);
}

#[test]
fn a_length_is_judged_before_the_handle_is_looked_up() {
    let mut info: SipralVideoInfo = unsafe { std::mem::zeroed() };
    for (size, said) in [
        (8, SipralStatus::UnsupportedVersion),
        (size_of::<SipralVideoInfo>(), SipralStatus::InvalidHandle),
    ] {
        info.size = size;
        let status = unsafe { sipral_video_info(SIPRAL_HANDLE_NONE, &raw mut info) };
        assert_eq!(status, said, "{size}");
    }
}

#[test]
fn a_frame_that_is_none_and_one_too_many_are_told_apart() {
    let mut observed = Observed::default();
    let mut config = video_config();
    config.h264_input = super::SipralH264Input::LengthPrefixed as u32;
    let (handle, call, _) = video_call(&mut observed, &config, &h264_line(""));
    let video = video_of(handle, call);
    let status = unsafe { sipral_video_send_frame(video, ptr::null(), 9, 1_200, ptr::null_mut()) };
    assert_eq!(status, SipralStatus::InvalidArgument);
    assert_eq!(
        send(video, &[0, 0, 9, 9, 0x65, 1], 1_200).0,
        SipralStatus::InvalidArgument,
        "a length past the end"
    );
    let mut frame = 40_000_u32.to_be_bytes().to_vec();
    frame.push(0x65);
    frame.resize(40_004, 7);
    assert_eq!(send(video, &frame, 1_200).0, SipralStatus::InvalidArgument);
    assert!(last_error_text().contains("parameter sets"));
    let sets = [
        &[0, 0, 0, 4, 0x67, 0x42, 0xe0, 0x1f][..],
        &[0, 0, 0, 2, 0x68, 0xce],
    ]
    .concat();
    assert_eq!(send(video, &sets, 1_200).0, SipralStatus::Ok);
    let status = unsafe { sipral_video_set_bit_rate(video, 100_000, 1_200) };
    assert_eq!(status, SipralStatus::Ok);
    let last = (0..64)
        .map(|_| send(video, &frame, 1_200).0)
        .find(|status| *status != SipralStatus::Ok);
    assert_eq!(last, Some(SipralStatus::Exhausted));
    // no sooner than a moment after the one the start asked for
    let _ = polled(|packet| unsafe { sipral_video_poll_transmit(video, 1_500, packet) });
    assert_eq!(
        next(video, 0).1.kind,
        SipralVideoNews::KeyframeRequested as u32,
        "what follows a frame never sent shows nothing"
    );
    assert_eq!(
        unsafe { sipral_video_set_bit_rate(video, 0, 1_200) },
        SipralStatus::InvalidArgument
    );
    // another table's handle is refused by name
    assert_eq!(send(call, &frame, 1_200).0, SipralStatus::InvalidHandle);
    assert!(last_error_text().contains("names a call"));
    assert_eq!(unsafe { sipral_video_release(video) }, SipralStatus::Ok);
    assert_eq!(unsafe { sipral_stack_destroy(handle) }, SipralStatus::Ok);
}
