// SPDX-License-Identifier: AGPL-3.0-only OR LicenseRef-Sipral-Commercial
// Copyright (c) 2026 Sipral

use std::net::SocketAddr;
use std::time::{Duration, Instant};

use sipral_core::sdp::video::PacketizationMode;

use super::{
    H264Input, VideoDiscard, VideoEvent, VideoFormat, VideoReceived, VideoRtcpDiscard,
    VideoRtcpReceived, VideoSendError, VideoSession, VideoStreamConfig,
};
use crate::RtcpPacket;
use crate::avpf::{FirEntry, PictureFeedback, PictureFeedbackSupport, ReceivedRtcp, ReducedSize};
use crate::srtp::{Master, Policy, Security, Suite};
use crate::video::EncodedFrame;
use crate::wire::{PacketBuilder, RtpHeader, RtpPacket};

mod follow_tests;
mod link_tests;

fn alice() -> SocketAddr {
    "192.0.2.10:40002".parse().unwrap()
}

fn bob() -> SocketAddr {
    "192.0.2.20:40004".parse().unwrap()
}

/// A stream's configuration, with the test's CNAME.
fn config(
    ssrc: u32,
    payload_type: u8,
    sequence: u16,
    timestamp: u32,
    remote: SocketAddr,
    format: VideoFormat,
) -> VideoStreamConfig {
    VideoStreamConfig::new(
        ssrc,
        payload_type,
        sequence,
        timestamp,
        remote,
        format,
        "test@sipral.invalid",
    )
}

/// A stream started at `now`, its first RTCP interval drawn at the middle.
fn session(config: &VideoStreamConfig, now: Instant) -> VideoSession {
    VideoSession::new(config, now, 0.5)
}

/// Two ends of one stream, `format` both ways, starting at `now`.
fn pair(format: VideoFormat, now: Instant) -> (VideoSession, VideoSession) {
    let sending = session(&config(0x1111_1111, 96, 1000, 5000, bob(), format), now);
    let receiving = session(&config(0x2222_2222, 96, 7000, 9000, alice(), format), now);
    (sending, receiving)
}

/// Every packet `from` lets out up to `until`, stepping its clock to each
/// release the pacer asks for, with when each went.
fn drain(from: &mut VideoSession, start: Instant, until: Instant) -> Vec<(Vec<u8>, Instant)> {
    let mut sent = Vec::new();
    let mut now = start;
    while now <= until {
        while let Some(transmit) = from.poll_transmit(now) {
            assert_eq!(transmit.to, bob());
            sent.push((transmit.datagram, now));
        }
        match from.poll_timeout() {
            Some(next) if next > now => now = next,
            Some(_) => now += Duration::from_micros(100),
            None => break,
        }
    }
    sent
}

/// The frames `to` hands out after taking `packets` from Alice.
fn frames(to: &mut VideoSession, packets: &[(Vec<u8>, Instant)]) -> Vec<(EncodedFrame, Instant)> {
    for (datagram, at) in packets {
        let taken = to.receive(datagram, alice(), *at);
        assert!(
            matches!(taken, VideoReceived::Taken | VideoReceived::Held),
            "{taken:?}"
        );
    }
    let mut out = Vec::new();
    while let Some(event) = to.poll_event() {
        if let VideoEvent::Frame { frame, arrived } = event {
            out.push((frame, arrived));
        }
    }
    out
}

/// A VP8 key frame of `len` octets: the payload header's P bit clear.
fn vp8_keyframe(len: usize) -> Vec<u8> {
    let mut frame: Vec<u8> = (0..len).map(|i| u8::try_from(i % 251).unwrap()).collect();
    frame[0] &= !1;
    frame
}

#[test]
fn a_vp8_keyframe_crosses_whole_in_packets_no_larger_than_the_limit() {
    let start = Instant::now();
    let (mut alice_end, mut bob_end) = pair(VideoFormat::Vp8, start);
    let frame = vp8_keyframe(9000);
    let queued = alice_end.send_frame(&frame, start).unwrap();
    assert!(queued >= 8, "{queued} packets");
    let packets = drain(&mut alice_end, start, start + Duration::from_secs(2));
    assert_eq!(packets.len(), queued);
    for (index, (datagram, _)) in packets.iter().enumerate() {
        assert!(datagram.len() <= VideoStreamConfig::DEFAULT_MAX_PACKET);
        let header = RtpPacket::parse(datagram).unwrap().header();
        assert_eq!(header.ssrc, 0x1111_1111);
        assert_eq!(header.payload_type, 96);
        assert_eq!(header.sequence, 1000 + u16::try_from(index).unwrap());
        assert_eq!(
            header.timestamp, 5000,
            "every packet of a frame carries its timestamp"
        );
        assert_eq!(
            header.marker,
            index + 1 == packets.len(),
            "the marker on the last"
        );
    }
    let got = frames(&mut bob_end, &packets);
    assert_eq!(got.len(), 1);
    let (received, arrived) = &got[0];
    assert!(received.keyframe);
    assert_eq!(received.data, frame);
    assert_eq!(received.timestamp, 5000);
    assert_eq!(
        *arrived,
        packets.last().unwrap().1,
        "when the last packet came"
    );
}

#[test]
fn the_rtp_timestamp_counts_the_90_khz_clock_from_the_start() {
    let start = Instant::now();
    let (alice_end, _) = pair(VideoFormat::Vp8, start);
    assert_eq!(alice_end.timestamp_at(start), 5000);
    assert_eq!(
        alice_end.timestamp_at(start + Duration::from_millis(100)),
        5000 + 9000
    );
    assert_eq!(
        alice_end.timestamp_at(start + Duration::from_secs(1)),
        5000 + 90_000
    );
    // an encoder that ran before the stream did
    let before = start.checked_sub(Duration::from_secs(1)).unwrap();
    assert_eq!(
        alice_end.timestamp_at(before),
        5000_u32.wrapping_sub(90_000)
    );
}

#[test]
fn the_pacer_spreads_a_large_frame_at_its_rate() {
    let start = Instant::now();
    let config = config(1, 96, 0, 0, bob(), VideoFormat::Vp8).with_pacing_rate(800_000);
    let mut alice_end = session(&config, start);
    // 50 000 octets at 100 000 octets a second: half a second, less the two
    // packets the bucket starts with
    alice_end.send_frame(&vp8_keyframe(50_000), start).unwrap();
    let total = alice_end.queued();
    let packets = drain(&mut alice_end, start, start + Duration::from_secs(5));
    assert_eq!(alice_end.queued(), 0);
    let last = packets.last().unwrap().1 - start;
    let after_the_bucket = total - 2 * VideoStreamConfig::DEFAULT_MAX_PACKET;
    let expected = f64::from(u32::try_from(after_the_bucket).unwrap()) / 100_000.0;
    assert!(
        (last.as_secs_f64() - expected).abs() < 0.02,
        "last packet after {last:?}, expected {expected} s"
    );
    // and never more than two packets in any instant
    let mut by_instant = std::collections::BTreeMap::<Instant, usize>::new();
    for (_, at) in &packets {
        *by_instant.entry(*at).or_default() += 1;
    }
    assert!(
        by_instant.values().all(|&count| count <= 2),
        "{by_instant:?}"
    );
}

#[test]
fn a_frame_past_what_the_queue_carries_is_refused_whole() {
    let start = Instant::now();
    let config = config(1, 96, 0, 0, bob(), VideoFormat::Vp8).with_pacing_rate(80_000);
    let mut alice_end = session(&config, start);
    // two seconds at 10 000 octets a second is 20 000 octets
    alice_end.send_frame(&vp8_keyframe(15_000), start).unwrap();
    let before = alice_end.queued();
    let refused = alice_end.send_frame(&vp8_keyframe(15_000), start);
    assert!(
        matches!(refused, Err(VideoSendError::QueueFull { queued, limit: 20_000, .. }) if queued == before),
        "{refused:?}"
    );
    assert_eq!(
        alice_end.queued(),
        before,
        "nothing of the refused frame queued"
    );
    // what follows refers to a picture the far end will never see
    assert_eq!(alice_end.poll_event(), Some(VideoEvent::KeyframeRequested));
}

/// The far end sees no gap in the numbers, so a frame that leans on one that
/// was refused would be shown broken, and no keyframe asked for.
#[test]
fn nothing_goes_after_a_refused_frame_until_a_keyframe_does() {
    let start = Instant::now();
    let config = config(1, 96, 0, 0, bob(), VideoFormat::Vp8).with_pacing_rate(80_000);
    let mut alice_end = session(&config, start);
    alice_end.send_frame(&vp8_keyframe(15_000), start).unwrap();
    assert!(
        alice_end
            .send_frame(&vp8_interframe(15_000), start)
            .is_err()
    );
    assert_eq!(alice_end.poll_event(), Some(VideoEvent::KeyframeRequested));
    let queued = alice_end.queued();
    let next = start + Duration::from_millis(40);
    assert_eq!(
        alice_end.send_frame(&vp8_interframe(100), next),
        Err(VideoSendError::KeyframeOwed)
    );
    assert_eq!(alice_end.queued(), queued);
    // an encoder that missed the request is asked again, not at every frame
    assert_eq!(alice_end.poll_event(), None);
    let later = start + Duration::from_millis(400);
    alice_end.handle_timeout(later);
    assert_eq!(alice_end.poll_event(), Some(VideoEvent::KeyframeRequested));
    alice_end.send_frame(&vp8_keyframe(1_000), later).unwrap();
    alice_end.send_frame(&vp8_interframe(100), later).unwrap();
}

/// An H.264 access unit as Annex B: each NAL unit behind a four-octet start code.
fn annex_b(units: &[&[u8]]) -> Vec<u8> {
    let mut out = Vec::new();
    for unit in units {
        out.extend_from_slice(&[0, 0, 0, 1]);
        out.extend_from_slice(unit);
    }
    out
}

/// The same access unit, each NAL unit behind its length.
fn length_prefixed(units: &[&[u8]]) -> Vec<u8> {
    let mut out = Vec::new();
    for unit in units {
        out.extend_from_slice(&u32::try_from(unit.len()).unwrap().to_be_bytes());
        out.extend_from_slice(unit);
    }
    out
}

const SPS: &[u8] = &[0x67, 0x42, 0xe0, 0x1f, 0x8c, 0x8d, 0x40];
const PPS: &[u8] = &[0x68, 0xce, 0x3c, 0x80];

/// An IDR slice of `len` octets: NAL type 5, `first_mb_in_slice` zero.
fn idr(len: usize) -> Vec<u8> {
    let mut slice = vec![0x65, 0x88];
    slice.extend((0..len).map(|i| u8::try_from(i % 200).unwrap() + 1));
    slice
}

#[test]
fn an_h264_keyframe_sent_without_parameter_sets_is_sent_with_the_last_ones() {
    let start = Instant::now();
    let format = VideoFormat::H264(PacketizationMode::NonInterleaved);
    let (mut alice_end, mut bob_end) = pair(format, start);
    let first = idr(3000);
    let second = idr(2000);
    alice_end
        .send_frame(&annex_b(&[SPS, PPS, &first]), start)
        .unwrap();
    // an encoder that writes its parameter sets once: the next IDR comes alone
    let later = start + Duration::from_millis(1000);
    alice_end.send_frame(&annex_b(&[&second]), later).unwrap();
    let packets = drain(&mut alice_end, start, start + Duration::from_secs(3));
    let got = frames(&mut bob_end, &packets);
    assert_eq!(got.len(), 2);
    assert_eq!(got[0].0.data, annex_b(&[SPS, PPS, &first]));
    assert_eq!(
        got[1].0.data,
        annex_b(&[SPS, PPS, &second]),
        "the kept parameter sets in front of the second IDR"
    );
    assert!(got[1].0.keyframe);
    assert_eq!(got[1].0.timestamp, 5000 + 90_000, "captured a second later");
}

#[test]
fn a_length_prefixed_access_unit_is_sent_as_its_annex_b_twin() {
    let start = Instant::now();
    let format = VideoFormat::H264(PacketizationMode::NonInterleaved);
    let slice = idr(1500);
    let units: [&[u8]; 3] = [SPS, PPS, &slice];
    let mut annex = session(&config(1, 96, 0, 0, bob(), format), start);
    let mut prefixed = session(
        &config(1, 96, 0, 0, bob(), format).with_h264_input(H264Input::LengthPrefixed),
        start,
    );
    annex.send_frame(&annex_b(&units), start).unwrap();
    prefixed
        .send_frame(&length_prefixed(&units), start)
        .unwrap();
    let a = drain(&mut annex, start, start + Duration::from_secs(1));
    let b = drain(&mut prefixed, start, start + Duration::from_secs(1));
    assert_eq!(
        a.iter().map(|(d, _)| d).collect::<Vec<_>>(),
        b.iter().map(|(d, _)| d).collect::<Vec<_>>()
    );
    let mut cut = length_prefixed(&units);
    cut.truncate(cut.len() - 1);
    assert_eq!(
        prefixed.send_frame(&cut, start),
        Err(VideoSendError::Malformed)
    );
}

/// One RTP packet from Bob's side of the test, as Alice's end reads it.
fn packet(ssrc: u32, payload_type: u8, sequence: u16, marker: bool, payload: &[u8]) -> Vec<u8> {
    let header = RtpHeader {
        marker,
        payload_type,
        sequence,
        timestamp: 3000,
        ssrc,
    };
    let builder = PacketBuilder::new(header, payload);
    let mut out = vec![0; builder.encoded_len()];
    let written = builder.write(&mut out).unwrap();
    out.truncate(written);
    out
}

#[test]
fn the_first_packet_of_a_source_is_held_not_lost() {
    let start = Instant::now();
    let (_, mut bob_end) = pair(VideoFormat::Vp8, start);
    // a VP8 key frame in two packets: S set on the first, the marker on the last
    let mut first = vec![0x10];
    first.extend(vp8_keyframe(400));
    let second = [0x00, 9, 9, 9];
    assert_eq!(
        bob_end.receive(&packet(7, 96, 100, false, &first), alice(), start),
        VideoReceived::Held
    );
    assert_eq!(
        bob_end.receive(&packet(7, 96, 101, true, &second), alice(), start),
        VideoReceived::Taken
    );
    let mut frames = Vec::new();
    while let Some(event) = bob_end.poll_event() {
        if let VideoEvent::Frame { frame, .. } = event {
            frames.push(frame);
        }
    }
    assert_eq!(frames.len(), 1, "the frame its held first packet started");
    assert!(frames[0].keyframe);
}

#[test]
fn a_packet_from_another_address_source_or_format_is_dropped() {
    let start = Instant::now();
    let (_, mut bob_end) = pair(VideoFormat::Vp8, start);
    let stranger: SocketAddr = "198.51.100.9:5004".parse().unwrap();
    assert_eq!(
        bob_end.receive(&packet(7, 97, 1, false, &[0x10, 0]), alice(), start),
        VideoReceived::Dropped(VideoDiscard::PayloadType(97))
    );
    // Alice sends from another port than the one described
    let mapped: SocketAddr = "192.0.2.10:61000".parse().unwrap();
    bob_end.receive(&packet(7, 96, 1, false, &[0x10, 0]), mapped, start);
    assert_eq!(bob_end.destination(), alice(), "one packet moves nothing");
    bob_end.receive(&packet(7, 96, 2, false, &[0x00, 0]), mapped, start);
    assert_eq!(
        bob_end.destination(),
        mapped,
        "symmetric: back where it came from"
    );
    assert_eq!(
        bob_end.receive(&packet(7, 96, 3, false, &[0x00, 0]), stranger, start),
        VideoReceived::Dropped(VideoDiscard::ForeignAddress)
    );
    assert_eq!(
        bob_end.receive(&packet(8, 96, 3, false, &[0x00, 0]), mapped, start),
        VideoReceived::Dropped(VideoDiscard::SecondSource(8))
    );
    assert!(matches!(
        bob_end.receive(&[0x80], mapped, start),
        VideoReceived::Dropped(VideoDiscard::Malformed(_))
    ));
}

#[test]
fn a_payload_type_the_header_cannot_carry_queues_nothing() {
    let start = Instant::now();
    let config = config(1, 200, 40, 0, bob(), VideoFormat::Vp8);
    let mut alice_end = session(&config, start);
    assert_eq!(
        alice_end.send_frame(&vp8_keyframe(3000), start),
        Err(VideoSendError::Build(crate::wire::BuildError::PayloadType(
            200
        )))
    );
    assert_eq!(alice_end.queued(), 0);
    assert_eq!(alice_end.poll_transmit(start), None);
}

#[test]
fn the_pacer_says_when_its_next_packet_may_go() {
    let start = Instant::now();
    let config = config(1, 96, 0, 0, bob(), VideoFormat::Vp8).with_pacing_rate(96_000);
    let mut alice_end = session(&config, start);
    let first_report = alice_end.poll_timeout().expect("the first RTCP report");
    assert!(
        first_report >= start + Duration::from_secs(1),
        "nothing queued: only RTCP to wake for, RFC 3550's first interval away"
    );
    alice_end.send_frame(&vp8_keyframe(6000), start).unwrap();
    while alice_end.poll_transmit(start).is_some() {}
    let next = alice_end.poll_timeout().expect("more to send");
    assert!(next > start);
    let early = next.checked_sub(Duration::from_millis(1)).unwrap();
    assert!(alice_end.poll_transmit(early).is_none());
    assert!(alice_end.poll_transmit(next).is_some());
}

#[test]
fn every_deadline_the_pacer_names_finds_its_packet_ready() {
    let start = Instant::now();
    let config = config(1, 96, 0, 0, bob(), VideoFormat::Vp8).with_pacing_rate(333_333);
    let mut alice_end = session(&config, start);
    alice_end.send_frame(&vp8_keyframe(40_000), start).unwrap();
    let mut now = start;
    while alice_end.queued() > 0 {
        assert!(
            alice_end.poll_transmit(now).is_some(),
            "woken at {:?} for nothing",
            now - start
        );
        while alice_end.poll_transmit(now).is_some() {}
        now = alice_end.poll_timeout().unwrap();
    }
}

/// An NTP timestamp on a wall clock that reads the same at both ends, `at`
/// being some time after `start`.
fn ntp(start: Instant, at: Instant) -> u64 {
    const BASE: u64 = 3_900_000_000 << 32;
    let since = at.saturating_duration_since(start);
    BASE + (since.as_secs() << 32) + (u64::from(since.subsec_nanos()) << 32) / 1_000_000_000
}

/// The first RTCP packet `from` sends at or after `after`, stepping its
/// clock a millisecond at a time, with when it went.
fn next_rtcp(from: &mut VideoSession, start: Instant, after: Instant) -> (Vec<u8>, Instant) {
    let mut at = after;
    while at < after + Duration::from_secs(20) {
        if let Some(transmit) = from.poll_rtcp(at, ntp(start, at), 0.5) {
            return (transmit.datagram, at);
        }
        at += Duration::from_millis(1);
    }
    panic!("no RTCP in twenty seconds");
}

/// The keyframe requests in an RTCP datagram: the PLIs and the FIR entries.
fn picture_requests(datagram: &[u8]) -> (usize, Vec<FirEntry>) {
    let read = ReceivedRtcp::parse(datagram, &ReducedSize::new(false)).unwrap();
    let mut plis = 0;
    let mut firs = Vec::new();
    for picture in read.picture_feedback() {
        match picture {
            PictureFeedback::Pli(_) => plis += 1,
            PictureFeedback::Fir(fir) => firs.extend(fir.entries()),
        }
    }
    (plis, firs)
}

/// How many keyframes `end` was asked for, of the events it has waiting.
fn asked(end: &mut VideoSession) -> usize {
    core::iter::from_fn(|| end.poll_event())
        .filter(|event| *event == VideoEvent::KeyframeRequested)
        .count()
}

/// A VP8 frame that is not a keyframe: the P bit set.
fn vp8_interframe(len: usize) -> Vec<u8> {
    let mut frame = vp8_keyframe(len);
    frame[0] |= 1;
    frame
}

/// Alice sends `frame` at `at`, and Bob takes every packet of it as it leaves.
fn carry(alice_end: &mut VideoSession, bob_end: &mut VideoSession, frame: &[u8], at: Instant) {
    alice_end.send_frame(frame, at).unwrap();
    for (datagram, left) in drain(alice_end, at, at + Duration::from_millis(100)) {
        bob_end.receive(&datagram, alice(), left);
    }
}

fn bob_with(feedback: PictureFeedbackSupport, start: Instant) -> VideoSession {
    session(
        &config(0x2222_2222, 96, 7000, 9000, alice(), VideoFormat::Vp8).with_feedback(feedback),
        start,
    )
}

#[test]
fn reports_cross_and_give_the_round_trip_time() {
    let start = Instant::now();
    let (mut alice_end, mut bob_end) = pair(VideoFormat::Vp8, start);
    carry(&mut alice_end, &mut bob_end, &vp8_keyframe(3000), start);
    // Alice has sent: her report is an SR
    let (report, sent) = next_rtcp(&mut alice_end, start, start);
    let read = ReceivedRtcp::parse(&report, &ReducedSize::new(false)).unwrap();
    let packets: Vec<_> = read.compound().unwrap().packets().collect();
    let RtcpPacket::SenderReport(sr) = &packets[0] else {
        panic!("{packets:?}");
    };
    assert_eq!(sr.ssrc(), 0x1111_1111);
    assert_eq!(sr.info().packet_count, 3);
    assert!(matches!(packets[1], RtcpPacket::SourceDescription(_)));
    // fifty milliseconds each way
    let arrived = sent + Duration::from_millis(50);
    assert_eq!(
        bob_end.receive_rtcp(&report, alice(), arrived, ntp(start, arrived)),
        VideoRtcpReceived::Read
    );
    let (answer, answered) = next_rtcp(&mut bob_end, start, arrived);
    let read = ReceivedRtcp::parse(&answer, &ReducedSize::new(false)).unwrap();
    let packets: Vec<_> = read.compound().unwrap().packets().collect();
    let RtcpPacket::ReceiverReport(rr) = &packets[0] else {
        panic!("Bob has sent nothing: {packets:?}");
    };
    let block = rr.reports().next().expect("a block about Alice");
    assert_eq!(block.ssrc, 0x1111_1111);
    assert_eq!(block.fraction_lost, 0);
    let back = answered + Duration::from_millis(50);
    alice_end.receive_rtcp(&answer, bob(), back, ntp(start, back));
    let round_trip = alice_end.round_trip_time().expect("a round trip");
    assert!(
        round_trip.abs_diff(Duration::from_millis(100)) < Duration::from_millis(1),
        "{round_trip:?}"
    );
}

#[test]
fn a_frame_that_cannot_be_decoded_sends_a_pli_at_once() {
    let start = Instant::now();
    let pli = PictureFeedbackSupport {
        pli: true,
        ..PictureFeedbackSupport::default()
    };
    let mut alice_end = session(
        &config(0x1111_1111, 96, 1000, 5000, bob(), VideoFormat::Vp8).with_feedback(pli),
        start,
    );
    let mut bob_end = bob_with(pli, start);
    // the stream joined at a frame that needs one before it
    carry(&mut alice_end, &mut bob_end, &vp8_interframe(2000), start);
    let after = start + Duration::from_millis(100);
    let (request, sent) = next_rtcp(&mut bob_end, start, start);
    assert!(
        sent <= after,
        "an Early packet, not the Regular one: {sent:?}"
    );
    assert_eq!(picture_requests(&request), (1, Vec::new()));
    alice_end.receive_rtcp(&request, bob(), sent, ntp(start, sent));
    assert_eq!(asked(&mut alice_end), 1);
}

#[test]
fn a_report_and_a_pli_without_a_cname_are_read() {
    // as a browser writes its RTCP between the Regular packets, on a line
    // that did not agree to reduced size: RR, then the PLI, and no SDES
    let start = Instant::now();
    let pli = PictureFeedbackSupport {
        pli: true,
        ..PictureFeedbackSupport::default()
    };
    let mut alice_end = session(
        &config(0x1111_1111, 96, 1000, 5000, bob(), VideoFormat::Vp8).with_feedback(pli),
        start,
    );
    alice_end.send_frame(&vp8_keyframe(3000), start).unwrap();
    drain(&mut alice_end, start, start + Duration::from_millis(100));
    let (report, sent) = next_rtcp(&mut alice_end, start, start);
    // the middle of the report's 64-bit time, and back at once
    let last_report = [report[10], report[11], report[12], report[13]];
    let mut datagram = vec![0x81, 201, 0, 7];
    datagram.extend_from_slice(&0x2222_2222_u32.to_be_bytes());
    datagram.extend_from_slice(&0x1111_1111_u32.to_be_bytes());
    datagram.extend_from_slice(&[0; 12]);
    datagram.extend_from_slice(&last_report);
    datagram.extend_from_slice(&[0; 4]);
    datagram.extend_from_slice(&[0x81, 206, 0, 2]);
    datagram.extend_from_slice(&0x2222_2222_u32.to_be_bytes());
    datagram.extend_from_slice(&0x1111_1111_u32.to_be_bytes());
    let arrived = sent + Duration::from_millis(80);
    assert_eq!(
        alice_end.receive_rtcp(&datagram, bob(), arrived, ntp(start, arrived)),
        VideoRtcpReceived::Read
    );
    assert_eq!(asked(&mut alice_end), 1);
    let round_trip = alice_end.round_trip_time().expect("the report is read too");
    assert!(
        round_trip.abs_diff(Duration::from_millis(80)) < Duration::from_millis(1),
        "{round_trip:?}"
    );
}

#[test]
fn a_request_for_a_keyframe_nobody_agreed_to_is_heard() {
    // Asterisk describes no feedback on the leg it bridges to, and sends it a
    // FIR for what the other leg asked by SIP INFO: an SR, the CNAME, the FIR
    let start = Instant::now();
    let none = PictureFeedbackSupport::default();
    let plain = config(0x1111_1111, 96, 1000, 5000, bob(), VideoFormat::Vp8).with_feedback(none);
    let from = 0x2222_2222_u32.to_be_bytes();
    let to = 0x1111_1111_u32.to_be_bytes();
    let head = [
        &[0x80, 200, 0, 6][..],
        &from,
        &[0; 20],
        &[0x81, 202, 0, 3],
        &from,
        &[1, 4, b'l', b'a', b'b', b's', 0, 0],
    ]
    .concat();
    let fir = [&[0x84, 206, 0, 4][..], &from, &to, &to, &[1, 0, 0, 0]].concat();
    let pli = [&[0x81, 206, 0, 2][..], &from, &to].concat();
    for (what, request) in [("FIR", fir), ("PLI", pli)] {
        let mut stream = session(&plain, start);
        stream.send_frame(&vp8_keyframe(3000), start).unwrap();
        drain(&mut stream, start, start + Duration::from_millis(100));
        let arrived = start + Duration::from_secs(2);
        assert_eq!(
            stream.receive_rtcp(
                &[head.as_slice(), &request].concat(),
                bob(),
                arrived,
                ntp(start, arrived)
            ),
            VideoRtcpReceived::Read
        );
        assert_eq!(asked(&mut stream), 1, "{what}");
    }
}

#[test]
fn a_repeated_fir_keeps_its_number_and_is_answered_once() {
    let start = Instant::now();
    let (mut alice_end, _) = pair(VideoFormat::Vp8, start);
    let fir = PictureFeedbackSupport {
        fir: true,
        ..PictureFeedbackSupport::default()
    };
    let mut alice_end_fir = session(
        &config(0x1111_1111, 96, 1000, 5000, bob(), VideoFormat::Vp8).with_feedback(fir),
        start,
    );
    // the shortest first interval, so that the Regular packet after the Early
    // one is due within the second
    let mut bob_end = VideoSession::new(
        &config(0x2222_2222, 96, 7000, 9000, alice(), VideoFormat::Vp8)
            .with_feedback(fir)
            .with_fir_sequence(41),
        start,
        0.0,
    );
    carry(&mut alice_end, &mut bob_end, &vp8_interframe(2000), start);
    let (first, sent) = next_rtcp(&mut bob_end, start, start);
    let (_, entries) = picture_requests(&first);
    assert_eq!(
        entries
            .iter()
            .map(|e| (e.ssrc, e.sequence))
            .collect::<Vec<_>>(),
        [(0x1111_1111, 41)]
    );
    // another frame that cannot be decoded, past the assembler's half second
    let later = start + Duration::from_millis(700);
    carry(&mut alice_end, &mut bob_end, &vp8_interframe(2000), later);
    let (second, resent) = next_rtcp(&mut bob_end, start, later);
    let (_, repeated) = picture_requests(&second);
    assert_eq!(
        repeated
            .iter()
            .map(|e| (e.ssrc, e.sequence))
            .collect::<Vec<_>>(),
        [(0x1111_1111, 41)],
        "a repetition carries the same number"
    );
    alice_end_fir.receive_rtcp(&first, bob(), sent, ntp(start, sent));
    assert_eq!(asked(&mut alice_end_fir), 1);
    alice_end_fir.receive_rtcp(&second, bob(), resent, ntp(start, resent));
    assert_eq!(
        asked(&mut alice_end_fir),
        0,
        "the repetition asks for nothing new"
    );
}

#[test]
fn with_no_rtcp_way_agreed_the_caller_is_told_to_ask() {
    let start = Instant::now();
    let (mut alice_end, mut bob_end) = pair(VideoFormat::Vp8, start);
    carry(&mut alice_end, &mut bob_end, &vp8_interframe(2000), start);
    let mut needed = 0;
    while let Some(event) = bob_end.poll_event() {
        needed += usize::from(event == VideoEvent::KeyframeNeeded);
    }
    assert_eq!(needed, 1);
    let (report, _) = next_rtcp(&mut bob_end, start, start);
    assert_eq!(picture_requests(&report), (0, Vec::new()));
}

#[test]
fn rtcp_from_another_host_is_not_read() {
    let start = Instant::now();
    let (mut alice_end, mut bob_end) = pair(VideoFormat::Vp8, start);
    carry(&mut alice_end, &mut bob_end, &vp8_keyframe(1000), start);
    let (report, sent) = next_rtcp(&mut alice_end, start, start);
    let stranger: SocketAddr = "198.51.100.9:40005".parse().unwrap();
    assert_eq!(
        bob_end.receive_rtcp(&report, stranger, sent, ntp(start, sent)),
        VideoRtcpReceived::Dropped(VideoRtcpDiscard::ForeignAddress)
    );
    // the same host on another port is the RTCP of a stream that does not mux
    let other_port: SocketAddr = "192.0.2.10:40003".parse().unwrap();
    assert_eq!(
        bob_end.receive_rtcp(&report, other_port, sent, ntp(start, sent)),
        VideoRtcpReceived::Read
    );
}

/// The keys of a call: Alice's for what she sends, Bob's for what he does.
fn keys() -> (Security, Security) {
    let policy = Policy::new(Suite::AesCm80);
    let alices = || Master::new(&[0x11; 16], &[0x22; 14]);
    let bobs = || Master::new(&[0x33; 16], &[0x44; 14]);
    (
        Security::new(policy, alices(), policy, bobs()),
        Security::new(policy, bobs(), policy, alices()),
    )
}

/// The two ends of a VP8 stream secured by [`keys`].
fn secured_pair(start: Instant) -> (VideoSession, VideoSession) {
    let (alice_keys, bob_keys) = keys();
    let (alice_end, bob_end) = pair(VideoFormat::Vp8, start);
    (
        alice_end.with_security(alice_keys),
        bob_end.with_security(bob_keys),
    )
}

#[test]
fn a_secured_keyframe_crosses_encrypted_within_the_packet_limit() {
    let start = Instant::now();
    let (mut alice_end, mut bob_end) = secured_pair(start);
    assert!(alice_end.is_protected());
    let frame = vp8_keyframe(9000);
    alice_end.send_frame(&frame, start).unwrap();
    let packets = drain(&mut alice_end, start, start + Duration::from_secs(2));
    for (datagram, _) in &packets {
        assert!(datagram.len() <= VideoStreamConfig::DEFAULT_MAX_PACKET);
        // the payload on the wire is not the frame's octets
        assert!(
            !datagram
                .windows(64)
                .any(|w| frame.windows(64).any(|f| f == w))
        );
    }
    let got = frames(&mut bob_end, &packets);
    assert_eq!(got.len(), 1);
    assert_eq!(got[0].0.data, frame);
    // and the reports cross under SRTCP
    let (report, sent) = next_rtcp(&mut alice_end, start, start);
    assert_eq!(
        bob_end.receive_rtcp(&report, alice(), sent, ntp(start, sent)),
        VideoRtcpReceived::Read
    );
}

#[test]
fn a_plain_packet_on_a_secured_stream_is_refused() {
    let start = Instant::now();
    let (_, mut bob_end) = secured_pair(start);
    let plain = packet(7, 96, 1, false, &[0x10, 0, 1, 2, 3]);
    assert!(matches!(
        bob_end.receive(&plain, alice(), start),
        VideoReceived::Dropped(VideoDiscard::Insecure(_))
    ));
}

#[test]
fn nothing_leaves_before_the_keys_and_everything_after() {
    let start = Instant::now();
    let (alice_keys, bob_keys) = keys();
    let most = Policy::new(Suite::AesCm80);
    let (alice_end, bob_end) = pair(VideoFormat::Vp8, start);
    let (mut alice_end, mut bob_end) = (alice_end.awaiting_keys(most), bob_end.awaiting_keys(most));
    let frame = vp8_keyframe(3000);
    assert_eq!(
        alice_end.send_frame(&frame, start),
        Err(VideoSendError::NotKeyed)
    );
    let later = start + Duration::from_secs(10);
    assert_eq!(alice_end.poll_rtcp(later, ntp(start, later), 0.5), None);
    assert_eq!(
        bob_end.receive(&packet(7, 96, 1, false, &[0x10, 0]), alice(), start),
        VideoReceived::Dropped(VideoDiscard::NotKeyed)
    );
    assert!(alice_end.keyed(alice_keys));
    assert!(bob_end.keyed(bob_keys));
    let (spare, _) = keys();
    assert!(
        !alice_end.keyed(spare),
        "a keyed stream takes no other keys here"
    );
    alice_end.send_frame(&frame, later).unwrap();
    let packets = drain(&mut alice_end, later, later + Duration::from_secs(2));
    let got = frames(&mut bob_end, &packets);
    assert_eq!(got.len(), 1);
    assert_eq!(got[0].0.data, frame);
}
