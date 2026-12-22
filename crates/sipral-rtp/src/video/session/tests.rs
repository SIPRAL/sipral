// SPDX-License-Identifier: AGPL-3.0-only OR LicenseRef-Sipral-Commercial
// Copyright (c) 2026 Sipral

use std::net::SocketAddr;
use std::time::{Duration, Instant};

use sipral_core::sdp::video::PacketizationMode;

use super::{
    H264Input, VideoDiscard, VideoEvent, VideoFormat, VideoReceived, VideoSendError, VideoSession,
    VideoStreamConfig,
};
use crate::video::EncodedFrame;
use crate::wire::{PacketBuilder, RtpHeader, RtpPacket};

fn alice() -> SocketAddr {
    "192.0.2.10:40002".parse().unwrap()
}

fn bob() -> SocketAddr {
    "192.0.2.20:40004".parse().unwrap()
}

/// Two ends of one stream, `format` both ways, starting at `now`.
fn pair(format: VideoFormat, now: Instant) -> (VideoSession, VideoSession) {
    let sending = VideoSession::new(
        &VideoStreamConfig::new(0x1111_1111, 96, 1000, 5000, bob(), format),
        now,
    );
    let receiving = VideoSession::new(
        &VideoStreamConfig::new(0x2222_2222, 96, 7000, 9000, alice(), format),
        now,
    );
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
    // a capture time before the start is the start
    let before = start.checked_sub(Duration::from_secs(1)).unwrap();
    assert_eq!(alice_end.timestamp_at(before), 5000);
}

#[test]
fn the_pacer_spreads_a_large_frame_at_its_rate() {
    let start = Instant::now();
    let config =
        VideoStreamConfig::new(1, 96, 0, 0, bob(), VideoFormat::Vp8).with_pacing_rate(800_000);
    let mut alice_end = VideoSession::new(&config, start);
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
    let config =
        VideoStreamConfig::new(1, 96, 0, 0, bob(), VideoFormat::Vp8).with_pacing_rate(80_000);
    let mut alice_end = VideoSession::new(&config, start);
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
    let mut annex = VideoSession::new(&VideoStreamConfig::new(1, 96, 0, 0, bob(), format), start);
    let mut prefixed = VideoSession::new(
        &VideoStreamConfig::new(1, 96, 0, 0, bob(), format)
            .with_h264_input(H264Input::LengthPrefixed),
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
    bob_end.receive(&packet(7, 96, 1, false, &[0x10, 0]), alice(), start);
    assert_eq!(
        bob_end.destination(),
        alice(),
        "symmetric: back where it came from"
    );
    assert_eq!(
        bob_end.receive(&packet(7, 96, 2, false, &[0x00, 0]), stranger, start),
        VideoReceived::Dropped(VideoDiscard::ForeignAddress)
    );
    assert_eq!(
        bob_end.receive(&packet(8, 96, 2, false, &[0x00, 0]), alice(), start),
        VideoReceived::Dropped(VideoDiscard::SecondSource(8))
    );
    assert!(matches!(
        bob_end.receive(&[0x80], alice(), start),
        VideoReceived::Dropped(VideoDiscard::Malformed(_))
    ));
}

#[test]
fn a_payload_type_the_header_cannot_carry_queues_nothing() {
    let start = Instant::now();
    let config = VideoStreamConfig::new(1, 200, 40, 0, bob(), VideoFormat::Vp8);
    let mut alice_end = VideoSession::new(&config, start);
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
    let config =
        VideoStreamConfig::new(1, 96, 0, 0, bob(), VideoFormat::Vp8).with_pacing_rate(96_000);
    let mut alice_end = VideoSession::new(&config, start);
    assert_eq!(
        alice_end.poll_timeout(),
        None,
        "nothing queued, nothing to wake for"
    );
    alice_end.send_frame(&vp8_keyframe(6000), start).unwrap();
    while alice_end.poll_transmit(start).is_some() {}
    let next = alice_end.poll_timeout().expect("more to send");
    assert!(next > start);
    let early = next.checked_sub(Duration::from_millis(1)).unwrap();
    assert!(alice_end.poll_transmit(early).is_none());
    assert!(alice_end.poll_transmit(next).is_some());
}
