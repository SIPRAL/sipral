// SPDX-License-Identifier: AGPL-3.0-only OR LicenseRef-Sipral-Commercial
// Copyright (c) 2026 Sipral

//! A stream of RTP datagrams, through the VP8 depacketizer (RFC 7741 §4).
//!
//! The input is cut into datagrams -- an octet of length, then that many
//! bytes -- and each that parses as RTP goes to the depacketizer in the
//! order given: repeats, jumps and stragglers included, since the order is
//! the sender's to get wrong. Three properties besides not panicking:
//!
//! - every payload descriptor that reads is written back to the same
//!   octets' meaning, at the length it says it takes;
//! - every frame handed out has the octets of a frame in it;
//! - every frame handed out, packetized again and depacketized again,
//!   comes back the same.

#![no_main]

use libfuzzer_sys::fuzz_target;
use sipral_rtp::RtpPacket;
use sipral_rtp::video::{
    Depacketizer, DepacketizerEvent, EncodedFrame, VideoPacket, Vp8Depacketizer, Vp8Descriptor,
    Vp8FrameOptions, Vp8Packetizer,
};

fuzz_target!(|data: &[u8]| {
    if let Ok((descriptor, _)) = Vp8Descriptor::parse(data) {
        let mut written = Vec::new();
        descriptor.write(&mut written);
        assert_eq!(written.len(), descriptor.encoded_len());
        let again = Vp8Descriptor::parse(&written).map(|(read, rest)| (read, rest.len()));
        assert_eq!(again, Ok((descriptor, 0)));
    }

    let mut depacketizer = Vp8Depacketizer::new();
    let mut frames = Vec::new();
    let mut rest = data;
    while let Some((&len, tail)) = rest.split_first() {
        let take = usize::from(len).min(tail.len());
        let (datagram, tail) = tail.split_at(take);
        rest = tail;
        let Ok(packet) = RtpPacket::parse(datagram) else {
            continue;
        };
        depacketizer.push(VideoPacket::from_rtp(&packet));
        while let Some(event) = depacketizer.poll() {
            if let DepacketizerEvent::Frame(frame) = event {
                assert!(!frame.data.is_empty());
                frames.push(frame);
            }
        }
    }
    for frame in frames {
        again(&frame);
    }
});

/// A frame handed out, sent again through a packetizer and a fresh
/// depacketizer: the same octets, the same answer to whether it is a key
/// frame.
fn again(frame: &EncodedFrame) {
    let mut packetizer = Vp8Packetizer::new(None);
    let budget = 16 + frame.data.len() % 200;
    let Ok(payloads) = packetizer.packetize(&frame.data, Vp8FrameOptions::default(), budget) else {
        panic!("a frame that was read could not be packetized");
    };
    let mut depacketizer = Vp8Depacketizer::new();
    let count = payloads.len();
    for (index, payload) in payloads.iter().enumerate() {
        assert!(payload.data.len() <= budget);
        assert_eq!(payload.marker, index + 1 == count);
        depacketizer.push(VideoPacket {
            sequence: u16::try_from(index % 65_536).unwrap_or_default(),
            timestamp: frame.timestamp,
            marker: payload.marker,
            payload: &payload.data,
        });
    }
    let Some(DepacketizerEvent::Frame(back)) = depacketizer.poll() else {
        panic!("a frame packetized again did not come back");
    };
    assert_eq!(back.data, frame.data);
    assert_eq!(back.keyframe, frame.keyframe);
    assert!(depacketizer.poll().is_none());
}
