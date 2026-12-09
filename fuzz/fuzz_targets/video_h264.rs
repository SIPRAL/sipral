// SPDX-License-Identifier: AGPL-3.0-only OR LicenseRef-Sipral-Commercial
// Copyright (c) 2026 Sipral

//! A stream of RTP datagrams, through the H.264 depacketizer (RFC 6184
//! §5-§7): single NAL unit packets, STAP-A, FU-A, and the interleaved mode's
//! structures it refuses.
//!
//! The input is cut into datagrams -- an octet of length, then that many
//! bytes -- and each that parses as RTP goes to the depacketizer in the
//! order given. Besides not panicking: every access unit handed out is read
//! back into NAL units, and those, packetized in both modes and
//! depacketized again, come back as the same byte stream.

#![no_main]

use libfuzzer_sys::fuzz_target;
use sipral_core::sdp::video::PacketizationMode;
use sipral_rtp::RtpPacket;
use sipral_rtp::video::h264::nal_units;
use sipral_rtp::video::{
    Depacketizer, DepacketizerEvent, EncodedFrame, H264Depacketizer, H264Packetizer, Incomplete,
    PacketizeError, VideoPacket,
};

fuzz_target!(|data: &[u8]| {
    let mut depacketizer = H264Depacketizer::new();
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
                assert!(frame.data.starts_with(&[0, 0, 0, 1]));
                frames.push(frame);
            }
        }
    }
    for frame in &frames {
        for mode in [
            PacketizationMode::NonInterleaved,
            PacketizationMode::SingleNalUnit,
        ] {
            again(frame, mode);
        }
    }
});

/// The NAL units of an access unit handed out, through a packetizer and a
/// fresh depacketizer.
///
/// Read back from the byte stream, a unit may differ from the one received:
/// a received unit can hold `00 00 01`, which a real one never does (H.264
/// §7.4.1 forbids it), so the stream splits it, and trailing zero octets are
/// the stream's, not the unit's. What is compared is therefore the byte
/// stream of the units as read back, before and after the trip.
fn again(frame: &EncodedFrame, mode: PacketizationMode) {
    let units: Vec<&[u8]> = nal_units(&frame.data).collect();
    let budget = 3 + frame.data.len() % 300;
    let payloads = match H264Packetizer::new(mode).packetize(&units, budget) {
        Ok(payloads) => payloads,
        // what the stream split out need not be a NAL unit, nor fit mode 0
        Err(
            PacketizeError::NotANalUnit { .. }
            | PacketizeError::EmptyFrame
            | PacketizeError::TooLarge { .. },
        ) => return,
        Err(other) => panic!("{other}"),
    };
    let mut depacketizer = H264Depacketizer::new();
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
    let expected: Vec<u8> = units
        .iter()
        .flat_map(|unit| [0, 0, 0, 1].iter().chain(unit.iter()).copied())
        .collect();
    match depacketizer.poll() {
        Some(DepacketizerEvent::Frame(back)) => assert_eq!(back.data, expected),
        // the first unit read back may not open an access unit by its own
        // marks, which is all a first packet has to go on
        Some(DepacketizerEvent::Incomplete { reason, .. }) => {
            assert_eq!(reason, Incomplete::NoStart);
        }
        None => panic!("an access unit packetized again did not come back"),
    }
}
