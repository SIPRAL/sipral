// SPDX-License-Identifier: AGPL-3.0-only OR LicenseRef-Sipral-Commercial
// Copyright (c) 2026 Sipral

//! Anything at all, as a session description with video in it: each
//! `m=video` section answered from a fixed set of capabilities, the answer
//! written and read back and planned for, and every VP8 and H.264 `a=fmtp`
//! and every picture feedback `a=rtcp-fb` line read and written back.
//!
//! Besides not panicking: a parameter list or a feedback line that reads is
//! written back to one that reads the same; an answer keeps only formats the
//! offer listed; and an answer this stack wrote parses, under bounds that
//! allow for what it adds.

#![no_main]

use std::net::{IpAddr, Ipv4Addr};

use libfuzzer_sys::fuzz_target;
use sipral_core::sdp::video::{
    H264Format, PacketizationMode, ProfileLevelId, VideoCapabilities, VideoCodec, VideoFormat,
    Vp8Format,
};
use sipral_core::sdp::{
    Connection, Direction, Limits, Origin, SessionDescription, StreamAnswer, parse,
    parse_with_limits,
};
use sipral_rtp::avpf::{PictureFeedbackSupport, VideoRtcpFb, video_answer_attributes};

/// The answer is read back with room for what an answer adds. Each format
/// kept costs an offered `a=rtpmap` of at least 18 octets and adds one
/// `a=fmtp` of this end's under 80, so a body four times the offer's covers
/// those, the copied feedback lines and the direction twice over; a line is
/// at most an offered one or one of this end's. What this target asks of the
/// answer is that it reads, not that it stays inside a wire policy's counts,
/// so those are not bounded at all.
const ANSWER_LIMITS: Limits = {
    let mut limits = Limits::DEFAULT;
    limits.max_body_bytes = Limits::DEFAULT.max_body_bytes * 8;
    limits.max_line_bytes = Limits::DEFAULT.max_line_bytes + 4;
    limits.max_attributes = u16::MAX;
    limits.max_attributes_per_section = u16::MAX;
    limits
};

fn capabilities() -> VideoCapabilities {
    VideoCapabilities::new(vec![
        VideoFormat::new(96, VideoCodec::Vp8(Vp8Format::new(30, 3600))),
        VideoFormat::new(
            97,
            VideoCodec::H264(H264Format::new(
                ProfileLevelId::CONSTRAINED_BASELINE_3_1,
                PacketizationMode::NonInterleaved,
            )),
        ),
        VideoFormat::new(
            98,
            VideoCodec::H264(
                H264Format::new(
                    ProfileLevelId::parse("42001f").unwrap_or(ProfileLevelId::DEFAULT),
                    PacketizationMode::SingleNalUnit,
                )
                .with_level_asymmetry(true),
            ),
        ),
    ])
    .with_rtcp_mux(true)
}

fuzz_target!(|data: &[u8]| {
    let Ok(offer) = parse(data) else {
        return;
    };
    let ours = capabilities();
    for stream in &offer.media {
        for attribute in &stream.attributes {
            let Some(value) = attribute.value.as_deref() else {
                continue;
            };
            if attribute.name == "fmtp" {
                let parameters = value.split_once(' ').map_or("", |(_, rest)| rest);
                if let Some(read) = H264Format::parse(Some(parameters)) {
                    assert_eq!(H264Format::parse(Some(&read.to_fmtp())), Some(read));
                }
                let read = Vp8Format::parse(Some(parameters));
                assert_eq!(Vp8Format::parse(read.to_fmtp().as_deref()), read);
            }
            if let Some(line) = VideoRtcpFb::from_attribute(attribute) {
                assert_eq!(VideoRtcpFb::parse(&line.to_value()), Some(line));
            }
        }
    }

    let address = IpAddr::V4(Ipv4Addr::new(192, 0, 2, 1));
    let streams: Vec<StreamAnswer> = offer
        .media
        .iter()
        .map(
            |offered| match ours.accept(offered, 5000, Direction::SendRecv) {
                Some(mut accepted) => {
                    for format in &accepted.formats {
                        assert!(offered.formats.contains(format));
                    }
                    let payloads: Vec<u8> = accepted
                        .formats
                        .iter()
                        .filter_map(|format| format.parse().ok())
                        .collect();
                    accepted.attributes.extend(video_answer_attributes(
                        offered,
                        &payloads,
                        PictureFeedbackSupport::ALL,
                    ));
                    StreamAnswer::Accept(accepted)
                }
                None => StreamAnswer::Reject,
            },
        )
        .collect();
    let Ok(answer) = offer.answer(
        Origin::new(1, 1, address),
        Connection::new(address),
        &streams,
    ) else {
        return;
    };
    let bytes = answer.to_bytes();
    let read: SessionDescription = match parse_with_limits(&bytes, ANSWER_LIMITS) {
        Ok(read) => read,
        Err(error) => panic!("an answer this stack wrote does not parse: {error:?}"),
    };
    assert_eq!(read.media.len(), offer.media.len());
    for (index, stream) in answer.media.iter().enumerate() {
        if stream.media == "video" && !stream.is_rejected() {
            let _ = answer.video_plan(&offer, index);
            let _ = offer.video_plan(&answer, index);
        }
    }
});
