// SPDX-License-Identifier: AGPL-3.0-only OR LicenseRef-Sipral-Commercial
// Copyright (c) 2026 Sipral

//! One video stream driven the way a call's loop drives one: RTP and RTCP
//! datagrams arriving from the far end, frames the application's encoder
//! hands in, a re-negotiation changing it, and time passing, in any order.
//!
//! The input's first octet sets the stream up -- VP8 or H.264, the H.264
//! encoder's framing, and which of NACK, PLI and FIR were agreed -- and the
//! rest is cut into records: an octet of kind, an octet of milliseconds to
//! wait, an octet of length, then that many bytes. After every record the
//! stream's timeouts are handled and everything it has to send is taken, as
//! a loop would.
//!
//! Besides not panicking: every packet it sends is RTP within the packet
//! limit, every report it sends is RTCP its own reader takes, within the same
//! limit and never more than two at one instant, every frame it hands out has
//! something in it, and it always says when to call again.

#![no_main]

use std::net::SocketAddr;
use std::time::{Duration, Instant};

use libfuzzer_sys::fuzz_target;
use sipral_core::sdp::video::PacketizationMode;
use sipral_rtp::RtpPacket;
use sipral_rtp::avpf::{PictureFeedbackSupport, ReceivedRtcp, ReducedSize};
use sipral_rtp::video::{
    H264Input, RateControl, VideoEvent, VideoFormat, VideoRtcp, VideoSession, VideoStreamConfig,
};

/// Where the far end sends from.
const PEER: &str = "192.0.2.20:40004";

/// The stream the setup octet describes.
fn session(setup: u8, start: Instant) -> VideoSession {
    let peer: SocketAddr = PEER
        .parse()
        .unwrap_or_else(|_| SocketAddr::from(([0; 4], 0)));
    let format = if setup & 0x01 != 0 {
        VideoFormat::H264(PacketizationMode::NonInterleaved)
    } else {
        VideoFormat::Vp8
    };
    let input = if setup & 0x10 != 0 {
        H264Input::LengthPrefixed
    } else {
        H264Input::AnnexB
    };
    let feedback = PictureFeedbackSupport {
        nack: setup & 0x02 != 0,
        pli: setup & 0x04 != 0,
        fir: setup & 0x08 != 0,
    };
    let config = VideoStreamConfig::new(
        0x1111_1111,
        96,
        1000,
        5000,
        peer,
        format,
        "fuzz@sipral.invalid",
    )
    .with_h264_input(input)
    .with_feedback(feedback);
    VideoSession::new(&config, start, 0.5)
}

/// A wall clock in NTP's format that moves with `now`.
fn ntp(start: Instant, now: Instant) -> u64 {
    let since = now.saturating_duration_since(start);
    (3_900_000_000_u64 << 32)
        + (since.as_secs() << 32)
        + (u64::from(since.subsec_nanos()) << 32) / 1_000_000_000
}

/// What a re-negotiation changes under a stream, by the record's first octet;
/// a record without one only lets time pass.
fn renegotiate(stream: &mut VideoSession, bytes: &[u8], now: Instant) {
    let Some(&change) = bytes.first() else {
        return;
    };
    let h264 = VideoFormat::H264(PacketizationMode::NonInterleaved);
    let both = vec![(96, VideoFormat::Vp8), (97, h264)];
    match change & 0x07 {
        0 => stream.relocate(SocketAddr::from(([203, 0, 113, 7], 6000))),
        1 => stream.relocate(SocketAddr::from(([192, 0, 2, 20], 40004))),
        2 => stream.reformat(h264, 97, both, now),
        3 => stream.reformat(VideoFormat::Vp8, 96, both, now),
        4 => stream.set_receiving(change & 0x08 != 0),
        5 => {
            let feedback = PictureFeedbackSupport {
                nack: change & 0x08 != 0,
                pli: change & 0x10 != 0,
                fir: change & 0x20 != 0,
            };
            stream.set_rtcp(VideoRtcp::Muxed, feedback, now, 0.5);
        }
        6 if change & 0x08 != 0 => stream.set_bit_rate(200_000, now),
        6 => stream.drop_queued(),
        7 if change & 0x08 != 0 => stream.adapt_bit_rate(100_000 << (change >> 4), now),
        _ => stream.keyframe_requested(now),
    }
}

/// Everything the stream has to send and say at `now`, checked.
fn take(stream: &mut VideoSession, start: Instant, now: Instant) {
    stream.handle_timeout(now);
    while let Some(transmit) = stream.poll_transmit(now) {
        assert!(transmit.datagram.len() <= VideoStreamConfig::DEFAULT_MAX_PACKET);
        assert!(
            RtpPacket::parse(&transmit.datagram).is_ok(),
            "an RTP packet"
        );
    }
    let mut reports = 0;
    while let Some(transmit) = stream.poll_rtcp(now, ntp(start, now), 0.5) {
        assert!(transmit.datagram.len() <= VideoStreamConfig::DEFAULT_MAX_PACKET);
        assert!(
            ReceivedRtcp::parse(&transmit.datagram, &ReducedSize::new(false)).is_ok(),
            "an RTCP packet its own reader takes"
        );
        reports += 1;
        assert!(reports <= 2, "RTCP that never stops at one instant");
    }
    while let Some(event) = stream.poll_event() {
        match event {
            VideoEvent::Frame { frame, arrived } => {
                assert!(!frame.data.is_empty(), "a frame with nothing in it");
                // one its reader had no room for is given again
                if frame.keyframe {
                    let timestamp = frame.timestamp;
                    stream.put_back(VideoEvent::Frame { frame, arrived });
                    assert!(matches!(
                        stream.poll_event(),
                        Some(VideoEvent::Frame { frame, .. }) if frame.timestamp == timestamp
                    ));
                }
            }
            VideoEvent::BitRate(rate) => {
                assert_eq!(Some(rate), stream.target_bit_rate());
                assert!(rate >= RateControl::FLOOR, "a rate with no picture in it");
            }
            _ => {}
        }
    }
    assert!(
        stream.poll_timeout().is_some(),
        "a stream with no next deadline"
    );
}

fuzz_target!(|data: &[u8]| {
    let Some((&setup, mut rest)) = data.split_first() else {
        return;
    };
    let start = Instant::now();
    let peer: SocketAddr = PEER
        .parse()
        .unwrap_or_else(|_| SocketAddr::from(([0; 4], 0)));
    let mut stream = session(setup, start);
    let mut now = start;
    while let [kind, wait, len, tail @ ..] = rest {
        let take_len = usize::from(*len).min(tail.len());
        let (bytes, tail) = tail.split_at(take_len);
        rest = tail;
        now += Duration::from_millis(u64::from(*wait));
        match kind & 0x03 {
            0 => {
                stream.receive(bytes, peer, now);
            }
            1 => {
                stream.receive_rtcp(bytes, peer, now, ntp(start, now));
            }
            2 => {
                let _ = stream.send_frame(bytes, now);
            }
            _ => renegotiate(&mut stream, bytes, now),
        }
        take(&mut stream, start, now);
    }
    // the pacer lets everything out by the deadlines it names: the queue holds
    // two seconds at its rate, so a few thousand wake-ups are more than it needs
    for _ in 0..10_000 {
        if stream.queued() == 0 {
            break;
        }
        now = stream.poll_timeout().map_or(now, |next| next.max(now));
        take(&mut stream, start, now);
    }
    assert_eq!(stream.queued(), 0, "packets left waiting");
    // and long enough after that for every hole to be given up
    take(&mut stream, start, now + Duration::from_secs(30));
});
