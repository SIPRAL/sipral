// SPDX-License-Identifier: AGPL-3.0-only OR LicenseRef-Sipral-Commercial
// Copyright (c) 2026 Sipral

//! A stream of RTP datagrams arriving in any order, at any pace, through
//! the frame assembler in front of each depacketizer.
//!
//! The input's first octet sets the assembler up -- how many packets it may
//! hold, and whether it NACKs -- and the rest is cut into records: an octet
//! of milliseconds to wait, an octet of length, then that many bytes of
//! datagram. Timeouts are handled at each arrival as a real loop would, and
//! at the end the clock jumps far enough that every hole is given up.
//!
//! Besides not panicking: the assembler never holds more than it may, a hole
//! always has a deadline and a packet waiting behind it, a NACK always
//! carries an entry, and nothing is left waiting at the end.

#![no_main]

use std::time::{Duration, Instant};

use libfuzzer_sys::fuzz_target;
use sipral_rtp::RtpPacket;
use sipral_rtp::video::{
    AssemblerConfig, AssemblerEvent, Depacketizer, FrameAssembler, H264Depacketizer, VideoPacket,
    Vp8Depacketizer,
};

fuzz_target!(|data: &[u8]| {
    let Some((&setup, mut rest)) = data.split_first() else {
        return;
    };
    let config = AssemblerConfig::default()
        .with_capacity(1 + usize::from(setup & 0x3f))
        .with_nack(setup & 0x40 != 0)
        .with_give_up_after(Duration::from_millis(if setup & 0x80 != 0 {
            40
        } else {
            250
        }));
    let start = Instant::now();
    let mut vp8 = FrameAssembler::new(Vp8Depacketizer::new(), config);
    let mut h264 = FrameAssembler::new(H264Depacketizer::new(), config);
    let mut now = start;
    while let [wait, len, tail @ ..] = rest {
        let take = usize::from(*len).min(tail.len());
        let (datagram, tail) = tail.split_at(take);
        rest = tail;
        now += Duration::from_millis(u64::from(*wait));
        let Ok(packet) = RtpPacket::parse(datagram) else {
            continue;
        };
        let packet = VideoPacket::from_rtp(&packet);
        step(&mut vp8, packet, now);
        step(&mut h264, packet, now);
    }
    for assembler in [&mut vp8 as &mut dyn Finish, &mut h264] {
        assembler.finish(now + Duration::from_secs(3600));
    }
});

/// One arrival: timeouts first, then the packet, then everything it caused.
fn step<D: Depacketizer>(assembler: &mut FrameAssembler<D>, packet: VideoPacket<'_>, now: Instant) {
    assembler.handle_timeout(now);
    assembler.insert(packet, now);
    let capacity = assembler.config().capacity;
    assert!(assembler.held() <= capacity);
    let missing = assembler.missing();
    assert_eq!(missing.is_empty(), assembler.poll_timeout().is_none());
    if !missing.is_empty() {
        assert!(
            assembler.held() > 0,
            "a hole with nothing waiting behind it"
        );
    }
    while let Some(event) = assembler.poll_event() {
        if let AssemblerEvent::Nack(entries) = event {
            assert!(!entries.is_empty());
        }
    }
}

/// The last step, over either depacketizer.
trait Finish {
    fn finish(&mut self, at: Instant);
}

impl<D: Depacketizer> Finish for FrameAssembler<D> {
    fn finish(&mut self, at: Instant) {
        self.handle_timeout(at);
        while self.poll_event().is_some() {}
        assert_eq!(self.held(), 0);
        assert!(self.missing().is_empty());
        assert_eq!(self.poll_timeout(), None);
    }
}
