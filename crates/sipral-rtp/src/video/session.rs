// SPDX-License-Identifier: AGPL-3.0-only OR LicenseRef-Sipral-Commercial
// Copyright (c) 2026 Sipral

//! One video stream in each direction: encoded frames in, paced RTP packets
//! out; RTP packets in, whole frames out.
//!
//! The application's encoder writes a frame and [`VideoSession::send_frame`]
//! takes it with the moment it was captured, which becomes its RTP timestamp
//! on the 90 kHz clock, measured from the session's start so that one clock
//! serves both. The frame is cut into packets at once and queued, and
//! [`VideoSession::poll_transmit`] lets them out at the pacing rate rather
//! than all together: a keyframe of eighty packets sent in one burst would
//! sit in every queue on the path ahead of the call's audio. A frame the
//! queue cannot take within [`VideoStreamConfig::max_queue_delay`] is refused
//! whole, which tells the application its encoder is writing faster than the
//! path carries.
//!
//! An H.264 encoder that writes its parameter sets once, as Android's does,
//! still has every keyframe sent with them: the last SPS and PPS sent are kept
//! and put in front of an IDR access unit that does not carry its own, so a
//! receiver that joins at a keyframe can decode it (H.264 §7.4.1.2.1).
//!
//! On the way in, packets are read for the payload types agreed, from the one
//! address and the one source the stream follows. A source is believed after
//! two packets in a row (RFC 3550 A.1), and only then does the stream latch
//! onto its address and send there; what it sent before is held, not dropped,
//! since it may be the start of the first keyframe. Another source takes over
//! after three in a row from the same address with the first one silent, the
//! way a PBX that bridges two calls changes the stream under one of them.
//! [`FrameAssembler`](super::FrameAssembler) puts the packets back together,
//! and every frame comes out with the moment its last packet arrived. A
//! caller that takes none of them has them thrown away in the end, and the
//! stream starts again at a keyframe.
//!
//! RTCP goes with it: an SR or an RR with the report on the far end's source,
//! and the CNAME the call's audio carries (RFC 3550 §6). With feedback agreed
//! the schedule is RFC 4585's, so that a keyframe request leaves in an Early
//! packet the moment the assembler gives up on a picture: a PLI where it was
//! agreed, otherwise a FIR whose repetitions keep their number (RFC 5104
//! §4.3.1.1) until the keyframe that answered it was itself lost, and Generic
//! NACKs for the holes when those were agreed. PLIs and FIRs from the far end
//! become [`VideoEvent::KeyframeRequested`], spaced out so that a peer
//! repeating itself does not have the encoder write nothing but keyframes.
//! With no RTCP way agreed, a picture lost becomes
//! [`VideoEvent::KeyframeNeeded`], for the caller to ask by SIP INFO (RFC
//! 5168).
//!
//! A packet lost is repaired before the picture is asked for whole. A hole
//! is reported once it has stood ten milliseconds, or as long as packets
//! were lately seen to arrive behind their neighbours, up to eighty: a
//! packet that only changed places is not asked for twice. A packet the far
//! end reports missing in a Generic NACK goes again as it left, ahead of
//! what has not left yet and through the same pacer, while it is among the
//! last five hundred and no more than a second old (RFC 4585 §6.2.1). No
//! more than one packet in eight goes again, and none while the round trip
//! says a queue is filling up on the way: a way that is full lost the packet
//! for that, and would lose the repeat. The receiving side waits a quarter of
//! a second for a hole, and where the far end was seen to send again, as long
//! as that took and a quarter more, up to a second. Under SRTP a packet the
//! far end resends is taken only within the 128 its replay window covers
//! (RFC 3711 §3.3.2).
//!
//! A re-negotiation moves the stream without starting it over: its SSRC,
//! sequence numbers and SRTP contexts go on under another address
//! ([`VideoSession::relocate`]), format ([`VideoSession::reformat`]), RTCP
//! ([`VideoSession::set_rtcp`]) or key ([`VideoSession::rekey_local`]).
//!
//! A stream secured by SDES keys ([`VideoSession::with_security`]) protects
//! every packet as the pacer lets it out, so that SRTP's index follows the
//! order sent, and leaves room for the tag in every packet's size. One
//! secured by DTLS-SRTP ([`VideoSession::awaiting_keys`]) sends nothing, and
//! takes nothing, until [`VideoSession::keyed`] hands it the keys. One whose
//! path ICE finds is suspended while it has none
//! ([`VideoSession::set_suspended`]).
//!
//! Sans-I/O like the rest of the crate: the caller sends the bytes, reads the
//! socket and gives the time with every call that needs it.

use std::collections::VecDeque;
use std::net::SocketAddr;
use std::time::{Duration, Instant};

use super::{RateControl, SenderClock};
use crate::srtp::{Master, Policy, Rekeyed, Security};

mod config;
mod receive;
mod rtcp;
mod send;
mod stats;

pub use config::{
    H264Input, VideoDiscard, VideoEvent, VideoFormat, VideoReceived, VideoRtcp, VideoRtcpDiscard,
    VideoRtcpReceived, VideoSendError, VideoStreamConfig, VideoTransmit,
};
use receive::Inbound;
use rtcp::{Asks, Rtcp};
use send::Outbound;
pub use stats::VideoStatistics;

/// The RTP clock of both payload formats (RFC 7741 §6.1, RFC 6184 §8.2.1).
pub const VIDEO_CLOCK_RATE: u32 = 90_000;

/// One video stream each way.
#[derive(Debug)]
pub struct VideoSession {
    ssrc: u32,
    timestamp: u32,
    epoch: Instant,
    /// Where the descriptions say the far end receives.
    signalled: SocketAddr,
    destination: SocketAddr,
    out: Outbound,
    inbound: Inbound,
    rtcp: Rtcp,
    asks: Asks,
    /// The encoder's rate, while the far end's reports settle it.
    rate: Option<RateControl>,
    events: VecDeque<VideoEvent>,
    protection: Protection,
    /// Whether there is nowhere to send.
    suspended: bool,
    /// The running counts, of losses only those of sources and runs that are
    /// over.
    counted: VideoStatistics,
}

/// Whether a stream is secured, and with what.
#[derive(Debug)]
enum Protection {
    /// It was never meant to be.
    Clear,
    /// It agreed to be, and the keys have not arrived; the policy is the
    /// most expensive the handshake could pick (RFC 5764 §4.1.2), so the
    /// room left for it is never short.
    Awaited(Policy),
    /// Keys: two SRTP contexts and their replay windows, boxed so that a
    /// clear stream does not carry their size.
    Open(Box<Security>),
}

impl VideoSession {
    /// A stream starting at `now`: a frame captured at `now` carries
    /// [`VideoStreamConfig::timestamp`].
    ///
    /// `unit_interval` is the random draw RFC 3550 §6.2 asks for when
    /// scheduling the first RTCP report, uniform on `[0, 1)`. The assembler
    /// reports holes for Generic NACKs only when the descriptions agreed
    /// them, whatever its own configuration said.
    #[must_use]
    pub fn new(config: &VideoStreamConfig, now: Instant, unit_interval: f64) -> Self {
        let rtcp = Rtcp::new(config, unit_interval);
        Self {
            ssrc: config.ssrc,
            timestamp: config.timestamp,
            epoch: now,
            signalled: config.remote,
            destination: config.remote,
            out: Outbound::new(config, now),
            inbound: Inbound::new(config, rtcp.feedback.nack),
            rtcp,
            asks: Asks::default(),
            rate: None,
            events: VecDeque::new(),
            protection: Protection::Clear,
            suspended: false,
            counted: VideoStatistics::default(),
        }
    }

    /// The same stream, secured by `security` (SDES, RFC 4568): every packet
    /// it sends is protected and every one it takes must have been.
    #[must_use]
    pub fn with_security(mut self, security: Security) -> Self {
        self.protection = Protection::Open(Box::new(security));
        self
    }

    /// The same stream, secured by keys that have not arrived yet (DTLS-SRTP,
    /// RFC 5764): until [`VideoSession::keyed`] nothing is sent, a frame is
    /// [`VideoSendError::NotKeyed`] and every arriving packet is dropped.
    /// `most` is the most expensive policy the handshake could pick.
    #[must_use]
    pub fn awaiting_keys(mut self, most: Policy) -> Self {
        self.protection = Protection::Awaited(most);
        self
    }

    /// Hand a stream waiting for its keys the keys it waited for, and say
    /// whether it took them: `false` for a stream that was not waiting.
    pub fn keyed(&mut self, security: Security) -> bool {
        if !matches!(self.protection, Protection::Awaited(_)) {
            return false;
        }
        self.protection = Protection::Open(Box::new(security));
        true
    }

    /// Protect what a secured stream sends under what a re-negotiation settled
    /// on, from here on; see [`Security::rekey_local`]. A clear stream stays
    /// clear.
    pub fn rekey_local(&mut self, policy: Policy, master: Master, what: Rekeyed) {
        if let Protection::Open(security) = &mut self.protection {
            security.rekey_local(policy, master, what);
            self.out.forget_left();
        }
    }

    /// The same for what it takes; see [`Security::rekey_remote`].
    pub fn rekey_remote(&mut self, policy: Policy, master: Master, what: Rekeyed) {
        if let Protection::Open(security) = &mut self.protection {
            security.rekey_remote(policy, master, what);
        }
    }

    /// Whether what the stream sends is protected and what it takes was.
    #[must_use]
    pub const fn is_protected(&self) -> bool {
        matches!(self.protection, Protection::Open(_))
    }

    /// Octets SRTP adds to every RTP packet, or will once the keys arrive.
    fn rtp_overhead(&self) -> usize {
        match &self.protection {
            Protection::Open(security) => security.rtp_overhead(),
            Protection::Awaited(most) => most.rtp_overhead(),
            Protection::Clear => 0,
        }
    }

    /// The far end moved: send to `remote` from here on, and latch again onto
    /// wherever it is heard from. What was in flight from the old address is
    /// still taken, and the stream goes on under the same numbers and keys.
    pub fn relocate(&mut self, remote: SocketAddr) {
        self.inbound.relocate(self.signalled, remote);
        self.rtcp.moved();
        self.path_changed();
        self.signalled = remote;
        self.destination = remote;
    }

    /// The way to the far end is another, an ICE agent's choice among them:
    /// what the reports said of the last one is not held against this one.
    pub fn path_changed(&mut self) {
        if let Some(rate) = &mut self.rate {
            rate.start_again();
        }
    }

    /// Say whether there is nowhere to send, for a stream whose path is ICE's
    /// to find and to lose. A suspended one sends nothing, RTCP included, and
    /// asks to be woken for none of it; what waits for the pacer is forgotten,
    /// since it would be stale by the time there is a path, and a frame is
    /// [`VideoSendError::NoPath`]. It still takes what arrives.
    pub fn set_suspended(&mut self, suspended: bool) {
        if suspended {
            self.out.drop_queued();
        }
        self.suspended = suspended;
    }

    /// Whether the stream has nowhere to send ([`VideoSession::set_suspended`]).
    #[must_use]
    pub const fn is_suspended(&self) -> bool {
        self.suspended
    }

    /// Let the latch follow the source from one address to another, or hold it
    /// again. For an ICE agent that may send on any proven pair until one is
    /// selected (RFC 8445 §12.1), behind an agent that tells its datagrams
    /// from a stranger's. A stream starts out holding.
    pub const fn set_following(&mut self, following: bool) {
        self.inbound.following = following;
    }

    /// Whether nothing may leave now: no path, or no keys.
    const fn is_mute(&self) -> bool {
        self.suspended || matches!(self.protection, Protection::Awaited(_))
    }

    /// Go on under the format and the payload types a re-negotiation agreed.
    /// Another format starts at a keyframe, which is asked of the encoder; the
    /// packets of the last one still waiting are dropped.
    pub fn reformat(
        &mut self,
        format: VideoFormat,
        payload_type: u8,
        accepted: Vec<(u8, VideoFormat)>,
        now: Instant,
    ) {
        self.inbound.set_accepted(accepted);
        if self.out.reformat(format, payload_type) {
            self.out.drop_queued();
            self.keyframe_requested(now);
        }
    }

    /// Whether the descriptions have the far end sending. While they do not,
    /// what still arrives keeps the stream's place and gives no frames; the
    /// picture starts again at a keyframe.
    pub fn set_receiving(&mut self, receiving: bool) {
        if self.inbound.set_receiving(receiving) {
            self.rtcp.forget_feedback();
        }
    }

    /// The time on the RTCP schedule's clock, which starts with the session.
    fn clock(&self, now: Instant) -> Duration {
        now.saturating_duration_since(self.epoch)
    }

    /// The round-trip time the far end's last report about this stream gave
    /// (RFC 3550 §6.4.1), once it has reported on an SR of ours.
    #[must_use]
    pub const fn round_trip_time(&self) -> Option<Duration> {
        self.rtcp.round_trip
    }

    /// What the last report of the source being received said of its clock,
    /// for [`shown_at`](super::shown_at).
    #[must_use]
    pub fn sender_clock(&self) -> Option<SenderClock> {
        self.rtcp.reception.sender_clock(VIDEO_CLOCK_RATE)
    }

    /// Our SSRC.
    #[must_use]
    pub const fn ssrc(&self) -> u32 {
        self.ssrc
    }

    /// Where packets go: the descriptions' address until the far end is heard
    /// from and believed, then the address it sends from (symmetric RTP, as
    /// the audio does).
    #[must_use]
    pub const fn destination(&self) -> SocketAddr {
        self.destination
    }

    /// Whether the far end has been heard from and believed, so that
    /// [`VideoSession::destination`] is where it sends from.
    #[must_use]
    pub const fn has_latched(&self) -> bool {
        self.inbound.latch.is_some()
    }

    /// The RTP timestamp of a frame captured at `captured`, which may be before
    /// the stream started: an encoder already running has such frames.
    #[must_use]
    pub fn timestamp_at(&self, captured: Instant) -> u32 {
        let ticks = |time: Duration| {
            let ticks = time.as_nanos() * u128::from(VIDEO_CLOCK_RATE) / 1_000_000_000;
            // the timestamp wraps, and so does its offset from the start (RFC 3550 §5.1)
            #[allow(clippy::cast_possible_truncation)]
            let ticks = ticks as u32;
            ticks
        };
        // one of the two is zero
        let after = captured.saturating_duration_since(self.epoch);
        let before = self.epoch.saturating_duration_since(captured);
        self.timestamp
            .wrapping_add(ticks(after))
            .wrapping_sub(ticks(before))
    }

    /// When to call again: the pacer's next packet, the next RTCP packet, the
    /// assembler's next deadline, a hole that has stood long enough to be
    /// reported, or a keyframe request held back, whichever comes first.
    /// `None` for a stream with nothing to do until something arrives: one
    /// without RTCP, waiting for its keys or a path, or gone.
    #[must_use]
    pub fn poll_timeout(&self) -> Option<Instant> {
        [
            self.out.deadline(),
            self.inbound.deadline(),
            self.rtcp_deadline(),
            self.rtcp.ripe_at(),
            self.asks.deadline(),
        ]
        .into_iter()
        .flatten()
        .min()
    }

    /// Give up on what has waited too long by `now`.
    pub fn handle_timeout(&mut self, now: Instant) {
        self.give_up_holes(now);
        self.report_holes(now);
        self.release_asks(now);
    }
}

#[cfg(test)]
mod tests;
