// SPDX-License-Identifier: AGPL-3.0-only OR LicenseRef-Sipral-Commercial
// Copyright (c) 2026 Sipral

//! The receiving half: which source and address the stream follows, and its
//! packets put back into frames.

use std::collections::VecDeque;
use std::net::SocketAddr;
use std::time::{Duration, Instant};

use super::stats::missing;
use super::{
    Protection, VIDEO_CLOCK_RATE, VideoDiscard, VideoEvent, VideoFormat, VideoReceived,
    VideoSession, VideoStreamConfig,
};
use crate::rtcp_stats::ReceptionTracker;
use crate::source::{SeqUpdate, SequenceState};
use crate::video::{
    AssemblerConfig, AssemblerEvent, FrameAssembler, H264Depacketizer, Incomplete,
    MAX_FRAME_OCTETS, VideoPacket, Vp8Depacketizer,
};
use crate::wire::{RtpHeader, RtpPacket};

/// How many packets in a row a source has to send before it is believed (RFC
/// 3550 A.1, `MIN_SEQUENTIAL`).
const BELIEVED: usize = 2;

/// How many in a row another source has to send from the latched address,
/// with nothing from the one followed in between, before the stream starts
/// again under it: one more than makes a new source, so that a stray burst
/// never moves the stream.
const TAKEN_OVER: usize = 3;

/// How many packets from the address a re-negotiation moved the far end away
/// from, with nothing believed from anywhere else, say it is sending from
/// there still.
const STILL_THERE: u16 = 25;

/// How many sources not believed yet are remembered at once.
const CANDIDATES: usize = 4;

/// How many events, and octets of frames among them, wait for a caller that
/// does not take them before the frames are thrown away.
const MAX_EVENTS: usize = 512;
const MAX_WAITING: usize = 2 * MAX_FRAME_OCTETS;

/// The receiving half's format.
#[derive(Debug)]
enum Receiver {
    Vp8(FrameAssembler<Vp8Depacketizer>),
    H264(FrameAssembler<H264Depacketizer>),
}

/// The same call on whichever format's assembler.
macro_rules! assembler {
    ($receiver:expr, $assembler:ident => $call:expr) => {
        match $receiver {
            Receiver::Vp8($assembler) => $call,
            Receiver::H264($assembler) => $call,
        }
    };
}

impl Receiver {
    fn new(format: VideoFormat, config: AssemblerConfig) -> Self {
        match format {
            VideoFormat::Vp8 => Self::Vp8(FrameAssembler::new(Vp8Depacketizer::new(), config)),
            VideoFormat::H264(_) => {
                let depacketizer = H264Depacketizer::with_sets_known(config.sets_known);
                Self::H264(FrameAssembler::new(depacketizer, config))
            }
        }
    }

    /// Whether it takes `format`'s packets: one depacketizer reads every
    /// H.264 packetization mode.
    const fn reads(&self, format: VideoFormat) -> bool {
        matches!(
            (self, format),
            (Self::Vp8(_), VideoFormat::Vp8) | (Self::H264(_), VideoFormat::H264(_))
        )
    }
}

/// A source not followed yet: its packets in a row, kept for when it is.
#[derive(Debug)]
struct Candidate {
    from: SocketAddr,
    ssrc: u32,
    /// The sequence number its next packet should carry.
    next: u16,
    held: Vec<(Vec<u8>, Instant)>,
}

/// What a stream takes, from whom, and the frames being put together.
#[derive(Debug)]
pub(super) struct Inbound {
    accepted: Vec<(u8, VideoFormat)>,
    assembler: AssemblerConfig,
    /// How long a hole is waited for, as the stream was set up: the least.
    patience: Duration,
    receiver: Receiver,
    /// Whether the descriptions have the far end sending.
    receiving: bool,
    pub(super) source: SequenceState,
    /// The source followed.
    pub(super) ssrc: Option<u32>,
    /// Whether that source said it was leaving, by RTCP BYE.
    pub(super) departed: bool,
    /// The address it is followed from.
    pub(super) latch: Option<SocketAddr>,
    /// Whether the source is followed to another address at its first packet.
    pub(super) following: bool,
    /// The address a re-negotiation moved the far end away from, and how many
    /// packets still came from there: until the latch closes somewhere else.
    left: Option<(SocketAddr, u16)>,
    candidates: VecDeque<Candidate>,
    /// Octets of frames among the events.
    waiting: usize,
}

impl Inbound {
    pub(super) fn new(config: &VideoStreamConfig, nack: bool) -> Self {
        let assembler = config.assembler.with_nack(nack);
        let behind = u16::try_from(assembler.capacity).unwrap_or(u16::MAX);
        Self {
            accepted: config.accepted.clone(),
            assembler,
            patience: assembler.give_up_after,
            receiver: Receiver::new(config.format, assembler),
            receiving: true,
            source: SequenceState::tolerating(behind),
            ssrc: None,
            departed: false,
            latch: None,
            following: false,
            left: None,
            candidates: VecDeque::new(),
            waiting: 0,
        }
    }

    pub(super) fn deadline(&self) -> Option<Instant> {
        assembler!(&self.receiver, assembler => assembler.poll_timeout())
    }

    /// The sequence numbers still missing, oldest first.
    pub(super) fn missing(&self) -> Vec<u16> {
        assembler!(&self.receiver, assembler => assembler.missing())
    }

    /// Wait `wait` for a hole, where that is more than the stream was set up
    /// with: the time a packet reported missing takes to come again.
    pub(super) fn wait_for_holes(&mut self, wait: Duration) {
        let wait = wait.max(self.patience);
        if self.assembler.give_up_after != wait {
            self.assembler.give_up_after = wait;
            assembler!(&mut self.receiver, assembler => assembler.set_give_up_after(wait));
        }
    }

    pub(super) fn set_nack(&mut self, nack: bool) {
        self.assembler.nack = nack;
        assembler!(&mut self.receiver, assembler => assembler.set_nack(nack));
    }

    pub(super) fn set_accepted(&mut self, accepted: Vec<(u8, VideoFormat)>) {
        self.accepted = accepted;
    }

    /// The far end is to send from `remote` now, having sent from `signalled`
    /// unless the stream had latched elsewhere.
    pub(super) fn relocate(&mut self, signalled: SocketAddr, remote: SocketAddr) {
        let was = self.latch.unwrap_or(signalled);
        self.left = (was != remote).then_some((was, 0));
        self.latch = None;
        self.candidates.clear();
    }

    /// Whether to go on receiving, and whether that is a change.
    pub(super) fn set_receiving(&mut self, receiving: bool) -> bool {
        if self.receiving == receiving {
            return false;
        }
        self.receiving = receiving;
        // what the far end sends after a pause refers to pictures never seen
        self.restart_frames();
        true
    }

    fn restart_frames(&mut self) {
        assembler!(&mut self.receiver, assembler => assembler.reset());
    }

    fn format_of(&self, payload_type: u8) -> Option<VideoFormat> {
        self.accepted
            .iter()
            .find(|(accepted, _)| *accepted == payload_type)
            .map(|&(_, format)| format)
    }

    /// Count a packet towards its source being believed, and the packets that
    /// source sent in a row once they are `needed`.
    fn candidate(
        &mut self,
        (datagram, from, now): (&[u8], SocketAddr, Instant),
        header: &RtpHeader,
        needed: usize,
    ) -> Option<Vec<(Vec<u8>, Instant)>> {
        let known = self
            .candidates
            .iter()
            .position(|known| known.from == from && known.ssrc == header.ssrc);
        let mut candidate = known
            .and_then(|at| self.candidates.remove(at))
            .unwrap_or_else(|| Candidate {
                from,
                ssrc: header.ssrc,
                next: header.sequence,
                held: Vec::new(),
            });
        if candidate.next != header.sequence {
            candidate.held.clear();
        }
        candidate.next = header.sequence.wrapping_add(1);
        candidate.held.push((datagram.to_vec(), now));
        if candidate.held.len() >= needed {
            return Some(candidate.held);
        }
        if self.candidates.len() >= CANDIDATES {
            self.candidates.pop_front();
        }
        self.candidates.push_back(candidate);
        None
    }
}

impl VideoSession {
    /// Take a datagram that arrived from `from` at `now`.
    pub fn receive(&mut self, datagram: &[u8], from: SocketAddr, now: Instant) -> VideoReceived {
        // once latched, another address is refused before SRTP sees the packet: SRTP
        // records an index as soon as a tag verifies, so a copy checked first would
        // turn the genuine packet into a replay
        let elsewhere = self.inbound.latch.is_some_and(|latched| latched != from);
        if elsewhere && !self.inbound.following {
            return VideoReceived::Dropped(VideoDiscard::ForeignAddress);
        }
        // RFC 3711 §3.3: verify, then decrypt, then believe
        let opened;
        let plain = match &mut self.protection {
            Protection::Open(security) => {
                let mut copy = datagram.to_vec();
                match security.unprotect_rtp(&mut copy) {
                    Ok(len) => {
                        copy.truncate(len);
                        opened = copy;
                        &opened[..]
                    }
                    Err(error) => return VideoReceived::Dropped(VideoDiscard::Insecure(error)),
                }
            }
            Protection::Awaited(_) => return VideoReceived::Dropped(VideoDiscard::NotKeyed),
            Protection::Clear => datagram,
        };
        let header = match RtpPacket::parse(plain) {
            Ok(packet) => packet.header(),
            Err(error) => return VideoReceived::Dropped(VideoDiscard::Malformed(error)),
        };
        if self.inbound.format_of(header.payload_type).is_none() {
            return VideoReceived::Dropped(VideoDiscard::PayloadType(header.payload_type));
        }
        let followed = self.inbound.ssrc == Some(header.ssrc);
        if self.inbound.latch.is_none()
            && let Some((was, heard)) = &mut self.inbound.left
            && *was == from
        {
            // in flight when the far end moved: taken, and no reason to send
            // there again, unless it goes on
            *heard = heard.saturating_add(1);
            let stayed = *heard >= STILL_THERE;
            if stayed && followed {
                self.latch_onto(from);
            } else if stayed {
                self.inbound.left = None;
            } else if !followed {
                return VideoReceived::Dropped(VideoDiscard::ForeignAddress);
            }
            if followed {
                return self.take(plain, now, now);
            }
        }
        let latched = self.inbound.latch.is_some();
        if latched && followed {
            if elsewhere {
                self.latch_onto(from);
            }
            self.inbound.candidates.clear();
            self.inbound.departed = false;
            return self.take(plain, now, now);
        }
        let needed = if latched && !self.inbound.departed {
            TAKEN_OVER
        } else {
            BELIEVED
        };
        let Some(held) = self.inbound.candidate((plain, from, now), &header, needed) else {
            return if latched {
                VideoReceived::Dropped(VideoDiscard::SecondSource(header.ssrc))
            } else {
                VideoReceived::Held
            };
        };
        self.latch_onto(from);
        if !followed {
            self.follow(header.ssrc);
        }
        let mut outcome = VideoReceived::Taken;
        for (datagram, arrived) in held {
            outcome = self.take(&datagram, arrived, now);
        }
        outcome
    }

    /// Send to where the far end was heard from, and listen to nowhere else.
    fn latch_onto(&mut self, from: SocketAddr) {
        self.inbound.latch = Some(from);
        self.inbound.left = None;
        self.inbound.candidates.clear();
        self.destination = from;
        self.rtcp.moved_to(from.ip());
    }

    /// Listen to another source, starting over on what was heard of the last.
    fn follow(&mut self, ssrc: u32) {
        if self.inbound.ssrc.is_some() {
            self.inbound.restart_frames();
        }
        self.inbound.ssrc = Some(ssrc);
        self.inbound.departed = false;
        self.counted.packets_lost = self
            .counted
            .packets_lost
            .saturating_add(missing(&self.inbound.source));
        self.inbound.source.reset();
        self.rtcp.reception = ReceptionTracker::new();
        self.rtcp.forget_feedback();
    }

    /// One packet of the source followed, which arrived at `arrived`.
    fn take(&mut self, datagram: &[u8], arrived: Instant, now: Instant) -> VideoReceived {
        let packet = match RtpPacket::parse(datagram) {
            Ok(packet) => packet,
            Err(error) => return VideoReceived::Dropped(VideoDiscard::Malformed(error)),
        };
        let header = packet.header();
        let Some(format) = self.inbound.format_of(header.payload_type) else {
            return VideoReceived::Dropped(VideoDiscard::PayloadType(header.payload_type));
        };
        // the first of the run a source is believed on reads as probation here,
        // and is one of its packets all the same
        let lost = missing(&self.inbound.source);
        let update = self.inbound.source.update(header.sequence);
        match update {
            SeqUpdate::Rejected => return VideoReceived::Dropped(VideoDiscard::BadSequence),
            SeqUpdate::Restarted => {
                self.counted.packets_lost = self.counted.packets_lost.saturating_add(lost);
                self.rtcp.reception.restart();
                self.rtcp.forget_feedback();
            }
            SeqUpdate::Probation | SeqUpdate::InOrder | SeqUpdate::Misordered => {}
        }
        self.rtcp.heard_rtp();
        if self.rtcp.filled(header.sequence, now) {
            self.inbound.wait_for_holes(self.rtcp.hole_wait());
        }
        self.counted.packets_received = self.counted.packets_received.saturating_add(1);
        if update.is_valid() {
            let at = self.timestamp_at(arrived).wrapping_sub(self.timestamp);
            self.rtcp
                .reception
                .on_packet(header.timestamp, at, VIDEO_CLOCK_RATE);
        }
        if !self.inbound.receiving {
            return VideoReceived::Dropped(VideoDiscard::NotReceiving);
        }
        if !self.inbound.receiver.reads(format) {
            if update == SeqUpdate::Misordered {
                // of the format before the change, and late for it
                return VideoReceived::Taken;
            }
            self.inbound.receiver = Receiver::new(format, self.inbound.assembler);
        }
        let packet = VideoPacket::from_rtp(&packet);
        assembler!(&mut self.inbound.receiver, assembler => {
            if update == SeqUpdate::Restarted {
                assembler.insert_restarted(packet, arrived);
            } else {
                assembler.insert(packet, arrived);
            }
        });
        self.drain(now);
        self.report_holes(now);
        VideoReceived::Taken
    }

    /// Give up on the holes that have waited too long by `now`.
    pub(super) fn give_up_holes(&mut self, now: Instant) {
        assembler!(&mut self.inbound.receiver, assembler => assembler.handle_timeout(now));
        self.drain(now);
    }

    fn drain(&mut self, now: Instant) {
        while let Some((event, arrived)) =
            assembler!(&mut self.inbound.receiver, assembler => assembler.poll_arrived())
        {
            match event {
                AssemblerEvent::Frame(frame) => {
                    if frame.keyframe {
                        self.rtcp.keyframe_came();
                    }
                    self.counted.frames_received = self.counted.frames_received.saturating_add(1);
                    self.inbound.waiting += frame.data.len();
                    self.events.push_back(VideoEvent::Frame { frame, arrived });
                }
                AssemblerEvent::Incomplete { timestamp, reason } => {
                    self.counted.frames_dropped = self.counted.frames_dropped.saturating_add(1);
                    if reason != Incomplete::NeedsKeyframe {
                        // it may have been the keyframe the last FIR asked for
                        self.rtcp.frame_broke();
                    }
                    self.events
                        .push_back(VideoEvent::Incomplete { timestamp, reason });
                }
                // the assembler names holes only when NACKs were agreed
                AssemblerEvent::Nack(entries) => self.rtcp.missed(&entries, now),
                AssemblerEvent::KeyframeRequest => self.want_keyframe(now),
            }
        }
        if self.events.len() > MAX_EVENTS || self.inbound.waiting > MAX_WAITING {
            self.throw_frames_away();
        }
    }

    /// Nobody takes the frames: start over at a keyframe rather than keep
    /// every one of a call.
    fn throw_frames_away(&mut self) {
        self.events.retain(|event| {
            !matches!(
                event,
                VideoEvent::Frame { .. } | VideoEvent::Incomplete { .. }
            )
        });
        self.inbound.waiting = 0;
        self.inbound.restart_frames();
    }

    /// Give back what [`VideoSession::poll_event`] just gave, for it to give
    /// again first.
    pub fn put_back(&mut self, event: VideoEvent) {
        if let VideoEvent::Frame { frame, .. } = &event {
            self.inbound.waiting = self.inbound.waiting.saturating_add(frame.data.len());
        }
        self.events.push_front(event);
    }

    /// Whether [`VideoSession::poll_event`] has something to give.
    #[must_use]
    pub fn has_events(&self) -> bool {
        !self.events.is_empty()
    }

    /// Whether [`VideoEvent::KeyframeNeeded`] is among them.
    #[must_use]
    pub fn needs_keyframe(&self) -> bool {
        self.events.contains(&VideoEvent::KeyframeNeeded)
    }

    /// Take [`VideoEvent::KeyframeNeeded`] out of its turn, for a caller that
    /// asks from elsewhere than where it reads the frames.
    pub fn take_keyframe_needed(&mut self) -> bool {
        let needed = self.needs_keyframe();
        self.events
            .retain(|event| !matches!(event, VideoEvent::KeyframeNeeded));
        needed
    }

    /// The next thing the stream has to say, oldest first.
    pub fn poll_event(&mut self) -> Option<VideoEvent> {
        let event = self.events.pop_front();
        if let Some(VideoEvent::Frame { frame, .. }) = &event {
            self.inbound.waiting = self.inbound.waiting.saturating_sub(frame.data.len());
        }
        event
    }
}
