// SPDX-License-Identifier: AGPL-3.0-only OR LicenseRef-Sipral-Commercial
// Copyright (c) 2026 Sipral

//! Packets in the order the network delivers them, frames in the order they
//! were sent.
//!
//! A packet that arrives ahead of its turn waits, and the ones it jumped
//! over become holes. A hole is reported once, as a Generic NACK (RFC 4585
//! §6.2.1), so the sender can send it again; a hole still open after
//! [`AssemblerConfig::give_up_after`], or one that leaves more packets
//! waiting than [`AssemblerConfig::capacity`], is given up. What was waiting
//! behind it goes on to the depacketizer, which throws away the frame the
//! hole cut through, and a keyframe is asked for: after a loss "the
//! prediction chain may be broken" (RFC 4585 §6.3.1), and nothing but a
//! picture that refers to none before it repairs that.
//!
//! Sequence numbers are sixteen bits and wrap; inside, each is extended to
//! sixty-four by its distance from the highest seen, so the order is the
//! order sent across any number of wraps.

use std::collections::{BTreeMap, VecDeque};
use std::time::{Duration, Instant};

use super::{Depacketizer, DepacketizerEvent, EncodedFrame, Incomplete, VideoPacket};
use crate::avpf::NackEntry;

/// Where the first sequence number is placed in the extended space, far
/// enough from zero that nothing reordered before it goes negative.
const ORIGIN: u64 = 1 << 32;

/// How the assembler waits and when it stops.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
#[non_exhaustive]
pub struct AssemblerConfig {
    /// The most packets held behind a hole. One past it gives the oldest
    /// hole up. It also bounds a jump: a packet further ahead than this, or
    /// further behind, is a source that started its numbering again.
    pub capacity: usize,
    /// How long a hole is waited for.
    pub give_up_after: Duration,
    /// Whether holes are reported as Generic NACKs: only when both
    /// descriptions named `nack` (RFC 4585 §4.2).
    pub nack: bool,
    /// The least time between two keyframe requests while one is awaited,
    /// the way RFC 5104 §4.3.1.3 spaces a repeated FIR.
    pub keyframe_retry: Duration,
    /// Whether a frame that arrives after a loss, and is not a keyframe, is
    /// thrown away rather than handed to a decoder that would show garbage.
    pub hold_until_keyframe: bool,
    /// Whether the far end's H.264 parameter sets are known out of band
    /// ([`H264Depacketizer::with_sets_known`](super::H264Depacketizer::with_sets_known)).
    pub sets_known: bool,
}

impl Default for AssemblerConfig {
    fn default() -> Self {
        Self {
            capacity: 512,
            give_up_after: Duration::from_millis(250),
            nack: true,
            keyframe_retry: Duration::from_millis(500),
            hold_until_keyframe: true,
            sets_known: true,
        }
    }
}

impl AssemblerConfig {
    /// The same, with Generic NACKs on or off.
    #[must_use]
    pub const fn with_nack(mut self, nack: bool) -> Self {
        self.nack = nack;
        self
    }

    /// The same, with another wait for a hole.
    #[must_use]
    pub const fn with_give_up_after(mut self, give_up_after: Duration) -> Self {
        self.give_up_after = give_up_after;
        self
    }

    /// The same, with the H.264 parameter sets known out of band or not.
    #[must_use]
    pub const fn with_sets_known(mut self, known: bool) -> Self {
        self.sets_known = known;
        self
    }

    /// The same, holding at most `capacity` packets, never fewer than one.
    #[must_use]
    pub fn with_capacity(mut self, capacity: usize) -> Self {
        self.capacity = capacity.max(1);
        self
    }
}

/// What the assembler has for its caller.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum AssemblerEvent {
    /// A frame to decode.
    Frame(EncodedFrame),
    /// A frame thrown away, and why.
    Incomplete {
        /// Its RTP timestamp.
        timestamp: u32,
        /// Why.
        reason: Incomplete,
    },
    /// Holes to report: the entries of a Generic NACK, ready for
    /// [`GenericNackBuilder`](crate::avpf::GenericNackBuilder).
    Nack(Vec<NackEntry>),
    /// A keyframe is needed: a PLI to send, or a FIR where only that was
    /// negotiated (RFC 4585 §6.3.1, RFC 5104 §4.3.1).
    KeyframeRequest,
}

/// One packet waiting for its turn.
#[derive(Clone, Debug)]
struct Held {
    sequence: u16,
    timestamp: u32,
    marker: bool,
    payload: Vec<u8>,
    arrived: Instant,
}

/// Puts the packets of one source back in order and hands them to a
/// depacketizer.
#[derive(Debug)]
pub struct FrameAssembler<D> {
    depacketizer: D,
    config: AssemblerConfig,
    /// The extended number the depacketizer takes next.
    next: Option<u64>,
    /// The highest extended number seen.
    highest: u64,
    held: BTreeMap<u64, Held>,
    /// Holes, by extended number, with when each was noticed.
    holes: BTreeMap<u64, Instant>,
    /// Whether frames are thrown away until a keyframe arrives.
    awaiting_keyframe: bool,
    /// Whether a keyframe is to be asked for once the packets at hand have
    /// all been walked, unless one of them turns out to complete one.
    request: bool,
    last_request: Option<Instant>,
    /// What to say, and when the packet that brought each about arrived.
    events: VecDeque<(AssemblerEvent, Instant)>,
    /// The number of a packet that came far behind the stream: a source that started its
    /// numbering again if the next one follows it, a resend that came too late if not.
    renumbered: Option<u16>,
}

impl<D: Depacketizer> FrameAssembler<D> {
    /// An assembler feeding `depacketizer`. It starts out waiting for a
    /// keyframe, which is the first thing a decoder needs, and asks for one
    /// only if a frame arrives that is not.
    #[must_use]
    pub const fn new(depacketizer: D, config: AssemblerConfig) -> Self {
        Self {
            depacketizer,
            config,
            next: None,
            highest: 0,
            held: BTreeMap::new(),
            holes: BTreeMap::new(),
            awaiting_keyframe: true,
            request: false,
            last_request: None,
            events: VecDeque::new(),
            renumbered: None,
        }
    }

    /// The capacity in use: never fewer than one packet, whatever the public field was set to.
    fn capacity(&self) -> usize {
        self.config.capacity.max(1)
    }

    /// The configuration.
    #[must_use]
    pub const fn config(&self) -> &AssemblerConfig {
        &self.config
    }

    /// How many packets are waiting behind a hole.
    #[must_use]
    pub fn held(&self) -> usize {
        self.held.len()
    }

    /// The sequence numbers still missing, oldest first.
    #[must_use]
    pub fn missing(&self) -> Vec<u16> {
        self.holes
            .keys()
            .map(|&extended| low_bits(extended))
            .collect()
    }

    /// Take one packet that arrived at `now`.
    pub fn insert(&mut self, packet: VideoPacket<'_>, now: Instant) {
        self.take(packet, now);
        self.ask(now);
    }

    /// Take the packet a source starts its numbering again with, for a caller
    /// that has judged it so itself (RFC 3550 A.1), however near the old
    /// numbers the new ones are.
    pub(crate) fn insert_restarted(&mut self, packet: VideoPacket<'_>, now: Instant) {
        self.restart(packet, now);
        self.ask(now);
    }

    /// Forget the source and wait for the next one's first packet, and for a
    /// keyframe. What was not read yet stays to be read.
    pub(crate) fn reset(&mut self) {
        self.next = None;
        self.held.clear();
        self.holes.clear();
        self.renumbered = None;
        self.depacketizer.reset();
        self.awaiting_keyframe = true;
        self.request = false;
    }

    /// Report holes, or stop.
    pub(crate) fn set_nack(&mut self, nack: bool) {
        self.config.nack = nack;
    }

    /// Wait this long for a hole from now on, those open included.
    pub(crate) const fn set_give_up_after(&mut self, give_up_after: Duration) {
        self.config.give_up_after = give_up_after;
    }

    fn take(&mut self, packet: VideoPacket<'_>, now: Instant) {
        let Some(next) = self.next else {
            let first = ORIGIN + u64::from(packet.sequence);
            self.next = Some(first + 1);
            self.highest = first;
            self.feed(packet, now);
            return;
        };
        let extended = self.extend(packet.sequence);
        let capacity = self.capacity();
        let limit = u64::try_from(capacity).unwrap_or(u64::MAX);
        if extended < next {
            // late, or a repeat of one already handed on; unless it is so far
            // behind that the source started its numbering again, which the
            // packet after it confirms: a resend that arrives after its hole
            // was given up is alone that far back, and starting again on it
            // would throw away the stream twice
            if next - extended > limit {
                if self.renumbered == Some(packet.sequence.wrapping_sub(1)) {
                    self.renumbered = None;
                    self.restart(packet, now);
                } else {
                    self.renumbered = Some(packet.sequence);
                }
            }
            return;
        }
        self.renumbered = None;
        if extended > self.highest.saturating_add(limit) {
            self.restart(packet, now);
            return;
        }
        if self.held.contains_key(&extended) {
            return;
        }
        if extended > self.highest {
            let fresh: Vec<u64> = (self.highest + 1..extended).collect();
            for &hole in &fresh {
                self.holes.insert(hole, now);
            }
            if self.config.nack && !fresh.is_empty() {
                let entries = NackEntry::pack(fresh.iter().map(|&hole| low_bits(hole)));
                self.events.push_back((AssemblerEvent::Nack(entries), now));
            }
            self.highest = extended;
        } else {
            self.holes.remove(&extended);
        }
        if extended == next {
            self.next = Some(next + 1);
            self.feed(packet, now);
            self.release();
        } else {
            self.held.insert(
                extended,
                Held {
                    sequence: packet.sequence,
                    timestamp: packet.timestamp,
                    marker: packet.marker,
                    payload: packet.payload.to_vec(),
                    arrived: now,
                },
            );
        }
        // at most `capacity` packets held, and the span from the next one
        // to the highest no wider either: packets spread one capacity apart
        // would otherwise each open a capacity of holes behind them
        while self.held.len() > capacity
            || self
                .next
                .is_some_and(|next| self.highest.saturating_sub(next) > limit)
        {
            if self.held.is_empty() {
                break;
            }
            self.give_up();
        }
    }

    /// When [`FrameAssembler::handle_timeout`] has something to do: the
    /// oldest hole's deadline. Holes are noticed in the order of their
    /// numbers, so the first is the oldest.
    #[must_use]
    pub fn poll_timeout(&self) -> Option<Instant> {
        self.holes
            .first_key_value()
            .map(|(_, noticed)| *noticed + self.config.give_up_after)
    }

    /// Give up every hole whose time has run out.
    pub fn handle_timeout(&mut self, now: Instant) {
        while self.poll_timeout().is_some_and(|deadline| deadline <= now) {
            self.give_up();
        }
        self.ask(now);
    }

    /// The next thing to act on, oldest first.
    pub fn poll_event(&mut self) -> Option<AssemblerEvent> {
        self.poll_arrived().map(|(event, _)| event)
    }

    /// The same, with when the packet that brought it about arrived: for a
    /// frame that waited behind a hole, before it was let go.
    pub fn poll_arrived(&mut self) -> Option<(AssemblerEvent, Instant)> {
        self.events.pop_front()
    }

    /// The 64-bit number of a 16-bit one: the nearest to the highest seen.
    fn extend(&self, sequence: u16) -> u64 {
        let reference = low_bits(self.highest);
        let distance = i64::from(sequence.wrapping_sub(reference).cast_signed());
        self.highest.saturating_add_signed(distance)
    }

    /// Hand the packets waiting for no one on to the depacketizer.
    fn release(&mut self) {
        while let Some(next) = self.next
            && let Some(held) = self.held.remove(&next)
        {
            self.next = Some(next + 1);
            self.feed(
                VideoPacket {
                    sequence: held.sequence,
                    timestamp: held.timestamp,
                    marker: held.marker,
                    payload: &held.payload,
                },
                held.arrived,
            );
        }
    }

    /// Stop waiting for the oldest hole: everything up to the first packet
    /// held goes, and the depacketizer sees the jump. The keyframe that
    /// repairs it may be waiting behind the hole already.
    fn give_up(&mut self) {
        let Some((&first_held, _)) = self.held.first_key_value() else {
            // no packet behind a hole means no hole either
            self.holes.clear();
            return;
        };
        self.holes.retain(|&hole, _| hole > first_held);
        self.next = Some(first_held);
        self.need_keyframe();
        self.release();
    }

    /// A source whose numbering jumped: drop what was waiting and start
    /// again from this packet.
    fn restart(&mut self, packet: VideoPacket<'_>, now: Instant) {
        self.held.clear();
        self.holes.clear();
        self.depacketizer.reset();
        let first = ORIGIN + u64::from(packet.sequence);
        self.renumbered = None;
        self.next = Some(first + 1);
        self.highest = first;
        self.need_keyframe();
        self.feed(packet, now);
    }

    /// One packet to the depacketizer, and what it made of it.
    fn feed(&mut self, packet: VideoPacket<'_>, arrived: Instant) {
        self.depacketizer.push(packet);
        while let Some(event) = self.depacketizer.poll() {
            match event {
                DepacketizerEvent::Frame(frame) => self.frame(frame, arrived),
                DepacketizerEvent::Incomplete { timestamp, reason } => {
                    self.events
                        .push_back((AssemblerEvent::Incomplete { timestamp, reason }, arrived));
                    self.need_keyframe();
                }
            }
        }
    }

    fn frame(&mut self, frame: EncodedFrame, arrived: Instant) {
        if frame.keyframe {
            self.awaiting_keyframe = false;
            self.request = false;
        } else if frame.after_loss {
            self.awaiting_keyframe = true;
        }
        if self.awaiting_keyframe && self.config.hold_until_keyframe {
            self.events.push_back((
                AssemblerEvent::Incomplete {
                    timestamp: frame.timestamp,
                    reason: Incomplete::NeedsKeyframe,
                },
                arrived,
            ));
            self.need_keyframe();
            return;
        }
        self.events
            .push_back((AssemblerEvent::Frame(frame), arrived));
    }

    /// Nothing decodes until a keyframe comes: [`FrameAssembler::ask`] asks
    /// for one when the packets at hand do not hold it.
    fn need_keyframe(&mut self) {
        self.awaiting_keyframe = true;
        self.request = true;
    }

    /// Ask for the keyframe wanted, if one still is, unless one was asked for
    /// too recently; then a later packet asks again.
    fn ask(&mut self, now: Instant) {
        let due = self
            .last_request
            .is_none_or(|last| now.saturating_duration_since(last) >= self.config.keyframe_retry);
        if self.request && due {
            self.request = false;
            self.last_request = Some(now);
            self.events
                .push_back((AssemblerEvent::KeyframeRequest, now));
        }
    }
}

/// The sixteen bits on the wire of an extended number.
fn low_bits(extended: u64) -> u16 {
    u16::try_from(extended & 0xffff).unwrap_or_default()
}
