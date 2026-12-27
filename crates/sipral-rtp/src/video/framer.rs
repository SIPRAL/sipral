// SPDX-License-Identifier: AGPL-3.0-only OR LicenseRef-Sipral-Commercial
// Copyright (c) 2026 Sipral

//! What VP8 and H.264 depacketizing share: walking packets in sequence
//! order, telling one frame from the next by timestamp and marker bit, and
//! throwing away a frame a loss cut through.
//!
//! RFC 7741 §4.5.1 puts it in three steps: collect the packets of one
//! timestamp, go through them in sequence order, and call the frame complete
//! when nothing is missing, the first packet starts it and the last carries
//! the marker. RFC 6184 §7.1 is the same walk for H.264, except that a
//! decoder "MUST NOT rely on" the marker bit, so a change of timestamp ends a
//! frame as well; and nothing in a packet says it is the first of a frame,
//! so after a loss the format decides whether a packet can open one.

use std::collections::VecDeque;

use super::{
    DepacketizerEvent, EncodedFrame, FrameInfo, Incomplete, MAX_FRAME_OCTETS, VideoPacket,
};

/// One payload format's part of the walk.
pub(crate) trait FrameBuilder {
    /// Whether a packet can be the first of a frame. `uncertain` says the
    /// packets before it are unknown — a loss, or the first packet seen — so
    /// a format that cannot tell a first packet by its own marks has to judge
    /// it by what it carries.
    fn opens(&self, payload: &[u8], uncertain: bool) -> Result<bool, Incomplete>;
    /// Start a frame, whose packets before the first are unknown when
    /// `uncertain`.
    fn begin(&mut self, uncertain: bool);
    /// Add one packet's payload to the frame begun.
    fn add(&mut self, payload: &[u8]) -> Result<(), Incomplete>;
    /// The frame's bytes, whether it is a keyframe, and what the format read,
    /// or why it is not a frame after all.
    fn finish(&mut self) -> Result<(Vec<u8>, bool, FrameInfo), Incomplete>;
}

/// A frame being put together.
#[derive(Clone, Copy, Debug)]
struct Open {
    timestamp: u32,
    first: u16,
    last: u16,
}

/// The walk itself, over one format.
#[derive(Debug)]
pub(crate) struct Framer<B> {
    builder: B,
    /// The sequence number of the last packet taken.
    last: Option<u16>,
    /// Whether what came before the next packet with a payload is unknown.
    uncertain: bool,
    open: Option<Open>,
    /// The timestamp of a frame being thrown away, whose remaining packets
    /// are skipped.
    discarding: Option<u32>,
    /// Whether anything was lost since the last frame handed out.
    lost: bool,
    /// Payload octets taken into the frame being put together.
    octets: usize,
    events: VecDeque<DepacketizerEvent>,
}

impl<B: FrameBuilder> Framer<B> {
    pub(crate) const fn new(builder: B) -> Self {
        Self {
            builder,
            last: None,
            uncertain: true,
            open: None,
            discarding: None,
            lost: false,
            octets: 0,
            events: VecDeque::new(),
        }
    }

    pub(crate) fn push(&mut self, packet: VideoPacket<'_>) {
        let gap = match self.last {
            Some(last) => {
                let ahead = packet.sequence.wrapping_sub(last);
                // a repeat, or one from before the last: already walked past
                if ahead == 0 || ahead >= 0x8000 {
                    return;
                }
                ahead != 1
            }
            None => false,
        };
        self.last = Some(packet.sequence);
        if gap {
            self.lost = true;
            self.uncertain = true;
            if let Some(open) = self.open.take() {
                self.throw_away(open.timestamp, Incomplete::Gap, false);
            }
        }
        if packet.payload.is_empty() {
            self.nothing_but_padding(packet);
            return;
        }
        let uncertain = core::mem::take(&mut self.uncertain);
        // a new picture ends the one before it, finished or not: with nothing
        // lost in between, nothing is missing from it
        if let Some(open) = self.open
            && open.timestamp != packet.timestamp
        {
            self.open = None;
            self.close(open);
        }
        match self.discarding {
            Some(timestamp) if timestamp == packet.timestamp => {
                if packet.marker {
                    self.discarding = None;
                }
                return;
            }
            Some(_) => self.discarding = None,
            None => {}
        }
        let mut open = match self.open {
            Some(open) => open,
            None => match self.builder.opens(packet.payload, uncertain) {
                Ok(true) => {
                    self.builder.begin(uncertain);
                    self.octets = 0;
                    Open {
                        timestamp: packet.timestamp,
                        first: packet.sequence,
                        last: packet.sequence,
                    }
                }
                Ok(false) => {
                    self.throw_away(packet.timestamp, Incomplete::NoStart, packet.marker);
                    return;
                }
                Err(reason) => {
                    self.throw_away(packet.timestamp, reason, packet.marker);
                    return;
                }
            },
        };
        self.octets = self.octets.saturating_add(packet.payload.len());
        if self.octets > MAX_FRAME_OCTETS {
            // begun again so that nothing of it is carried into the next one;
            // what it held stays bounded by the limit just reached
            self.builder.begin(false);
            self.open = None;
            self.throw_away(packet.timestamp, Incomplete::TooLarge, packet.marker);
            return;
        }
        if let Err(reason) = self.builder.add(packet.payload) {
            self.open = None;
            self.throw_away(packet.timestamp, reason, packet.marker);
            return;
        }
        open.last = packet.sequence;
        if packet.marker {
            self.open = None;
            self.close(open);
        } else {
            self.open = Some(open);
        }
    }

    /// A packet that carried only padding, as a sender probing for bandwidth or
    /// keeping a pinhole open writes: it has a number and no part in any
    /// frame (RFC 3550 §5.1), except that its marker ends the one it belongs
    /// to.
    fn nothing_but_padding(&mut self, packet: VideoPacket<'_>) {
        if !packet.marker {
            return;
        }
        if self.discarding == Some(packet.timestamp) {
            self.discarding = None;
        }
        if let Some(open) = self.open
            && open.timestamp == packet.timestamp
        {
            self.open = None;
            self.close(open);
        }
    }

    pub(crate) fn poll(&mut self) -> Option<DepacketizerEvent> {
        self.events.pop_front()
    }

    pub(crate) fn reset(&mut self) {
        self.last = None;
        self.uncertain = true;
        self.open = None;
        self.discarding = None;
        self.lost = true;
    }

    /// Hand a frame out, or say why it cannot be.
    fn close(&mut self, open: Open) {
        match self.builder.finish() {
            Ok((data, keyframe, info)) => {
                self.events
                    .push_back(DepacketizerEvent::Frame(EncodedFrame {
                        timestamp: open.timestamp,
                        keyframe,
                        data,
                        first_sequence: open.first,
                        last_sequence: open.last,
                        after_loss: self.lost,
                        info,
                    }));
                self.lost = false;
            }
            Err(reason) => self.throw_away(open.timestamp, reason, true),
        }
    }

    /// Report a frame thrown away and, unless its last packet has been seen,
    /// skip the rest of it.
    fn throw_away(&mut self, timestamp: u32, reason: Incomplete, ended: bool) {
        self.lost = true;
        self.discarding = (!ended).then_some(timestamp);
        self.events
            .push_back(DepacketizerEvent::Incomplete { timestamp, reason });
    }
}
