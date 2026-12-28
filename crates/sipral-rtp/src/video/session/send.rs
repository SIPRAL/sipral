// SPDX-License-Identifier: AGPL-3.0-only OR LicenseRef-Sipral-Commercial
// Copyright (c) 2026 Sipral

//! The sending half: frames cut into packets, and the packets let out at the
//! pacing rate.

use std::collections::VecDeque;
use std::time::{Duration, Instant};

use super::{
    H264Input, Protection, VideoEvent, VideoFormat, VideoSendError, VideoSession,
    VideoStreamConfig, VideoTransmit,
};
use crate::video::h264::nal_units;
use crate::video::{
    H264Packetizer, PictureId, RateControl, VideoPayload, Vp8FrameOptions, Vp8Packetizer,
};
use crate::wire::{FIXED_HEADER_LEN, PacketBuilder, RtpHeader, RtpPacket};

/// The H.264 NAL unit types the sender looks for.
const NAL_TYPE: u8 = 0b0001_1111;
const IDR: u8 = 5;
const SPS: u8 = 7;
const PPS: u8 = 8;
const ACCESS_UNIT_DELIMITER: u8 = 9;

/// The P bit of a VP8 payload header: set on every frame but a keyframe (RFC
/// 7741 §4.3).
const VP8_INTER_FRAME: u8 = 1;

/// How long the pacer may be left asleep and still keep its rate: a tick of
/// a coarse clock, Windows' being 15.6 ms.
const PACER_SLACK: f64 = 0.02;

/// How many packets that left are kept for a far end that reports one
/// missing (RFC 4585 §6.2.1), and for how long: past either the picture has
/// moved on, and a keyframe is the answer.
const LEFT_KEPT: usize = 512;
const LEFT_KEPT_FOR: Duration = Duration::from_secs(1);

/// The most packets that wait to go again: a report that names everything
/// does not put the picture itself behind a second of repeats.
const AGAIN_WAITING: usize = 64;

/// One packet goes again for this many that left, with as many saved up as
/// a short break in the way loses, and a few to start with: a way that loses
/// more than that is full, and repeats would only fill it further.
const ONE_AGAIN_IN: u32 = 8;
const AGAIN_SAVED: u32 = 32;
const AGAIN_AT_FIRST: u32 = 4;

/// The pacing rate for an encoder's: a frame is out well before the next one,
/// and a keyframe still does not leave as one burst.
const fn paced(bits_per_second: u32) -> u32 {
    bits_per_second.saturating_mul(5) / 2
}

/// The sending half's format.
#[derive(Debug)]
enum Sender {
    Vp8(Vp8Packetizer),
    H264(H264Packetizer),
}

impl Sender {
    fn new(format: VideoFormat, vp8_picture_id: Option<PictureId>) -> Self {
        match format {
            VideoFormat::Vp8 => Self::Vp8(Vp8Packetizer::new(vp8_picture_id)),
            VideoFormat::H264(mode) => Self::H264(H264Packetizer::new(mode)),
        }
    }
}

/// One packet waiting for the pacer.
#[derive(Debug)]
struct Queued {
    packet: Vec<u8>,
    sequence: u16,
    /// Whether it is the first of its frame.
    opens: bool,
    /// Whether it is the last of a keyframe.
    ends_keyframe: bool,
}

/// A packet that left, as it left: protected, if the stream is.
#[derive(Debug)]
struct Left {
    sequence: u16,
    datagram: Vec<u8>,
    at: Instant,
    /// When it last went again.
    again: Option<Instant>,
}

/// What a stream sends, and what waits to be sent.
#[derive(Debug)]
pub(super) struct Outbound {
    pub(super) payload_type: u8,
    pub(super) max_packet: usize,
    format: VideoFormat,
    vp8_picture_id: Option<PictureId>,
    sender: Sender,
    h264_input: H264Input,
    /// The last sequence and picture parameter sets sent.
    sps: Option<Vec<u8>>,
    pps: Option<Vec<u8>>,
    next_sequence: u16,
    max_queue_delay: Duration,
    pacer: Pacer,
    queue: VecDeque<Queued>,
    queued: usize,
    /// The last packets that left, in the order of their numbers, where the
    /// far end may report one missing.
    left: VecDeque<Left>,
    /// Those of them asked for again, which go before what has not left yet.
    again: VecDeque<Vec<u8>>,
    /// When each of the last sent again left, and how many did before them:
    /// those the far end's reports have had the time to count.
    again_left: VecDeque<Instant>,
    again_counted: u64,
    /// How many may go again, in [`ONE_AGAIN_IN`]ths of a packet.
    again_allowed: u32,
    /// Whether a frame was refused, or dropped before it left, and no keyframe
    /// has been queued since: what leans on it cannot be decoded.
    broken: bool,
    /// When the last packet of the last keyframe left.
    pub(super) keyframe_left: Option<Instant>,
}

impl Outbound {
    pub(super) fn new(config: &VideoStreamConfig, now: Instant) -> Self {
        Self {
            payload_type: config.payload_type,
            max_packet: config.max_packet,
            format: config.format,
            vp8_picture_id: config.vp8_picture_id,
            sender: Sender::new(config.format, config.vp8_picture_id),
            h264_input: config.h264_input,
            sps: None,
            pps: None,
            next_sequence: config.sequence,
            max_queue_delay: config.max_queue_delay,
            pacer: Pacer::new(config.pacing_rate, config.max_packet, now),
            queue: VecDeque::new(),
            queued: 0,
            left: VecDeque::new(),
            again: VecDeque::new(),
            again_left: VecDeque::new(),
            again_counted: 0,
            again_allowed: AGAIN_AT_FIRST * ONE_AGAIN_IN,
            broken: false,
            keyframe_left: None,
        }
    }

    /// When the next packet waiting may go.
    pub(super) fn deadline(&self) -> Option<Instant> {
        let again = self.again.front().map(Vec::len);
        again
            .or_else(|| self.queue.front().map(|waiting| waiting.packet.len()))
            .map(|len| self.pacer.ready_at(len))
    }

    /// Keep a packet that left at `now`, and let go of those too old to be
    /// asked for.
    fn keep(&mut self, sequence: u16, datagram: &[u8], now: Instant) {
        while self.left.front().is_some_and(|oldest| {
            self.left.len() >= LEFT_KEPT || now.saturating_duration_since(oldest.at) > LEFT_KEPT_FOR
        }) {
            self.left.pop_front();
        }
        self.again_allowed = (self.again_allowed + 1).min(AGAIN_SAVED * ONE_AGAIN_IN);
        self.left.push_back(Left {
            sequence,
            datagram: datagram.to_vec(),
            at: now,
            again: None,
        });
    }

    /// Have the packets `missing` names go again, ahead of what has not left:
    /// those still kept, each once in `spacing`, since a report may come twice
    /// before the first repeat has had the time to arrive.
    pub(super) fn send_again(
        &mut self,
        missing: impl Iterator<Item = u16>,
        spacing: Duration,
        now: Instant,
    ) {
        let Some(oldest) = self.left.front().map(|left| left.sequence) else {
            return;
        };
        for sequence in missing {
            if self.again.len() >= AGAIN_WAITING || self.again_allowed < ONE_AGAIN_IN {
                return;
            }
            // the numbers kept rise from the oldest
            let after = |number: u16| number.wrapping_sub(oldest);
            let Ok(index) = self
                .left
                .binary_search_by_key(&after(sequence), |left| after(left.sequence))
            else {
                continue;
            };
            let Some(left) = self.left.get_mut(index) else {
                continue;
            };
            let since = |at: Instant| now.saturating_duration_since(at);
            if since(left.at) > LEFT_KEPT_FOR || left.again.is_some_and(|at| since(at) < spacing) {
                continue;
            }
            left.again = Some(now);
            self.again.push_back(left.datagram.clone());
            self.again_allowed -= ONE_AGAIN_IN;
        }
    }

    /// A packet went again at `now`.
    fn went_again(&mut self, now: Instant) {
        if self.again_left.len() >= LEFT_KEPT {
            self.again_left.pop_front();
            self.again_counted = self.again_counted.saturating_add(1);
        }
        self.again_left.push_back(now);
    }

    /// How many packets went again early enough to be in a report read at
    /// `now`, a round trip being `trip`.
    pub(super) fn again_reported(&mut self, trip: Duration, now: Instant) -> u64 {
        while self
            .again_left
            .front()
            .is_some_and(|&left| now.saturating_duration_since(left) >= trip)
        {
            self.again_left.pop_front();
            self.again_counted = self.again_counted.saturating_add(1);
        }
        self.again_counted
    }

    /// Forget what left: a repeat of it would be under a key, or to a
    /// decoder, that is no more.
    pub(super) fn forget_left(&mut self) {
        self.left.clear();
        self.again.clear();
    }

    /// The most the queue holds at the present rate.
    fn limit(&self) -> usize {
        // the queue is a few seconds of a rate under a gigabit: no float is near losing
        #[allow(clippy::cast_possible_truncation, clippy::cast_sign_loss)]
        let limit = (self.pacer.rate * self.max_queue_delay.as_secs_f64()) as usize;
        limit.max(self.max_packet)
    }

    /// One frame as payloads of at most `budget` octets, and whether it is a
    /// keyframe.
    fn packetize(
        &mut self,
        frame: &[u8],
        budget: usize,
    ) -> Result<(Vec<VideoPayload>, bool), VideoSendError> {
        match &mut self.sender {
            Sender::Vp8(packetizer) => {
                let keyframe = frame
                    .first()
                    .is_some_and(|header| header & VP8_INTER_FRAME == 0);
                let payloads = packetizer.packetize(frame, Vp8FrameOptions::default(), budget)?;
                Ok((payloads, keyframe))
            }
            Sender::H264(packetizer) => {
                let units = access_unit(frame, self.h264_input)?;
                let keyframe = units.iter().any(|unit| nal_kind(unit) == Some(IDR));
                let units = with_parameter_sets(units, &mut self.sps, &mut self.pps);
                let without = |kind| !units.iter().any(|unit| nal_kind(unit) == Some(kind));
                if keyframe && (without(SPS) || without(PPS)) {
                    return Err(VideoSendError::NoParameterSets);
                }
                Ok((packetizer.packetize(&units, budget)?, keyframe))
            }
        }
    }

    fn keep_parameter_sets(&mut self, frame: &[u8]) {
        if matches!(self.sender, Sender::H264(_))
            && let Ok(units) = access_unit(frame, self.h264_input)
        {
            keep_parameter_sets(&units, &mut self.sps, &mut self.pps);
        }
    }

    /// Send as `payload_type` in `format` from the next frame on, and say
    /// whether the format is another one.
    pub(super) fn reformat(&mut self, format: VideoFormat, payload_type: u8) -> bool {
        self.payload_type = payload_type;
        if self.format == format {
            return false;
        }
        self.format = format;
        self.sender = Sender::new(format, self.vp8_picture_id);
        true
    }

    /// Forget what waits. Its sequence numbers are used again, since none of
    /// it left, except one where a frame was cut in the middle: without a gap
    /// there, the receiver would take the part that left for all of it. What
    /// left is forgotten with it: a stream that stops sends nothing, and a
    /// packet the far end asks for again is something.
    pub(super) fn drop_queued(&mut self) {
        if let Some(front) = self.queue.front()
            && let Ok(packet) = RtpPacket::parse(&front.packet)
        {
            let first = packet.header().sequence;
            self.next_sequence = if front.opens {
                first
            } else {
                first.wrapping_add(1)
            };
        }
        self.broken |= !self.queue.is_empty();
        self.queue.clear();
        self.queued = 0;
        self.forget_left();
    }
}

impl VideoSession {
    /// Octets waiting for the pacer.
    #[must_use]
    pub const fn queued(&self) -> usize {
        self.out.queued
    }

    /// Pace at another rate from now on, as the far end's reports and the
    /// application's encoder settle a new one.
    pub fn set_pacing_rate(&mut self, bits_per_second: u32, now: Instant) {
        self.out.pacer.set_rate(bits_per_second, now);
    }

    /// The encoder writes at this rate, whatever the far end reports: packets
    /// leave at two and a half times it.
    pub fn set_bit_rate(&mut self, bits_per_second: u32, now: Instant) {
        self.rate = None;
        self.events
            .retain(|event| !matches!(event, VideoEvent::BitRate(_)));
        self.set_pacing_rate(paced(bits_per_second), now);
    }

    /// Let the far end's reports settle the encoder's rate, up to `ceiling`
    /// bits a second: [`VideoEvent::BitRate`] says it, now and whenever it
    /// moves, and packets leave at two and a half times it.
    pub fn adapt_bit_rate(&mut self, ceiling: u32, now: Instant) {
        match &mut self.rate {
            Some(rate) => rate.set_ceiling(ceiling),
            None => self.rate = Some(RateControl::new(ceiling)),
        }
        self.follow_rate(now);
    }

    /// What the encoder should aim for, while the reports settle it.
    #[must_use]
    pub fn target_bit_rate(&self) -> Option<u32> {
        self.rate.as_ref().map(RateControl::target)
    }

    pub(super) fn follow_rate(&mut self, now: Instant) {
        let Some(target) = self.target_bit_rate() else {
            return;
        };
        self.set_pacing_rate(paced(target), now);
        // only the last one counts
        self.events
            .retain(|event| !matches!(event, VideoEvent::BitRate(_)));
        self.events.push_back(VideoEvent::BitRate(target));
    }

    /// Forget the packets waiting for the pacer: the descriptions, or the
    /// application, stopped this end's picture.
    pub fn drop_queued(&mut self) {
        self.out.drop_queued();
    }

    /// A frame that is not to be sent. Its H.264 parameter sets are kept: an
    /// encoder may give them once, with its first frame.
    pub fn pass_over(&mut self, frame: &[u8]) {
        self.out.keep_parameter_sets(frame);
    }

    /// Cut one encoded frame captured at `captured` into packets and queue
    /// them for [`VideoSession::poll_transmit`]. The number of packets queued.
    ///
    /// # Errors
    /// [`VideoSendError`]: a frame the format cannot carry, a malformed
    /// length-prefixed access unit, a stream without its keys or a path, a
    /// queue with no room for it, or one that leans on a frame that never
    /// left; nothing of the frame is queued then.
    pub fn send_frame(&mut self, frame: &[u8], captured: Instant) -> Result<usize, VideoSendError> {
        if self.is_mute() {
            self.pass_over(frame);
            return Err(if self.suspended {
                VideoSendError::NoPath
            } else {
                VideoSendError::NotKeyed
            });
        }
        let budget = self
            .out
            .max_packet
            .saturating_sub(FIXED_HEADER_LEN + self.rtp_overhead());
        let (payloads, keyframe) = self.out.packetize(frame, budget)?;
        if self.out.broken && !keyframe {
            // the far end sees no gap in the numbers: it would show it broken
            self.keyframe_requested(captured);
            return Err(VideoSendError::KeyframeOwed);
        }
        let frame_octets: usize = payloads
            .iter()
            .map(|payload| FIXED_HEADER_LEN + payload.data.len())
            .sum();
        let limit = self.out.limit();
        if self.out.queued.saturating_add(frame_octets) > limit {
            // the far end sees no gap in the numbers, so it would never ask
            self.out.broken = true;
            self.keyframe_requested(captured);
            return Err(VideoSendError::QueueFull {
                queued: self.out.queued,
                frame: frame_octets,
                limit,
            });
        }
        let timestamp = self.timestamp_at(captured);
        let mut sequence = self.out.next_sequence;
        let count = payloads.len();
        let mut packets = Vec::with_capacity(count);
        for (index, VideoPayload { data, marker }) in payloads.into_iter().enumerate() {
            let header = RtpHeader {
                marker,
                payload_type: self.out.payload_type,
                sequence,
                timestamp,
                ssrc: self.ssrc,
            };
            let builder = PacketBuilder::new(header, &data);
            let mut packet = vec![0; builder.encoded_len()];
            let written = builder.write(&mut packet).map_err(VideoSendError::Build)?;
            packet.truncate(written);
            packets.push(Queued {
                packet,
                sequence,
                opens: index == 0,
                ends_keyframe: keyframe && index + 1 == count,
            });
            sequence = sequence.wrapping_add(1);
        }
        self.out.next_sequence = sequence;
        self.out.queued += frame_octets;
        self.out.queue.extend(packets);
        self.counted.frames_sent = self.counted.frames_sent.saturating_add(1);
        if keyframe {
            self.counted.keyframes_sent = self.counted.keyframes_sent.saturating_add(1);
            // whatever asked for one has it
            self.asks.waiting = false;
            self.out.broken = false;
            self.events
                .retain(|event| !matches!(event, VideoEvent::KeyframeRequested));
        }
        Ok(count)
    }

    /// The next packet the pacer lets out at `now`, if one may go: one the
    /// far end reported missing before one that has not left yet.
    pub fn poll_transmit(&mut self, now: Instant) -> Option<VideoTransmit> {
        self.out.pacer.fill(now);
        if matches!(self.protection, Protection::Awaited(_)) {
            return None;
        }
        if let Some(len) = self.out.again.front().map(Vec::len) {
            if to_f64(len) > self.out.pacer.tokens {
                return None;
            }
            let datagram = self.out.again.pop_front()?;
            self.out.pacer.tokens -= to_f64(len);
            self.counted.packets_resent = self.counted.packets_resent.saturating_add(1);
            self.out.went_again(now);
            self.left_at_last(len.saturating_sub(self.rtp_overhead()));
            return Some(VideoTransmit {
                datagram,
                to: self.destination,
            });
        }
        let len = self.out.queue.front()?.packet.len();
        if to_f64(len) > self.out.pacer.tokens {
            return None;
        }
        let Queued {
            packet: plain,
            sequence,
            ends_keyframe,
            ..
        } = self.out.queue.pop_front()?;
        self.out.pacer.tokens -= to_f64(len);
        self.out.queued -= len;
        // protected as it leaves, so that SRTP's index follows the order sent
        let datagram = match &mut self.protection {
            Protection::Open(security) => {
                let mut packet = plain;
                packet.resize(len + security.rtp_overhead(), 0);
                // only an index exhausted after 2^48 packets refuses, and that
                // packet is not sent in the clear
                let protected = security.protect_rtp(&mut packet, len).ok()?;
                packet.truncate(protected);
                packet
            }
            Protection::Awaited(_) => return None,
            Protection::Clear => plain,
        };
        if ends_keyframe {
            self.out.keyframe_left = Some(now);
        }
        if self.rtcp.feedback.nack {
            self.out.keep(sequence, &datagram, now);
        }
        self.left_at_last(len);
        Some(VideoTransmit {
            datagram,
            to: self.destination,
        })
    }

    /// Count an RTP packet of `len` octets, SRTP's own left out, that the
    /// pacer let out: for the reports, the encoder's rate and the caller.
    fn left_at_last(&mut self, len: usize) {
        if let Some(rate) = &mut self.rate {
            rate.sent(len);
        }
        self.rtcp.sent_rtp(len.saturating_sub(FIXED_HEADER_LEN));
        let octets = u64::try_from(len).unwrap_or(u64::MAX);
        self.counted.packets_sent = self.counted.packets_sent.saturating_add(1);
        self.counted.octets_sent = self.counted.octets_sent.saturating_add(octets);
    }
}

/// A token bucket in octets, filled at the pacing rate.
#[derive(Debug)]
struct Pacer {
    /// Octets a second.
    rate: f64,
    /// Octets that may go now.
    tokens: f64,
    /// Two packets: the least it holds, so that a packet never waits for room
    /// it cannot have.
    floor: f64,
    /// The most it holds: what the rate brings in [`PACER_SLACK`], so that a
    /// caller woken by a coarse clock still sends at the rate.
    depth: f64,
    filled: Instant,
}

impl Pacer {
    fn new(bits_per_second: u32, max_packet: usize, now: Instant) -> Self {
        let floor = to_f64(max_packet.saturating_mul(2).max(1));
        let rate = octets_per_second(bits_per_second);
        let depth = floor.max(rate * PACER_SLACK);
        Self {
            rate,
            tokens: depth,
            floor,
            depth,
            filled: now,
        }
    }

    fn set_rate(&mut self, bits_per_second: u32, now: Instant) {
        self.fill(now);
        self.rate = octets_per_second(bits_per_second);
        self.depth = self.floor.max(self.rate * PACER_SLACK);
        self.tokens = self.tokens.min(self.depth);
    }

    fn fill(&mut self, now: Instant) {
        let elapsed = now.saturating_duration_since(self.filled).as_secs_f64();
        self.tokens = elapsed.mul_add(self.rate, self.tokens).min(self.depth);
        self.filled = self.filled.max(now);
    }

    /// When `len` octets may go, from what the bucket held when last filled.
    fn ready_at(&self, len: usize) -> Instant {
        let short = to_f64(len) - self.tokens;
        if short <= 0.0 {
            return self.filled;
        }
        // a microsecond late rather than a rounding early: a wake-up at the
        // instant named must find the room there
        self.filled + Duration::from_secs_f64(short / self.rate) + Duration::from_micros(1)
    }
}

/// A rate in bits per second as octets per second, never zero.
fn octets_per_second(bits_per_second: u32) -> f64 {
    f64::from(bits_per_second.max(8)) / 8.0
}

/// A length as a float; packet and queue sizes are far below the 2^53 where
/// that loses anything.
#[allow(clippy::cast_precision_loss)]
const fn to_f64(len: usize) -> f64 {
    len as f64
}

/// The NAL units of one access unit as the encoder wrote it.
fn access_unit(frame: &[u8], input: H264Input) -> Result<Vec<&[u8]>, VideoSendError> {
    match input {
        H264Input::AnnexB => Ok(nal_units(frame).collect()),
        H264Input::LengthPrefixed => {
            let mut units = Vec::new();
            let mut rest = frame;
            while !rest.is_empty() {
                let (length, after) = rest
                    .split_first_chunk::<4>()
                    .ok_or(VideoSendError::Malformed)?;
                let length = usize::try_from(u32::from_be_bytes(*length))
                    .map_err(|_| VideoSendError::Malformed)?;
                let unit = after.get(..length).ok_or(VideoSendError::Malformed)?;
                units.push(unit);
                rest = after.get(length..).unwrap_or_default();
            }
            Ok(units)
        }
    }
}

/// The type of a NAL unit, from its first octet.
fn nal_kind(unit: &[u8]) -> Option<u8> {
    unit.first().map(|header| header & NAL_TYPE)
}

/// Keep the parameter sets among `units` for the keyframes to come.
fn keep_parameter_sets(units: &[&[u8]], sps: &mut Option<Vec<u8>>, pps: &mut Option<Vec<u8>>) {
    for unit in units {
        match nal_kind(unit) {
            Some(SPS) => *sps = Some(unit.to_vec()),
            Some(PPS) => *pps = Some(unit.to_vec()),
            _ => {}
        }
    }
}

/// `units` with the last parameter sets sent put in front of an IDR slice
/// that came without them, after an access unit delimiter if it starts with
/// one; and the parameter sets it does carry kept for the next.
fn with_parameter_sets<'a>(
    units: Vec<&'a [u8]>,
    sps: &'a mut Option<Vec<u8>>,
    pps: &'a mut Option<Vec<u8>>,
) -> Vec<&'a [u8]> {
    let carries = |kind: u8| units.iter().any(|unit| nal_kind(unit) == Some(kind));
    let (sequence_set, picture_set, idr) = (carries(SPS), carries(PPS), carries(IDR));
    keep_parameter_sets(&units, sps, pps);
    if !idr || (sequence_set && picture_set) {
        return units;
    }
    let (sps, pps): (&'a Option<Vec<u8>>, &'a Option<Vec<u8>>) = (sps, pps);
    let missing: Vec<&'a [u8]> = [(sequence_set, sps), (picture_set, pps)]
        .into_iter()
        .filter(|(carried, _)| !carried)
        .filter_map(|(_, kept)| kept.as_deref())
        .collect();
    let at =
        usize::from(units.first().and_then(|unit| nal_kind(unit)) == Some(ACCESS_UNIT_DELIMITER));
    let mut out = Vec::with_capacity(units.len() + missing.len());
    out.extend(units.iter().take(at).copied());
    out.extend(missing);
    out.extend(units.iter().skip(at).copied());
    out
}
