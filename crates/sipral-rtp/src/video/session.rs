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
//! On the way in, packets are read for the negotiated payload type, from the
//! one address and the one source the stream latched onto, and validated as
//! RFC 3550 A.1 does; the one packet a new source sends before it is believed
//! is held, not dropped, since it may be the start of the first keyframe.
//! [`FrameAssembler`] puts them back together, and every frame comes out with
//! the moment its last packet arrived.
//!
//! Sans-I/O like the rest of the crate: the caller sends the bytes, reads the
//! socket and gives the time with every call that needs it.

use std::collections::VecDeque;
use std::net::SocketAddr;
use std::time::{Duration, Instant};

use core::fmt;

use sipral_core::sdp::video::PacketizationMode;

use super::h264::nal_units;
use super::{
    AssemblerConfig, AssemblerEvent, EncodedFrame, FrameAssembler, H264Depacketizer,
    H264Packetizer, Incomplete, PacketizeError, PictureId, VideoPacket, VideoPayload,
    Vp8Depacketizer, Vp8FrameOptions, Vp8Packetizer,
};
use crate::avpf::NackEntry;
use crate::source::{SeqUpdate, SequenceState};
use crate::wire::{BuildError, FIXED_HEADER_LEN, PacketBuilder, PacketError, RtpHeader, RtpPacket};

/// The RTP clock of both payload formats (RFC 7741 §6.1, RFC 6184 §8.2.1).
pub const VIDEO_CLOCK_RATE: u32 = 90_000;

/// The H.264 NAL unit types the sender looks for.
const NAL_TYPE: u8 = 0b0001_1111;
const IDR: u8 = 5;
const SPS: u8 = 7;
const PPS: u8 = 8;
const ACCESS_UNIT_DELIMITER: u8 = 9;

/// The payload format a stream carries, as the descriptions agreed it.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
#[non_exhaustive]
pub enum VideoFormat {
    /// VP8 (RFC 7741).
    Vp8,
    /// H.264 (RFC 6184) in the packetization mode agreed.
    H264(PacketizationMode),
}

/// How the application's H.264 encoder writes an access unit.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
#[non_exhaustive]
pub enum H264Input {
    /// NAL units behind start codes (H.264 Annex B), as Android's MediaCodec
    /// writes them.
    #[default]
    AnnexB,
    /// Each NAL unit behind its length in four octets, big-endian, as Apple's
    /// VideoToolbox writes them.
    LengthPrefixed,
}

/// What one video stream needs before it starts.
///
/// The SSRC, the first sequence number and the first timestamp come from the
/// caller, since RFC 3550 §5.1 wants all three unpredictable and nothing here
/// draws a random number.
#[derive(Clone, Debug)]
#[non_exhaustive]
pub struct VideoStreamConfig {
    /// Our synchronization source identifier.
    pub ssrc: u32,
    /// The payload type we send: the peer's number for the format.
    pub payload_type: u8,
    /// The payload type packets arrive with: our own number for it.
    pub payload_type_in: u8,
    /// The first sequence number we send.
    pub sequence: u16,
    /// The RTP timestamp of a frame captured the moment the session starts.
    pub timestamp: u32,
    /// Where the descriptions say the peer receives.
    pub remote: SocketAddr,
    /// The payload format.
    pub format: VideoFormat,
    /// How H.264 frames are written; nothing for VP8.
    pub h264_input: H264Input,
    /// The largest RTP packet sent, header included.
    pub max_packet: usize,
    /// The rate the pacer lets packets out at, in bits per second.
    pub pacing_rate: u32,
    /// How much sending the queue holds before a frame is refused, read at
    /// the pacing rate: past it the frame would be late anyway.
    pub max_queue_delay: Duration,
    /// How frames are put back together.
    pub assembler: AssemblerConfig,
    /// The PictureID of the first VP8 frame, or none written.
    pub vp8_picture_id: Option<PictureId>,
}

impl VideoStreamConfig {
    /// The largest packet when nothing else is said: room under the 1280
    /// octets IPv6 guarantees for the IP and UDP headers and for SRTP's tag.
    pub const DEFAULT_MAX_PACKET: usize = 1200;

    /// The pacing rate when nothing else is said: two and a half times the
    /// 300 kbit/s a call starts its video at, so that a frame leaves well
    /// before the next one while still not leaving all at once.
    pub const DEFAULT_PACING_RATE: u32 = 750_000;

    /// A stream with the defaults: packets of at most
    /// [`DEFAULT_MAX_PACKET`](Self::DEFAULT_MAX_PACKET) octets, paced at
    /// [`DEFAULT_PACING_RATE`](Self::DEFAULT_PACING_RATE), two seconds of
    /// queue, the assembler's defaults, Annex B for H.264 and no VP8
    /// PictureID.
    #[must_use]
    pub fn new(
        ssrc: u32,
        payload_type: u8,
        sequence: u16,
        timestamp: u32,
        remote: SocketAddr,
        format: VideoFormat,
    ) -> Self {
        Self {
            ssrc,
            payload_type,
            payload_type_in: payload_type,
            sequence,
            timestamp,
            remote,
            format,
            h264_input: H264Input::default(),
            max_packet: Self::DEFAULT_MAX_PACKET,
            pacing_rate: Self::DEFAULT_PACING_RATE,
            max_queue_delay: Duration::from_secs(2),
            assembler: AssemblerConfig::default(),
            vp8_picture_id: None,
        }
    }

    /// The same, with packets arriving under another payload type.
    #[must_use]
    pub const fn with_payload_type_in(mut self, payload_type: u8) -> Self {
        self.payload_type_in = payload_type;
        self
    }

    /// The same, for an H.264 encoder that writes `input`.
    #[must_use]
    pub const fn with_h264_input(mut self, input: H264Input) -> Self {
        self.h264_input = input;
        self
    }

    /// The same, with packets of at most `octets`.
    #[must_use]
    pub const fn with_max_packet(mut self, octets: usize) -> Self {
        self.max_packet = octets;
        self
    }

    /// The same, paced at `bits_per_second`.
    #[must_use]
    pub const fn with_pacing_rate(mut self, bits_per_second: u32) -> Self {
        self.pacing_rate = bits_per_second;
        self
    }

    /// The same, assembling frames as `assembler` says.
    #[must_use]
    pub const fn with_assembler(mut self, assembler: AssemblerConfig) -> Self {
        self.assembler = assembler;
        self
    }

    /// The same, numbering VP8 frames from `first`.
    #[must_use]
    pub const fn with_vp8_picture_id(mut self, first: PictureId) -> Self {
        self.vp8_picture_id = Some(first);
        self
    }
}

/// Why a frame was not sent.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
#[non_exhaustive]
pub enum VideoSendError {
    /// The payload format could not carry it.
    Packetize(PacketizeError),
    /// A length-prefixed H.264 access unit whose lengths run past its end.
    Malformed,
    /// A packet the RTP header cannot express: a payload type past 127.
    Build(BuildError),
    /// The pacer has more waiting than [`VideoStreamConfig::max_queue_delay`]
    /// carries: nothing of the frame was queued.
    QueueFull {
        /// Octets already waiting.
        queued: usize,
        /// Octets the frame would add.
        frame: usize,
        /// The most the queue holds at the present rate.
        limit: usize,
    },
}

impl fmt::Display for VideoSendError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match *self {
            Self::Packetize(error) => write!(f, "the frame could not be packetized: {error}"),
            Self::Malformed => f.write_str("a length-prefixed access unit runs past its end"),
            Self::Build(error) => write!(f, "a packet could not be written: {error}"),
            Self::QueueFull {
                queued,
                frame,
                limit,
            } => write!(
                f,
                "{frame} octets on top of {queued} waiting pass the {limit} the pacer holds"
            ),
        }
    }
}

impl core::error::Error for VideoSendError {}

impl From<PacketizeError> for VideoSendError {
    fn from(error: PacketizeError) -> Self {
        Self::Packetize(error)
    }
}

/// A packet to send.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct VideoTransmit {
    /// The RTP packet.
    pub datagram: Vec<u8>,
    /// Where it goes.
    pub to: SocketAddr,
}

/// What became of a datagram that arrived.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum VideoReceived {
    /// Taken into the stream.
    Taken,
    /// Held until its source is believed: the first packet of a source.
    Held,
    /// Dropped, and why.
    Dropped(VideoDiscard),
}

/// Why a datagram was not used.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
#[non_exhaustive]
pub enum VideoDiscard {
    /// Not a well-formed RTP packet.
    Malformed(PacketError),
    /// A payload type other than the one agreed for the stream.
    PayloadType(u8),
    /// From somewhere other than the address the stream latched onto.
    ForeignAddress,
    /// From another synchronization source than the one the stream follows.
    SecondSource(u32),
    /// A sequence number too far from the stream's to belong to it (RFC 3550
    /// A.1); a second one that follows it reads as the source starting again.
    BadSequence,
}

/// What a video stream has for its caller.
#[derive(Clone, Debug, PartialEq, Eq)]
#[non_exhaustive]
pub enum VideoEvent {
    /// A frame to decode, and when its last packet arrived.
    Frame {
        /// The frame.
        frame: EncodedFrame,
        /// When the packet that completed it arrived.
        arrived: Instant,
    },
    /// A frame thrown away, and why.
    Incomplete {
        /// Its RTP timestamp.
        timestamp: u32,
        /// Why.
        reason: Incomplete,
    },
    /// Packets to report lost, as Generic NACK entries (RFC 4585 §6.2.1).
    Nack(Vec<NackEntry>),
    /// The decoder needs a keyframe: a picture loss was given up on.
    KeyframeNeeded,
}

/// The sending half's format.
#[derive(Debug)]
enum Sender {
    Vp8(Vp8Packetizer),
    H264 {
        packetizer: H264Packetizer,
        input: H264Input,
        /// The last sequence and picture parameter sets sent.
        sps: Option<Vec<u8>>,
        pps: Option<Vec<u8>>,
    },
}

/// The receiving half's format.
#[derive(Debug)]
enum Receiver {
    Vp8(FrameAssembler<Vp8Depacketizer>),
    H264(FrameAssembler<H264Depacketizer>),
}

impl Receiver {
    fn insert(&mut self, packet: VideoPacket<'_>, now: Instant) {
        match self {
            Self::Vp8(assembler) => assembler.insert(packet, now),
            Self::H264(assembler) => assembler.insert(packet, now),
        }
    }

    fn poll_timeout(&self) -> Option<Instant> {
        match self {
            Self::Vp8(assembler) => assembler.poll_timeout(),
            Self::H264(assembler) => assembler.poll_timeout(),
        }
    }

    fn handle_timeout(&mut self, now: Instant) {
        match self {
            Self::Vp8(assembler) => assembler.handle_timeout(now),
            Self::H264(assembler) => assembler.handle_timeout(now),
        }
    }

    fn poll_event(&mut self) -> Option<AssemblerEvent> {
        match self {
            Self::Vp8(assembler) => assembler.poll_event(),
            Self::H264(assembler) => assembler.poll_event(),
        }
    }
}

/// A token bucket in octets, filled at the pacing rate.
#[derive(Debug)]
struct Pacer {
    /// Octets a second.
    rate: f64,
    /// Octets that may go now.
    tokens: f64,
    /// The most it holds: two packets, so that a packet never waits for room
    /// it cannot have.
    depth: f64,
    filled: Instant,
}

impl Pacer {
    fn new(bits_per_second: u32, max_packet: usize, now: Instant) -> Self {
        let depth = to_f64(max_packet.saturating_mul(2).max(1));
        Self {
            rate: octets_per_second(bits_per_second),
            tokens: depth,
            depth,
            filled: now,
        }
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
        self.filled + Duration::from_secs_f64(short / self.rate)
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

/// One video stream each way.
#[derive(Debug)]
pub struct VideoSession {
    ssrc: u32,
    payload_type: u8,
    payload_type_in: u8,
    next_sequence: u16,
    timestamp: u32,
    epoch: Instant,
    destination: SocketAddr,
    max_packet: usize,
    max_queue_delay: Duration,
    sender: Sender,
    pacer: Pacer,
    queue: VecDeque<Vec<u8>>,
    queued: usize,
    receiver: Receiver,
    source: SequenceState,
    latched: Option<(SocketAddr, u32)>,
    /// The one packet of a source not yet believed, with when it arrived.
    probation: Option<(Vec<u8>, Instant)>,
    events: VecDeque<VideoEvent>,
}

impl VideoSession {
    /// A stream starting at `now`: a frame captured at `now` carries
    /// [`VideoStreamConfig::timestamp`].
    #[must_use]
    pub fn new(config: &VideoStreamConfig, now: Instant) -> Self {
        let (sender, receiver) = match config.format {
            VideoFormat::Vp8 => (
                Sender::Vp8(Vp8Packetizer::new(config.vp8_picture_id)),
                Receiver::Vp8(FrameAssembler::new(
                    Vp8Depacketizer::new(),
                    config.assembler,
                )),
            ),
            VideoFormat::H264(mode) => (
                Sender::H264 {
                    packetizer: H264Packetizer::new(mode),
                    input: config.h264_input,
                    sps: None,
                    pps: None,
                },
                Receiver::H264(FrameAssembler::new(
                    H264Depacketizer::new(),
                    config.assembler,
                )),
            ),
        };
        Self {
            ssrc: config.ssrc,
            payload_type: config.payload_type,
            payload_type_in: config.payload_type_in,
            next_sequence: config.sequence,
            timestamp: config.timestamp,
            epoch: now,
            destination: config.remote,
            max_packet: config.max_packet,
            max_queue_delay: config.max_queue_delay,
            sender,
            pacer: Pacer::new(config.pacing_rate, config.max_packet, now),
            queue: VecDeque::new(),
            queued: 0,
            receiver,
            source: SequenceState::new(),
            latched: None,
            probation: None,
            events: VecDeque::new(),
        }
    }

    /// Our SSRC.
    #[must_use]
    pub const fn ssrc(&self) -> u32 {
        self.ssrc
    }

    /// Where packets go: the descriptions' address until a packet arrives,
    /// then the address it came from (symmetric RTP, as the audio does).
    #[must_use]
    pub const fn destination(&self) -> SocketAddr {
        self.destination
    }

    /// The RTP timestamp of a frame captured at `captured`.
    #[must_use]
    pub fn timestamp_at(&self, captured: Instant) -> u32 {
        let elapsed = captured.saturating_duration_since(self.epoch);
        let ticks = elapsed.as_nanos() * u128::from(VIDEO_CLOCK_RATE) / 1_000_000_000;
        // the timestamp wraps, and so does its offset from the start (RFC 3550 §5.1)
        #[allow(clippy::cast_possible_truncation)]
        let ticks = ticks as u32;
        self.timestamp.wrapping_add(ticks)
    }

    /// Octets waiting for the pacer.
    #[must_use]
    pub const fn queued(&self) -> usize {
        self.queued
    }

    /// Pace at another rate from now on, as the far end's reports and the
    /// application's encoder settle a new one.
    pub fn set_pacing_rate(&mut self, bits_per_second: u32, now: Instant) {
        self.pacer.fill(now);
        self.pacer.rate = octets_per_second(bits_per_second);
    }

    /// The most the queue holds at the present rate.
    fn queue_limit(&self) -> usize {
        // the queue is a few seconds of a rate under a gigabit: no float is near losing
        #[allow(clippy::cast_possible_truncation, clippy::cast_sign_loss)]
        let limit = (self.pacer.rate * self.max_queue_delay.as_secs_f64()) as usize;
        limit.max(self.max_packet)
    }

    /// Cut one encoded frame captured at `captured` into packets and queue
    /// them for [`VideoSession::poll_transmit`]. The number of packets queued.
    ///
    /// # Errors
    /// [`VideoSendError`]: a frame the format cannot carry, a malformed
    /// length-prefixed access unit, or a queue with no room for it; nothing of
    /// the frame is queued then.
    pub fn send_frame(&mut self, frame: &[u8], captured: Instant) -> Result<usize, VideoSendError> {
        let budget = self.max_packet.saturating_sub(FIXED_HEADER_LEN);
        let payloads = match &mut self.sender {
            Sender::Vp8(packetizer) => {
                packetizer.packetize(frame, Vp8FrameOptions::default(), budget)?
            }
            Sender::H264 {
                packetizer,
                input,
                sps,
                pps,
            } => {
                let units = access_unit(frame, *input)?;
                let units = with_parameter_sets(units, sps, pps);
                packetizer.packetize(&units, budget)?
            }
        };
        let frame_octets: usize = payloads
            .iter()
            .map(|payload| FIXED_HEADER_LEN + payload.data.len())
            .sum();
        let limit = self.queue_limit();
        if self.queued.saturating_add(frame_octets) > limit {
            return Err(VideoSendError::QueueFull {
                queued: self.queued,
                frame: frame_octets,
                limit,
            });
        }
        let timestamp = self.timestamp_at(captured);
        let mut sequence = self.next_sequence;
        let mut packets = Vec::with_capacity(payloads.len());
        for VideoPayload { data, marker } in payloads {
            let header = RtpHeader {
                marker,
                payload_type: self.payload_type,
                sequence,
                timestamp,
                ssrc: self.ssrc,
            };
            let builder = PacketBuilder::new(header, &data);
            let mut packet = vec![0; builder.encoded_len()];
            let written = builder.write(&mut packet).map_err(VideoSendError::Build)?;
            packet.truncate(written);
            packets.push(packet);
            sequence = sequence.wrapping_add(1);
        }
        let count = packets.len();
        self.next_sequence = sequence;
        self.queued += frame_octets;
        self.queue.extend(packets);
        Ok(count)
    }

    /// The next packet the pacer lets out at `now`, if one may go.
    pub fn poll_transmit(&mut self, now: Instant) -> Option<VideoTransmit> {
        self.pacer.fill(now);
        let len = self.queue.front()?.len();
        if to_f64(len) > self.pacer.tokens {
            return None;
        }
        let datagram = self.queue.pop_front()?;
        self.pacer.tokens -= to_f64(len);
        self.queued -= len;
        Some(VideoTransmit {
            datagram,
            to: self.destination,
        })
    }

    /// When to call again: the pacer's next packet, or the assembler's next
    /// deadline, whichever comes first.
    #[must_use]
    pub fn poll_timeout(&self) -> Option<Instant> {
        let pacer = self
            .queue
            .front()
            .map(|packet| self.pacer.ready_at(packet.len()));
        match (pacer, self.receiver.poll_timeout()) {
            (Some(a), Some(b)) => Some(a.min(b)),
            (a, b) => a.or(b),
        }
    }

    /// Give up on what has waited too long by `now`.
    pub fn handle_timeout(&mut self, now: Instant) {
        self.receiver.handle_timeout(now);
        self.drain(now);
    }

    /// Take a datagram that arrived from `from` at `now`.
    pub fn receive(&mut self, datagram: &[u8], from: SocketAddr, now: Instant) -> VideoReceived {
        let packet = match RtpPacket::parse(datagram) {
            Ok(packet) => packet,
            Err(error) => return VideoReceived::Dropped(VideoDiscard::Malformed(error)),
        };
        let header = packet.header();
        if header.payload_type != self.payload_type_in {
            return VideoReceived::Dropped(VideoDiscard::PayloadType(header.payload_type));
        }
        match self.latched {
            Some((address, _)) if address != from => {
                return VideoReceived::Dropped(VideoDiscard::ForeignAddress);
            }
            Some((_, ssrc)) if ssrc != header.ssrc => {
                return VideoReceived::Dropped(VideoDiscard::SecondSource(header.ssrc));
            }
            Some(_) => {}
            None => {
                self.latched = Some((from, header.ssrc));
                self.destination = from;
            }
        }
        let outcome = match self.source.update(header.sequence) {
            SeqUpdate::Probation => {
                self.probation = Some((datagram.to_vec(), now));
                return VideoReceived::Held;
            }
            SeqUpdate::Rejected => return VideoReceived::Dropped(VideoDiscard::BadSequence),
            SeqUpdate::InOrder | SeqUpdate::Misordered | SeqUpdate::Restarted => {
                VideoReceived::Taken
            }
        };
        if let Some((held, arrived)) = self.probation.take()
            && let Ok(earlier) = RtpPacket::parse(&held)
            && earlier.header().sequence.wrapping_add(1) == header.sequence
        {
            self.receiver
                .insert(VideoPacket::from_rtp(&earlier), arrived);
        }
        self.receiver.insert(VideoPacket::from_rtp(&packet), now);
        self.drain(now);
        outcome
    }

    /// The next thing the stream has to say, oldest first.
    pub fn poll_event(&mut self) -> Option<VideoEvent> {
        self.events.pop_front()
    }

    fn drain(&mut self, now: Instant) {
        while let Some(event) = self.receiver.poll_event() {
            self.events.push_back(match event {
                AssemblerEvent::Frame(frame) => VideoEvent::Frame {
                    frame,
                    arrived: now,
                },
                AssemblerEvent::Incomplete { timestamp, reason } => {
                    VideoEvent::Incomplete { timestamp, reason }
                }
                AssemblerEvent::Nack(entries) => VideoEvent::Nack(entries),
                AssemblerEvent::KeyframeRequest => VideoEvent::KeyframeNeeded,
            });
        }
    }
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
    for unit in &units {
        match nal_kind(unit) {
            Some(SPS) => *sps = Some(unit.to_vec()),
            Some(PPS) => *pps = Some(unit.to_vec()),
            _ => {}
        }
    }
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

#[cfg(test)]
mod tests;
