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
//! RTCP goes with it: an SR or an RR with the report on the far end's source,
//! and the CNAME the call's audio carries (RFC 3550 §6). With feedback agreed
//! the schedule is RFC 4585's, so that a keyframe request leaves in an Early
//! packet the moment the assembler gives up on a picture: a PLI where it was
//! agreed, otherwise a FIR whose repetitions keep their number (RFC 5104
//! §4.3.1.1), and Generic NACKs for the holes when those were agreed. A PLI,
//! or a FIR not seen before, from the far end becomes
//! [`VideoEvent::KeyframeRequested`]. With none of the three agreed, a picture
//! lost becomes [`VideoEvent::KeyframeNeeded`], for the caller to ask by SIP
//! INFO (RFC 5168). Nothing is sent again in answer to a NACK.
//!
//! A stream secured by SDES keys ([`VideoSession::with_security`]) protects
//! every packet as the pacer lets it out, so that SRTP's index follows the
//! order sent, and leaves room for the tag in every packet's size. One
//! secured by DTLS-SRTP ([`VideoSession::awaiting_keys`]) sends nothing, and
//! takes nothing, until [`VideoSession::keyed`] hands it the keys.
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
use crate::avpf::{
    AvpfConfig, AvpfTimer, FirSeen, FirSequence, FullIntraRequestBuilder, GenericNackBuilder,
    NackEntry, PictureFeedback, PictureFeedbackSupport, PictureLossIndication, ReceiveError,
    ReceivedRtcp, ReducedSize, RegularPacket,
};
use crate::rtcp::{
    CNAME, ChunkBuilder, CompoundBuilder, ReceiverReportBuilder, ReportBlock, RtcpPacket, SdesItem,
    SenderInfo, SenderOrReceiver, SenderReportBuilder, SourceDescriptionBuilder,
};
use crate::rtcp_stats::{ReceptionTracker, round_trip_time};
use crate::rtcp_timer::{Due, IntervalTimer};
use crate::source::{SeqUpdate, SequenceState};
use crate::srtp::{Policy, Security, SrtpError};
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
    /// This stream's CNAME, the one the call's audio carries, so that a
    /// receiver pairs the two (RFC 3550 §6.5.1).
    pub cname: String,
    /// This stream's share of the RTCP bandwidth, in octets a second (§6.2).
    pub rtcp_bandwidth: f64,
    /// The feedback both descriptions agreed for the payload type (RFC 4585,
    /// RFC 5104). Any of it puts the stream's RTCP on RFC 4585's schedule.
    pub feedback: PictureFeedbackSupport,
    /// Where RTCP goes: `None` when it shares the RTP port (RFC 5761).
    pub rtcp_remote: Option<SocketAddr>,
    /// The first FIR sequence number (RFC 5104 §4.3.1.1), drawn by the caller.
    pub fir_sequence: u8,
}

impl VideoStreamConfig {
    /// The RTCP bandwidth when nothing else is said: five percent (RFC 3550
    /// §6.2) of the 300 kbit/s a call starts its video at.
    pub const DEFAULT_RTCP_BANDWIDTH: f64 = 1875.0;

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
    /// queue, the assembler's defaults, Annex B for H.264, no VP8 PictureID,
    /// [`DEFAULT_RTCP_BANDWIDTH`](Self::DEFAULT_RTCP_BANDWIDTH), no feedback
    /// agreed and RTCP on the RTP port.
    #[must_use]
    pub fn new(
        ssrc: u32,
        payload_type: u8,
        sequence: u16,
        timestamp: u32,
        remote: SocketAddr,
        format: VideoFormat,
        cname: &str,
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
            cname: cname.to_owned(),
            rtcp_bandwidth: Self::DEFAULT_RTCP_BANDWIDTH,
            feedback: PictureFeedbackSupport::default(),
            rtcp_remote: None,
            fir_sequence: 0,
        }
    }

    /// The same, with the feedback the descriptions agreed.
    #[must_use]
    pub const fn with_feedback(mut self, feedback: PictureFeedbackSupport) -> Self {
        self.feedback = feedback;
        self
    }

    /// The same, with RTCP to `remote` rather than on the RTP port.
    #[must_use]
    pub const fn with_rtcp_remote(mut self, remote: SocketAddr) -> Self {
        self.rtcp_remote = Some(remote);
        self
    }

    /// The same, with `octets_per_second` of RTCP.
    #[must_use]
    pub const fn with_rtcp_bandwidth(mut self, octets_per_second: f64) -> Self {
        self.rtcp_bandwidth = octets_per_second;
        self
    }

    /// The same, numbering FIRs from `first`.
    #[must_use]
    pub const fn with_fir_sequence(mut self, first: u8) -> Self {
        self.fir_sequence = first;
        self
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
    /// The stream agreed to be secured and its keys have not arrived:
    /// nothing is ever sent in the clear.
    NotKeyed,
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
            Self::NotKeyed => f.write_str("the stream has no keys yet"),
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
    /// SRTP refused it: a bad tag, a replay, or a packet too short to be one.
    /// A plain packet on a secured stream ends here too.
    Insecure(SrtpError),
    /// The stream agreed to be secured and its keys have not arrived.
    NotKeyed,
    /// A sequence number too far from the stream's to belong to it (RFC 3550
    /// A.1); a second one that follows it reads as the source starting again.
    BadSequence,
}

/// What became of an RTCP datagram that arrived.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum VideoRtcpReceived {
    /// Read: its reports, and any keyframe request about this stream.
    Read,
    /// Not read, and why.
    Dropped(VideoRtcpDiscard),
}

/// Why an RTCP datagram was not read.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
#[non_exhaustive]
pub enum VideoRtcpDiscard {
    /// Not a compound RTCP packet, or a feedback message in it that does not
    /// parse.
    Malformed(ReceiveError),
    /// From another host than the one the stream's RTP latched onto.
    ForeignAddress,
    /// SRTCP refused it.
    Insecure(SrtpError),
    /// The stream agreed to be secured and its keys have not arrived.
    NotKeyed,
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
    /// The decoder needs a keyframe and the descriptions agreed no RTCP way
    /// to ask for one: the caller asks by SIP INFO instead (RFC 5168). With a
    /// PLI or a FIR agreed, the stream sends that itself.
    KeyframeNeeded,
    /// The far end asked for a keyframe, by PLI or by a new FIR: the
    /// encoder's next frame should be one.
    KeyframeRequested,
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
    rtcp: Rtcp,
    protection: Protection,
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

/// The RTCP half of a stream.
#[derive(Debug)]
struct Rtcp {
    cname: String,
    remote: Option<SocketAddr>,
    timer: IntervalTimer,
    /// RFC 4585's schedule, when any feedback was agreed.
    avpf: Option<AvpfTimer>,
    feedback: PictureFeedbackSupport,
    reception: ReceptionTracker,
    packets_sent: u32,
    octets_sent: u32,
    sent_since_report: bool,
    we_sent: bool,
    member_known: bool,
    round_trip: Option<Duration>,
    pending: Pending,
    fir: FirSequence,
    fir_seen: FirSeen,
}

/// Feedback waiting for the next RTCP packet.
#[derive(Debug, Default)]
struct Pending {
    nacks: Vec<NackEntry>,
    keyframe: bool,
    /// A FIR has gone and no keyframe has come since: a repeat keeps its
    /// sequence number (RFC 5104 §4.3.1.1).
    fir_outstanding: bool,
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
        let assembler = config.assembler.with_nack(config.feedback.nack);
        let (sender, receiver) = match config.format {
            VideoFormat::Vp8 => (
                Sender::Vp8(Vp8Packetizer::new(config.vp8_picture_id)),
                Receiver::Vp8(FrameAssembler::new(Vp8Depacketizer::new(), assembler)),
            ),
            VideoFormat::H264(mode) => (
                Sender::H264 {
                    packetizer: H264Packetizer::new(mode),
                    input: config.h264_input,
                    sps: None,
                    pps: None,
                },
                Receiver::H264(FrameAssembler::new(H264Depacketizer::new(), assembler)),
            ),
        };
        let cname_item = [SdesItem {
            kind: CNAME,
            text: config.cname.as_bytes(),
        }];
        // §6.3.2: the probable size of the first RTCP packet, an empty RR and the CNAME
        let first_report = CompoundBuilder::new(
            SenderOrReceiver::Receiver(ReceiverReportBuilder {
                ssrc: config.ssrc,
                reports: &[],
            }),
            SourceDescriptionBuilder {
                chunks: &[ChunkBuilder {
                    ssrc: config.ssrc,
                    items: &cname_item,
                }],
            },
        )
        .encoded_len();
        let mut timer = IntervalTimer::new(config.rtcp_bandwidth, first_report, unit_interval);
        let feedback = config.feedback;
        let avpf = (feedback.nack || feedback.pli || feedback.fir).then(|| {
            let first = timer.use_feedback_minimum(unit_interval);
            AvpfTimer::new(
                AvpfConfig {
                    trr_interval: Duration::ZERO,
                    // a call is two members
                    point_to_point: true,
                },
                Duration::ZERO,
                first,
            )
        });
        let rtcp = Rtcp {
            cname: config.cname.clone(),
            remote: config.rtcp_remote,
            timer,
            avpf,
            feedback,
            reception: ReceptionTracker::new(),
            packets_sent: 0,
            octets_sent: 0,
            sent_since_report: false,
            we_sent: false,
            member_known: false,
            round_trip: None,
            pending: Pending::default(),
            fir: FirSequence::new(config.fir_sequence),
            fir_seen: FirSeen::new(),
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
            rtcp,
            protection: Protection::Clear,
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

    /// The application's decoder cannot go on without a keyframe: ask the far
    /// end for one, by PLI or FIR if the descriptions agreed either, or say
    /// [`VideoEvent::KeyframeNeeded`] so the caller asks by SIP INFO.
    pub fn request_keyframe(&mut self, now: Instant) {
        self.want_keyframe(now);
    }

    fn want_keyframe(&mut self, now: Instant) {
        let feedback = self.rtcp.feedback;
        if !(feedback.pli || feedback.fir) {
            self.events.push_back(VideoEvent::KeyframeNeeded);
            return;
        }
        self.rtcp.pending.keyframe = true;
        self.schedule_feedback(now);
    }

    /// Feedback became worth sending at `now`: an Early packet at once in a
    /// two-party call, unless one has gone since the last Regular packet
    /// (RFC 4585 §3.5.2), in which case it rides the next Regular one.
    fn schedule_feedback(&mut self, now: Instant) {
        let at = self.clock(now);
        if let Some(avpf) = self.rtcp.avpf.as_mut() {
            // keyframe requests and holes stay useful until answered: no
            // T_max_fb_delay, so nothing is discarded
            let _ = avpf.feedback(at, None, 0.0);
        }
    }

    /// The next RTCP packet, when one is due at `now`: the report on this
    /// stream and on the far end's, the CNAME, and any keyframe request and
    /// Generic NACKs waiting. `ntp` is the wall clock at `now` as a 64-bit
    /// NTP timestamp, and `unit_interval` a fresh draw on `[0, 1)` for the
    /// interval after it.
    pub fn poll_rtcp(
        &mut self,
        now: Instant,
        ntp: u64,
        unit_interval: f64,
    ) -> Option<VideoTransmit> {
        let at = self.clock(now);
        let regular = match self.rtcp.avpf.as_mut() {
            None => match self.rtcp.timer.due(at, unit_interval) {
                Due::Send => true,
                Due::Wait(_) => return None,
            },
            Some(avpf) => {
                if avpf.next_early().is_some_and(|early| early <= at) {
                    avpf.early_sent();
                    false
                } else if avpf.next_regular() <= at {
                    let pending = self.rtcp.pending.keyframe || !self.rtcp.pending.nacks.is_empty();
                    let next = self.rtcp.timer.calculated_after_report(unit_interval);
                    // a video stream sends no extended reports, so a minimal
                    // compound packet is the full one
                    match avpf.regular(pending, next, unit_interval) {
                        RegularPacket::Full | RegularPacket::Minimal => true,
                        RegularPacket::Suppressed => return None,
                    }
                } else {
                    return None;
                }
            }
        };
        let plain = self.build_rtcp(now, ntp)?;
        let datagram = match &mut self.protection {
            Protection::Open(security) => {
                let len = plain.len();
                let mut packet = plain;
                packet.resize(len + security.rtcp_overhead(), 0);
                let protected = security.protect_rtcp(&mut packet, len).ok()?;
                packet.truncate(protected);
                packet
            }
            // nothing about the call leaves in the clear before the keys
            Protection::Awaited(_) => return None,
            Protection::Clear => plain,
        };
        if regular {
            self.rtcp.sent_since_report = false;
            self.rtcp.timer.sent(at, datagram.len(), unit_interval);
        } else {
            self.rtcp.timer.observe(datagram.len());
        }
        Some(VideoTransmit {
            datagram,
            to: self.rtcp.remote.unwrap_or(self.destination),
        })
    }

    /// The compound packet itself, with the feedback that waits for it taken
    /// out of waiting.
    fn build_rtcp(&mut self, now: Instant, ntp: u64) -> Option<Vec<u8>> {
        let remote = self.latched.map(|(_, ssrc)| ssrc);
        let block = remote.map(|ssrc| self.rtcp.reception.block(ssrc, &self.source, ntp));
        let reports: &[ReportBlock] = block.as_slice();
        let items = [SdesItem {
            kind: CNAME,
            text: self.rtcp.cname.as_bytes(),
        }];
        let chunks = [ChunkBuilder {
            ssrc: self.ssrc,
            items: &items,
        }];
        let sdes = SourceDescriptionBuilder { chunks: &chunks };
        let report = if self.rtcp.sent_since_report {
            SenderOrReceiver::Sender(SenderReportBuilder {
                ssrc: self.ssrc,
                info: SenderInfo {
                    ntp,
                    rtp_timestamp: self.timestamp_at(now),
                    packet_count: self.rtcp.packets_sent,
                    octet_count: self.rtcp.octets_sent,
                },
                reports,
            })
        } else {
            SenderOrReceiver::Receiver(ReceiverReportBuilder {
                ssrc: self.ssrc,
                reports,
            })
        };
        let compound = CompoundBuilder::new(report, sdes);
        // feedback is about a source: none can be addressed before one is heard
        let nacks = match remote {
            Some(media_ssrc) if !self.rtcp.pending.nacks.is_empty() => Some(GenericNackBuilder {
                sender_ssrc: self.ssrc,
                media_ssrc,
                entries: &self.rtcp.pending.nacks,
            }),
            _ => None,
        };
        let keyframe = remote.filter(|_| self.rtcp.pending.keyframe);
        let fir_entry = keyframe
            .filter(|_| !self.rtcp.feedback.pli)
            .map(|media_ssrc| {
                if self.rtcp.pending.fir_outstanding {
                    self.rtcp
                        .fir
                        .repeat(media_ssrc)
                        .unwrap_or_else(|| self.rtcp.fir.request(media_ssrc))
                } else {
                    self.rtcp.fir.request(media_ssrc)
                }
            });
        let fir_entries = fir_entry.as_slice();
        let fir = (!fir_entries.is_empty()).then_some(FullIntraRequestBuilder {
            sender_ssrc: self.ssrc,
            entries: fir_entries,
        });
        let pli = keyframe
            .filter(|_| self.rtcp.feedback.pli)
            .map(|media_ssrc| PictureLossIndication {
                sender_ssrc: self.ssrc,
                media_ssrc,
            });
        let len = compound.encoded_len()
            + nacks.as_ref().map_or(0, GenericNackBuilder::encoded_len)
            + fir.as_ref().map_or(0, FullIntraRequestBuilder::encoded_len)
            + pli.as_ref().map_or(0, PictureLossIndication::encoded_len);
        let mut out = vec![0; len];
        // every part is written into the room its own length asked for
        let mut at = compound.write(&mut out).ok()?;
        if let Some(nacks) = &nacks {
            at += nacks.write(out.get_mut(at..)?).ok()?;
        }
        if let Some(fir) = &fir {
            at += fir.write(out.get_mut(at..)?).ok()?;
        }
        if let Some(pli) = &pli {
            at += pli.write(out.get_mut(at..)?).ok()?;
        }
        out.truncate(at);
        if nacks.is_some() {
            self.rtcp.pending.nacks.clear();
        }
        if keyframe.is_some() {
            self.rtcp.pending.keyframe = false;
            self.rtcp.pending.fir_outstanding = fir.is_some();
        }
        Some(out)
    }

    /// Take an RTCP datagram that arrived from `from`, the wall clock then
    /// being `arrival_ntp`.
    pub fn receive_rtcp(
        &mut self,
        datagram: &[u8],
        from: SocketAddr,
        arrival_ntp: u64,
    ) -> VideoRtcpReceived {
        // a call's RTCP comes from the host its RTP does, on whichever port
        if let Some((address, _)) = self.latched
            && address.ip() != from.ip()
        {
            return VideoRtcpReceived::Dropped(VideoRtcpDiscard::ForeignAddress);
        }
        let opened;
        let plain = match &mut self.protection {
            Protection::Open(security) => {
                let mut copy = datagram.to_vec();
                match security.unprotect_rtcp(&mut copy) {
                    Ok(len) => {
                        copy.truncate(len);
                        opened = copy;
                        &opened[..]
                    }
                    Err(error) => {
                        return VideoRtcpReceived::Dropped(VideoRtcpDiscard::Insecure(error));
                    }
                }
            }
            Protection::Awaited(_) => {
                return VideoRtcpReceived::Dropped(VideoRtcpDiscard::NotKeyed);
            }
            Protection::Clear => datagram,
        };
        let received = match ReceivedRtcp::parse(plain, &ReducedSize::new(false)) {
            Ok(received) => received,
            Err(error) => return VideoRtcpReceived::Dropped(VideoRtcpDiscard::Malformed(error)),
        };
        // §6.3.3 counts the packet as it arrived
        self.rtcp.timer.observe(datagram.len());
        let remote = self.latched.map(|(_, ssrc)| ssrc);
        if let Some(compound) = received.compound() {
            for packet in compound.packets() {
                let blocks = match packet {
                    RtcpPacket::SenderReport(report) => {
                        if Some(report.ssrc()) == remote {
                            self.rtcp
                                .reception
                                .on_sender_report(report.info().ntp, arrival_ntp);
                        }
                        report.reports()
                    }
                    RtcpPacket::ReceiverReport(report) => report.reports(),
                    _ => continue,
                };
                for block in blocks.filter(|block| block.ssrc == self.ssrc) {
                    if let Some(round_trip) = round_trip_time(&block, arrival_ntp) {
                        self.rtcp.round_trip = Some(round_trip);
                    }
                }
            }
        }
        for picture in received.picture_feedback() {
            if !picture.asks(self.ssrc) {
                continue;
            }
            let asked = match picture {
                PictureFeedback::Pli(_) => self.rtcp.feedback.pli,
                // a repeat of a FIR already answered asks for nothing new
                PictureFeedback::Fir(fir) => {
                    self.rtcp.feedback.fir
                        && fir.entry_for(self.ssrc).is_some_and(|entry| {
                            self.rtcp.fir_seen.is_new(fir.sender_ssrc(), entry)
                        })
                }
            };
            if asked {
                self.events.push_back(VideoEvent::KeyframeRequested);
            }
        }
        VideoRtcpReceived::Read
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
        if matches!(self.protection, Protection::Awaited(_)) {
            return Err(VideoSendError::NotKeyed);
        }
        let budget = self
            .max_packet
            .saturating_sub(FIXED_HEADER_LEN + self.rtp_overhead());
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
        let plain = self.queue.pop_front()?;
        self.pacer.tokens -= to_f64(len);
        self.queued -= len;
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
        if !self.rtcp.we_sent {
            self.rtcp.we_sent = true;
            self.rtcp.timer.note_local_sender();
        }
        // §6.4.1: the counts wrap, and the payload is all but the fixed header
        let payload = u32::try_from(len.saturating_sub(FIXED_HEADER_LEN)).unwrap_or(u32::MAX);
        self.rtcp.packets_sent = self.rtcp.packets_sent.wrapping_add(1);
        self.rtcp.octets_sent = self.rtcp.octets_sent.wrapping_add(payload);
        self.rtcp.sent_since_report = true;
        Some(VideoTransmit {
            datagram,
            to: self.destination,
        })
    }

    /// When the next RTCP packet is due, on the caller's clock.
    fn rtcp_deadline(&self) -> Instant {
        let at = match self.rtcp.avpf.as_ref() {
            Some(avpf) => avpf
                .next_early()
                .map_or(avpf.next_regular(), |early| early.min(avpf.next_regular())),
            None => self.rtcp.timer.next_deadline(),
        };
        self.epoch + at
    }

    /// When to call again: the pacer's next packet, the next RTCP packet, or
    /// the assembler's next deadline, whichever comes first.
    #[must_use]
    pub fn poll_timeout(&self) -> Option<Instant> {
        let pacer = self
            .queue
            .front()
            .map(|packet| self.pacer.ready_at(packet.len()));
        [
            pacer,
            self.receiver.poll_timeout(),
            Some(self.rtcp_deadline()),
        ]
        .into_iter()
        .flatten()
        .min()
    }

    /// Give up on what has waited too long by `now`.
    pub fn handle_timeout(&mut self, now: Instant) {
        self.receiver.handle_timeout(now);
        self.drain(now);
    }

    /// Take a datagram that arrived from `from` at `now`.
    pub fn receive(&mut self, datagram: &[u8], from: SocketAddr, now: Instant) -> VideoReceived {
        // once latched, another address is refused before SRTP sees the packet: SRTP
        // records an index as soon as a tag verifies, so a copy checked first would
        // turn the genuine packet into a replay
        if self.latched.is_some_and(|(address, _)| address != from) {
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
        let packet = match RtpPacket::parse(plain) {
            Ok(packet) => packet,
            Err(error) => return VideoReceived::Dropped(VideoDiscard::Malformed(error)),
        };
        let header = packet.header();
        if header.payload_type != self.payload_type_in {
            return VideoReceived::Dropped(VideoDiscard::PayloadType(header.payload_type));
        }
        match self.latched {
            Some((_, ssrc)) if ssrc != header.ssrc => {
                return VideoReceived::Dropped(VideoDiscard::SecondSource(header.ssrc));
            }
            Some(_) => {}
            None => {
                self.latched = Some((from, header.ssrc));
                self.destination = from;
            }
        }
        if !self.rtcp.member_known {
            // §6.3.3: a new member, and a sender
            self.rtcp.member_known = true;
            self.rtcp.timer.note_member();
            self.rtcp.timer.note_sender();
        }
        let outcome = match self.source.update(header.sequence) {
            SeqUpdate::Probation => {
                self.probation = Some((plain.to_vec(), now));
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
        let arrival = self.timestamp_at(now).wrapping_sub(self.timestamp);
        self.rtcp
            .reception
            .on_packet(header.timestamp, arrival, VIDEO_CLOCK_RATE);
        self.drain(now);
        outcome
    }

    /// The next thing the stream has to say, oldest first.
    pub fn poll_event(&mut self) -> Option<VideoEvent> {
        self.events.pop_front()
    }

    fn drain(&mut self, now: Instant) {
        while let Some(event) = self.receiver.poll_event() {
            match event {
                AssemblerEvent::Frame(frame) => {
                    if frame.keyframe {
                        // the FIR, if one went, is answered
                        self.rtcp.pending.fir_outstanding = false;
                    }
                    self.events.push_back(VideoEvent::Frame {
                        frame,
                        arrived: now,
                    });
                }
                AssemblerEvent::Incomplete { timestamp, reason } => {
                    self.events
                        .push_back(VideoEvent::Incomplete { timestamp, reason });
                }
                // the assembler names holes only when NACKs were agreed
                AssemblerEvent::Nack(entries) => {
                    self.rtcp.pending.nacks.extend(entries);
                    self.schedule_feedback(now);
                }
                AssemblerEvent::KeyframeRequest => self.want_keyframe(now),
            }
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
