// SPDX-License-Identifier: AGPL-3.0-only OR LicenseRef-Sipral-Commercial
// Copyright (c) 2026 Sipral

//! What a video stream is given and what it says back.

use std::net::SocketAddr;
use std::time::{Duration, Instant};

use core::fmt;

use sipral_core::sdp::video::PacketizationMode;

use crate::avpf::{PictureFeedbackSupport, ReceiveError};
use crate::srtp::SrtpError;
use crate::video::{AssemblerConfig, EncodedFrame, Incomplete, PacketizeError, PictureId};
use crate::wire::{BuildError, PacketError};

/// Where a stream's RTCP goes, as the descriptions agreed it.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub enum VideoRtcp {
    /// On the RTP port (RFC 5761).
    #[default]
    Muxed,
    /// To an address of its own.
    SeparatePort(SocketAddr),
    /// Nowhere: one end asked for none (RFC 3556, `b=RS:0` and `b=RR:0`). No
    /// report, no feedback; a keyframe is asked for in the signalling.
    Off,
}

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
    /// The payload types packets may arrive with, our own numbers, and the
    /// format each names: the far end may send any one agreed, and change
    /// between them without a word (RFC 3264 §5.1).
    pub accepted: Vec<(u8, VideoFormat)>,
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
    /// Where RTCP goes.
    pub rtcp: VideoRtcp,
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
            accepted: vec![(payload_type, format)],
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
            rtcp: VideoRtcp::Muxed,
            fir_sequence: 0,
        }
    }

    /// The same, with the feedback the descriptions agreed.
    #[must_use]
    pub const fn with_feedback(mut self, feedback: PictureFeedbackSupport) -> Self {
        self.feedback = feedback;
        self
    }

    /// The same, with RTCP going where `rtcp` says.
    #[must_use]
    pub const fn with_rtcp(mut self, rtcp: VideoRtcp) -> Self {
        self.rtcp = rtcp;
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

    /// The same, with packets arriving under these payload types.
    #[must_use]
    pub fn with_accepted(mut self, accepted: Vec<(u8, VideoFormat)>) -> Self {
        self.accepted = accepted;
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
    /// An H.264 keyframe without its sequence and picture parameter sets, and
    /// none sent before on this stream: no decoder could begin at it. An
    /// encoder that hands them over apart gives them in front of the first
    /// keyframe, or by themselves before it.
    NoParameterSets,
    /// A packet the RTP header cannot express: a payload type past 127.
    Build(BuildError),
    /// The stream agreed to be secured and its keys have not arrived:
    /// nothing is ever sent in the clear.
    NotKeyed,
    /// There is nowhere to send: ICE has found no path yet, or lost the one
    /// it had ([`VideoSession::set_suspended`](super::VideoSession::set_suspended)).
    NoPath,
    /// The pacer has more waiting than [`VideoStreamConfig::max_queue_delay`]
    /// carries: nothing of the frame was queued. The next has to be a
    /// keyframe, since what follows this one refers to a picture never sent;
    /// the stream asks for it.
    QueueFull {
        /// Octets already waiting.
        queued: usize,
        /// Octets the frame would add.
        frame: usize,
        /// The most the queue holds at the present rate.
        limit: usize,
    },
    /// A frame before this one was refused, or dropped before it left, and
    /// this one leans on it: nothing goes until a keyframe does, which the
    /// stream asks for.
    KeyframeOwed,
}

impl fmt::Display for VideoSendError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match *self {
            Self::Packetize(error) => write!(f, "the frame could not be packetized: {error}"),
            Self::Malformed => f.write_str("a length-prefixed access unit runs past its end"),
            Self::NoParameterSets => f.write_str(
                "an H.264 keyframe came without its parameter sets, and none were sent before it",
            ),
            Self::Build(error) => write!(f, "a packet could not be written: {error}"),
            Self::NotKeyed => f.write_str("the stream has no keys yet"),
            Self::NoPath => f.write_str("the stream has no path to the far end"),
            Self::QueueFull {
                queued,
                frame,
                limit,
            } => write!(
                f,
                "{frame} octets on top of {queued} waiting pass the {limit} the pacer holds"
            ),
            Self::KeyframeOwed => {
                f.write_str("the frame leans on one that never left; a keyframe has to come first")
            }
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
    /// Held until its source is believed: the first packet of a source, taken
    /// into the stream by the one that follows it.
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
    /// Three of them in a row, with nothing from that one, take the stream
    /// over.
    SecondSource(u32),
    /// The descriptions have the far end sending nothing at the moment
    /// ([`VideoSession::set_receiving`](super::VideoSession::set_receiving)).
    NotReceiving,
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
    /// From another host than the far end's.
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
    /// The encoder is to aim for this many bits a second from now on, under
    /// [`VideoSession::adapt_bit_rate`](super::VideoSession::adapt_bit_rate).
    BitRate(u32),
}
