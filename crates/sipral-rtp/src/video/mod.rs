// SPDX-License-Identifier: AGPL-3.0-only OR LicenseRef-Sipral-Commercial
// Copyright (c) 2026 Sipral

//! Video over RTP, behind the `video` feature: the payload formats of VP8
//! (RFC 7741) and H.264 (RFC 6184), and a frame assembler that puts the
//! packets of a picture back in order, asks for the ones that went missing
//! and, when they do not come, for a picture that does not need them.
//!
//! - [`vp8`]: the payload descriptor of RFC 7741 §4.2, a packetizer and a
//!   depacketizer.
//! - [`h264`]: single NAL unit packets, STAP-A and FU-A (RFC 6184 §5.6-§5.8),
//!   in packetization modes 0 and 1, a packetizer and a depacketizer.
//! - [`FrameAssembler`]: packets in any order in, whole frames in sequence
//!   order out, Generic NACKs (RFC 4585 §6.2.1) for the holes and a keyframe
//!   request once a hole is given up.
//! - [`VideoSession`]: one stream each way, encoded frames in and paced RTP
//!   packets out, RTP packets in and frames out with when they arrived.
//!
//! No encoder and no decoder here: a frame goes in as the encoder wrote it
//! and comes out as the decoder takes it. Sans-I/O like the rest of the
//! crate: the time is the caller's, given with every call that needs it.

mod assembler;
mod framer;
pub mod h264;
mod rate;
mod session;
mod sync;
pub mod vp8;

pub use assembler::{AssemblerConfig, AssemblerEvent, FrameAssembler};
pub use h264::{H264Depacketizer, H264FrameInfo, H264Packetizer};
pub use rate::RateControl;
pub use session::{
    H264Input, VIDEO_CLOCK_RATE, VideoDiscard, VideoEvent, VideoFormat, VideoReceived, VideoRtcp,
    VideoRtcpDiscard, VideoRtcpReceived, VideoSendError, VideoSession, VideoStatistics,
    VideoStreamConfig, VideoTransmit,
};
pub use sync::{Heard, SenderClock, shown_at};
pub use vp8::{PictureId, Vp8Depacketizer, Vp8Descriptor, Vp8FrameOptions, Vp8Packetizer};

use core::fmt;

use crate::RtpPacket;

/// What a depacketizer reads of one RTP packet: the header fields a picture
/// is put together by, and the payload.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct VideoPacket<'a> {
    /// The sequence number: the order packets go back together in.
    pub sequence: u16,
    /// The picture the packet belongs to: every packet of a frame carries
    /// the same one (RFC 7741 §4.1, RFC 6184 §5.1).
    pub timestamp: u32,
    /// Set on the last packet of a frame.
    pub marker: bool,
    /// The RTP payload, padding already removed.
    pub payload: &'a [u8],
}

impl<'a> VideoPacket<'a> {
    /// The fields of a packet as [`RtpPacket::parse`] read it.
    #[must_use]
    pub const fn from_rtp(packet: &RtpPacket<'a>) -> Self {
        let header = packet.header();
        Self {
            sequence: header.sequence,
            timestamp: header.timestamp,
            marker: header.marker,
            payload: packet.payload(),
        }
    }
}

/// One payload a packetizer wrote: the RTP payload of one packet, and
/// whether that packet carries the marker bit, which the last packet of a
/// frame does.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct VideoPayload {
    /// The bytes after the RTP header.
    pub data: Vec<u8>,
    /// The marker bit for the packet.
    pub marker: bool,
}

/// What a depacketizer read out of a frame besides its bytes.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
#[non_exhaustive]
pub enum FrameInfo {
    /// The payload descriptor of the frame's first packet.
    Vp8(Vp8Descriptor),
    /// Which NAL unit types the access unit carried.
    H264(H264FrameInfo),
}

/// One encoded picture, put back together.
#[derive(Clone, Debug, PartialEq, Eq)]
#[non_exhaustive]
pub struct EncodedFrame {
    /// The RTP timestamp, on the 90 kHz clock.
    pub timestamp: u32,
    /// Whether it decodes on its own: a VP8 key frame (the P bit of the
    /// payload header clear, RFC 7741 §4.3), or an H.264 access unit with an
    /// IDR slice (NAL unit type 5).
    pub keyframe: bool,
    /// The frame as a decoder takes it: the VP8 frame without descriptors,
    /// or the H.264 NAL units as an Annex B byte stream, each behind a
    /// four-octet start code.
    pub data: Vec<u8>,
    /// The sequence number of its first packet.
    pub first_sequence: u16,
    /// The sequence number of its last packet.
    pub last_sequence: u16,
    /// Whether anything was lost between the previous frame handed out and
    /// this one, so that a frame it depends on may never have arrived.
    pub after_loss: bool,
    /// What the payload format said about it.
    pub info: FrameInfo,
}

/// Why a frame was thrown away rather than handed out.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
#[non_exhaustive]
pub enum Incomplete {
    /// A packet of it never arrived.
    Gap,
    /// Its first packet was not the start of a frame: the start was lost,
    /// or the stream was joined in the middle of a picture.
    NoStart,
    /// A payload could not be read as the format defines it.
    Malformed,
    /// A payload structure of a mode this stack does not receive: STAP-B,
    /// MTAPs and FU-B belong to H.264's interleaved mode.
    Unsupported,
    /// It does not decode without a frame that was lost, and the assembler
    /// is holding out for a keyframe.
    NeedsKeyframe,
    /// It grew past [`MAX_FRAME_OCTETS`] without ending: a sender that never
    /// changes the timestamp or sets the marker would otherwise grow one
    /// frame without bound.
    TooLarge,
}

/// The most payload one frame may gather before it is thrown away. A
/// keyframe of a 4K picture at a high quality is well under this; a frame
/// that reaches it is a sender out of order, not a picture.
pub const MAX_FRAME_OCTETS: usize = 8 * 1024 * 1024;

impl fmt::Display for Incomplete {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(match self {
            Self::Gap => "a packet of the frame was lost",
            Self::NoStart => "the frame's first packet was missing",
            Self::Malformed => "a payload could not be read",
            Self::Unsupported => "a payload structure of the interleaved mode",
            Self::NeedsKeyframe => "a frame that depends on one that was lost",
            Self::TooLarge => "a frame that grew past the largest one taken",
        })
    }
}

/// What a depacketizer has for its caller.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum DepacketizerEvent {
    /// A whole frame.
    Frame(EncodedFrame),
    /// A frame thrown away, and why.
    Incomplete {
        /// Its RTP timestamp.
        timestamp: u32,
        /// Why.
        reason: Incomplete,
    },
}

/// Packets of one payload format in, frames out.
///
/// Packets go in in sequence order — [`FrameAssembler`] puts them in it —
/// and a repeat or an older one is ignored. A jump in the sequence numbers
/// is a loss: the frame it cuts through is thrown away, and the next frame
/// handed out says [`EncodedFrame::after_loss`].
pub trait Depacketizer {
    /// Take the next packet.
    fn push(&mut self, packet: VideoPacket<'_>);
    /// What the packets so far produced, oldest first.
    fn poll(&mut self) -> Option<DepacketizerEvent>;
    /// Forget the sequence and any frame half built: a new source, or one
    /// that started its numbering again.
    fn reset(&mut self);
}

/// Why a frame could not be packetized.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
#[non_exhaustive]
pub enum PacketizeError {
    /// Nothing to send.
    EmptyFrame,
    /// The budget leaves no room for a single octet of payload behind the
    /// headers this format puts in every packet.
    BudgetTooSmall {
        /// The budget given.
        budget: usize,
        /// The least that would carry one octet.
        need: usize,
    },
    /// In single NAL unit mode a NAL unit cannot be split, and this one is
    /// larger than the budget.
    TooLarge {
        /// Which NAL unit, counted from zero.
        index: usize,
        /// Its length.
        len: usize,
    },
    /// What was given as a NAL unit is empty or has a type outside 1 to 23,
    /// the types a NAL unit itself can have (RFC 6184 §5.2).
    NotANalUnit {
        /// Which one, counted from zero.
        index: usize,
    },
    /// The interleaved mode, which this stack does not send.
    UnsupportedMode,
    /// A VP8 descriptor that cannot be written: a PictureID beyond its
    /// width, a TL0PICIDX without a TID (RFC 7741 §4.2), or a KEYIDX beyond
    /// five bits.
    BadDescriptor,
}

impl fmt::Display for PacketizeError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match *self {
            Self::EmptyFrame => f.write_str("an empty frame"),
            Self::BudgetTooSmall { budget, need } => {
                write!(f, "a budget of {budget} octets, {need} needed")
            }
            Self::TooLarge { index, len } => {
                write!(
                    f,
                    "NAL unit {index} is {len} octets and cannot be split in this mode"
                )
            }
            Self::NotANalUnit { index } => write!(f, "NAL unit {index} is not one"),
            Self::UnsupportedMode => f.write_str("the interleaved mode is not sent"),
            Self::BadDescriptor => f.write_str("a VP8 descriptor that cannot be written"),
        }
    }
}

impl core::error::Error for PacketizeError {}

/// Split `len` octets into as few pieces of at most `room` octets as there
/// can be, their sizes as even as they go: the first `len % count` pieces
/// one octet longer than the rest. `room` is at least one.
fn even_pieces(len: usize, room: usize) -> impl Iterator<Item = core::ops::Range<usize>> {
    let count = len.div_ceil(room.max(1)).max(1);
    let base = len / count;
    let longer = len % count;
    (0..count).scan(0_usize, move |at, index| {
        let size = base + usize::from(index < longer);
        let start = *at;
        *at += size;
        Some(start..*at)
    })
}

#[cfg(test)]
mod tests;
