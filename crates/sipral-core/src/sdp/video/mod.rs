// SPDX-License-Identifier: AGPL-3.0-only OR LicenseRef-Sipral-Commercial
// Copyright (c) 2026 Sipral

//! Video streams in a session description, behind the `video` feature:
//! an `m=video` section offered from what this end decodes, an offered one
//! answered, and the plan a pair of descriptions settles on.
//!
//! The same three steps as audio, through the same model: [`MediaDescription`]
//! and [`AcceptedStream`] carry the section, [`SessionDescription::answer`]
//! writes it, and [`SessionDescription::video_plan`] reads the transport out
//! of [`SessionDescription::media_plan`] and adds what only video has: a
//! list of payload types agreed per codec, with VP8's receiver limits
//! (RFC 7741 §6) and H.264's configuration and levels (RFC 6184 §8.2.2).
//!
//! `a=rtcp-fb` is not written here, for the reason it is not written for
//! audio either: the feedback messages are `sipral-rtp`'s, and so are the
//! lines that name them.
//!
//! An audio stream is negotiated exactly as it is without this module: no
//! line of [`MediaCapabilities`](super::MediaCapabilities) or of the audio
//! answer changes, and a video section is a stream of its own beside it.

mod h264;
mod vp8;

use std::net::SocketAddr;

pub use h264::{
    H264, H264Agreement, H264Format, Level, PacketizationMode, Profile, ProfileLevelId,
};
pub use vp8::{VP8, Vp8Format};

use super::answer::{AcceptedStream, StreamAnswer};
use super::error::SdpError;
use super::media::{Direction, MediaDescription, RtpMap};
use super::plan::{Keying, RtcpPlan, SrtpSupport};
use super::session::{Attribute, SessionDescription};

/// The media type of a video stream's `m=` line.
pub const VIDEO: &str = "video";

/// The RTP clock of every video payload format here: "The clock rate in the
/// a=rtpmap line MUST be 90000" (RFC 7741 §6.2.1, RFC 6184 §8.2.1).
pub const VIDEO_CLOCK_RATE: u32 = 90_000;

/// The dynamic payload type range (RFC 3551 table 5).
const DYNAMIC_PAYLOADS: core::ops::RangeInclusive<u8> = 96..=127;

/// One video codec and its `a=fmtp` parameters.
#[derive(Clone, Debug, PartialEq, Eq)]
#[non_exhaustive]
pub enum VideoCodec {
    /// VP8 (RFC 7741).
    Vp8(Vp8Format),
    /// H.264 (RFC 6184), one configuration.
    H264(H264Format),
}

impl VideoCodec {
    /// The encoding name for `a=rtpmap`.
    #[must_use]
    pub const fn encoding(&self) -> &'static str {
        match self {
            Self::Vp8(_) => VP8,
            Self::H264(_) => H264,
        }
    }

    /// The `a=fmtp` value, when there is one to write.
    #[must_use]
    pub fn fmtp(&self) -> Option<String> {
        match self {
            Self::Vp8(format) => format.to_fmtp(),
            Self::H264(format) => Some(format.to_fmtp()),
        }
    }

    /// Read a payload type of an offer or answer: one of the two codecs at
    /// the 90 kHz clock, with parameters that can be read. `None` for
    /// anything else, which is a format this module does not take.
    #[must_use]
    pub fn read(rtpmap: &RtpMap, fmtp: Option<&str>) -> Option<Self> {
        if rtpmap.clock_rate != VIDEO_CLOCK_RATE {
            return None;
        }
        if rtpmap.encoding.eq_ignore_ascii_case(VP8) {
            Some(Self::Vp8(Vp8Format::parse(fmtp)))
        } else if rtpmap.encoding.eq_ignore_ascii_case(H264) {
            H264Format::parse(fmtp).map(Self::H264)
        } else {
            None
        }
    }
}

/// A codec under the payload type it is offered with.
#[derive(Clone, Debug, PartialEq, Eq)]
#[non_exhaustive]
pub struct VideoFormat {
    /// The payload type: dynamic, since neither codec has a static one.
    pub payload: u8,
    /// The codec and its parameters.
    pub codec: VideoCodec,
}

impl VideoFormat {
    /// `codec` under `payload`.
    #[must_use]
    pub const fn new(payload: u8, codec: VideoCodec) -> Self {
        Self { payload, codec }
    }
}

/// What this end decodes and encodes, said before a video section is
/// offered or answered.
#[derive(Clone, Debug, PartialEq, Eq)]
#[non_exhaustive]
pub struct VideoCapabilities {
    /// Most preferred first. H.264 may appear more than once, one entry per
    /// configuration: "each offer requires its own RTP payload type"
    /// (RFC 6184 §8.2.2).
    pub formats: Vec<VideoFormat>,
    /// Whether to ask for RFC 5761 multiplexing.
    pub rtcp_mux: bool,
    /// Whether to name a feedback profile, `RTP/AVPF` rather than `RTP/AVP`,
    /// in an offer. On by default: RFC 7741 §4 recommends it for VP8, and
    /// picture loss is reported through it.
    pub feedback_profile: bool,
    /// Whether the stream is secured, and how; written as audio writes it.
    pub srtp: SrtpSupport,
}

impl VideoCapabilities {
    /// A build that does these formats, in this order.
    #[must_use]
    pub fn new(formats: Vec<VideoFormat>) -> Self {
        Self {
            formats,
            rtcp_mux: false,
            feedback_profile: true,
            srtp: SrtpSupport::None,
        }
    }

    /// Say whether multiplexing is asked for.
    #[must_use]
    pub const fn with_rtcp_mux(mut self, rtcp_mux: bool) -> Self {
        self.rtcp_mux = rtcp_mux;
        self
    }

    /// Say whether an offer names a feedback profile.
    #[must_use]
    pub const fn with_feedback_profile(mut self, feedback_profile: bool) -> Self {
        self.feedback_profile = feedback_profile;
        self
    }

    /// Say what to do about SRTP.
    #[must_use]
    pub fn with_srtp(mut self, srtp: SrtpSupport) -> Self {
        self.srtp = srtp;
        self
    }

    /// The `m=video` section of an offer: the formats in order, a mapping
    /// for each and its parameters, then multiplexing, keys and the
    /// direction, the order an audio section is written in.
    #[must_use]
    pub fn offer(&self, port: u16, direction: Direction) -> MediaDescription {
        let mut proto = self.srtp.proto().to_owned();
        if self.feedback_profile {
            // RTP/AVP to RTP/AVPF, RTP/SAVP to RTP/SAVPF (RFC 4585 §4.1,
            // RFC 5124), UDP/TLS/RTP/SAVP to UDP/TLS/RTP/SAVPF
            proto.push('F');
        }
        let formats = self
            .formats
            .iter()
            .map(|format| format.payload.to_string())
            .collect();
        let mut stream = MediaDescription::new(VIDEO, port, &proto, formats);
        for format in &self.formats {
            let map = RtpMap::new(
                format.payload,
                format.codec.encoding(),
                VIDEO_CLOCK_RATE,
                None,
            );
            stream
                .attributes
                .push(Attribute::with_value("rtpmap", &map.to_value()));
            if let Some(fmtp) = format.codec.fmtp() {
                stream.attributes.push(Attribute::with_value(
                    "fmtp",
                    &format!("{} {fmtp}", format.payload),
                ));
            }
        }
        if self.rtcp_mux {
            stream.attributes.push(Attribute::flag("rtcp-mux"));
        }
        stream.attributes.extend(self.srtp.attributes());
        stream.attributes.push(Attribute::flag(direction.as_str()));
        stream
    }

    /// What this end answers a codec offered to it with: its own VP8
    /// limits, or the first of its H.264 configurations that can take the
    /// offered one, at the level RFC 6184 §8.2.2 settles.
    #[must_use]
    pub fn answer_codec(&self, offered: &VideoCodec) -> Option<VideoCodec> {
        self.formats
            .iter()
            .find_map(|ours| match (&ours.codec, offered) {
                (VideoCodec::Vp8(mine), VideoCodec::Vp8(_)) => Some(VideoCodec::Vp8(*mine)),
                (VideoCodec::H264(mine), VideoCodec::H264(theirs)) => {
                    mine.answer_to(theirs).map(VideoCodec::H264)
                }
                _ => None,
            })
    }

    /// Take an offered `m=video` section, or `None` when it is not one or
    /// nothing in it is a format this end does, which the caller answers
    /// with [`StreamAnswer::Reject`] (port zero, RFC 3264 §6).
    ///
    /// The formats keep the offer's order and numbers (RFC 3264 §6.1; RFC
    /// 6184 §8.2.2 "SHOULD also be used in the answer"), each with this
    /// end's own `a=fmtp`. A VP8 entry written without limits leaves the
    /// offer's line to be repeated by [`SessionDescription::answer`], as
    /// every format without a line of the caller's is; RFC 7741 §6.1 asks a
    /// receiver to write both limits, so a build that does writes its own.
    ///
    /// Keys, `a=rtcp-fb` and ICE are the caller's to add, as for audio.
    #[must_use]
    pub fn accept(
        &self,
        offered: &MediaDescription,
        port: u16,
        direction: Direction,
    ) -> Option<AcceptedStream> {
        if offered.media != VIDEO || offered.is_rejected() {
            return None;
        }
        let mut formats: Vec<String> = Vec::new();
        let mut taken: Vec<u8> = Vec::new();
        let mut lines = Vec::new();
        for name in &offered.formats {
            // the format as the offer wrote it, which is what an answer names
            // (RFC 3264 §6.1), once per payload type however it was spelled
            let Ok(payload) = name.parse::<u8>() else {
                continue;
            };
            if taken.contains(&payload) {
                continue;
            }
            let Some(answered) = offered
                .rtpmap(payload)
                .and_then(|map| VideoCodec::read(&map, offered.fmtp(payload)))
                .and_then(|codec| self.answer_codec(&codec))
            else {
                continue;
            };
            if let Some(fmtp) = answered.fmtp() {
                lines.push(Attribute::with_value("fmtp", &format!("{payload} {fmtp}")));
            }
            taken.push(payload);
            formats.push(name.clone());
        }
        if formats.is_empty() {
            return None;
        }
        let mut accepted = AcceptedStream::new(port, formats).with_direction(direction);
        for line in lines {
            accepted = accepted.with_attribute(line);
        }
        // RFC 5761 §5.1.1: only when offered and wanted
        if self.rtcp_mux && offered.has_rtcp_mux() {
            accepted = accepted.with_attribute(Attribute::flag("rtcp-mux"));
        }
        Some(accepted)
    }

    /// [`VideoCapabilities::accept`] as the answer to one stream.
    #[must_use]
    pub fn answer(
        &self,
        offered: &MediaDescription,
        port: u16,
        direction: Direction,
    ) -> StreamAnswer {
        self.accept(offered, port, direction)
            .map_or(StreamAnswer::Reject, StreamAnswer::Accept)
    }
}

/// What two ends agreed for one video codec.
#[derive(Clone, Debug, PartialEq, Eq)]
#[non_exhaustive]
pub enum VideoAgreement {
    /// VP8, with the limits the peer decodes within: what this end may send.
    Vp8(Vp8Format),
    /// H.264, with the levels of both directions.
    H264(H264Agreement),
}

/// One payload type both descriptions carry for the same codec.
#[derive(Clone, Debug, PartialEq, Eq)]
#[non_exhaustive]
pub struct AgreedVideo {
    /// The number to send it with: the peer's (RFC 3264 §5.1).
    pub payload: u8,
    /// The number it arrives with: ours.
    pub payload_in: u8,
    /// What was agreed.
    pub codec: VideoAgreement,
}

/// What a pair of descriptions settled for one video stream.
#[derive(Clone, Debug, PartialEq, Eq)]
#[non_exhaustive]
pub struct VideoPlan {
    /// Where to receive.
    pub local: SocketAddr,
    /// Where to send.
    pub remote: SocketAddr,
    /// Which way pictures may flow, as seen from here.
    pub direction: Direction,
    /// Where RTCP goes, and with it every PLI, FIR and NACK.
    pub rtcp: RtcpPlan,
    /// The keys, when the stream is secured.
    pub keying: Option<Keying>,
    /// Every payload type agreed, in the peer's order of preference: the
    /// sender picks one, the receiver takes any of them (RFC 3264 §6.1).
    pub formats: Vec<AgreedVideo>,
}

impl SessionDescription {
    /// The plan for the video stream at `stream`, given the peer's
    /// description; `self` is ours. `Ok(None)` when either end refused it.
    ///
    /// The transport — addresses, direction, RTCP, keys — is read exactly as
    /// [`SessionDescription::media_plan`] reads it for audio.
    ///
    /// # Errors
    /// [`SdpError::NoCodec`] when either section is not video or no codec
    /// was agreed, and whatever [`SessionDescription::media_plan`] returns.
    pub fn video_plan(&self, remote: &Self, stream: usize) -> Result<Option<VideoPlan>, SdpError> {
        let ours = self
            .media
            .get(stream)
            .ok_or(SdpError::NoSuchStream { stream })?;
        let theirs = remote
            .media
            .get(stream)
            .ok_or(SdpError::NoSuchStream { stream })?;
        if ours.is_rejected() || theirs.is_rejected() {
            return Ok(None);
        }
        if ours.media != VIDEO || theirs.media != VIDEO {
            return Err(SdpError::NoCodec { stream });
        }
        let Some(transport) = self.media_plan(remote, stream)? else {
            return Ok(None);
        };
        let formats = agreed(ours, theirs);
        if formats.is_empty() {
            return Err(SdpError::NoCodec { stream });
        }
        Ok(Some(VideoPlan {
            local: transport.local,
            remote: transport.remote,
            direction: transport.direction,
            rtcp: transport.rtcp,
            keying: transport.keying,
            formats,
        }))
    }
}

/// The codec of one payload type of a section, when it is a video codec
/// this module reads.
fn codec_of(stream: &MediaDescription, payload: u8) -> Option<VideoCodec> {
    VideoCodec::read(&stream.rtpmap(payload)?, stream.fmtp(payload))
}

/// What our codec and the peer's agree to, when they are one codec in one
/// configuration.
fn agreement(ours: &VideoCodec, theirs: &VideoCodec) -> Option<VideoAgreement> {
    match (ours, theirs) {
        (VideoCodec::Vp8(_), VideoCodec::Vp8(peer)) => Some(VideoAgreement::Vp8(*peer)),
        (VideoCodec::H264(mine), VideoCodec::H264(peer)) => {
            mine.agree(peer).map(VideoAgreement::H264)
        }
        _ => None,
    }
}

/// Every payload type of the peer's that one of ours agrees with, in the
/// peer's order. The same number first; failing that, a dynamic number of
/// ours for the same codec in the same configuration, since an answer may
/// renumber (RFC 3264 §6.1) and an H.264 answer "MUST NOT contain the
/// payload type number used in the offer unless the configuration is
/// exactly the same" (RFC 6184 §8.2.2).
fn agreed(ours: &MediaDescription, theirs: &MediaDescription) -> Vec<AgreedVideo> {
    let mine: Vec<(u8, VideoCodec)> = ours
        .payload_types()
        .filter_map(|payload| Some((payload, codec_of(ours, payload)?)))
        .collect();
    let mut out: Vec<AgreedVideo> = Vec::new();
    for payload in theirs.payload_types() {
        if out.iter().any(|taken| taken.payload == payload) {
            continue;
        }
        let Some(peer) = codec_of(theirs, payload) else {
            continue;
        };
        let free = |number: u8| !out.iter().any(|taken| taken.payload_in == number);
        let same_number = mine
            .iter()
            .filter(|(number, _)| *number == payload && free(*number))
            .find_map(|(number, codec)| Some((*number, agreement(codec, &peer)?)));
        let found = same_number.or_else(|| {
            mine.iter()
                .filter(|(number, _)| DYNAMIC_PAYLOADS.contains(number) && free(*number))
                .find_map(|(number, codec)| Some((*number, agreement(codec, &peer)?)))
        });
        if let Some((payload_in, codec)) = found {
            out.push(AgreedVideo {
                payload,
                payload_in,
                codec,
            });
        }
    }
    out
}

/// The `name=value` pairs of an `a=fmtp` value: separated by semicolons,
/// with the spaces RFC 6184 §8.2.1's own examples put after them, and a
/// trailing semicolon tolerated as RFC 7741 §6.2.1.1 writes one. A pair
/// without `=` is a name with an empty value.
fn parameters(fmtp: &str) -> impl Iterator<Item = (&str, &str)> {
    fmtp.split(';')
        .map(str::trim)
        .filter(|pair| !pair.is_empty())
        .map(|pair| match pair.split_once('=') {
            Some((name, value)) => (name.trim(), value.trim()),
            None => (pair, ""),
        })
}

#[cfg(test)]
mod tests;
