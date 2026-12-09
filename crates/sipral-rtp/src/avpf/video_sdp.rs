// SPDX-License-Identifier: AGPL-3.0-only OR LicenseRef-Sipral-Commercial
// Copyright (c) 2026 Sipral

//! The `a=rtcp-fb` lines a video stream uses, behind the `video` feature:
//! `nack` for lost packets (RFC 4585 §4.2), `nack pli` for lost pictures
//! (§4.2, §6.3.1) and `ccm fir` for a decoder refresh point (RFC 5104 §7.1).
//!
//! Read through the same grammar as [`RtcpFb`](super::RtcpFb), and kept
//! apart from it on purpose: an audio stream answered by this stack declines
//! `nack pli` and `ccm fir` exactly as it always has, whatever else the build
//! carries.
//!
//! RFC 4585 §4.2 puts `a=rtcp-fb` on feedback profiles only. The SIP servers
//! that send video write it on `RTP/AVP` too, and the lines say what the
//! writer reacts to whatever the profile; so unlike the audio reader, these
//! are read and answered on any RTP profile.

use sipral_core::sdp::{Attribute, MediaDescription};

use super::sdp::{FeedbackPayload, RTCP_FB, split_payload};

/// A kind of feedback for pictures.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub enum PictureFeedbackValue {
    /// `nack`: Generic NACKs (RFC 4585 §6.2.1).
    Nack,
    /// `nack pli`: Picture Loss Indications (RFC 4585 §6.3.1).
    Pli,
    /// `ccm fir`: Full Intra Requests (RFC 5104 §4.3.1).
    Fir,
}

/// One `a=rtcp-fb` line of a video stream.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub struct VideoRtcpFb {
    /// The payload types it applies to.
    pub payload: FeedbackPayload,
    /// What it asks for.
    pub value: PictureFeedbackValue,
}

impl VideoRtcpFb {
    /// Read the value of an `a=rtcp-fb` line; `None` for any other kind of
    /// feedback, which "the receiver MUST ignore" (RFC 4585 §4.2): `ack`,
    /// `nack sli`, `ccm tmmbr`, `trr-int`, and anything registered since.
    /// The feedback types and parameters are case-sensitive (§4.2).
    #[must_use]
    pub fn parse(value: &str) -> Option<Self> {
        let (payload, mut tokens) = split_payload(value)?;
        let value = match (tokens.next()?, tokens.next(), tokens.next()) {
            ("nack", None, None) => PictureFeedbackValue::Nack,
            ("nack", Some("pli"), None) => PictureFeedbackValue::Pli,
            ("ccm", Some("fir"), None) => PictureFeedbackValue::Fir,
            _ => return None,
        };
        Some(Self { payload, value })
    }

    /// Read an attribute, when it is a line of this kind.
    #[must_use]
    pub fn from_attribute(attribute: &Attribute) -> Option<Self> {
        if attribute.name != RTCP_FB {
            return None;
        }
        Self::parse(attribute.value.as_deref()?)
    }

    /// The line's value, as it goes on the wire.
    #[must_use]
    pub fn to_value(&self) -> String {
        let value = match self.value {
            PictureFeedbackValue::Nack => "nack",
            PictureFeedbackValue::Pli => "nack pli",
            PictureFeedbackValue::Fir => "ccm fir",
        };
        format!("{} {value}", self.payload)
    }

    /// The line as an attribute.
    #[must_use]
    pub fn to_attribute(&self) -> Attribute {
        Attribute::with_value(RTCP_FB, &self.to_value())
    }
}

/// Every picture feedback line of `media`, in the order written.
pub fn video_rtcp_fb(media: &MediaDescription) -> impl Iterator<Item = VideoRtcpFb> + '_ {
    media
        .attributes
        .iter()
        .filter_map(VideoRtcpFb::from_attribute)
}

/// Which of the three one end says it takes, for one payload type.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Hash)]
pub struct PictureFeedbackSupport {
    /// Generic NACKs.
    pub nack: bool,
    /// Picture Loss Indications.
    pub pli: bool,
    /// Full Intra Requests.
    pub fir: bool,
}

impl PictureFeedbackSupport {
    /// All three.
    pub const ALL: Self = Self {
        nack: true,
        pli: true,
        fir: true,
    };

    /// What the lines of `media` that cover `payload` name.
    #[must_use]
    pub fn of(media: &MediaDescription, payload: u8) -> Self {
        let mut out = Self::default();
        for line in video_rtcp_fb(media).filter(|line| line.payload.covers(payload)) {
            out.set(line.value);
        }
        out
    }

    /// What both ends named: "only the joint subset ... may be used" (RFC
    /// 5104 §7.2), and the same for RFC 4585's own (§4.2).
    #[must_use]
    pub const fn both(self, other: Self) -> Self {
        Self {
            nack: self.nack && other.nack,
            pli: self.pli && other.pli,
            fir: self.fir && other.fir,
        }
    }

    /// Whether a keyframe can be asked for at all.
    #[must_use]
    pub const fn can_request_keyframe(self) -> bool {
        self.pli || self.fir
    }

    /// Whether `value` is one of them.
    #[must_use]
    pub const fn covers(self, value: PictureFeedbackValue) -> bool {
        match value {
            PictureFeedbackValue::Nack => self.nack,
            PictureFeedbackValue::Pli => self.pli,
            PictureFeedbackValue::Fir => self.fir,
        }
    }

    fn set(&mut self, value: PictureFeedbackValue) {
        match value {
            PictureFeedbackValue::Nack => self.nack = true,
            PictureFeedbackValue::Pli => self.pli = true,
            PictureFeedbackValue::Fir => self.fir = true,
        }
    }

    /// The lines an offer carries for `payload`: `nack`, `nack pli` and
    /// `ccm fir`, those of them this end takes, in that order.
    #[must_use]
    pub fn offer_attributes(self, payload: FeedbackPayload) -> Vec<Attribute> {
        [
            PictureFeedbackValue::Nack,
            PictureFeedbackValue::Pli,
            PictureFeedbackValue::Fir,
        ]
        .into_iter()
        .filter(|value| self.covers(*value))
        .map(|value| VideoRtcpFb { payload, value }.to_attribute())
        .collect()
    }
}

/// The picture feedback lines an answer carries for an offered video
/// stream: the offer's own lines, for `*` or for a payload type
/// `accepted`, that `ours` takes. "The answerer MUST NOT add feedback
/// parameters ... and MUST NOT alter values" (RFC 4585 §4.2); it "MUST
/// remove all CCM parameters corresponding to the CCMs that it does not
/// wish to support" (RFC 5104 §7.2). A line repeated in the offer is
/// answered once.
#[must_use]
pub fn video_answer_attributes(
    offer: &MediaDescription,
    accepted: &[u8],
    ours: PictureFeedbackSupport,
) -> Vec<Attribute> {
    let mut lines: Vec<VideoRtcpFb> = Vec::new();
    for line in video_rtcp_fb(offer) {
        let applies = match line.payload {
            FeedbackPayload::All => true,
            FeedbackPayload::Type(pt) => accepted.contains(&pt),
        };
        if applies && ours.covers(line.value) && !lines.contains(&line) {
            lines.push(line);
        }
    }
    lines.iter().map(VideoRtcpFb::to_attribute).collect()
}

/// What our description and the peer's agreed for one payload type, under
/// our number for it and theirs.
#[must_use]
pub fn picture_feedback_negotiated(
    ours: &MediaDescription,
    theirs: &MediaDescription,
    payload: (u8, u8),
) -> PictureFeedbackSupport {
    PictureFeedbackSupport::of(ours, payload.0).both(PictureFeedbackSupport::of(theirs, payload.1))
}

#[cfg(test)]
mod tests {
    use sipral_core::sdp::{MediaDescription, parse};

    use super::{
        PictureFeedbackSupport, PictureFeedbackValue, VideoRtcpFb, picture_feedback_negotiated,
        video_answer_attributes,
    };
    use crate::avpf::{FeedbackPayload, RtcpFb, answer_attributes};

    fn media(lines: &str) -> MediaDescription {
        let text = format!(
            "v=0\r\no=- 1 1 IN IP4 192.0.2.1\r\ns=-\r\nc=IN IP4 192.0.2.1\r\nt=0 0\r\n{}",
            lines.replace('\n', "\r\n")
        );
        parse(text.as_bytes()).unwrap().media.remove(0)
    }

    #[test]
    fn the_three_video_values_are_read_and_written_back() {
        for (text, payload, value) in [
            (
                "96 nack",
                FeedbackPayload::Type(96),
                PictureFeedbackValue::Nack,
            ),
            (
                "* nack pli",
                FeedbackPayload::All,
                PictureFeedbackValue::Pli,
            ),
            (
                "97 ccm fir",
                FeedbackPayload::Type(97),
                PictureFeedbackValue::Fir,
            ),
        ] {
            let line = VideoRtcpFb::parse(text).unwrap();
            assert_eq!(line, VideoRtcpFb { payload, value });
            assert_eq!(line.to_value(), text);
        }
    }

    /// RFC 5104 §7.1's own example line, and the kinds that are not these.
    #[test]
    fn what_is_not_one_of_the_three_is_ignored() {
        assert!(VideoRtcpFb::parse("98 nack pli").is_some());
        for other in [
            "96 ccm tmmbr",
            "96 ccm tmmbr smaxpr=120",
            "96 nack sli",
            "96 ack rpsi",
            "96 goog-remb",
            "96 trr-int 100",
            "96 NACK",
            "96 nack  pli",
            "96 ccm fir extra",
            "128 nack",
            "+96 nack",
        ] {
            assert_eq!(VideoRtcpFb::parse(other), None, "{other}");
        }
    }

    #[test]
    fn the_audio_reader_still_declines_the_picture_lines() {
        assert_eq!(RtcpFb::parse("96 nack pli"), None);
        assert_eq!(RtcpFb::parse("96 ccm fir"), None);
        let offer = media(
            "m=audio 4000 RTP/AVPF 0\na=rtcp-fb:* nack\na=rtcp-fb:* nack pli\na=rtcp-fb:* ccm fir\n",
        );
        let answered: Vec<_> = answer_attributes(&offer, &[0], false)
            .into_iter()
            .map(|line| line.value.unwrap())
            .collect();
        assert_eq!(answered, ["* nack"]);
    }

    /// The FreeSWITCH-shaped offer's lines (see `sipral_core::sdp::video`'s
    /// tests): per payload type, with `ccm tmmbr` beside the three.
    #[test]
    fn an_answer_keeps_what_was_offered_for_what_was_accepted_and_nothing_else() {
        let offer = media(
            "m=video 21236 RTP/AVP 102 103
a=rtpmap:102 VP8/90000
a=rtpmap:103 H264/90000
a=rtcp-fb:102 ccm fir
a=rtcp-fb:102 ccm tmmbr
a=rtcp-fb:102 nack
a=rtcp-fb:102 nack pli
a=rtcp-fb:103 ccm fir
a=rtcp-fb:103 nack
a=rtcp-fb:103 nack pli
a=rtcp-fb:* nack pli
a=rtcp-fb:102 nack
",
        );
        let without_fir = PictureFeedbackSupport {
            fir: false,
            ..PictureFeedbackSupport::ALL
        };
        let answered: Vec<String> = video_answer_attributes(&offer, &[102], without_fir)
            .into_iter()
            .map(|line| line.value.unwrap())
            .collect();
        assert_eq!(answered, ["102 nack", "102 nack pli", "* nack pli"]);
    }

    #[test]
    fn what_both_sides_named_is_what_runs() {
        let ours = media(
            "m=video 5004 RTP/AVPF 96\na=rtcp-fb:96 nack\na=rtcp-fb:96 nack pli\na=rtcp-fb:* ccm fir\n",
        );
        let theirs =
            media("m=video 6004 RTP/AVPF 100\na=rtcp-fb:* nack pli\na=rtcp-fb:100 ccm fir\n");
        let agreed = picture_feedback_negotiated(&ours, &theirs, (96, 100));
        assert_eq!(
            agreed,
            PictureFeedbackSupport {
                nack: false,
                pli: true,
                fir: true
            }
        );
        assert!(agreed.can_request_keyframe());
        assert!(!PictureFeedbackSupport::default().can_request_keyframe());
    }

    #[test]
    fn an_offer_writes_the_lines_this_end_takes_in_a_fixed_order() {
        let lines: Vec<String> = PictureFeedbackSupport::ALL
            .offer_attributes(FeedbackPayload::Type(96))
            .into_iter()
            .map(|line| format!("{line}"))
            .collect();
        assert_eq!(
            lines,
            [
                "a=rtcp-fb:96 nack\r\n",
                "a=rtcp-fb:96 nack pli\r\n",
                "a=rtcp-fb:96 ccm fir\r\n"
            ]
        );
    }
}
