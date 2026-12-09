// SPDX-License-Identifier: AGPL-3.0-only OR LicenseRef-Sipral-Commercial
// Copyright (c) 2026 Sipral

//! RTCP feedback for audio: the parts of RTP/AVPF (RFC 4585) and of
//! reduced-size RTCP (RFC 5506) a voice call has a use for.
//!
//! - [`feedback`]: the feedback message format and the Generic NACK, the
//!   one message that asks for audio packets again (RFC 4585 §6).
//! - [`timing`]: when feedback may go out — Early RTCP packets rationed by
//!   `allow_early`, Regular ones thinned by `T_rr_interval` (RFC 4585 §3).
//! - [`rsize`]: sending and receiving feedback without the compound
//!   packet's report and CNAME in front of it, and when that is allowed
//!   (RFC 5506).
//! - [`sdp`]: the profile names, `a=rtcp-fb` and `a=rtcp-rsize`.
//! - [`session`]: all of it in a running stream, once
//!   [`RtpSession::use_feedback`](crate::RtpSession::use_feedback) turns it
//!   on.
//!
//! Behind the `video` feature, the feedback a picture needs as well:
//! `picture`, the Picture Loss Indication (RFC 4585 §6.3.1) and the Full
//! Intra Request (RFC 5104 §4.3.1), and `video_sdp`, the `a=rtcp-fb` lines
//! that name them.
//!
//! Sans-I/O like the rest of the crate: no clock, no socket, no random
//! number drawn here. Written from RFC 4585, RFC 5104 and RFC 5506 alone.

pub mod feedback;
#[cfg(feature = "video")]
pub mod picture;
pub mod rsize;
pub mod sdp;
pub mod session;
pub mod timing;
#[cfg(feature = "video")]
pub mod video_sdp;

pub use feedback::{
    FMT_GENERIC_NACK, FeedbackBuildError, FeedbackError, FeedbackPacket, GenericNack,
    GenericNackBuilder, NackEntries, NackEntry, PSFB, RTPFB,
};
#[cfg(feature = "video")]
pub use picture::{
    FMT_FIR, FMT_PLI, FirEntry, FirSeen, FirSequence, FullIntraRequest, FullIntraRequestBuilder,
    PictureError, PictureFeedback, PictureLossIndication,
};
pub use rsize::{
    RawPacket, RawPackets, ReceiveError, ReceivedRtcp, ReducedSize, ReducedSizeBuilder, RtcpForm,
    Slot, write_compound_with_feedback,
};
pub use sdp::{
    Feedback, FeedbackPayload, FeedbackValue, RTCP_FB, RTCP_RSIZE, RtcpFb, RtpProfile,
    answer_attributes, offers_rsize, rsize_negotiated, rtcp_fb,
};
pub use session::{FeedbackCounts, Negotiated};
pub use timing::{AvpfConfig, AvpfTimer, FeedbackTiming, RegularPacket};
#[cfg(feature = "video")]
pub use video_sdp::{
    PictureFeedbackSupport, PictureFeedbackValue, VideoRtcpFb, picture_feedback_negotiated,
    video_answer_attributes, video_rtcp_fb,
};
