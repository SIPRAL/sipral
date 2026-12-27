// SPDX-License-Identifier: AGPL-3.0-only OR LicenseRef-Sipral-Commercial
// Copyright (c) 2026 Sipral

//! RTP, RTCP and SRTP for a call: audio that plays out steadily whatever the
//! network does to it, and the measurements that say how it went.
//!
//! The fixed header read and written (RFC 3550 §5.1), the validity checks a
//! receiver makes before it believes a source (Appendix A.1), symmetric RTP
//! with latching, an adaptive de-jitter buffer that hands frames to a
//! consumer in sequence order and sets its own delay from the arrival times
//! it sees, and RTCP's sender and receiver reports, source description and
//! goodbye (§6), scheduled the way §6.2 and §6.3 describe.
//!
//! DTMF and the other named telephone events ride in that same stream and are
//! sent from the same session, since RFC 4733 §2.1 gives them its SSRC, its
//! sequence numbers and its timestamp base.
//!
//! Sans-I/O: no socket, clock or random number here. The caller supplies
//! datagrams with their source address, the SSRC and initial sequence number
//! and timestamp, the NTP wall clock and RTCP's random draws, and takes back
//! bytes, a destination and when to call again.
//!
//! Written from RFC 3550, RFC 3551, RFC 4733 and RFC 5761, with the RTCP
//! feedback of RFC 4585 and RFC 5104 in [`avpf`]; see
//! `docs/02-clean-room.md` for why that matters here.

#![doc(
    html_logo_url = "https://sipral.org/brand/sipral-mark-256.png",
    html_favicon_url = "https://sipral.org/brand/favicon.svg"
)]
// tests say what they mean; the no-panic discipline is for the library
#![cfg_attr(
    test,
    allow(
        clippy::panic,
        clippy::unwrap_used,
        clippy::expect_used,
        clippy::indexing_slicing
    )
)]

pub mod avpf;
mod dtmf;
mod emodel;
mod endpoint;
mod mid;
mod playout;
mod rtcp;
mod rtcp_stats;
mod rtcp_timer;
mod rtcp_xr;
pub mod rtt;
mod source;
pub mod srtp;
#[cfg(feature = "video")]
pub mod video;
mod voip_metrics;
mod wire;

pub use dtmf::{
    EVENT_LEN, EventError, EventReceiver, EventReport, EventSender, MAX_DURATION, MAX_VOLUME,
    Outcome, Outgoing, Reported, dtmf_digit,
};
pub use emodel::{
    BurstRatio, CodecFamily, CodecQualityModel, EModelInputs, EModelReport, codec_quality_model,
    evaluate as evaluate_e_model,
};
pub use endpoint::{
    Discard, FarReport, Received, RtcpReceived, RtpSession, StreamConfig, StreamFormat,
};
pub use mid::{MID, MID_PACKETS};
pub use playout::{Activity, BufferConfig, Frame, Insert, JitterBuffer, MAX_DEPTH, Pull, Quality};
pub use rtcp::{
    CNAME, Chunk, ChunkBuilder, Chunks, CompoundBuilder, CompoundPacket, Goodbye, GoodbyeBuilder,
    Items, Packets, ReceiverReport, ReceiverReportBuilder, ReportBlock, Reports, RtcpBuildError,
    RtcpError, RtcpPacket, SdesItem, SenderInfo, SenderOrReceiver, SenderReport,
    SenderReportBuilder, SourceDescription, SourceDescriptionBuilder, is_rtcp, paired_rtcp_port,
};
pub use rtcp_timer::Due;
pub use rtcp_xr::{
    BT_VOIP_METRICS, JitterBufferAdaptive, PacketLossConcealment, RtcpXrError, RxConfig,
    UNAVAILABLE, VoipMetricsBlock, XR, XrPacket, XrPacketBuilder,
};
pub use source::{SeqUpdate, SequenceState};
pub use wire::{
    BuildError, FIXED_HEADER_LEN, HeaderExtension, MAX_PAYLOAD_TYPE, PacketBuilder, PacketError,
    PayloadTypes, RtpHeader, RtpPacket, VERSION,
};
