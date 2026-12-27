// SPDX-License-Identifier: AGPL-3.0-only OR LicenseRef-Sipral-Commercial
// Copyright (c) 2026 Sipral

//! One stream in each direction, and everything that has to be true before a
//! datagram is believed.

use std::net::SocketAddr;
use std::time::Duration;

use crate::avpf::feedback::{FeedbackBuildError, GenericNackBuilder, NackEntry};
use crate::avpf::rsize::{
    ReceivedRtcp, ReducedSizeBuilder, RtcpForm, write_compound_with_feedback,
};
use crate::avpf::session::{FeedbackCounts, FeedbackState, Negotiated, Send as FeedbackSend};
use crate::dtmf::{EVENT_LEN, EventSender, HALF_CLOCK, Outgoing};
use crate::emodel::{self, BurstRatio, CodecQualityModel, EModelInputs};
use crate::mid::{MID, MidTag};
use crate::playout::{
    Activity, BufferConfig, Frame, Insert, JitterBuffer, Pull, Quality, clock_ticks,
};
use crate::rtcp::{
    CNAME, ChunkBuilder, CompoundBuilder, CompoundPacket, GoodbyeBuilder, ReceiverReportBuilder,
    ReportBlock, RtcpBuildError, RtcpError, RtcpPacket, SdesItem, SenderInfo, SenderOrReceiver,
    SenderReportBuilder, SourceDescriptionBuilder,
};
use crate::rtcp_stats::{ReceptionTracker, round_trip_time};
use crate::rtcp_timer::{Due, IntervalTimer};
use crate::rtcp_xr::{
    JitterBufferAdaptive, PacketLossConcealment, RxConfig, UNAVAILABLE, VoipMetricsBlock,
    XrPacketBuilder,
};
use crate::source::{SeqUpdate, SequenceState};
use crate::srtp::{Master, Policy, Rekeyed, Security, SrtpError};
use crate::wire::{BuildError, PacketBuilder, PacketError, PayloadTypes, RtpHeader, RtpPacket};

/// What a re-negotiation onto a different codec changes about a stream that
/// is going to carry on regardless.
///
/// Not a [`StreamConfig`]: it has no SSRC, first sequence number or first
/// timestamp, which RFC 3550 §5.1 draws once. A source that restarted them
/// would read as a new source, and under SRTP as a repeated packet index.
#[derive(Clone, Debug)]
pub struct StreamFormat {
    /// The payload type we send from here on.
    pub payload_type: u8,
    /// The payload types we will accept from here on.
    pub accepted: PayloadTypes,
    /// Timestamp ticks per second, from the new payload format.
    pub clock_rate: u32,
    /// Where the fresh pair of descriptions says the peer is.
    pub remote: SocketAddr,
    /// Whether we stop sending during silence.
    pub silence_suppression: bool,
    /// How the de-jitter buffer is sized at the new packet length.
    pub playout: BufferConfig,
}

/// Everything one stream needs before it can start.
///
/// The SSRC, the first sequence number and the first timestamp arrive from the
/// caller because RFC 3550 §5.1 wants all three unpredictable and nothing here
/// draws a random number. Every other field comes out of the offer and the
/// answer.
#[derive(Clone, Debug)]
pub struct StreamConfig {
    /// Our synchronization source identifier.
    pub ssrc: u32,
    /// The payload type we send.
    pub payload_type: u8,
    /// The payload types we will accept.
    pub accepted: PayloadTypes,
    /// Timestamp ticks per second, from the payload format (RFC 3551 §4.1).
    pub clock_rate: u32,
    /// The first sequence number we send.
    pub sequence: u16,
    /// The first timestamp we send.
    pub timestamp: u32,
    /// Where the answer said the peer is.
    pub remote: SocketAddr,
    /// Whether we stop sending during silence. It decides what the marker bit
    /// may say: RFC 3551 §4.1 has applications without silence suppression set
    /// it to zero on every packet.
    pub silence_suppression: bool,
    /// How the de-jitter buffer is sized and how far it may move its delay.
    pub playout: BufferConfig,
    /// This stream's CNAME, sent in every SDES (RFC 3550 §6.5.1): "user@host",
    /// or "host" alone with no user to name.
    pub cname: String,
    /// This session's share of the call's RTCP bandwidth, in octets per
    /// second (§6.2). "RECOMMENDED that the fraction of the session
    /// bandwidth added for RTCP be fixed at 5%".
    pub rtcp_bandwidth: f64,
    /// Whether offer and answer negotiated `a=rtcp-xr` with `voip-metrics`
    /// (§5.1, §5.2). [`RtpSession::build_report`] sends a VoIP Metrics block
    /// only then: "participants SHOULD NOT send XR blocks other than the ones
    /// indicated by the parameters" (§5.1).
    pub voip_metrics_xr: bool,
}

/// What became of a datagram.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Received {
    /// Held for playout.
    Queued,
    /// Dropped, and why.
    Dropped(Discard),
}

/// Why a datagram was not used.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
#[non_exhaustive]
pub enum Discard {
    /// It is not a well-formed packet.
    Malformed(PacketError),
    /// A payload type nobody negotiated. §5.1: "A receiver MUST ignore packets
    /// with payload types that it does not understand."
    PayloadType(u8),
    /// From somewhere other than the address this stream latched onto.
    ForeignAddress,
    /// A different synchronization source than the one being listened to.
    SecondSource(u32),
    /// The source has not yet sent two packets in a row, so its audio is not
    /// played (RFC 3550 A.1).
    ///
    /// Its address and SSRC are still latched, so no other address can slip
    /// in during probation.
    Probation,
    /// A sequence number too far from the stream to belong to it.
    BadSequence,
    /// A sequence number already held.
    Duplicate,
    /// Behind the playout point.
    Late,
    /// SRTP refused it: a bad tag, a replay, or a packet too short to be one.
    /// A plain RTP packet on a secured stream ends here too; there is no
    /// fallback to the clear.
    Insecure(SrtpError),
    /// The stream agreed to be secured and its keys have not arrived, so
    /// there is nothing to verify the packet with (see
    /// [`RtpSession::awaiting`]). A peer that starts sending before its own
    /// handshake finishes is the ordinary way this happens.
    NotKeyed,
}

/// What an incoming compound RTCP packet said.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum RtcpReceived<'a> {
    /// An SR or RR was read; any reception statistics or round-trip time it
    /// carried about this session were folded in
    /// ([`RtpSession::round_trip_time`]).
    Report,
    /// The remote source said it is leaving.
    Goodbye {
        /// Why, if it said (RFC 3550 §6.6).
        reason: &'a [u8],
    },
    /// From somewhere other than the peer this session is talking to, so
    /// nothing in it was believed.
    ForeignAddress,
    /// Not a well-formed compound RTCP packet.
    Malformed(RtcpError),
    /// SRTCP refused it, so nothing in it was read.
    Insecure(SrtpError),
    /// The stream agreed to be secured and its keys have not arrived, so
    /// nothing in it could be verified and nothing in it was read — not even
    /// the size, which §6.3.3 would otherwise fold into this session's own
    /// report interval.
    NotKeyed,
    /// A reduced-size packet (RFC 5506) on a stream that negotiated it:
    /// feedback alone, counted in [`RtpSession::feedback`], with no report
    /// in it to fold in.
    Feedback,
}

/// A feedback packet that could not be written, in the terms a report's own
/// failure is given in. Only a buffer too small and the compound half's own
/// refusal can happen here: every NACK list written is non-empty, and bounded
/// far below what a length field can count.
fn feedback_failed(error: FeedbackBuildError, need: usize, got: usize) -> RtcpBuildError {
    match error {
        FeedbackBuildError::Compound(error) => error,
        FeedbackBuildError::Short { need, got } => RtcpBuildError::Short { need, got },
        FeedbackBuildError::NoEntries
        | FeedbackBuildError::TooManyEntries(_)
        | FeedbackBuildError::Empty => RtcpBuildError::Short { need, got },
    }
}

/// A [`Duration`] into the whole-millisecond field of an RFC 3611 §4.7.3
/// delay, saturating at 65.535 seconds.
fn duration_to_field_ms(duration: Duration) -> u16 {
    u16::try_from(duration.as_millis()).unwrap_or(u16::MAX)
}

/// RFC 3611 §4.7.3's own worked conversion: "one way symmetric voice path
/// delay = (RTD + ESD(A) + ESD(B)) / 2", this end's ESD being `own` and the
/// far end's `far`, `0` while it has not reported one.
fn one_way_symmetric_delay_ms(round_trip_delay_ms: u16, own: u16, far: u16) -> u32 {
    (u32::from(round_trip_delay_ms) + u32::from(own) + u32::from(far)) / 2
}

/// RFC 3611 §4.7.3's end system delay: "the nominal value of the jitter
/// buffer delay plus the accumulation/encoding and decoding / playout delay
/// associated with the codec being used". The accumulation is one packet:
/// a frame cannot leave before all of it has been spoken. Decoding and
/// playing out a frame of G.711, the one codec this stack rates, adds no
/// look-ahead of its own.
fn end_system_delay(nominal: Duration, packet_time: Duration) -> u16 {
    duration_to_field_ms(nominal.saturating_add(packet_time))
}

/// One RFC 3550 §6.4.1 report block of the far end's about the packets this
/// session sent it: what became of them on the way there.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
#[non_exhaustive]
pub struct FarReport {
    /// The packets it lost since its report before, in 256ths of those
    /// expected.
    pub fraction_lost: u8,
    /// The packets it has lost since it first heard this session. Negative
    /// when duplicates outnumber the losses (appendix A.3).
    pub cumulative_lost: i32,
    /// The interarrival jitter it measures.
    pub jitter: Duration,
    /// When the report arrived, on the clock `now` is given on.
    pub arrived: Duration,
}

/// One RTP stream in each direction, plus the RTCP that goes with it.
///
/// Sans-I/O: the caller hands in datagrams with their source address, pulls
/// frames at its audio device's pace and sends the bytes it gets back.
/// [`RtpSession::rtcp_due`] says when to build a report; `now`, the NTP wall
/// clock and the §6.2 random draw all come from the caller.
#[derive(Debug)]
pub struct RtpSession {
    outbound: Outbound,
    inbound: Inbound,
    cname: String,
    timer: IntervalTimer,
    round_trip: Option<Duration>,
    /// What the far end last reported of this session's own packets, and how
    /// many reports have said something of them.
    far_report: Option<FarReport>,
    far_reports: u64,
    /// The last RFC 3611 §4.7 VoIP Metrics block the far end sent about this
    /// session's own stream: what it measured of the audio it received from
    /// here.
    far_voip_metrics: Option<VoipMetricsBlock>,
    /// The SRTP contexts, when the negotiation produced keys. Held here
    /// rather than left to the caller so that the order of §3.3 — protect
    /// after building, verify before believing — is not something a caller
    /// can get wrong.
    security: Protection,
    /// RTP/AVPF, once [`RtpSession::use_feedback`] turned it on: the
    /// feedback schedule, the losses not yet reported and what was counted.
    /// Boxed because most streams never have it.
    feedback: Option<Box<FeedbackState>>,
    /// The identification-tag this stream announces, once
    /// [`RtpSession::announce_mid`] gave one.
    mid: Option<MidTag>,
}

/// Whether this stream is secured, and whether it can be yet.
///
/// SDES needs only "plain" and "keyed". DTLS-SRTP (RFC 5764) adds a stream
/// that exists before its keys do, and no packet may go out in the clear in
/// that window, so the window is a state of its own.
// Not boxed: one lives in each `RtpSession`, and boxing would add an
// indirection on every packet's path.
#[allow(clippy::large_enum_variant)]
#[derive(Debug)]
enum Protection {
    /// The stream was never meant to be secured.
    Clear,
    /// The description agreed that this stream is secured, and the keys have
    /// not arrived.
    ///
    /// The policy held is the most expensive the handshake could pick (RFC
    /// 5764 §4.1.2), so [`RtpSession::rtp_overhead`] is an upper bound.
    Awaited(Policy),
    /// Keys.
    Open(Security),
}

#[derive(Debug)]
struct Outbound {
    ssrc: u32,
    payload_type: u8,
    clock_rate: u32,
    sequence: u16,
    timestamp: u32,
    silence_suppression: bool,
    spurt_start: bool,
    packets_sent: u32,
    octets_sent: u32,
    sent_since_report: bool,
    /// Where the media clock stood the last time the caller said
    /// ([`RtpSession::clock_at`]): the session's time then, and the RTP
    /// timestamp the next packet was to carry. What a sender report's RTP
    /// timestamp is worked out from.
    clock_at: Option<(Duration, u32)>,
}

/// How many packets from the address a re-INVITE moved the far end away
/// from it takes, with nothing arriving from anywhere else, to believe the
/// far end is sending from there still: half a second of 20 ms packets.
/// What was merely in flight when it moved is a handful at most.
const STILL_THERE: u16 = 25;

/// How many packets in a row a second source has to send from the latched
/// address, in sequence and with nothing from the source being listened to
/// in between, before the stream starts again under it: 60 ms of 20 ms
/// packets. A PBX that bridges two calls' RTP itself sends a packet or two
/// of its own and then forwards the other end's stream under that end's
/// SSRC, with no signalling at all (Asterisk's native bridge); refusing it
/// for good leaves the call one-way. One more than RFC 3550 A.1's
/// MIN_SEQUENTIAL of 2, so a stray or replayed packet, or a short burst of
/// one, never moves the stream, and two sources interleaved never get there.
const TAKEN_OVER: u8 = 3;

// each bool here is an independent yes/no fact learned about the remote
// side at a different point in the stream's life, not a state a caller
// steps through, which is what the lint is guarding against
#[allow(clippy::struct_excessive_bools)]
#[derive(Debug)]
struct Inbound {
    accepted: PayloadTypes,
    signalled: SocketAddr,
    latch: Option<SocketAddr>,
    /// The address a re-INVITE moved the far end away from
    /// ([`RtpSession::relocate`]), until the latch closes somewhere else.
    ///
    /// Packets still in flight from there are played but do not close the
    /// latch, or the stream would stick to an address nobody uses. After
    /// [`STILL_THERE`] of them the far end is taken to be sending from there
    /// still (a NAT that kept its mapping), and the latch closes on it.
    left: Option<(SocketAddr, u16)>,
    /// Whether `source` was taken from such a packet, from the address the
    /// far end left. The new address may carry another SSRC (Asterisk's
    /// `direct_media`), and then the stream restarts under it.
    source_where_left: bool,
    /// Whether the latch follows the far end rather than holding: a packet
    /// from another address is taken, and moves the latch there, once it has
    /// passed everything a packet from the latched address would have to.
    /// See [`RtpSession::set_following`].
    following: bool,
    /// Where RTCP is heard from, latched the way `latch` is but only onto a
    /// host this session already had reason to expect. Separate because
    /// RFC 3550 §11 puts RTCP on its own port, so the port differs from the
    /// RTP one even when the host does not.
    rtcp_latch: Option<SocketAddr>,
    source: Option<u32>,
    /// A second source heard from the latched address: its SSRC, the
    /// sequence number its next packet should carry, and how many it has
    /// sent in a row. Cleared by any packet from `source`. See [`TAKEN_OVER`].
    contender: Option<(u32, u16, u8)>,
    /// The SSRC an SR or RR has named itself with, latched the way
    /// `source` is but from RTCP instead of RTP.
    ///
    /// A source that never sends RTP (recvonly, hold) is still a member by
    /// §6.3.3, but only RTP sets `source`. This one is read only to match a
    /// BYE.
    rtcp_source: Option<u32>,
    sequence: SequenceState,
    buffer: JitterBuffer,
    rtcp: ReceptionTracker,
    /// Whether §6.3's member table already has an entry for the remote
    /// side, so it is only counted once.
    member_known: bool,
    /// Whether the remote side has been heard sending RTP, for the sender
    /// count §6.3.1's interval calculation splits out from members.
    sender_known: bool,
    /// Whether a BYE naming the remote source has already been taken in.
    ///
    /// §6.2.1: "Entries MAY be deleted from the table when an RTCP BYE
    /// packet with the corresponding SSRC identifier is received... the
    /// entry SHOULD be marked as having received a BYE". §6.3.4 removes an
    /// entry only "if present", so a second BYE leaves the counts alone.
    departed: bool,
    /// Whether RFC 3611 XR VoIP Metrics reporting was negotiated for this
    /// stream. See [`StreamConfig::voip_metrics_xr`].
    voip_metrics_xr: bool,
}

impl RtpSession {
    /// Open a stream. Nothing is sent and nothing is expected until the caller
    /// says so.
    ///
    /// `unit_interval` is the random draw §6.2 asks for when scheduling the
    /// first RTCP report, uniform on `[0, 1)`.
    #[must_use]
    pub fn new(config: &StreamConfig, unit_interval: f64) -> Self {
        let cname_item = [SdesItem {
            kind: CNAME,
            text: config.cname.as_bytes(),
        }];
        let sdes = SourceDescriptionBuilder {
            chunks: &[ChunkBuilder {
                ssrc: config.ssrc,
                items: &cname_item,
            }],
        };
        let rr = ReceiverReportBuilder {
            ssrc: config.ssrc,
            reports: &[],
        };
        // §6.3.2: "avg_rtcp_size [set] to the probable size of the first
        // RTCP packet that the application will later construct" — this is
        // exactly that packet, an empty RR plus this session's own CNAME
        let first_report_size =
            CompoundBuilder::new(SenderOrReceiver::Receiver(rr), sdes).encoded_len();

        Self {
            outbound: Outbound {
                ssrc: config.ssrc,
                payload_type: config.payload_type,
                clock_rate: config.clock_rate,
                sequence: config.sequence,
                timestamp: config.timestamp,
                silence_suppression: config.silence_suppression,
                // the first packet of the call is the first packet of a talk
                // spurt, since there is nothing contiguous behind it
                spurt_start: true,
                packets_sent: 0,
                octets_sent: 0,
                sent_since_report: false,
                clock_at: None,
            },
            inbound: Inbound {
                accepted: config.accepted,
                signalled: config.remote,
                latch: None,
                left: None,
                source_where_left: false,
                following: false,
                rtcp_latch: None,
                source: None,
                contender: None,
                rtcp_source: None,
                sequence: SequenceState::new(),
                buffer: JitterBuffer::new(config.clock_rate, &config.playout),
                rtcp: ReceptionTracker::new(),
                member_known: false,
                sender_known: false,
                departed: false,
                voip_metrics_xr: config.voip_metrics_xr,
            },
            cname: config.cname.clone(),
            timer: IntervalTimer::new(config.rtcp_bandwidth, first_report_size, unit_interval),
            round_trip: None,
            far_report: None,
            far_reports: 0,
            far_voip_metrics: None,
            security: Protection::Clear,
            feedback: None,
            mid: None,
        }
    }

    /// Announce `mid` as this stream's identification-tag from now on (RFC
    /// 8843 §15): in a header extension numbered `id` on the next
    /// [`MID_PACKETS`](crate::MID_PACKETS) RTP packets, and as an SDES item
    /// in every report. `id` is the number both descriptions gave
    /// `urn:ietf:params:rtp-hdrext:sdes:mid` (RFC 8285 §5).
    ///
    /// `false`, and nothing announced, for an `id` of zero or a tag no header
    /// extension can carry: empty, or longer than 255 octets (16 under the
    /// one-byte form's numbers, 1 to 14, which then take the two-byte form).
    pub fn announce_mid(&mut self, id: u8, mid: &str) -> bool {
        self.mid = MidTag::new(id, mid.as_bytes());
        self.mid.is_some()
    }

    /// Run this stream's RTCP as RTP/AVPF (RFC 4585) from `now` on, with what
    /// the offer and the answer settled; or take what a later exchange
    /// settled, for a stream already running it.
    ///
    /// RTCP is then scheduled by RFC 4585 §3.5. Missing packets go out as
    /// Generic NACKs when `negotiated` agreed them, in an Early packet when
    /// allowed, else the next Regular one. Early packets are reduced-size (RFC
    /// 5506) when both ends said `a=rtcp-rsize`; only then is one accepted.
    ///
    /// `unit_interval` is a fresh draw on `[0, 1)`, for the first interval
    /// under the new minimum.
    pub fn use_feedback(&mut self, negotiated: Negotiated, now: Duration, unit_interval: f64) {
        if let Some(running) = self.feedback.as_mut() {
            running.renegotiated(negotiated);
        } else {
            let first = self.timer.use_feedback_minimum(unit_interval);
            self.feedback = Some(Box::new(FeedbackState::new(negotiated, now, first)));
        }
    }

    /// What this stream's feedback negotiated and has done, when it runs
    /// RTP/AVPF.
    #[must_use]
    pub fn feedback(&self) -> Option<(Negotiated, FeedbackCounts)> {
        self.feedback
            .as_ref()
            .map(|state| (state.negotiated(), state.counts()))
    }

    /// The same stream, with SRTP over it.
    ///
    /// Everything sent is protected on the way out and everything arriving is
    /// verified before any of it is believed, in the order RFC 3711 §3.3 sets
    /// out. A packet that fails is dropped as [`Discard::Insecure`]; a plain
    /// RTP packet arriving here fails too, because it cannot carry a tag.
    /// The keys come from the signalling (SDES).
    #[must_use]
    pub fn protected(config: &StreamConfig, unit_interval: f64, security: Security) -> Self {
        Self {
            security: Protection::Open(security),
            ..Self::new(config, unit_interval)
        }
    }

    /// The same stream, secured by keys that have not arrived yet.
    ///
    /// For DTLS-SRTP (RFC 5764), keyed on the media path after the stream
    /// exists. Until [`RtpSession::keyed`] every builder returns
    /// [`BuildError::NotKeyed`] and every arriving packet is
    /// [`Discard::NotKeyed`]; nothing is ever sent in the clear.
    ///
    /// `most` is the most expensive policy the handshake could pick (RFC 5764
    /// §4.1.2), used for [`RtpSession::rtp_overhead`] until then.
    #[must_use]
    pub fn awaiting(config: &StreamConfig, unit_interval: f64, most: Policy) -> Self {
        Self {
            security: Protection::Awaited(most),
            ..Self::new(config, unit_interval)
        }
    }

    /// Hand a stream that was opened awaiting its keys the keys it was
    /// waiting for, and say whether it took them.
    ///
    /// `false` for a stream that is not waiting: a plain stream never becomes
    /// secured here, and a keyed one re-keys through
    /// [`RtpSession::rekey_local`] and [`RtpSession::rekey_remote`], which keep
    /// the packet index (RFC 3711 §9.1).
    ///
    /// The receiving rollover counter starts at zero instead of coming out of
    /// band (§3.3.1): the far end cannot protect anything before the
    /// handshake ends, long before 65 536 packets.
    pub fn keyed(&mut self, security: Security) -> bool {
        if !matches!(self.security, Protection::Awaited(_)) {
            return false;
        }
        self.security = Protection::Open(security);
        true
    }

    /// Whether this stream agreed to be secured and has no keys yet.
    #[must_use]
    pub const fn awaiting_keys(&self) -> bool {
        matches!(self.security, Protection::Awaited(_))
    }

    /// Whether what this stream sends is protected and what it believes was.
    ///
    /// `false` while still waiting for keys: nothing is encrypted yet.
    #[must_use]
    pub const fn is_protected(&self) -> bool {
        matches!(self.security, Protection::Open(_))
    }

    /// Octets every packet sent on this stream is longer than the packet the
    /// builders produce, which is what a caller has to add to its buffer.
    /// Zero when the stream is not secured.
    ///
    /// While waiting for keys, the most the handshake could cost, so a buffer
    /// sized at the start stays big enough.
    #[must_use]
    pub const fn rtp_overhead(&self) -> usize {
        match &self.security {
            Protection::Open(security) => security.rtp_overhead(),
            Protection::Awaited(most) => most.rtp_overhead(),
            Protection::Clear => 0,
        }
    }

    /// The same for RTCP, whose overhead is larger: the index word travels
    /// alongside the tag.
    #[must_use]
    pub const fn rtcp_overhead(&self) -> usize {
        match &self.security {
            Protection::Open(security) => security.rtcp_overhead(),
            Protection::Awaited(most) => most.rtcp_overhead(),
            Protection::Clear => 0,
        }
    }

    /// The room a builder is given: the buffer, less what SRTP will add to
    /// what it writes. `need` is the whole protected packet, so a buffer that
    /// is too small is refused in the caller's terms rather than in the
    /// builder's.
    fn room(out: &mut [u8], need: usize, overhead: usize) -> Option<&mut [u8]> {
        if out.len() < need {
            return None;
        }
        let room = out.len().checked_sub(overhead)?;
        out.get_mut(..room)
    }

    /// The SDES items a report carries: the CNAME, and the identification-tag
    /// once announced, since RFC 8843 §15 asks for it "in the first few RTCP
    /// packets ... and regularly thereafter", which every report is.
    fn report_items(&self) -> Vec<SdesItem<'_>> {
        let cname = SdesItem {
            kind: CNAME,
            text: self.cname.as_bytes(),
        };
        core::iter::once(cname)
            .chain(self.mid.as_ref().map(|tag| SdesItem {
                kind: MID,
                text: tag.text(),
            }))
            .collect()
    }

    /// Build one RTP packet into `out` and protect it, with the
    /// identification-tag's header extension while the start of the stream
    /// lasts ([`RtpSession::announce_mid`]). Nothing is counted here.
    fn write_rtp(
        &mut self,
        header: RtpHeader,
        payload: &[u8],
        out: &mut [u8],
    ) -> Result<usize, BuildError> {
        let mut packet = PacketBuilder::new(header, payload);
        if let Some(extension) = self.mid.as_ref().and_then(MidTag::extension) {
            packet = packet.extension(extension);
        }
        let overhead = self.rtp_overhead();
        let need = packet.encoded_len() + overhead;
        let offered = out.len();
        let room =
            Self::room(out, need, overhead).ok_or(BuildError::Short { need, got: offered })?;
        let built = packet.write(room)?;
        let tagged = self
            .mid
            .as_ref()
            .is_some_and(|tag| tag.extension().is_some());
        let written = self.protect_rtp(out, built)?;
        if tagged && let Some(tag) = self.mid.as_mut() {
            tag.carried();
        }
        Ok(written)
    }

    fn protect_rtp(&mut self, out: &mut [u8], built: usize) -> Result<usize, BuildError> {
        match &mut self.security {
            Protection::Open(security) => security
                .protect_rtp(out, built)
                .map_err(BuildError::Secured),
            Protection::Awaited(_) => Err(BuildError::NotKeyed),
            Protection::Clear => Ok(built),
        }
    }

    fn protect_rtcp(&mut self, out: &mut [u8], built: usize) -> Result<usize, RtcpBuildError> {
        match &mut self.security {
            Protection::Open(security) => security
                .protect_rtcp(out, built)
                .map_err(RtcpBuildError::Secured),
            Protection::Awaited(_) => Err(RtcpBuildError::NotKeyed),
            Protection::Clear => Ok(built),
        }
    }

    /// Take in a datagram and the address it came from.
    ///
    /// The checks are in the order that costs least: the shape of the packet,
    /// then the payload type, then where it came from, then who sent it, then
    /// whether its sequence number belongs to the stream. A packet only
    /// reaches the buffer once all five agree.
    ///
    /// Once latched, a datagram from another address is refused before SRTP
    /// sees it: SRTP records an index as soon as a tag verifies, so a copy
    /// checked later would turn the genuine packet into a replay. The address
    /// and source are latched on the first packet that reaches them, before
    /// probation.
    ///
    /// `now` is any monotonic clock; it feeds only the jitter estimate
    /// (§6.4.1).
    pub fn receive(&mut self, datagram: &mut [u8], from: SocketAddr, now: Duration) -> Received {
        if !self.inbound.following && self.inbound.latch.is_some_and(|latched| latched != from) {
            return Received::Dropped(Discard::ForeignAddress);
        }

        // §3.3: verify, then decrypt, then believe. Nothing below this line
        // sees a packet whose tag did not check out
        let plain = match &mut self.security {
            Protection::Open(security) => match security.unprotect_rtp(datagram) {
                Ok(len) => datagram.get(..len).unwrap_or_default(),
                Err(error) => return Received::Dropped(Discard::Insecure(error)),
            },
            // there is no key to verify it with, and a packet believed
            // without one is the same fallback in the other direction: a peer
            // that sends audio before the handshake finishes gets it dropped,
            // not played
            Protection::Awaited(_) => return Received::Dropped(Discard::NotKeyed),
            Protection::Clear => &*datagram,
        };
        let packet = match RtpPacket::parse(plain) {
            Ok(packet) => packet,
            Err(error) => return Received::Dropped(Discard::Malformed(error)),
        };
        let header = packet.header();

        if !self.inbound.accepted.contains(header.payload_type) {
            self.count_ignored(&packet, from, now);
            return Received::Dropped(Discard::PayloadType(header.payload_type));
        }

        // Symmetric RTP: behind a NAT the answer's address is unreachable, so
        // we send back to where packets come from, through the NAT's pinhole.
        // After latching, other addresses are dropped (checked first above),
        // or anyone guessing a port could inject audio. A following stream
        // moves the latch only at the end, for a packet it took, and not onto
        // the address a re-INVITE left unless the far end is still there
        // (`Inbound::left`)
        let mut stale = false;
        if self.inbound.latch.is_none() {
            stale = match &mut self.inbound.left {
                Some((was, heard)) if *was == from => {
                    *heard = heard.saturating_add(1);
                    *heard < STILL_THERE
                }
                _ => false,
            };
            if !stale {
                // a source heard only from where the far end left, and not
                // the one sending from here: the stream starts again under
                // this one (`Inbound::source_where_left`)
                if self.inbound.source_where_left
                    && self
                        .inbound
                        .source
                        .is_some_and(|known| known != header.ssrc)
                {
                    self.resync();
                }
                self.inbound.source_where_left = false;
                self.inbound.latch = Some(from);
                self.inbound.left = None;
            }
        }

        // A second SSRC on a two-party stream is either the far end restarting
        // or someone else's audio. One packet of it, or two sources taking
        // turns, is reported and dropped, and the application may still
        // decide with `follow` or `resync`; a run of it from the latched
        // address with the known source silent is the far end's stream now
        // (`TAKEN_OVER`), and the stream starts again under it
        match self.inbound.source {
            Some(known) if known != header.ssrc => {
                if !self.taken_over(header.ssrc, header.sequence, from) {
                    return Received::Dropped(Discard::SecondSource(header.ssrc));
                }
                self.follow(header.ssrc);
            }
            Some(_) => self.inbound.contender = None,
            None => {
                self.inbound.source = Some(header.ssrc);
                self.inbound.source_where_left = stale;
            }
        }

        if let Err(why) = self.take_sequence(header.sequence) {
            return Received::Dropped(why);
        }

        if !self.inbound.member_known {
            self.inbound.member_known = true;
            self.timer.note_member();
        }
        if !self.inbound.sender_known {
            self.inbound.sender_known = true;
            self.timer.note_sender();
        }
        let clock_rate = self.outbound.clock_rate;
        self.inbound
            .rtcp
            .on_packet(header.timestamp, clock_ticks(clock_rate, now), clock_rate);

        match self.inbound.buffer.insert(&packet, now) {
            Insert::Accepted | Insert::Displaced(_) => {
                // a packet from another address moves a following latch only
                // once it has passed everything: the source, the sequence and
                // the buffer as well as SRTP, so a stranger's packet under an
                // SSRC it guessed wrong, or a copy of one already heard, does
                // not move it
                if self.inbound.following {
                    self.inbound.latch = Some(from);
                }
                // RFC 4585 §3.4 f: a loss this packet reveals is detected
                // now, at t0
                if let Some(feedback) = self.feedback.as_mut() {
                    feedback.arrived(header.sequence, now);
                }
                Received::Queued
            }
            Insert::Duplicate => Received::Dropped(Discard::Duplicate),
            Insert::Late => Received::Dropped(Discard::Late),
        }
    }

    /// Count `sequence` from the source being listened to (RFC 3550 A.1), or
    /// say why it is not one of its packets.
    fn take_sequence(&mut self, sequence: u16) -> Result<(), Discard> {
        match self.inbound.sequence.update(sequence) {
            SeqUpdate::Probation => return Err(Discard::Probation),
            SeqUpdate::Rejected => return Err(Discard::BadSequence),
            SeqUpdate::Restarted => {
                self.inbound.buffer.restart();
                // the loss and jitter bookkeeping describe a stream that no
                // longer exists once the far end has restarted, the same
                // reasoning `SequenceState::rebase` already applies to itself
                self.inbound.rtcp.restart();
                if let Some(feedback) = self.feedback.as_mut() {
                    feedback.restarted();
                }
            }
            SeqUpdate::InOrder | SeqUpdate::Misordered => {}
        }
        Ok(())
    }

    /// Count a packet of the source being listened to whose payload type
    /// this stream does not take, and play nothing of it.
    ///
    /// RFC 3550 §5.1: "A receiver MUST ignore packets with payload types
    /// that it does not understand", which is what it does with what they
    /// carry. They are still the source's packets: §6.4.1 counts loss as
    /// expected less received from `SSRC_n`, and RFC 4733 §2.5.1.6 numbers
    /// event packets "to permit the receiver to detect lost packets", so an
    /// event under a number this end did not plan would otherwise read as a
    /// lost packet. Only from the latched address and the source already
    /// valid: A.1 lets the payload type stand in for validity only for "a
    /// source that has not been heard before". Not timed for jitter, since
    /// the clock a timestamp runs at belongs to its payload format (§5.1).
    fn count_ignored(&mut self, packet: &RtpPacket<'_>, from: SocketAddr, now: Duration) {
        let header = packet.header();
        if self.inbound.latch != Some(from)
            || self.inbound.source != Some(header.ssrc)
            || !self.inbound.sequence.is_valid()
        {
            return;
        }
        self.inbound.contender = None;
        if self.take_sequence(header.sequence).is_err() {
            return;
        }
        if matches!(
            self.inbound.buffer.ignore(packet, now),
            Insert::Accepted | Insert::Displaced(_)
        ) && let Some(feedback) = self.feedback.as_mut()
        {
            // nor is it a gap to ask for again (RFC 4585 §6.2.1)
            feedback.arrived(header.sequence, now);
        }
    }

    /// Take the next frame due for playout.
    ///
    /// `activity` says whether what was played a frame ago was speech or a
    /// pause; the buffer moves its delay only in pauses. Without a voice
    /// activity detector pass [`Activity::Speech`]; the buffer then stops
    /// adapting once started.
    pub fn pull(&mut self, activity: Activity) -> Pull<'_> {
        self.inbound.buffer.pull(activity)
    }

    /// The packet the next [`RtpSession::pull`] plays, when it is already
    /// held: after a [`Pull::Conceal`], the one sent right after the packet
    /// that was lost ([`JitterBuffer::following`]).
    #[must_use]
    pub fn following(&self) -> Option<Frame<'_>> {
        self.inbound.buffer.following()
    }

    /// The sequence number the next [`RtpSession::pull`] is due to take, once
    /// a first packet has arrived ([`JitterBuffer::next_sequence`]).
    #[must_use]
    pub const fn next_sequence(&self) -> Option<u16> {
        self.inbound.buffer.next_sequence()
    }

    /// Whether the next [`RtpSession::pull`], told of a pause, gives up the
    /// frame due and returns the one after it ([`JitterBuffer::gives_up`]).
    #[must_use]
    pub fn gives_up(&self) -> bool {
        self.inbound.buffer.gives_up()
    }

    /// Write the next packet into `out` and say how long it is.
    ///
    /// `samples` is how many sampling periods this payload covers — 160 for
    /// twenty milliseconds of eight kilohertz audio. The timestamp advances by
    /// that much whether or not a packet goes out, so that a gap in the stream
    /// still means the same amount of time (§5.1).
    ///
    /// # Errors
    /// [`BuildError::Short`] when `out` cannot hold the packet,
    /// [`BuildError::PayloadType`] for a payload type this stream was
    /// configured with that does not fit the field, and
    /// [`BuildError::NotKeyed`] on a stream still waiting for a handshake's
    /// keys. In every case nothing has been written and no sequence number
    /// has been spent.
    pub fn send(
        &mut self,
        payload: &[u8],
        samples: u32,
        out: &mut [u8],
    ) -> Result<usize, BuildError> {
        if self.awaiting_keys() {
            return Err(BuildError::NotKeyed);
        }
        let header = RtpHeader {
            marker: self.outbound.silence_suppression && self.outbound.spurt_start,
            payload_type: self.outbound.payload_type,
            sequence: self.outbound.sequence,
            timestamp: self.outbound.timestamp,
            ssrc: self.outbound.ssrc,
        };
        let written = self.write_rtp(header, payload, out)?;
        self.outbound.spurt_start = false;
        self.outbound.sequence = self.outbound.sequence.wrapping_add(1);
        self.outbound.timestamp = self.outbound.timestamp.wrapping_add(samples);
        if self.outbound.packets_sent == 0 {
            self.timer.note_local_sender();
        }
        self.outbound.packets_sent = self.outbound.packets_sent.wrapping_add(1);
        self.outbound.octets_sent = self
            .outbound
            .octets_sent
            .wrapping_add(u32::try_from(payload.len()).unwrap_or(u32::MAX));
        self.outbound.sent_since_report = true;
        Ok(written)
    }

    /// Begin a named telephone event at the timestamp the next packet would
    /// have carried.
    ///
    /// An event begins at the instant its RTP timestamp names (RFC 4733
    /// §2.2.1), and that instant is the audio stream's to give: §2.1 has
    /// events "use the same sequence number and timestamp base as the regular
    /// audio channel". Drive the sender this returns with
    /// [`EventSender::update`] while the digit is held, [`EventSender::end`]
    /// when it is released and [`EventSender::retransmit`] twice after that,
    /// putting each packet on the wire with [`RtpSession::send_event`].
    #[must_use]
    pub const fn start_event(&self, event: u8, volume: u8) -> EventSender {
        EventSender::new(event, volume, self.outbound.timestamp)
    }

    /// Write one packet of an outgoing named telephone event into `out` and
    /// say how long it is.
    ///
    /// `payload_type` is the dynamic one the answer settled on (§2.1). The
    /// SSRC and sequence numbers are the audio stream's; retransmissions
    /// spend sequence numbers too (§2.5.1.6).
    ///
    /// Event packets all carry the event's start timestamp (§2.5.1.2); audio
    /// resumes at start plus the reported duration (§2.5.1.3). The final
    /// packet's retransmissions add no duration; [`RtpSession::suppress`]
    /// accounts for their time.
    ///
    /// # Errors
    /// [`BuildError::Short`] when `out` cannot hold the packet,
    /// [`BuildError::PayloadType`] for an event payload type too wide for the
    /// field, and [`BuildError::EventVolume`] for a volume too wide for its
    /// own. Either way nothing has been written and no sequence number has
    /// been spent.
    pub fn send_event(
        &mut self,
        event: Outgoing,
        payload_type: u8,
        out: &mut [u8],
    ) -> Result<usize, BuildError> {
        if self.awaiting_keys() {
            return Err(BuildError::NotKeyed);
        }
        let mut payload = [0_u8; EVENT_LEN];
        if event.report.write(&mut payload).is_err() {
            // the buffer is exactly as wide as the payload, so the volume is
            // the only thing left that can refuse to be written
            return Err(BuildError::EventVolume(event.report.volume));
        }
        let header = RtpHeader {
            marker: event.marker,
            payload_type,
            sequence: self.outbound.sequence,
            timestamp: event.timestamp,
            ssrc: self.outbound.ssrc,
        };
        let written = self.write_rtp(header, &payload, out)?;
        self.outbound.sequence = self.outbound.sequence.wrapping_add(1);

        let ended = event
            .timestamp
            .wrapping_add(u32::from(event.report.duration));
        // timestamps wrap, so "past where the stream has already reached" is
        // the half of the circle ahead of it. An event ending behind that —
        // a caller that kept sending audio after the digit started — must not
        // drag the audio clock backwards.
        if (1..HALF_CLOCK).contains(&ended.wrapping_sub(self.outbound.timestamp)) {
            self.outbound.timestamp = ended;
        }
        // no audio went out for as long as the event lasted, so whatever
        // follows it begins a talk spurt (RFC 3551 §4.1)
        self.outbound.spurt_start = true;

        if self.outbound.packets_sent == 0 {
            self.timer.note_local_sender();
        }
        self.outbound.packets_sent = self.outbound.packets_sent.wrapping_add(1);
        self.outbound.octets_sent = self
            .outbound
            .octets_sent
            .wrapping_add(u32::try_from(payload.len()).unwrap_or(u32::MAX));
        self.outbound.sent_since_report = true;
        Ok(written)
    }

    /// Account for `samples` of silence that were not sent.
    ///
    /// The timestamp moves and the sequence number does not, which is what
    /// tells the far end that time passed rather than packets being lost. The
    /// next packet carries the marker bit: "the first packet of a talkspurt
    /// ... SHOULD be distinguished by setting the marker bit in the RTP data
    /// header to one" (RFC 3551 §4.1).
    pub fn suppress(&mut self, samples: u32) {
        self.outbound.timestamp = self.outbound.timestamp.wrapping_add(samples);
        self.outbound.spurt_start = true;
    }

    /// Say that the timestamp the next packet carries stands for `now`, the
    /// time [`RtpSession::build_report`] is given: the instant its first
    /// sample was taken, as near as the caller knows it.
    ///
    /// This is the "periodically checking the wallclock time at a sampling
    /// instant" of RFC 3550 §6.4.1, normally once a frame. Without it a sender
    /// report carries the next packet's timestamp.
    pub const fn clock_at(&mut self, now: Duration) {
        self.outbound.clock_at = Some((now, self.outbound.timestamp));
    }

    /// The RTP timestamp that stands for `now`: the last
    /// [`RtpSession::clock_at`] carried on at the clock rate, or the next
    /// packet's timestamp when there has been none.
    fn media_clock(&self, now: Duration) -> u32 {
        let Some((at, timestamp)) = self.outbound.clock_at else {
            return self.outbound.timestamp;
        };
        let ticks = |span: Duration| {
            let ticks = span.as_nanos() * u128::from(self.outbound.clock_rate) / 1_000_000_000;
            // the timestamp is modulo 2^32 (RFC 3550 §5.1), and so is this
            u32::try_from(ticks % (1_u128 << 32)).unwrap_or(0)
        };
        match now.checked_sub(at) {
            Some(after) => timestamp.wrapping_add(ticks(after)),
            None => timestamp.wrapping_sub(ticks(at.saturating_sub(now))),
        }
    }

    /// Whether this stream stops sending during silence from now on, which
    /// is what lets the marker bit say a talk spurt starts (RFC 3551 §4.1):
    /// a stream that began with every frame sent and was then renegotiated
    /// into one that is not.
    pub fn set_silence_suppression(&mut self, on: bool) {
        self.outbound.silence_suppression = on;
    }

    /// Where to send: the address packets are actually arriving from once one
    /// has, and the address the answer gave until then.
    #[must_use]
    pub fn destination(&self) -> SocketAddr {
        self.inbound.latch.unwrap_or(self.inbound.signalled)
    }

    /// The address this stream has latched onto, if a packet has arrived.
    #[must_use]
    pub const fn latched(&self) -> Option<SocketAddr> {
        self.inbound.latch
    }

    /// The address RTCP has latched onto, if a report has arrived from the
    /// host [`RtpSession::destination`] names; a latch taken on another host
    /// before RTP settled is not one.
    #[must_use]
    pub fn rtcp_latched(&self) -> Option<SocketAddr> {
        self.inbound
            .rtcp_latch
            .filter(|latched| latched.ip() == self.destination().ip())
    }

    /// The synchronization source being listened to.
    #[must_use]
    pub const fn remote_ssrc(&self) -> Option<u32> {
        self.inbound.source
    }

    /// Our own synchronization source.
    #[must_use]
    pub const fn local_ssrc(&self) -> u32 {
        self.outbound.ssrc
    }

    /// What the receiving direction has cost so far, and what it is costing
    /// now.
    #[must_use]
    pub fn quality(&self) -> Quality {
        self.inbound.buffer.quality()
    }

    /// What the source's last sender report said of its clock, for
    /// [`shown_at`](crate::video::shown_at).
    #[cfg(feature = "video")]
    #[must_use]
    pub fn sender_clock(&self) -> Option<crate::video::SenderClock> {
        self.inbound.rtcp.sender_clock(self.outbound.clock_rate)
    }

    /// How many timestamp ticks `span` is at the negotiated clock rate.
    ///
    /// Saturates rather than wrapping, so a span no audio packet would ever
    /// carry cannot quietly turn into a small one.
    #[must_use]
    pub fn ticks(&self, span: Duration) -> u32 {
        let ticks = span
            .as_nanos()
            .saturating_mul(u128::from(self.outbound.clock_rate))
            / 1_000_000_000;
        u32::try_from(ticks).unwrap_or(u32::MAX)
    }

    /// Point the stream at a new address and forget the latch, for a
    /// re-INVITE that moved the far end. The next valid packet latches again,
    /// unless it comes from where the far end was: that one is still played,
    /// and leaves the latch open until half a second of them has.
    pub fn relocate(&mut self, remote: SocketAddr) {
        let was = self.inbound.latch.unwrap_or(self.inbound.signalled);
        self.inbound.left = (was != remote).then_some((was, 0));
        self.inbound.signalled = remote;
        self.inbound.latch = None;
        self.inbound.rtcp_latch = None;
    }

    /// Let the latch follow the far end, or hold it again.
    ///
    /// While following, a packet from another address gets every other check
    /// and moves the latch only once the stream has taken it. For an ICE
    /// agent that may send on any proven pair until one is selected (RFC 8445
    /// §12.1). A stream starts out holding.
    pub fn set_following(&mut self, following: bool) {
        self.inbound.following = following;
    }

    /// Listen to a different synchronization source, for a far end that has
    /// been told to change it. Everything held for the old one is dropped,
    /// since it belongs to a stream that has ended.
    ///
    /// §6.3 membership is reset only if the old source left by BYE; otherwise
    /// the far end is still counted, and counting it again would stretch the
    /// report interval with every change.
    pub fn follow(&mut self, ssrc: u32) {
        self.inbound.source = Some(ssrc);
        self.inbound.contender = None;
        self.inbound.rtcp_source = None;
        self.inbound.sequence.reset();
        self.inbound.buffer.restart();
        self.inbound.buffer.begin_source();
        self.inbound.rtcp = ReceptionTracker::new();
        self.forget_departed();
    }

    /// Count a packet from a second source towards [`TAKEN_OVER`], and say
    /// whether this one completes the run. Only from the latched address,
    /// and only in sequence: a packet out of step, or from another SSRC
    /// again, starts the count over.
    fn taken_over(&mut self, ssrc: u32, sequence: u16, from: SocketAddr) -> bool {
        if self.inbound.latch != Some(from) {
            return false;
        }
        let run = match self.inbound.contender {
            Some((known, expected, run)) if known == ssrc && expected == sequence => {
                run.saturating_add(1)
            }
            _ => 1,
        };
        if run >= TAKEN_OVER {
            self.inbound.contender = None;
            return true;
        }
        self.inbound.contender = Some((ssrc, sequence.wrapping_add(1), run));
        false
    }

    /// The membership flags start again for the next source only if the one
    /// they describe has left; see [`RtpSession::follow`].
    fn forget_departed(&mut self) {
        if self.inbound.departed {
            self.inbound.member_known = false;
            self.inbound.sender_known = false;
            self.inbound.departed = false;
        }
    }

    /// Listen to whichever source arrives next. For a stream that has been
    /// re-negotiated, where what the far end will call itself is not known in
    /// advance.
    ///
    /// As with [`RtpSession::follow`], the §6.3 membership flags start again
    /// only when the source they describe left by BYE.
    pub fn resync(&mut self) {
        self.inbound.source = None;
        self.inbound.contender = None;
        self.inbound.rtcp_source = None;
        self.inbound.sequence.reset();
        self.inbound.buffer.restart();
        self.inbound.buffer.begin_source();
        self.inbound.rtcp = ReceptionTracker::new();
        self.forget_departed();
    }

    /// Carry this stream on under a different codec.
    ///
    /// The SSRC, sequence number, timestamp, SRTP contexts, counters, RTCP
    /// interval and CNAME stay; whatever is measured in codec units is
    /// rebuilt. The sequence number must not rewind: RFC 3550 §5.1 would read
    /// a new source, and under SRTP it reuses keystream (RFC 3711 §9.1).
    ///
    /// The timestamp carries on in the new clock rate, unconverted (RFC
    /// 7160).
    ///
    /// A peer that also moved its address is relocated and re-synchronised,
    /// for the reason [`RtpSession::relocate`] gives.
    pub fn reformat(&mut self, format: &StreamFormat) {
        self.outbound.payload_type = format.payload_type;
        self.outbound.clock_rate = format.clock_rate;
        self.outbound.silence_suppression = format.silence_suppression;
        // a reading taken at the old rate carries on at the old rate, and
        // the next frame takes a new one
        self.outbound.clock_at = None;
        // the first packet of the new format starts a talkspurt: §4.1's
        // marker bit says "the first packet after a silence", and a decoder
        // that has just been replaced is exactly that
        self.outbound.spurt_start = true;
        self.inbound.accepted = format.accepted;
        self.inbound
            .buffer
            .reformat(format.clock_rate, &format.playout);
        if self.inbound.signalled != format.remote {
            self.relocate(format.remote);
            self.resync();
        }
    }

    /// Protect what this stream sends under what a re-negotiation settled on,
    /// for one that moved this endpoint's own `a=crypto` line.
    ///
    /// Nothing else about the stream moves: the same sequence numbers, the
    /// same timestamps, the same source. As [`Security::rekey_local`], and
    /// [`Rekeyed`] is what decides the packet index.
    ///
    /// A plain stream, or one still waiting for [`RtpSession::keyed`], is
    /// left alone without error.
    pub fn rekey_local(&mut self, policy: Policy, master: Master, what: Rekeyed) {
        if let Protection::Open(security) = &mut self.security {
            security.rekey_local(policy, master, what);
        }
    }

    /// Open what arrives under what a re-negotiation settled on, for one in
    /// which the far end moved its own `a=crypto` line.
    ///
    /// A key being replaced keeps opening packets for a short while, because
    /// the far end's answer arrives before the far end's first packet under
    /// the key it names. As [`Security::rekey_remote`].
    pub fn rekey_remote(&mut self, policy: Policy, master: Master, what: Rekeyed) {
        if let Protection::Open(security) = &mut self.security {
            security.rekey_remote(policy, master, what);
        }
    }

    /// Whether a periodic RTCP report is due, or how long to wait (§6.3.6).
    /// Call again no earlier than a returned [`Due::Wait`] says; on
    /// [`Due::Send`], build the report with [`RtpSession::build_report`].
    ///
    /// `unit_interval` is a fresh random draw on `[0, 1)`, independent of
    /// any other this session has been given (§6.3.1 point 4).
    ///
    /// On a stream running RTP/AVPF ([`RtpSession::use_feedback`]) it is RFC
    /// 4585 §3.5's schedule that answers: an Early packet waiting, or the
    /// next Regular one.
    pub fn rtcp_due(&mut self, now: Duration, unit_interval: f64) -> Due {
        match self.feedback.as_mut() {
            Some(feedback) => feedback.due(now),
            None => self.timer.due(now, unit_interval),
        }
    }

    /// This stream's VoIP Metrics Report Block (RFC 3611 §4.7), from what
    /// its jitter buffer has classified so far and, if `codec` names one
    /// G.113 Appendix I tabulates, the simplified E-model of ITU-T G.107.
    /// Available whether or not XR was negotiated
    /// ([`StreamConfig::voip_metrics_xr`] only gates sending it); RFC 6035
    /// reports use the same figures.
    ///
    /// `None` when this stream has not yet identified a source to report
    /// on ([`RtpSession::remote_ssrc`]).
    #[must_use]
    pub fn voip_metrics(&self, codec: Option<CodecQualityModel>) -> Option<VoipMetricsBlock> {
        let ssrc = self.inbound.source?;
        let burst_gap = self.inbound.buffer.burst_gap_metrics();
        let round_trip_delay_ms = duration_to_field_ms(self.round_trip.unwrap_or_default());
        let quality = self.inbound.buffer.quality();
        let end_system_delay_ms =
            end_system_delay(quality.target_delay, self.inbound.buffer.packet_time());
        // the far end's own figure is the ESD(B) of §4.7.3's conversion; a
        // block that "is unable to provide the data" carries 0, which is
        // also what an end that never sent one contributes
        let far_end_system_delay_ms = self
            .far_voip_metrics
            .map_or(0, |block| block.end_system_delay_ms);
        let one_way_delay_ms = one_way_symmetric_delay_ms(
            round_trip_delay_ms,
            end_system_delay_ms,
            far_end_system_delay_ms,
        );
        // §4.7.1: loss and discard "have equal effect on the quality of the
        // voice stream", so `Ppl` is the two together.
        let missing = u16::from(burst_gap.loss_rate) + u16::from(burst_gap.discard_rate);
        let report = emodel::evaluate(EModelInputs {
            one_way_delay_ms,
            packet_loss_percent: f64::from(missing) * (100.0 / 256.0),
            // No separate measurement of loss burstiness feeds this yet,
            // so G.107's own §7.5 default applies: "when packet loss is
            // random (i.e., independent) BurstR = 1".
            burst_ratio: BurstRatio::RANDOM,
            codec,
        });
        Some(VoipMetricsBlock {
            ssrc,
            loss_rate: burst_gap.loss_rate,
            discard_rate: burst_gap.discard_rate,
            burst_density: burst_gap.burst_density,
            gap_density: burst_gap.gap_density,
            burst_duration_ms: burst_gap.burst_duration_ms,
            gap_duration_ms: burst_gap.gap_duration_ms,
            round_trip_delay_ms,
            end_system_delay_ms,
            // §4.7.4: no signal-level detector runs over decoded audio in
            // this crate, so every signal-related field it defines stays
            // at the sentinel rather than a fabricated reading.
            signal_level_dbm0: UNAVAILABLE.cast_signed(),
            noise_level_dbm0: UNAVAILABLE.cast_signed(),
            rerl_db: UNAVAILABLE,
            gmin: self.inbound.buffer.gmin(),
            r_factor: report.r_factor,
            ext_r_factor: report.ext_r_factor,
            mos_lq: report.mos_lq,
            mos_cq: report.mos_cq,
            // §4.7.6: this stack's jitter buffer adapts its delay
            // (`crate::playout`'s own module documentation) but does not
            // itself perform packet loss concealment — that lives with
            // the codec, above this crate, and is not visible here.
            rx_config: RxConfig {
                plc: PacketLossConcealment::Unspecified,
                jba: JitterBufferAdaptive::Adaptive,
                jb_rate: 0,
            },
            jb_nominal_ms: duration_to_field_ms(quality.target_delay),
            jb_maximum_ms: duration_to_field_ms(quality.delay),
            // §4.7.7: "For a fixed jitter buffer, this SHOULD be the same
            // as the Maximum Jitter Buffer Delay." This buffer's ceiling
            // is fixed at its own configured maximum, not the momentary
            // depth `jb_maximum_ms` reports.
            jb_abs_max_ms: self.inbound.buffer.max_delay_ms(),
        })
    }

    /// Build the compound RTCP report [`RtpSession::rtcp_due`] said was due,
    /// and schedule the next one, returning the octets written and that
    /// deadline.
    ///
    /// An SR is sent if this session has sent RTP since the last report, an
    /// RR otherwise (§6.4); either way a reception report block about the
    /// remote source is included once one is known, and an SDES with this
    /// session's own CNAME always is (§6.1). `ntp` is the wall clock at this
    /// instant, in the 64-bit form §6.4.1 asks a sender report to carry.
    ///
    /// `codec` is read only when XR VoIP Metrics was negotiated
    /// ([`StreamConfig::voip_metrics_xr`]).
    ///
    /// Under RTP/AVPF the packet is what RFC 4585 §3.5 makes the due slot:
    /// Regular (minimal or suppressed under `trr-int`) or Early with Generic
    /// NACKs, reduced-size where RFC 5506 allows. Zero octets means nothing
    /// to send.
    ///
    /// # Errors
    /// [`RtcpBuildError`], for a buffer too small. Nothing is sent when this
    /// returns an error, and on a stream without feedback nothing is
    /// scheduled either; with feedback the slot is spent, since RFC 4585's
    /// schedule moves on whether or not a packet fitted.
    pub fn build_report(
        &mut self,
        out: &mut [u8],
        now: Duration,
        ntp: u64,
        unit_interval: f64,
        codec: Option<CodecQualityModel>,
    ) -> Result<(usize, Duration), RtcpBuildError> {
        if self.awaiting_keys() {
            return Err(RtcpBuildError::NotKeyed);
        }
        let interval = self.timer.calculated_after_report(unit_interval);
        let plan = self
            .feedback
            .as_mut()
            .map(|feedback| feedback.next_packet(now, interval, unit_interval));
        let (full, regular, nacks) = match plan {
            None => (true, true, Vec::new()),
            Some(FeedbackSend::Nothing) => return Ok((0, self.next_rtcp_deadline())),
            Some(FeedbackSend::ReducedSize(nacks)) => return self.send_reduced_size(out, &nacks),
            Some(FeedbackSend::Compound {
                full,
                regular,
                nacks,
            }) => (full, regular, nacks),
        };
        let sequence = self.inbound.sequence;
        let block = self
            .inbound
            .source
            .map(|ssrc| self.inbound.rtcp.block(ssrc, &sequence, ntp));
        let reports: &[ReportBlock] = block.as_slice();
        // a minimal compound packet carries "only the mandatory information"
        // (RFC 4585 §3.1), which the extended reports are not
        let voip_metrics = (full && self.inbound.voip_metrics_xr)
            .then(|| self.voip_metrics(codec))
            .flatten();

        let items = self.report_items();
        let sdes = SourceDescriptionBuilder {
            chunks: &[ChunkBuilder {
                ssrc: self.outbound.ssrc,
                items: &items,
            }],
        };
        let report = if self.outbound.sent_since_report {
            SenderOrReceiver::Sender(SenderReportBuilder {
                ssrc: self.outbound.ssrc,
                info: SenderInfo {
                    ntp,
                    rtp_timestamp: self.media_clock(now),
                    packet_count: self.outbound.packets_sent,
                    octet_count: self.outbound.octets_sent,
                },
                reports,
            })
        } else {
            SenderOrReceiver::Receiver(ReceiverReportBuilder {
                ssrc: self.outbound.ssrc,
                reports,
            })
        };

        let mut compound = CompoundBuilder::new(report, sdes);
        if let Some(voip_metrics) = voip_metrics {
            compound = compound.with_xr(XrPacketBuilder {
                ssrc: self.outbound.ssrc,
                voip_metrics: Some(voip_metrics),
            });
        }
        let nack = [GenericNackBuilder {
            sender_ssrc: self.outbound.ssrc,
            media_ssrc: self.inbound.source.unwrap_or_default(),
            entries: &nacks,
        }];
        let feedback: &[GenericNackBuilder<'_>] = if nacks.is_empty() { &[] } else { &nack };
        let overhead = self.rtcp_overhead();
        let need = feedback
            .iter()
            .map(GenericNackBuilder::encoded_len)
            .fold(compound.encoded_len(), usize::saturating_add)
            + overhead;
        let offered = out.len();
        let room =
            Self::room(out, need, overhead).ok_or(RtcpBuildError::Short { need, got: offered })?;
        let built = if feedback.is_empty() {
            compound.write(room)?
        } else {
            write_compound_with_feedback(&compound, feedback, room)
                .map_err(|error| feedback_failed(error, need, offered))?
        };
        let written = self.protect_rtcp(out, built)?;
        // §6.3.3 counts what goes on the wire, which is the protected packet;
        // an Early packet is counted and moves nothing RFC 3550 schedules
        let mut next = if regular {
            self.outbound.sent_since_report = false;
            self.timer.sent(now, written, unit_interval)
        } else {
            self.timer.observe(written);
            self.timer.next_deadline()
        };
        if let Some(state) = self.feedback.as_mut() {
            state.sent(RtcpForm::Compound, &nacks);
            next = state.next_deadline();
        }
        Ok((written, next))
    }

    /// A reduced-size packet (RFC 5506 §4.1): the Generic NACKs alone.
    fn send_reduced_size(
        &mut self,
        out: &mut [u8],
        nacks: &[NackEntry],
    ) -> Result<(usize, Duration), RtcpBuildError> {
        let nack = [GenericNackBuilder {
            sender_ssrc: self.outbound.ssrc,
            media_ssrc: self.inbound.source.unwrap_or_default(),
            entries: nacks,
        }];
        let packet = ReducedSizeBuilder { nacks: &nack };
        let overhead = self.rtcp_overhead();
        let need = packet.encoded_len() + overhead;
        let offered = out.len();
        let room =
            Self::room(out, need, overhead).ok_or(RtcpBuildError::Short { need, got: offered })?;
        let built = packet
            .write(room)
            .map_err(|error| feedback_failed(error, need, offered))?;
        let written = self.protect_rtcp(out, built)?;
        self.timer.observe(written);
        let next = match self.feedback.as_mut() {
            Some(state) => {
                state.sent(RtcpForm::ReducedSize, nacks);
                state.next_deadline()
            }
            None => self.timer.next_deadline(),
        };
        Ok((written, next))
    }

    /// Build a BYE for this stream's own SSRC, to send on hangup, and fold
    /// its size into the schedule (§6.3.7). Always written immediately; the
    /// bookkeeping follows [`RtpSession::bye_should_back_off`]:
    ///
    /// * Past fifty members, bullet one's reset: membership collapses to this
    ///   participant.
    /// * At or below, "MAY send a BYE packet immediately": sent like any RTCP
    ///   packet (bullet three), membership unchanged.
    ///
    /// Either way the session is leaving, and from then on a received BYE
    /// counts `members` up (§6.3.7 bullet two), not down.
    ///
    /// # Errors
    /// [`RtcpBuildError`], for a buffer too small.
    pub fn send_bye(
        &mut self,
        out: &mut [u8],
        now: Duration,
        reason: &[u8],
        unit_interval: f64,
    ) -> Result<usize, RtcpBuildError> {
        if self.awaiting_keys() {
            return Err(RtcpBuildError::NotKeyed);
        }
        let cname_item = [SdesItem {
            kind: CNAME,
            text: self.cname.as_bytes(),
        }];
        let sdes = SourceDescriptionBuilder {
            chunks: &[ChunkBuilder {
                ssrc: self.outbound.ssrc,
                items: &cname_item,
            }],
        };
        let rr = ReceiverReportBuilder {
            ssrc: self.outbound.ssrc,
            reports: &[],
        };
        let bye = GoodbyeBuilder {
            sources: &[self.outbound.ssrc],
            reason,
        };
        let compound = CompoundBuilder::new(SenderOrReceiver::Receiver(rr), sdes).with_bye(bye);
        let overhead = self.rtcp_overhead();
        let need = compound.encoded_len() + overhead;
        let offered = out.len();
        let room =
            Self::room(out, need, overhead).ok_or(RtcpBuildError::Short { need, got: offered })?;
        let built = compound.write(room)?;
        let written = self.protect_rtcp(out, built)?;
        if self.timer.should_back_off_bye() {
            self.timer.leaving(now, written, unit_interval);
        } else {
            self.timer.sent_bye(now, written, unit_interval);
        }
        Ok(written)
    }

    /// Take in a compound RTCP datagram and the address it came from,
    /// whichever socket it arrived on (§6.3.3, RFC 5761 for a socket shared
    /// with RTP).
    ///
    /// The origin is checked before anything is believed: SSRCs are in the
    /// clear, so an onlooker could otherwise skew the round-trip estimate and
    /// report cadence. Only the parse comes first, so non-RTCP never latches.
    /// On a secured stream a foreign address is refused even before SRTCP,
    /// as in [`RtpSession::receive`].
    pub fn rtcp_receive<'a>(
        &mut self,
        datagram: &'a mut [u8],
        from: SocketAddr,
        now: Duration,
        ntp: u64,
    ) -> RtcpReceived<'a> {
        if !matches!(self.security, Protection::Clear) && !self.rtcp_origin_possible(from) {
            return RtcpReceived::ForeignAddress;
        }
        // what §6.3.3 folds into the report interval is the size on the wire,
        // which is the protected one
        let wire = datagram.len();
        let plain = match &mut self.security {
            Protection::Open(security) => match security.unprotect_rtcp(datagram) {
                Ok(len) => len,
                Err(error) => return RtcpReceived::Insecure(error),
            },
            // as on the RTP side: nothing arriving before the keys is
            // believed, and a report folded in from an unverified packet
            // would move this session's own report interval
            Protection::Awaited(_) => return RtcpReceived::NotKeyed,
            Protection::Clear => wire,
        };
        let datagram = datagram.get(..plain).unwrap_or_default();
        // a stream running RTP/AVPF reads the feedback in whatever arrives,
        // and a reduced-size datagram — feedback with no report in front of
        // it — only where RFC 5506 §5 says both ends agreed to it
        // (a compound one is read below like any other, and its feedback is
        // counted once its origin has been believed)
        let feedback = self
            .feedback
            .as_ref()
            .and_then(|state| ReceivedRtcp::parse_unnamed(datagram, *state.reduced_size()).ok());
        if let Some(received) = &feedback
            && received.form() == RtcpForm::ReducedSize
        {
            if !self.rtcp_origin_accepted(from) {
                return RtcpReceived::ForeignAddress;
            }
            self.timer.observe(wire);
            self.take_feedback(received);
            return RtcpReceived::Feedback;
        }
        // §A.2's checks on what arrives do not ask for a CNAME, and a browser
        // leaves it out of the reports it sends between its Regular ones
        let compound = match CompoundPacket::read(datagram) {
            Ok((compound, _)) => compound,
            Err(error) => return RtcpReceived::Malformed(error),
        };
        if !self.rtcp_origin_accepted(from) {
            return RtcpReceived::ForeignAddress;
        }
        if let Some(received) = &feedback {
            self.take_feedback(received);
        }
        // §6.3.3 folds in the size of "each compound RTCP packet received",
        // which is this one and not a datagram that failed to be one:
        // avg_rtcp_size is the numerator of §6.3.1's interval, so anything
        // counted here moves this session's own reporting cadence.
        self.timer.observe(wire);
        // §6.3.3: a recvonly or held peer is known only by its SR/RR SSRC.
        // Read before the loop so a BYE in the same compound can match it.
        if let Some(reporter) = compound.packets().find_map(|packet| match packet {
            RtcpPacket::SenderReport(sr) => Some(sr.ssrc()),
            RtcpPacket::ReceiverReport(rr) => Some(rr.ssrc()),
            RtcpPacket::Goodbye(_)
            | RtcpPacket::SourceDescription(_)
            | RtcpPacket::ExtendedReport(_)
            | RtcpPacket::Other { .. } => None,
        }) {
            self.inbound.rtcp_source = Some(reporter);
        }
        if !self.inbound.member_known {
            self.inbound.member_known = true;
            self.timer.note_member();
        }

        let mut goodbye = None;
        for packet in compound.packets() {
            match packet {
                RtcpPacket::SenderReport(sr) => {
                    if Some(sr.ssrc()) == self.inbound.source {
                        self.inbound.rtcp.on_sender_report(sr.info(), ntp);
                    }
                    self.note_report(sr.reports(), now, ntp);
                }
                RtcpPacket::ReceiverReport(rr) => self.note_report(rr.reports(), now, ntp),
                RtcpPacket::Goodbye(bye) => {
                    // `source` from RTP, or `rtcp_source` when only RTCP
                    // named the peer
                    if bye.sources().any(|ssrc| {
                        Some(ssrc) == self.inbound.source || Some(ssrc) == self.inbound.rtcp_source
                    }) {
                        // §6.3.4 removes the member (and sender) table entry
                        // "if present", so a repeated BYE must not remove it
                        // twice.
                        if !self.inbound.departed {
                            self.inbound.departed = true;
                            if self.timer.is_departing() {
                                // once leaving, §6.3.7 bullet two counts a
                                // received BYE up instead
                                self.timer.note_bye_while_departing();
                            } else {
                                self.timer.remove_member(now);
                                if self.inbound.sender_known {
                                    self.timer.remove_sender();
                                }
                            }
                        }
                        goodbye = Some(bye.reason().unwrap_or_default());
                    }
                }
                // §4.7: the block names the source it reports on in its own
                // "SSRC of source" field, and only one about this session's
                // own stream is the far end's measure of what it sent
                RtcpPacket::ExtendedReport(xr) => {
                    if let Some(block) = xr.voip_metrics()
                        && block.ssrc == self.outbound.ssrc
                    {
                        self.far_voip_metrics = Some(block);
                    }
                }
                RtcpPacket::SourceDescription(_) | RtcpPacket::Other { .. } => {}
            }
        }
        match goodbye {
            Some(reason) => RtcpReceived::Goodbye { reason },
            None => RtcpReceived::Report,
        }
    }

    /// Count the Generic NACKs in a datagram that name this session's own
    /// stream: what the far end found missing of what it was sent.
    fn take_feedback(&mut self, received: &ReceivedRtcp<'_>) {
        let ours = self.outbound.ssrc;
        let Some(state) = self.feedback.as_mut() else {
            return;
        };
        for message in received.feedback() {
            if let crate::avpf::FeedbackPacket::GenericNack(nack) = message
                && nack.media_ssrc() == ours
            {
                state.nack_received(nack.lost().count());
            }
        }
    }

    /// Whether RTCP from `from` belongs to this call, latching onto the
    /// first sender that does.
    ///
    /// The expected host is that of [`RtpSession::destination`]. Only the host
    /// is compared, since RTCP's port differs (§11) or equals RTP's (RFC
    /// 5761); after the first report the full address is pinned.
    ///
    /// Trade-off: a NATed peer on a stream with no inbound RTP (paging, hold)
    /// has its reports refused all call, costing statistics only. A latch
    /// taken before RTP arrived is dropped if RTP comes from another host.
    fn rtcp_origin_accepted(&mut self, from: SocketAddr) -> bool {
        if !self.rtcp_origin_possible(from) {
            return false;
        }
        // a latch on the expected host is `from` itself by now; one on any
        // other host was taken before RTP settled elsewhere, and gives way
        let expected = self.destination().ip();
        if self
            .inbound
            .rtcp_latch
            .is_none_or(|latched| latched.ip() != expected)
        {
            self.inbound.rtcp_latch = Some(from);
        }
        true
    }

    /// Whether [`RtpSession::rtcp_origin_accepted`] would take RTCP from
    /// `from`, without latching onto it: the latched address when the latch
    /// is on the host expected, and otherwise any port on that host.
    fn rtcp_origin_possible(&self, from: SocketAddr) -> bool {
        let expected = self.destination().ip();
        match self.inbound.rtcp_latch {
            Some(latched) if latched.ip() == expected => latched == from,
            _ => from.ip() == expected,
        }
    }

    /// Whichever of a report's blocks describes this session's own SSRC
    /// carries the round trip to whoever sent it (§6.4.1, A.3: LSR and
    /// DLSR), and what became there of the packets this end sent.
    fn note_report(
        &mut self,
        reports: impl Iterator<Item = ReportBlock>,
        now: Duration,
        arrival_ntp: u64,
    ) {
        for block in reports {
            if block.ssrc == self.outbound.ssrc {
                self.round_trip = round_trip_time(&block, arrival_ntp);
                self.far_reports = self.far_reports.saturating_add(1);
                self.far_report = Some(FarReport {
                    fraction_lost: block.fraction_lost,
                    cumulative_lost: block.cumulative_lost,
                    jitter: Duration::from_nanos(
                        u64::from(block.jitter).saturating_mul(1_000_000_000)
                            / u64::from(self.outbound.clock_rate.max(1)),
                    ),
                    arrived: now,
                });
            }
        }
    }

    /// The most recently measured round-trip time to the remote side, from
    /// the last reception report block it sent describing this session's own
    /// SSRC. `None` until one has, or if it never received an SR to measure
    /// from.
    #[must_use]
    pub const fn round_trip_time(&self) -> Option<Duration> {
        self.round_trip
    }

    /// The fraction of this session's own packets the far end lost over the
    /// interval its last report covers, in 256ths (RFC 3550 §6.4.1's
    /// "fraction lost"), and the count of reports so far, to tell a new one
    /// from a re-read. `None` until the first.
    #[must_use]
    pub fn far_loss(&self) -> Option<(u8, u64)> {
        self.far_report
            .map(|report| (report.fraction_lost, self.far_reports))
    }

    /// What the far end's last report said of this session's own packets:
    /// their loss and their jitter on the way there. `None` until the first,
    /// and for as long as the far end sends no RTCP.
    #[must_use]
    pub const fn far_report(&self) -> Option<FarReport> {
        self.far_report
    }

    /// What the far end measured of the audio this session sent it: the last
    /// RFC 3611 §4.7 VoIP Metrics block it sent whose "SSRC of source" is
    /// this session's own ([`RtpSession::local_ssrc`]). `None` until one
    /// has arrived, which a far end that does not send RTCP XR never sends;
    /// this session's own measure of what it receives is
    /// [`RtpSession::voip_metrics`].
    #[must_use]
    pub const fn far_voip_metrics(&self) -> Option<VoipMetricsBlock> {
        self.far_voip_metrics
    }

    /// When the next periodic RTCP report is scheduled, without the side
    /// effect [`RtpSession::rtcp_due`] has of updating `pmembers` — for a
    /// caller that only wants to know, such as arming a wakeup timer.
    #[must_use]
    pub fn next_rtcp_deadline(&self) -> Duration {
        match self.feedback.as_ref() {
            Some(feedback) => feedback.next_deadline(),
            None => self.timer.next_deadline(),
        }
    }

    /// Whether §6.3.7's BYE backoff would apply if this session left the
    /// call right now: "a participant MUST execute the following algorithm
    /// if the number of members is more than 50 when the participant
    /// chooses to leave." [`RtpSession::send_bye`] sends immediately either
    /// way; a two-party call never reaches the threshold.
    #[must_use]
    pub fn bye_should_back_off(&self) -> bool {
        self.timer.should_back_off_bye()
    }
}

#[cfg(test)]
mod tests {
    use std::net::SocketAddr;
    use std::time::Duration;

    use super::{
        Discard, Received, RtcpReceived, RtpSession, STILL_THERE, StreamConfig, TAKEN_OVER,
    };
    use crate::dtmf::{EventReceiver, EventReport, Outcome, Outgoing, Reported};
    use crate::playout::{Activity, BufferConfig, Frame, Pull};
    use crate::rtcp::{
        CNAME, ChunkBuilder, CompoundBuilder, CompoundPacket, GoodbyeBuilder,
        ReceiverReportBuilder, ReportBlock, RtcpBuildError, RtcpPacket, SdesItem, SenderOrReceiver,
        SourceDescriptionBuilder,
    };
    use crate::rtcp_timer::Due;
    use crate::rtcp_xr::{
        JitterBufferAdaptive, PacketLossConcealment, RxConfig, UNAVAILABLE, VoipMetricsBlock,
        XrPacketBuilder,
    };
    use crate::srtp::{Master, Policy, Security, SrtpError, Suite};
    use crate::wire::{BuildError, PacketBuilder, PacketError, RtpHeader, RtpPacket};

    const PEER: &str = "198.51.100.7:16384";
    /// The peer's RTCP port: the RTP one plus one, as RFC 3550 §11 pairs
    /// them, so its reports arrive from a port its audio never uses.
    const PEER_RTCP: &str = "198.51.100.7:16385";
    /// Where the answer said the peer is, which is not where its packets
    /// come from: a NAT rewrote the address on the way out, as one usually
    /// has.
    const SIGNALLED: &str = "192.0.2.10:5004";
    /// The RTCP port beside it, for a peer nothing rewrote.
    const SIGNALLED_RTCP: &str = "192.0.2.10:5005";
    const IMPOSTOR: &str = "203.0.113.9:40000";

    fn addr(text: &str) -> SocketAddr {
        text.parse().expect("a socket address")
    }

    fn config() -> StreamConfig {
        StreamConfig {
            ssrc: 0x0102_0304,
            payload_type: 8,
            accepted: [0_u8, 8].into_iter().collect(),
            clock_rate: 8000,
            sequence: 1000,
            timestamp: 500_000,
            remote: addr(SIGNALLED),
            silence_suppression: true,
            playout: BufferConfig {
                depth: 8,
                packet_samples: 160,
                min_delay: 1,
                start_delay: 1,
                max_delay: 4,
            },
            cname: "tester@203.0.113.1".to_string(),
            rtcp_bandwidth: 800.0,
            voip_metrics_xr: false,
        }
    }

    fn session() -> RtpSession {
        RtpSession::new(&config(), 0.5)
    }

    /// A packet from the far end, with the sequence number in the payload.
    fn datagram(ssrc: u32, sequence: u16, payload_type: u8) -> Vec<u8> {
        let header = RtpHeader {
            marker: false,
            payload_type,
            sequence,
            timestamp: u32::from(sequence).wrapping_mul(160),
            ssrc,
        };
        let payload = sequence.to_be_bytes();
        let mut out = vec![0; 32];
        let n = PacketBuilder::new(header, &payload)
            .write(&mut out)
            .expect("room");
        out.truncate(n);
        out
    }

    /// Two packets in a row, which is what A.1 asks for before a source counts.
    fn establish(session: &mut RtpSession, ssrc: u32, from: SocketAddr) -> u16 {
        assert_eq!(
            session.receive(&mut datagram(ssrc, 100, 8), from, Duration::ZERO),
            Received::Dropped(Discard::Probation)
        );
        assert_eq!(
            session.receive(&mut datagram(ssrc, 101, 8), from, Duration::ZERO),
            Received::Queued
        );
        102
    }

    /// One SDES chunk naming `ssrc` with only a CNAME, the least a compound
    /// packet arriving from a peer needs to be accepted.
    fn cname_chunk(ssrc: u32) -> ChunkBuilder<'static> {
        const ITEMS: &[SdesItem<'static>] = &[SdesItem {
            kind: CNAME,
            text: b"peer@198.51.100.7",
        }];
        ChunkBuilder { ssrc, items: ITEMS }
    }

    /// A compound RR sent by `ssrc`, carrying one block about this session's
    /// own SSRC with the LSR and DLSR of §6.4.1 Figure 2's worked example,
    /// where A - LSR - DLSR comes to 6.125 seconds. This is the packet that
    /// sets the round-trip estimate.
    fn round_trip_report(out: &mut [u8], ssrc: u32) -> usize {
        let block = ReportBlock {
            ssrc: 0x0102_0304,
            last_sr: 0xb705_2000,
            delay_since_last_sr: 0x0005_4000,
            ..ReportBlock::default()
        };
        let rr = ReceiverReportBuilder {
            ssrc,
            reports: &[block],
        };
        let sdes = SourceDescriptionBuilder {
            chunks: &[cname_chunk(ssrc)],
        };
        CompoundBuilder::new(SenderOrReceiver::Receiver(rr), sdes)
            .write(out)
            .expect("room")
    }

    /// A compound RTCP packet from `ssrc`, carrying only its own CNAME and a
    /// BYE naming `ssrc`, the shape a hangup produces.
    fn goodbye_packet(out: &mut [u8], ssrc: u32, reason: &[u8]) -> usize {
        let rr = ReceiverReportBuilder { ssrc, reports: &[] };
        let sdes = SourceDescriptionBuilder {
            chunks: &[cname_chunk(ssrc)],
        };
        let bye = GoodbyeBuilder {
            sources: &[ssrc],
            reason,
        };
        CompoundBuilder::new(SenderOrReceiver::Receiver(rr), sdes)
            .with_bye(bye)
            .write(out)
            .expect("room")
    }

    /// The telephone-event payload type this call negotiated: dynamic, as
    /// RFC 4733 §2.1 requires, and nothing like the audio one beside it.
    const EVENT_PT: u8 = 101;

    /// One event packet, as far as the wire is concerned.
    fn event_packet(session: &mut RtpSession, outgoing: Outgoing) -> Vec<u8> {
        let mut out = vec![0; 64];
        let n = session
            .send_event(outgoing, EVENT_PT, &mut out)
            .expect("room");
        out.truncate(n);
        out
    }

    /// A whole digit, driven the way §2.5.1 asks: two updates while it is held
    /// down, then the final packet three times over (§2.5.1.4). Twenty
    /// milliseconds apart at eight kilohertz, so the digit lasts 480 ticks.
    fn digit(session: &mut RtpSession, event: u8, volume: u8) -> Vec<Vec<u8>> {
        let mut sender = session.start_event(event, volume);
        let mut packets = vec![
            event_packet(session, sender.update(160)),
            event_packet(session, sender.update(320)),
            event_packet(session, sender.end(480)),
        ];
        while let Some(again) = sender.retransmit() {
            packets.push(event_packet(session, again));
        }
        packets
    }

    /// What a receiver downstream of the jitter buffer sees for a datagram
    /// this session wrote.
    fn frame(datagram: &[u8]) -> Frame<'_> {
        let packet = RtpPacket::parse(datagram).expect("a packet");
        Frame {
            sequence: packet.header().sequence,
            timestamp: packet.header().timestamp,
            payload_type: packet.header().payload_type,
            marker: packet.header().marker,
            payload: packet.payload(),
        }
    }

    #[test]
    fn the_stream_latches_onto_the_source_of_the_first_packet_it_believes() {
        let mut session = session();
        assert_eq!(session.latched(), None);
        assert_eq!(
            session.destination(),
            addr(SIGNALLED),
            "until a packet arrives, the answer is all there is to go on"
        );

        session.receive(&mut datagram(7, 100, 8), addr(PEER), Duration::ZERO);
        assert_eq!(session.latched(), Some(addr(PEER)));
        assert_eq!(
            session.destination(),
            addr(PEER),
            "and after it, where the packets actually come from"
        );
    }

    #[test]
    fn a_packet_from_another_address_after_latching_is_dropped_not_merged() {
        let mut session = session();
        let next = establish(&mut session, 7, addr(PEER));

        assert_eq!(
            session.receive(&mut datagram(7, next, 8), addr(IMPOSTOR), Duration::ZERO),
            Received::Dropped(Discard::ForeignAddress)
        );
        assert_eq!(
            session.latched(),
            Some(addr(PEER)),
            "the latch does not move"
        );
        assert_eq!(session.destination(), addr(PEER));
        assert_eq!(
            session.quality().received,
            1,
            "nothing of it reached the buffer"
        );

        // and the real peer carries on unaffected
        assert_eq!(
            session.receive(&mut datagram(7, next, 8), addr(PEER), Duration::ZERO),
            Received::Queued
        );
    }

    #[test]
    fn a_following_latch_moves_with_the_far_end_and_holds_again_when_told() {
        let mut session = session();
        let next = establish(&mut session, 7, addr(PEER));
        session.set_following(true);

        // the same source from another address is taken, and moves the latch
        assert_eq!(
            session.receive(&mut datagram(7, next, 8), addr(IMPOSTOR), Duration::ZERO),
            Received::Queued
        );
        assert_eq!(session.latched(), Some(addr(IMPOSTOR)));
        // but only a packet that passed: one with a payload type nobody
        // agreed to leaves it where it is
        assert_eq!(
            session.receive(&mut datagram(7, next + 1, 99), addr(PEER), Duration::ZERO),
            Received::Dropped(Discard::PayloadType(99))
        );
        assert_eq!(session.latched(), Some(addr(IMPOSTOR)));
        assert_eq!(
            session.receive(&mut datagram(7, next + 1, 8), addr(PEER), Duration::ZERO),
            Received::Queued
        );
        assert_eq!(session.latched(), Some(addr(PEER)));

        // held again, the latch stays where the last packet put it
        session.set_following(false);
        assert_eq!(
            session.receive(
                &mut datagram(7, next + 2, 8),
                addr(IMPOSTOR),
                Duration::ZERO
            ),
            Received::Dropped(Discard::ForeignAddress)
        );
        assert_eq!(session.latched(), Some(addr(PEER)));
    }

    /// Following moves the latch only for a packet the stream took: one that
    /// passed the source and sequence checks too, not only the ones before
    /// the latch. Otherwise a stranger who cannot know the far end's SSRC
    /// still moves the latch with a packet that is then refused, and a
    /// replayed copy of the far end's own packet does the same.
    #[test]
    fn a_following_latch_is_not_moved_by_a_packet_the_stream_refuses() {
        let mut session = session();
        let next = establish(&mut session, 7, addr(PEER));
        session.set_following(true);

        assert_eq!(
            session.receive(&mut datagram(8, next, 8), addr(IMPOSTOR), Duration::ZERO),
            Received::Dropped(Discard::SecondSource(8))
        );
        assert_eq!(session.latched(), Some(addr(PEER)));
        assert_eq!(
            session.receive(
                &mut datagram(7, next - 1, 8),
                addr(IMPOSTOR),
                Duration::ZERO
            ),
            Received::Dropped(Discard::Duplicate)
        );
        assert_eq!(session.latched(), Some(addr(PEER)));

        // and what the stream does take still moves it
        assert_eq!(
            session.receive(&mut datagram(7, next, 8), addr(IMPOSTOR), Duration::ZERO),
            Received::Queued
        );
        assert_eq!(session.latched(), Some(addr(IMPOSTOR)));
    }

    #[test]
    fn a_second_source_is_reported_until_it_persists_and_the_application_may_follow_it_sooner() {
        let mut session = session();
        let next = establish(&mut session, 7, addr(PEER));
        assert_eq!(session.remote_ssrc(), Some(7));

        // same address, different SSRC, one packet of it: reported, not
        // mixed in, and not yet taken for the far end's stream
        assert_eq!(
            session.receive(&mut datagram(9, next, 8), addr(PEER), Duration::ZERO),
            Received::Dropped(Discard::SecondSource(9))
        );
        assert_eq!(session.remote_ssrc(), Some(7));

        // the application decides, because only the signalling knows whether
        // the far end was replaced
        session.follow(9);
        assert_eq!(session.remote_ssrc(), Some(9));
        assert_eq!(
            session.receive(&mut datagram(7, next, 8), addr(PEER), Duration::ZERO),
            Received::Dropped(Discard::SecondSource(7))
        );
        establish(&mut session, 9, addr(PEER));
    }

    /// A PBX bridging two calls' RTP itself: a packet of its own, then the
    /// other end's stream forwarded under that end's SSRC from the same
    /// address. Three in a row, in sequence, and the stream starts again
    /// under it, through probation like any new source.
    #[test]
    fn a_second_source_that_keeps_sending_from_the_latched_address_is_followed() {
        let mut session = session();
        establish(&mut session, 7, addr(PEER));

        for sequence in 500..500 + u16::from(TAKEN_OVER) - 1 {
            assert_eq!(
                session.receive(&mut datagram(9, sequence, 8), addr(PEER), Duration::ZERO),
                Received::Dropped(Discard::SecondSource(9))
            );
            assert_eq!(session.remote_ssrc(), Some(7));
        }
        let taking = 500 + u16::from(TAKEN_OVER) - 1;
        assert_eq!(
            session.receive(&mut datagram(9, taking, 8), addr(PEER), Duration::ZERO),
            Received::Dropped(Discard::Probation),
            "the run that takes the stream over starts it as a fresh source"
        );
        assert_eq!(session.remote_ssrc(), Some(9));
        assert_eq!(
            session.receive(&mut datagram(9, taking + 1, 8), addr(PEER), Duration::ZERO),
            Received::Queued
        );

        // and the source it left is the second one now
        assert_eq!(
            session.receive(&mut datagram(7, 200, 8), addr(PEER), Duration::ZERO),
            Received::Dropped(Discard::SecondSource(7))
        );
        assert_eq!(session.remote_ssrc(), Some(9));
    }

    #[test]
    fn a_single_stray_packet_from_another_source_is_still_discarded() {
        let mut session = session();
        let mut next = establish(&mut session, 7, addr(PEER));

        assert_eq!(
            session.receive(&mut datagram(9, 900, 8), addr(PEER), Duration::ZERO),
            Received::Dropped(Discard::SecondSource(9))
        );
        // the known source goes on, and the count the stray started is gone
        assert_eq!(
            session.receive(&mut datagram(7, next, 8), addr(PEER), Duration::ZERO),
            Received::Queued
        );
        next += 1;
        for sequence in 901..901 + u16::from(TAKEN_OVER) - 1 {
            assert_eq!(
                session.receive(&mut datagram(9, sequence, 8), addr(PEER), Duration::ZERO),
                Received::Dropped(Discard::SecondSource(9))
            );
        }
        assert_eq!(session.remote_ssrc(), Some(7));
        assert_eq!(
            session.receive(&mut datagram(7, next, 8), addr(PEER), Duration::ZERO),
            Received::Queued
        );
    }

    #[test]
    fn a_second_source_out_of_sequence_never_takes_the_stream_over() {
        let mut session = session();
        establish(&mut session, 7, addr(PEER));
        for sequence in [500, 600, 700, 800, 900] {
            assert_eq!(
                session.receive(&mut datagram(9, sequence, 8), addr(PEER), Duration::ZERO),
                Received::Dropped(Discard::SecondSource(9))
            );
        }
        assert_eq!(session.remote_ssrc(), Some(7));
    }

    #[test]
    fn two_sources_taking_turns_do_not_flap() {
        let mut session = session();
        let next = establish(&mut session, 7, addr(PEER));
        for step in 0..20u16 {
            assert_eq!(
                session.receive(&mut datagram(9, 300 + step, 8), addr(PEER), Duration::ZERO),
                Received::Dropped(Discard::SecondSource(9))
            );
            assert_eq!(
                session.receive(&mut datagram(7, next + step, 8), addr(PEER), Duration::ZERO),
                Received::Queued
            );
            assert_eq!(session.remote_ssrc(), Some(7));
        }
    }

    #[test]
    fn packets_the_buffer_threw_out_cost_the_call_its_rating() {
        // two calls that received the same forty-eight packets from a clean
        // network: one earpiece kept up with them, the other stopped pulling
        // and the buffer pushed the oldest out to make room for the newest.
        // RFC 3611 §4.7.1: loss and discard "have equal effect on the
        // quality of the voice stream"
        let g711 = Some(crate::emodel::codec_quality_model(
            crate::emodel::CodecFamily::G711,
        ));
        let mut kept_up = session();
        let mut stalled = session();
        let next = establish(&mut kept_up, 7, addr(PEER));
        establish(&mut stalled, 7, addr(PEER));
        for step in 0..48_u16 {
            let sequence = next + step;
            kept_up.receive(&mut datagram(7, sequence, 8), addr(PEER), Duration::ZERO);
            kept_up.pull(Activity::Speech);
            stalled.receive(&mut datagram(7, sequence, 8), addr(PEER), Duration::ZERO);
        }
        while matches!(stalled.pull(Activity::Speech), Pull::Packet(_)) {}
        assert!(stalled.quality().discarded_overflow >= 40);

        let clean = kept_up.voip_metrics(g711).expect("a source");
        let overflowed = stalled.voip_metrics(g711).expect("a source");
        assert_eq!(overflowed.loss_rate, 0, "the network lost nothing");
        assert!(overflowed.discard_rate > 128, "most of it was thrown out");
        assert!(
            overflowed.r_factor + 30 < clean.r_factor,
            "R {} against {} for the same call heard whole",
            overflowed.r_factor,
            clean.r_factor
        );
        assert!(overflowed.mos_lq < clean.mos_lq);
    }

    #[test]
    fn the_end_system_delay_is_the_buffers_nominal_delay_and_a_packet() {
        // RFC 3611 §4.7.3: "the nominal value of the jitter buffer delay
        // plus the accumulation/encoding and decoding / playout delay"
        let mut session = session();
        establish(&mut session, 7, addr(PEER));
        assert!(session.quality().delay > Duration::ZERO, "packets are held");

        let block = session.voip_metrics(None).expect("a source");
        assert!(block.jb_nominal_ms > 0);
        assert_eq!(block.end_system_delay_ms, block.jb_nominal_ms + 20);
    }

    #[test]
    fn the_end_system_delay_counts_in_the_delay_the_call_is_rated_on() {
        // G.107's Id is rated on the mouth-to-ear delay, which a jitter
        // buffer's wait is part of: half a 399 ms round trip alone sits
        // under what the buffer and the packet add to it
        let g711 = Some(crate::emodel::codec_quality_model(
            crate::emodel::CodecFamily::G711Concealed,
        ));
        let mut session = session();
        establish(&mut session, 7, addr(PEER));
        let mut incoming = [0_u8; 256];
        let n = round_trip_report(&mut incoming, 99);
        // A - LSR - DLSR = 0x6666 in 1/65536 s
        let arrival_ntp = 0xb70a_c666_u64 << 16;
        session.rtcp_receive(
            &mut incoming[..n],
            addr(PEER_RTCP),
            Duration::ZERO,
            arrival_ntp,
        );

        let block = session.voip_metrics(g711).expect("a source");
        assert_eq!(block.round_trip_delay_ms, 399);
        let network_only = crate::emodel::evaluate(crate::emodel::EModelInputs {
            one_way_delay_ms: u32::from(block.round_trip_delay_ms) / 2,
            packet_loss_percent: 0.0,
            burst_ratio: crate::emodel::BurstRatio::RANDOM,
            codec: g711,
        });
        assert!(
            block.r_factor < network_only.r_factor,
            "R {} with the end system's delay, {} without",
            block.r_factor,
            network_only.r_factor
        );
        assert_eq!(
            block.mos_lq, network_only.mos_lq,
            "listening quality excludes delay"
        );
    }

    #[test]
    fn the_one_way_delay_takes_both_ends_end_system_delays() {
        assert_eq!(super::one_way_symmetric_delay_ms(400, 40, 60), 250);
        assert_eq!(super::one_way_symmetric_delay_ms(399, 40, 0), 219);
        assert_eq!(
            super::one_way_symmetric_delay_ms(u16::MAX, u16::MAX, u16::MAX),
            3 * u32::from(u16::MAX) / 2
        );
    }

    #[test]
    fn a_new_source_is_rated_on_its_own_packets_and_not_the_last_ones() {
        // RFC 3611 §4.7.1's rates are the fraction of packets "from the
        // source ... since the beginning of reception", and the block names
        // the source it describes: what the buffer threw out of the old
        // source's stream is not the new one's to answer for
        for change in [
            RtpSession::follow as fn(&mut RtpSession, u32),
            |session, _| {
                session.resync();
            },
        ] {
            let mut session = session();
            let next = establish(&mut session, 7, addr(PEER));
            for step in 0..24_u16 {
                session.receive(&mut datagram(7, next + step, 8), addr(PEER), Duration::ZERO);
            }
            while matches!(session.pull(Activity::Speech), Pull::Packet(_)) {}
            let before = session.voip_metrics(None).expect("a source");
            assert!(before.discard_rate > 0, "the old source overflowed");

            change(&mut session, 9);
            let next = establish(&mut session, 9, addr(PEER));
            for step in 0..24_u16 {
                session.receive(&mut datagram(9, next + step, 8), addr(PEER), Duration::ZERO);
                assert!(matches!(session.pull(Activity::Speech), Pull::Packet(_)));
            }
            let after = session.voip_metrics(None).expect("a source");
            assert_eq!(after.ssrc, 9);
            assert_eq!((after.loss_rate, after.discard_rate), (0, 0));
        }
    }

    /// One packet from the far end with its timing chosen by the test.
    fn timed(ssrc: u32, sequence: u16, timestamp: u32, marker: bool) -> Vec<u8> {
        let header = RtpHeader {
            marker,
            payload_type: 8,
            sequence,
            timestamp,
            ssrc,
        };
        let payload = sequence.to_be_bytes();
        let mut out = vec![0; 32];
        let n = PacketBuilder::new(header, &payload)
            .write(&mut out)
            .expect("room");
        out.truncate(n);
        out
    }

    /// The jitter the next reception report block would carry, in timestamp
    /// ticks, and the one the buffer measured, for the source being heard.
    fn jitter_now(session: &mut RtpSession) -> (u32, Duration) {
        let ssrc = session.remote_ssrc().expect("a source");
        let inbound = &mut session.inbound;
        let block = inbound.rtcp.block(ssrc, &inbound.sequence, 0);
        (block.jitter, inbound.buffer.quality().jitter)
    }

    /// Ten milliseconds, and the same at eight kilohertz.
    const PLAUSIBLE: Duration = Duration::from_millis(10);
    const PLAUSIBLE_TICKS: u32 = 80;

    /// A far end on a clean path that sends three digits as RFC 4733 events
    /// on payload type 101, under the audio's SSRC and in its sequence
    /// space: the audio pauses, each digit goes out as four updates every 20
    /// ms carrying the instant it began (§2.2.1) and three copies of its end
    /// (§2.5.1.4), then the audio picks up where the digit ended. Returns
    /// what each pull said, as (lost, jitter the buffer measured).
    fn digits_on_a_clean_path(session: &mut RtpSession) -> Vec<(u64, Duration)> {
        let mut sequence = 1000_u16;
        let mut timestamp = 0x1234_0000_u32;
        let mut now = Duration::ZERO;
        let mut seen = Vec::new();
        let audio = |session: &mut RtpSession, sequence: &mut u16, timestamp: &mut u32, now| {
            session.receive(&mut timed(7, *sequence, *timestamp, false), addr(PEER), now);
            *sequence = sequence.wrapping_add(1);
            *timestamp = timestamp.wrapping_add(160);
        };
        for digit in 0..3_u8 {
            for _ in 0..50 {
                audio(session, &mut sequence, &mut timestamp, now);
                session.pull(Activity::Speech);
                seen.push((session.quality().lost, session.quality().jitter));
                now += Duration::from_millis(20);
            }
            let began = timestamp;
            let mut reports: Vec<(EventReport, bool)> = (1..=4_u16)
                .map(|update| {
                    let report = EventReport {
                        event: digit,
                        end: false,
                        volume: 10,
                        duration: 160 * update,
                    };
                    (report, update == 1)
                })
                .collect();
            let end = EventReport {
                event: digit,
                end: true,
                volume: 10,
                duration: 800,
            };
            reports.extend([(end, false), (end, false), (end, false)]);
            for (report, marker) in reports {
                let mut payload = [0_u8; super::EVENT_LEN];
                report.write(&mut payload).expect("room");
                let header = RtpHeader {
                    marker,
                    payload_type: EVENT_PT,
                    sequence,
                    timestamp: began,
                    ssrc: 7,
                };
                let mut out = vec![0; 32];
                let n = PacketBuilder::new(header, &payload)
                    .write(&mut out)
                    .expect("room");
                out.truncate(n);
                session.receive(&mut out, addr(PEER), now);
                sequence = sequence.wrapping_add(1);
                session.pull(Activity::Speech);
                seen.push((session.quality().lost, session.quality().jitter));
                now += Duration::from_millis(20);
            }
            // seven packets of 20 ms went by: the audio clock ran through them
            timestamp = began.wrapping_add(7 * 160);
        }
        for _ in 0..50 {
            audio(session, &mut sequence, &mut timestamp, now);
            session.pull(Activity::Speech);
            seen.push((session.quality().lost, session.quality().jitter));
            now += Duration::from_millis(20);
        }
        seen
    }

    #[test]
    fn named_events_on_the_audios_source_are_neither_loss_nor_path_jitter() {
        let mut config = config();
        config.accepted = [8_u8, EVENT_PT].into_iter().collect();
        let mut session = RtpSession::new(&config, 0.5);
        for (pull, (lost, jitter)) in digits_on_a_clean_path(&mut session).into_iter().enumerate() {
            assert_eq!(lost, 0, "pull {pull}: a digit's packets read as loss");
            // RFC 4733 §2.2.1: an event's packets all carry the instant it
            // began, so each one after the first arrives later against it
            // without the path having moved at all
            assert_eq!(
                jitter,
                Duration::ZERO,
                "pull {pull}: a digit read as jitter on a clean path"
            );
        }
        let inbound = &mut session.inbound;
        let block = inbound.rtcp.block(7, &inbound.sequence, 0);
        assert_eq!((block.fraction_lost, block.cumulative_lost), (0, 0));
        // §2.5.2.2: "The receiver MUST calculate jitter for RTCP receiver
        // reports based on all packets with a given timestamp", so the
        // report's figure is the one that sees the digits
        assert!(block.jitter > 0, "the report left the event packets out");
    }

    #[test]
    fn a_digit_under_a_payload_type_this_end_did_not_plan_is_not_loss() {
        // the far end sends its events under a number this end's
        // description did not give them: §5.1 has the receiver ignore what
        // they carry, and they are still the source's packets, numbered so
        // "to permit the receiver to detect lost packets" (RFC 4733
        // §2.5.1.6)
        let mut session = session();
        assert!(!config().accepted.contains(EVENT_PT));
        let seen = digits_on_a_clean_path(&mut session);
        for (pull, (lost, jitter)) in seen.into_iter().enumerate() {
            assert_eq!(lost, 0, "pull {pull}: an ignored packet read as loss");
            assert_eq!(jitter, Duration::ZERO, "pull {pull}");
        }
        let inbound = &mut session.inbound;
        let block = inbound.rtcp.block(7, &inbound.sequence, 0);
        assert_eq!((block.fraction_lost, block.cumulative_lost), (0, 0));
        let metrics = session.voip_metrics(None).expect("a source");
        assert_eq!((metrics.loss_rate, metrics.discard_rate), (0, 0));
        assert_eq!(
            session.quality().received,
            3 * 50 + 3 * 7 + 50 - 1,
            "every packet but the one on probation"
        );
        // and what they carry is still not taken in
        let mut out = timed(7, 2000, 0, false);
        out[1] = EVENT_PT;
        assert_eq!(
            session.receive(&mut out, addr(PEER), Duration::ZERO),
            Received::Dropped(Discard::PayloadType(EVENT_PT))
        );
    }

    #[test]
    fn a_payload_type_this_end_did_not_plan_counts_for_nobody_but_the_source() {
        // the same packet from another SSRC, or from an address the stream
        // is not latched to, says nothing about the source's sequence
        let mut session = session();
        let next = establish(&mut session, 7, addr(PEER));
        let mut stranger = timed(9, next, 0, false);
        stranger[1] = EVENT_PT;
        session.receive(&mut stranger, addr(PEER), Duration::ZERO);
        let mut elsewhere = timed(7, next, 0, false);
        elsewhere[1] = EVENT_PT;
        session.set_following(true);
        session.receive(&mut elsewhere, addr(IMPOSTOR), Duration::ZERO);
        session.set_following(false);
        assert_eq!(session.quality().received, 1);
        assert_eq!(
            session.receive(&mut datagram(7, next + 1, 8), addr(PEER), Duration::ZERO),
            Received::Queued
        );
        let inbound = &mut session.inbound;
        let block = inbound.rtcp.block(7, &inbound.sequence, 0);
        assert_eq!(block.cumulative_lost, 1, "the sequence number never came");
    }

    #[test]
    fn the_same_source_on_a_new_timestamp_base_keeps_its_jitter_in_milliseconds() {
        // a PBX moving the call from early media to the answered channel
        // under the same SSRC and sequence numbers, the first packet on the
        // new base with or without a marker
        for (jump, marker) in [
            (1_190_000_000_u32, false),
            (1_190_000_000, true),
            (94_000_000, false),
            (3_000_000_000, true),
        ] {
            let mut session = session();
            let mut timestamp = 0x1357_9bdf_u32;
            for step in 0..300_u16 {
                if step == 150 {
                    timestamp = timestamp.wrapping_add(jump);
                }
                // a path that holds every other packet back by two
                // milliseconds, so there is some jitter to keep
                let wobble = Duration::from_millis(u64::from(step % 2) * 2);
                let at = Duration::from_millis(20) * u32::from(step) + wobble;
                let opens = marker && step == 150;
                session.receive(&mut timed(7, 1000 + step, timestamp, opens), addr(PEER), at);
                session.pull(Activity::Speech);
                timestamp = timestamp.wrapping_add(160);
                if step < 2 {
                    continue;
                }
                let (reported, measured) = jitter_now(&mut session);
                assert!(
                    reported < PLAUSIBLE_TICKS && measured < PLAUSIBLE,
                    "jump {jump}, marker {marker}, packet {step}: {reported} ticks reported, \
                     {measured:?} measured"
                );
            }
        }
    }

    #[test]
    fn a_new_source_mid_call_starts_its_own_jitter_estimate() {
        // §6.4.1 keeps the jitter of "source SSRC_n": a second source with
        // its own random timestamp base, on the same port, starts from
        // nothing rather than from the first one's figure or its timeline
        let mut session = session();
        let mut at = Duration::ZERO;
        for step in 0..150_u16 {
            let late = Duration::from_millis(u64::from(step % 2) * 6);
            let timestamp = 0x1357_9bdf_u32.wrapping_add(u32::from(step) * 160);
            session.receive(
                &mut timed(7, 1000 + step, timestamp, false),
                addr(PEER),
                at + late,
            );
            session.pull(Activity::Speech);
            at += Duration::from_millis(20);
        }
        let (_, carried) = jitter_now(&mut session);
        assert!(carried > Duration::from_millis(2), "the first path jitters");

        let mut heard = false;
        for step in 0..150_u16 {
            let timestamp = 0xdead_beef_u32.wrapping_add(u32::from(step) * 160);
            let received = session.receive(
                &mut timed(9, 40_000 + step, timestamp, false),
                addr(PEER),
                at,
            );
            session.pull(Activity::Speech);
            at += Duration::from_millis(20);
            if received != Received::Queued {
                continue;
            }
            let (reported, measured) = jitter_now(&mut session);
            if !heard {
                heard = true;
                assert_eq!(session.remote_ssrc(), Some(9));
                assert_eq!(
                    (reported, measured),
                    (0, Duration::ZERO),
                    "the new source's first packet inherited an estimate"
                );
            }
            assert!(
                reported < PLAUSIBLE_TICKS && measured < PLAUSIBLE,
                "packet {step} of the new source: {reported} ticks reported, {measured:?} measured"
            );
        }
        assert!(heard, "the new source was never taken");
        // A.1: its sequence numbers are counted from its own first packet,
        // so nothing of the first source's numbering reads as loss
        let inbound = &mut session.inbound;
        let block = inbound.rtcp.block(9, &inbound.sequence, 0);
        assert_eq!((block.fraction_lost, block.cumulative_lost), (0, 0));
        let metrics = session.voip_metrics(None).expect("a source");
        assert_eq!(metrics.loss_rate, 0);
    }

    #[test]
    fn resync_takes_whichever_source_arrives_next() {
        let mut session = session();
        establish(&mut session, 7, addr(PEER));
        session.resync();
        assert_eq!(session.remote_ssrc(), None);
        establish(&mut session, 4242, addr(PEER));
        assert_eq!(session.remote_ssrc(), Some(4242));
    }

    #[test]
    fn a_payload_type_nobody_negotiated_is_ignored() {
        // §5.1: "A receiver MUST ignore packets with payload types that it
        // does not understand"
        let mut session = session();
        assert_eq!(
            session.receive(&mut datagram(7, 100, 96), addr(PEER), Duration::ZERO),
            Received::Dropped(Discard::PayloadType(96))
        );
        assert_eq!(
            session.latched(),
            None,
            "and it is not the packet a stream latches onto"
        );
    }

    #[test]
    fn a_datagram_that_is_not_a_packet_never_gets_as_far_as_the_latch() {
        let mut session = session();
        assert_eq!(
            session.receive(&mut b"not rtp".to_owned(), addr(IMPOSTOR), Duration::ZERO),
            Received::Dropped(Discard::Malformed(PacketError::TooShort { got: 7 }))
        );
        assert_eq!(session.latched(), None);
    }

    #[test]
    fn the_first_packet_of_a_new_source_is_not_believed_on_its_own() {
        // RFC 3550 A.1: two in a row before a source counts
        let mut session = session();
        assert_eq!(
            session.receive(&mut datagram(7, 100, 8), addr(PEER), Duration::ZERO),
            Received::Dropped(Discard::Probation)
        );
        assert!(matches!(session.pull(Activity::Speech), Pull::Empty));
        assert_eq!(
            session.receive(&mut datagram(7, 101, 8), addr(PEER), Duration::ZERO),
            Received::Queued
        );
    }

    #[test]
    fn a_sequence_number_from_nowhere_is_refused_until_it_repeats() {
        let mut session = session();
        let next = establish(&mut session, 7, addr(PEER));
        assert_eq!(
            session.receive(&mut datagram(7, 40000, 8), addr(PEER), Duration::ZERO),
            Received::Dropped(Discard::BadSequence)
        );
        // the second one says the far end restarted, and the stream follows it
        assert_eq!(
            session.receive(&mut datagram(7, 40001, 8), addr(PEER), Duration::ZERO),
            Received::Queued
        );
        assert_eq!(
            session.receive(&mut datagram(7, next, 8), addr(PEER), Duration::ZERO),
            Received::Dropped(Discard::BadSequence),
            "the old numbering is gone with the stream it belonged to"
        );
    }

    #[test]
    fn a_repeated_packet_is_dropped_and_a_late_one_is_told_apart_from_it() {
        let mut session = session();
        let next = establish(&mut session, 7, addr(PEER));
        assert_eq!(
            session.receive(&mut datagram(7, next, 8), addr(PEER), Duration::ZERO),
            Received::Queued
        );
        assert_eq!(
            session.receive(&mut datagram(7, next, 8), addr(PEER), Duration::ZERO),
            Received::Dropped(Discard::Duplicate)
        );

        while matches!(
            session.pull(Activity::Speech),
            Pull::Packet(_) | Pull::Conceal
        ) {}
        assert_eq!(
            session.receive(&mut datagram(7, next, 8), addr(PEER), Duration::ZERO),
            Received::Dropped(Discard::Late)
        );
        assert_eq!(session.quality().duplicates, 1);
        assert_eq!(session.quality().discarded_late, 1);
    }

    #[test]
    fn what_goes_in_comes_out_in_order_with_the_payload_intact() {
        let mut session = session();
        establish(&mut session, 7, addr(PEER));
        for sequence in [104_u16, 102, 103] {
            assert_eq!(
                session.receive(&mut datagram(7, sequence, 8), addr(PEER), Duration::ZERO),
                Received::Queued
            );
        }
        for expected in [101_u16, 102, 103, 104] {
            let Pull::Packet(frame) = session.pull(Activity::Speech) else {
                panic!("a packet");
            };
            assert_eq!(frame.sequence, expected);
            assert_eq!(frame.payload, expected.to_be_bytes());
            assert_eq!(frame.timestamp, u32::from(expected) * 160);
        }
        assert_eq!(
            session.quality().reordered,
            2,
            "both 102 and 103 came after 104"
        );
        assert_eq!(
            session.quality().lost,
            0,
            "reordering inside the window is not loss"
        );
    }

    #[test]
    fn sending_advances_the_sequence_number_by_one_and_the_timestamp_by_the_frame() {
        let mut out = [0_u8; 256];
        let mut session = session();
        let payload = [0xD5_u8; 160];

        let n = session.send(&payload, 160, &mut out).expect("room");
        let first = RtpPacket::parse(&out[..n]).expect("a packet");
        assert_eq!(first.header().sequence, 1000);
        assert_eq!(first.header().timestamp, 500_000);
        assert_eq!(first.header().ssrc, 0x0102_0304);
        assert_eq!(first.header().payload_type, 8);
        assert_eq!(first.payload(), payload);

        let n = session.send(&payload, 160, &mut out).expect("room");
        let second = RtpPacket::parse(&out[..n]).expect("a packet");
        assert_eq!(second.header().sequence, 1001);
        assert_eq!(second.header().timestamp, 500_160);
    }

    #[test]
    fn the_marker_bit_says_a_talk_spurt_is_starting_and_nothing_else() {
        // RFC 3551 §4.1: "the first packet of a talkspurt, that is, the first
        // packet after a silence period during which packets have not been
        // transmitted contiguously, SHOULD be distinguished by setting the
        // marker bit"
        let mut out = [0_u8; 256];
        let mut session = session();
        let payload = [0_u8; 160];

        let n = session.send(&payload, 160, &mut out).expect("room");
        assert!(
            RtpPacket::parse(&out[..n])
                .expect("a packet")
                .header()
                .marker,
            "there is nothing contiguous behind the first packet of a call"
        );

        let n = session.send(&payload, 160, &mut out).expect("room");
        assert!(
            !RtpPacket::parse(&out[..n])
                .expect("a packet")
                .header()
                .marker
        );

        // a second of silence goes by unsent
        session.suppress(8000);
        let n = session.send(&payload, 160, &mut out).expect("room");
        let resumed = RtpPacket::parse(&out[..n]).expect("a packet");
        assert!(resumed.header().marker, "and the spurt starts again");
        assert_eq!(
            resumed.header().sequence,
            1002,
            "silence costs no sequence number"
        );
        assert_eq!(
            resumed.header().timestamp,
            500_000 + 160 + 160 + 8000,
            "but it costs the time it took"
        );
    }

    #[test]
    fn an_application_that_never_stops_sending_never_sets_the_marker() {
        // RFC 3551 §4.1: "Applications without silence suppression MUST set
        // the marker bit to zero"
        let mut out = [0_u8; 256];
        let mut session = RtpSession::new(
            &StreamConfig {
                silence_suppression: false,
                ..config()
            },
            0.5,
        );
        for _ in 0..3 {
            let n = session.send(&[0; 160], 160, &mut out).expect("room");
            assert!(
                !RtpPacket::parse(&out[..n])
                    .expect("a packet")
                    .header()
                    .marker
            );
        }
    }

    /// A stream renegotiated into stopping in its pauses marks the first
    /// packet after one from then on, and one renegotiated out of it stops.
    #[test]
    fn suppression_switched_on_later_marks_the_next_spurt() {
        let mut out = [0_u8; 256];
        let mut session = RtpSession::new(
            &StreamConfig {
                silence_suppression: false,
                ..config()
            },
            0.5,
        );
        let marked = |session: &mut RtpSession, out: &mut [u8; 256]| {
            let n = session.send(&[0; 160], 160, out).expect("room");
            RtpPacket::parse(&out[..n])
                .expect("a packet")
                .header()
                .marker
        };
        session.suppress(160);
        assert!(!marked(&mut session, &mut out));
        session.set_silence_suppression(true);
        session.suppress(160);
        assert!(marked(&mut session, &mut out));
        assert!(!marked(&mut session, &mut out));
        session.set_silence_suppression(false);
        session.suppress(160);
        assert!(!marked(&mut session, &mut out));
    }

    #[test]
    fn a_send_that_does_not_fit_spends_nothing() {
        let mut small = [0_u8; 16];
        let mut session = session();
        assert!(session.send(&[0; 160], 160, &mut small).is_err());

        let mut out = [0_u8; 256];
        let n = session.send(&[0; 160], 160, &mut out).expect("room");
        assert_eq!(
            RtpPacket::parse(&out[..n])
                .expect("a packet")
                .header()
                .sequence,
            1000,
            "the failed attempt left no gap in the numbering"
        );
    }

    #[test]
    fn a_digit_goes_out_on_its_own_payload_type_in_the_streams_sequence_space() {
        // §2.1: named events are "carried as part of the audio stream and MUST
        // use the same sequence number and timestamp base as the regular audio
        // channel", on a payload type "established dynamically and
        // out-of-band"
        let mut out = [0_u8; 256];
        let mut session = session();
        session.send(&[0xD5; 160], 160, &mut out).expect("room");

        let packets = digit(&mut session, 5, 10);
        assert_eq!(
            packets.len(),
            5,
            "two updates, then the final packet three times"
        );

        for (offset, datagram) in packets.iter().enumerate() {
            let packet = RtpPacket::parse(datagram).expect("a packet");
            let header = packet.header();
            assert_eq!(
                header.payload_type, EVENT_PT,
                "the negotiated event type, not the stream's audio one"
            );
            assert_eq!(header.ssrc, 0x0102_0304, "the audio stream's own source");
            assert_eq!(
                header.sequence,
                1001 + u16::try_from(offset).expect("five packets"),
                "§2.5.1.6: every packet spends the next sequence number"
            );
            assert_eq!(
                header.marker,
                offset == 0,
                "§2.5.1.2: the first packet for an event, and only that one"
            );
            let report = EventReport::parse(packet.payload()).expect("an event");
            assert_eq!(report.event, 5);
            assert_eq!(report.volume, 10);
        }
    }

    #[test]
    fn every_packet_of_one_digit_carries_the_instant_it_began_and_a_longer_duration() {
        // §2.5.1.2: "The update packets MUST have the same RTP timestamp value
        // as the initial packet for the event, but the duration MUST be
        // increased to reflect the total cumulative duration since the
        // beginning of the event"
        let mut out = [0_u8; 256];
        let mut session = session();
        session.send(&[0xD5; 160], 160, &mut out).expect("room");

        let durations: Vec<u16> = digit(&mut session, 5, 10)
            .iter()
            .map(|datagram| {
                let packet = RtpPacket::parse(datagram).expect("a packet");
                assert_eq!(
                    packet.header().timestamp,
                    500_160,
                    "the instant the digit began, unmoving for as long as it lasts"
                );
                EventReport::parse(packet.payload())
                    .expect("an event")
                    .duration
            })
            .collect();
        assert_eq!(durations, [160, 320, 480, 480, 480]);
    }

    #[test]
    fn the_final_packet_goes_out_three_times_with_only_its_sequence_number_moving() {
        // §2.5.1.4: "sent a total of three times", so the end of a digit
        // survives a lost packet -- while §2.5.1.6 has the sequence number
        // increment anyway, "to permit the receiver to detect lost packets"
        let mut session = session();
        let packets = digit(&mut session, 5, 10);
        let ends = &packets[2..];

        let first = RtpPacket::parse(&packets[2]).expect("a packet");
        for (offset, datagram) in ends.iter().enumerate() {
            let packet = RtpPacket::parse(datagram).expect("a packet");
            assert_eq!(
                packet.payload(),
                first.payload(),
                "the same four octets, retransmission and all"
            );
            assert!(
                EventReport::parse(packet.payload()).expect("an event").end,
                "§2.5.1.4: once the E bit is set it stays set"
            );
            assert_eq!(
                RtpHeader {
                    sequence: first.header().sequence,
                    ..packet.header()
                },
                first.header(),
                "nothing but the sequence number differs"
            );
            assert_eq!(
                packet.header().sequence,
                1002 + u16::try_from(offset).expect("three packets")
            );
        }
    }

    #[test]
    fn the_audio_after_a_digit_resumes_where_the_digit_ended() {
        // Event packets carry the start instant (§2.5.1.2), yet the event
        // occupies its duration (§2.3.5, §2.5.1.3).
        let mut out = [0_u8; 256];
        let mut session = session();
        session.send(&[0xD5; 160], 160, &mut out).expect("room");

        assert_eq!(digit(&mut session, 5, 10).len(), 5);

        let n = session.send(&[0xD5; 160], 160, &mut out).expect("room");
        let resumed = RtpPacket::parse(&out[..n]).expect("a packet");
        assert_eq!(resumed.header().payload_type, 8, "audio again");
        assert_eq!(
            resumed.header().timestamp,
            500_160 + 480,
            "the digit began at 500_160 and lasted 480 ticks; the two \
             retransmissions of its final packet added none of their own"
        );
        assert_eq!(
            resumed.header().sequence,
            1006,
            "five event packets, five sequence numbers"
        );
        assert!(
            resumed.header().marker,
            "no audio went out while the digit did, so this starts a spurt"
        );
    }

    #[test]
    fn a_digit_that_ended_behind_the_stream_does_not_rewind_the_audio_clock() {
        let mut out = [0_u8; 256];
        let mut session = session();
        // the event is claimed at 500_000 and then outrun by the audio, which
        // is a caller confusing itself; the clock still only goes forward
        let mut sender = session.start_event(1, 0);
        session.send(&[0xD5; 160], 160, &mut out).expect("room");
        session
            .send_event(sender.end(80), EVENT_PT, &mut out)
            .expect("room");

        let n = session.send(&[0xD5; 160], 160, &mut out).expect("room");
        let resumed = RtpPacket::parse(&out[..n]).expect("a packet");
        assert_eq!(
            resumed.header().timestamp,
            500_160,
            "an event ending at 500_080 cannot pull the stream back to it"
        );
    }

    #[test]
    fn a_digit_this_session_sent_is_one_digit_to_a_receiver() {
        let mut out = [0_u8; 256];
        let mut session = session();
        let n = session.send(&[0xD5; 160], 160, &mut out).expect("room");
        let mut stream = vec![out[..n].to_vec()];
        stream.extend(digit(&mut session, 5, 10));
        let n = session.send(&[0xD5; 160], 160, &mut out).expect("room");
        stream.push(out[..n].to_vec());

        let mut rx = EventReceiver::new(EVENT_PT);
        let mut reported = Vec::new();
        for datagram in &stream {
            if let Outcome::Reported(digit) = rx.receive(frame(datagram)).expect("a whole event") {
                reported.push(digit);
            }
        }

        assert_eq!(
            reported,
            [Reported {
                event: 5,
                digit: Some('5'),
                volume: 10,
                duration: 480,
                timestamp: 500_160,
            }],
            "one digit, however many packets it took to say it"
        );
        assert_eq!(rx.flush(), None, "and nothing left half-open behind it");
    }

    #[test]
    fn an_event_that_does_not_fit_spends_nothing() {
        let mut small = [0_u8; 8];
        let mut session = session();
        let mut sender = session.start_event(5, 10);
        let first = sender.update(160);
        assert!(matches!(
            session.send_event(first, EVENT_PT, &mut small),
            Err(BuildError::Short { .. })
        ));

        let mut out = [0_u8; 64];
        let n = session.send_event(first, EVENT_PT, &mut out).expect("room");
        let packet = RtpPacket::parse(&out[..n]).expect("a packet");
        assert_eq!(
            packet.header().sequence,
            1000,
            "the failed attempt left no gap in the numbering"
        );
        assert_eq!(
            packet.header().timestamp,
            500_000,
            "nor did it move the clock the digit begins on"
        );
    }

    #[test]
    fn an_event_volume_wider_than_six_bits_is_refused_before_the_stream_moves() {
        // §2.3.4 gives the volume six bits, so 64 has nowhere to go
        let mut out = [0_u8; 256];
        let mut session = session();
        let mut sender = session.start_event(5, 64);
        let first = sender.update(160);
        assert_eq!(
            session.send_event(first, EVENT_PT, &mut out),
            Err(BuildError::EventVolume(64))
        );

        let n = session.send(&[0xD5; 160], 160, &mut out).expect("room");
        let audio = RtpPacket::parse(&out[..n]).expect("a packet");
        assert_eq!(audio.header().sequence, 1000);
        assert_eq!(audio.header().timestamp, 500_000);
    }

    #[test]
    fn a_span_becomes_ticks_at_the_negotiated_clock_rate() {
        let session = session();
        assert_eq!(session.ticks(Duration::from_millis(20)), 160);
        assert_eq!(session.ticks(Duration::from_secs(1)), 8000);
        assert_eq!(session.ticks(Duration::ZERO), 0);
        assert_eq!(session.ticks(Duration::MAX), u32::MAX);
    }

    #[test]
    fn a_re_invite_that_moves_the_far_end_lets_the_stream_latch_again() {
        let mut session = session();
        establish(&mut session, 7, addr(PEER));
        assert_eq!(session.latched(), Some(addr(PEER)));

        session.relocate(addr(IMPOSTOR));
        assert_eq!(session.latched(), None);
        assert_eq!(session.destination(), addr(IMPOSTOR));
        session.receive(&mut datagram(7, 102, 8), addr(IMPOSTOR), Duration::ZERO);
        assert_eq!(session.latched(), Some(addr(IMPOSTOR)));
    }

    #[test]
    fn a_packet_still_on_its_way_from_where_the_far_end_left_does_not_take_the_latch_back() {
        // the far end sent this from its old address just before it moved,
        // and it is read only after the re-INVITE that moved it: latching on
        // it would hold the stream on an address nobody listens at any more,
        // and refuse every packet from the one the far end moved to
        let mut session = session();
        establish(&mut session, 7, addr(PEER));
        session.relocate(addr(IMPOSTOR));

        assert_eq!(
            session.receive(&mut datagram(7, 102, 8), addr(PEER), Duration::ZERO),
            Received::Queued,
            "its audio is still the far end's, and is played"
        );
        assert_eq!(session.latched(), None, "but it does not close the latch");
        assert_eq!(session.destination(), addr(IMPOSTOR));

        assert_eq!(
            session.receive(&mut datagram(7, 103, 8), addr(IMPOSTOR), Duration::ZERO),
            Received::Queued,
            "the far end at the address it moved to is heard"
        );
        assert_eq!(session.latched(), Some(addr(IMPOSTOR)));
        assert_eq!(
            session.receive(&mut datagram(7, 104, 8), addr(PEER), Duration::ZERO),
            Received::Dropped(Discard::ForeignAddress),
            "and once it is, the old address is a stranger like any other"
        );
    }

    #[test]
    fn a_far_end_that_moved_to_another_sender_is_heard_after_a_packet_from_where_it_left() {
        // Asterisk's direct_media: one last PBX packet after the re-INVITE,
        // then the phone under its own SSRC
        let mut session = session();
        establish(&mut session, 7, addr(PEER));
        session.relocate(addr(IMPOSTOR));
        session.resync();

        session.receive(&mut datagram(7, 102, 8), addr(PEER), Duration::ZERO);
        assert_eq!(session.latched(), None);

        let mut heard = Vec::new();
        for sequence in 5000..5004_u16 {
            heard.push(session.receive(
                &mut datagram(9, sequence, 8),
                addr(IMPOSTOR),
                Duration::ZERO,
            ));
        }
        assert_eq!(session.latched(), Some(addr(IMPOSTOR)));
        assert!(
            !heard
                .iter()
                .any(|received| matches!(received, Received::Dropped(Discard::SecondSource(_)))),
            "{heard:?}"
        );
        assert_eq!(heard.last(), Some(&Received::Queued));
        assert_eq!(
            session.receive(&mut datagram(7, 103, 8), addr(PEER), Duration::ZERO),
            Received::Dropped(Discard::ForeignAddress),
            "and the address it left is a stranger like any other"
        );
    }

    #[test]
    fn a_far_end_that_keeps_sending_from_where_it_was_takes_the_latch_back_in_time() {
        // a re-INVITE moved the description and not the source, as a far end
        // behind a NAT that kept its mapping while its own address changed
        // does: heard all along, and latched onto once it has plainly not
        // gone anywhere
        let mut session = session();
        establish(&mut session, 7, addr(PEER));
        session.relocate(addr(IMPOSTOR));
        let first = 102_u16;
        for sequence in first..first + STILL_THERE - 1 {
            assert_eq!(
                session.receive(&mut datagram(7, sequence, 8), addr(PEER), Duration::ZERO),
                Received::Queued
            );
            assert_eq!(session.latched(), None);
            assert_eq!(session.destination(), addr(IMPOSTOR));
        }
        session.receive(
            &mut datagram(7, first + STILL_THERE - 1, 8),
            addr(PEER),
            Duration::ZERO,
        );
        assert_eq!(session.latched(), Some(addr(PEER)));
        assert_eq!(session.destination(), addr(PEER));
    }

    #[test]
    fn a_new_session_has_nothing_to_report_but_an_empty_rr_and_its_own_cname() {
        let mut session = session();
        let mut out = [0_u8; 256];
        let (n, next) = session
            .build_report(&mut out, Duration::ZERO, 0, 0.5, None)
            .expect("room");
        assert!(next > Duration::ZERO, "a deadline was scheduled");

        let compound = CompoundPacket::parse(&out[..n]).expect("a compound packet");
        let mut packets = compound.packets();
        let Some(RtcpPacket::ReceiverReport(rr)) = packets.next() else {
            panic!("an RR first: nothing has been sent yet");
        };
        assert_eq!(rr.ssrc(), 0x0102_0304);
        assert_eq!(rr.report_count(), 0, "no remote source is known yet");
        let Some(RtcpPacket::SourceDescription(sdes)) = packets.next() else {
            panic!("an SDES second");
        };
        assert_eq!(sdes.cname(), Some(&b"tester@203.0.113.1"[..]));
        assert!(packets.next().is_none());
    }

    #[test]
    fn an_announced_tag_rides_the_first_packets_and_every_report() {
        let mut session = session();
        assert!(!session.announce_mid(0, "0"));
        assert!(!session.announce_mid(1, ""));
        assert!(session.announce_mid(3, "0"));
        let mut out = [0_u8; 256];
        for sent in 0..crate::MID_PACKETS {
            let n = session.send(&[0_u8; 160], 160, &mut out).expect("room");
            let packet = RtpPacket::parse(&out[..n]).expect("a packet");
            let extension = packet.extension().expect("the tag, early in the stream");
            assert_eq!(extension.profile, 0xBEDE, "packet {sent}");
            assert_eq!(extension.data, [0x30, b'0', 0, 0], "packet {sent}");
            assert_eq!(packet.payload().len(), 160);
        }
        let n = session.send(&[0_u8; 160], 160, &mut out).expect("room");
        let after = RtpPacket::parse(&out[..n]).expect("a packet");
        assert!(
            after.extension().is_none(),
            "the start of the stream is over"
        );
        assert_eq!(n, crate::wire::FIXED_HEADER_LEN + 160);

        let mut report = [0_u8; 256];
        let (n, _) = session
            .build_report(&mut report, Duration::ZERO, 0, 0.5, None)
            .expect("room");
        let compound = CompoundPacket::parse(&report[..n]).expect("a compound packet");
        let sdes = compound
            .packets()
            .find_map(|packet| match packet {
                RtcpPacket::SourceDescription(sdes) => Some(sdes),
                _ => None,
            })
            .expect("an SDES");
        let chunk = sdes.chunks().next().expect("a chunk");
        assert_eq!(chunk.cname(), Some(&b"tester@203.0.113.1"[..]));
        let mid = chunk
            .items()
            .find(|item| item.kind == crate::MID)
            .expect("the tag's item");
        assert_eq!(mid.text, b"0");
    }

    #[test]
    fn a_session_that_has_sent_reports_itself_as_a_sender() {
        let mut session = session();
        session
            .send(&[0_u8; 160], 160, &mut [0_u8; 256])
            .expect("room");
        session
            .send(&[0_u8; 160], 160, &mut [0_u8; 256])
            .expect("room");

        let mut out = [0_u8; 256];
        let (n, _) = session
            .build_report(&mut out, Duration::ZERO, 0x0102_0304_0506_0708, 0.5, None)
            .expect("room");
        let compound = CompoundPacket::parse(&out[..n]).expect("a compound packet");
        let Some(RtcpPacket::SenderReport(sr)) = compound.packets().next() else {
            panic!("an SR: this session has sent");
        };
        assert_eq!(sr.info().packet_count, 2);
        assert_eq!(sr.info().octet_count, 320);
        assert_eq!(sr.info().ntp, 0x0102_0304_0506_0708);
        assert_eq!(sr.info().rtp_timestamp, 500_320);
    }

    /// RFC 3550 §6.4.1: a sender report's RTP timestamp stands for the
    /// instant its NTP timestamp does, carried on at the clock rate from the
    /// last sampling instant, not whatever the next packet happens to carry.
    #[test]
    fn a_sender_reports_rtp_timestamp_stands_for_the_instant_of_its_ntp_timestamp() {
        let rtp_timestamp = |session: &mut RtpSession, now: Duration| {
            let mut out = [0_u8; 256];
            let (n, _) = session
                .build_report(&mut out, now, 0x0102_0304_0506_0708, 0.5, None)
                .expect("room");
            let compound = CompoundPacket::parse(&out[..n]).expect("a compound packet");
            let Some(RtcpPacket::SenderReport(sr)) = compound.packets().next() else {
                panic!("an SR: this session has sent");
            };
            sr.info().rtp_timestamp
        };
        let mut session = session();
        // the first frame's first sample, 500 000 on the RTP clock, was
        // taken a second into the session
        session.clock_at(Duration::from_secs(1));
        session
            .send(&[0_u8; 160], 160, &mut [0_u8; 256])
            .expect("room");
        // 150 ms later at 8 kHz is 1 200 ticks on, though the next packet
        // would carry 500 160
        assert_eq!(
            rtp_timestamp(&mut session, Duration::from_millis(1_150)),
            501_200
        );
        // and a report dated before the sampling instant goes back as far
        session
            .send(&[0_u8; 160], 160, &mut [0_u8; 256])
            .expect("room");
        assert_eq!(
            rtp_timestamp(&mut session, Duration::from_millis(990)),
            499_920
        );
    }

    #[test]
    fn a_report_carries_a_reception_block_once_a_remote_source_is_known() {
        let mut session = session();
        establish(&mut session, 7, addr(PEER));

        let mut out = [0_u8; 256];
        let (n, _) = session
            .build_report(&mut out, Duration::ZERO, 0, 0.5, None)
            .expect("room");
        let compound = CompoundPacket::parse(&out[..n]).expect("a compound packet");
        let Some(RtcpPacket::ReceiverReport(rr)) = compound.packets().next() else {
            panic!("an RR");
        };
        assert_eq!(rr.report_count(), 1);
        let block = rr.reports().next().expect("one block");
        assert_eq!(block.ssrc, 7);
    }

    #[test]
    fn an_incoming_report_about_this_sessions_own_ssrc_yields_a_round_trip_time() {
        let mut session = session();
        establish(&mut session, 7, addr(PEER));
        assert_eq!(session.round_trip_time(), None);

        let mut incoming = [0_u8; 256];
        let n = round_trip_report(&mut incoming, 99);
        let arrival_ntp = 0xb710_8000_u64 << 16;
        assert_eq!(
            session.rtcp_receive(
                &mut incoming[..n],
                addr(PEER_RTCP),
                Duration::ZERO,
                arrival_ntp
            ),
            RtcpReceived::Report
        );
        assert_eq!(
            session.round_trip_time(),
            Some(Duration::new(6, 125_000_000))
        );
    }

    /// A compound RTCP packet from `ssrc` carrying an XR VoIP Metrics block
    /// (RFC 3611 §4.7) about `about`.
    fn far_metrics_report(out: &mut [u8], ssrc: u32, about: u32) -> (usize, VoipMetricsBlock) {
        let block = VoipMetricsBlock {
            ssrc: about,
            loss_rate: 12,
            discard_rate: 3,
            burst_density: 84,
            gap_density: 10,
            burst_duration_ms: 120,
            gap_duration_ms: 520,
            round_trip_delay_ms: 45,
            end_system_delay_ms: 0,
            signal_level_dbm0: UNAVAILABLE.cast_signed(),
            noise_level_dbm0: UNAVAILABLE.cast_signed(),
            rerl_db: UNAVAILABLE,
            gmin: 16,
            r_factor: 82,
            ext_r_factor: UNAVAILABLE,
            mos_lq: 38,
            mos_cq: 36,
            rx_config: RxConfig {
                plc: PacketLossConcealment::Standard,
                jba: JitterBufferAdaptive::Adaptive,
                jb_rate: 5,
            },
            jb_nominal_ms: 40,
            jb_maximum_ms: 60,
            jb_abs_max_ms: 500,
        };
        let rr = ReceiverReportBuilder { ssrc, reports: &[] };
        let sdes = SourceDescriptionBuilder {
            chunks: &[cname_chunk(ssrc)],
        };
        let n = CompoundBuilder::new(SenderOrReceiver::Receiver(rr), sdes)
            .with_xr(XrPacketBuilder {
                ssrc,
                voip_metrics: Some(block),
            })
            .write(out)
            .expect("room");
        (n, block)
    }

    #[test]
    fn the_far_ends_own_voip_metrics_about_this_stream_are_kept() {
        let mut session = session();
        establish(&mut session, 7, addr(PEER));
        assert_eq!(session.far_voip_metrics(), None, "nothing has said yet");

        // a block about some other source is not a measure of this stream
        let mut incoming = [0_u8; 256];
        let (n, _) = far_metrics_report(&mut incoming, 7, 0x0bad_f00d);
        assert_eq!(
            session.rtcp_receive(&mut incoming[..n], addr(PEER_RTCP), Duration::ZERO, 0),
            RtcpReceived::Report
        );
        assert_eq!(session.far_voip_metrics(), None);

        let (n, block) = far_metrics_report(&mut incoming, 7, session.local_ssrc());
        assert_eq!(
            session.rtcp_receive(&mut incoming[..n], addr(PEER_RTCP), Duration::ZERO, 0),
            RtcpReceived::Report
        );
        assert_eq!(session.far_voip_metrics(), Some(block));
    }

    #[test]
    fn a_goodbye_from_the_established_source_is_reported_with_its_reason() {
        let mut session = session();
        establish(&mut session, 7, addr(PEER));

        let rr = ReceiverReportBuilder {
            ssrc: 7,
            reports: &[],
        };
        let sdes = SourceDescriptionBuilder {
            chunks: &[cname_chunk(7)],
        };
        let bye = GoodbyeBuilder {
            sources: &[7],
            reason: b"call ended",
        };
        let mut incoming = [0_u8; 256];
        let n = CompoundBuilder::new(SenderOrReceiver::Receiver(rr), sdes)
            .with_bye(bye)
            .write(&mut incoming)
            .expect("room");

        assert_eq!(
            session.rtcp_receive(&mut incoming[..n], addr(PEER_RTCP), Duration::ZERO, 0),
            RtcpReceived::Goodbye {
                reason: b"call ended"
            }
        );
    }

    /// §6.3.4 removes a member (and sender) table entry "if present"; a
    /// second BYE for a source already marked departed (§6.2.1: "the entry
    /// SHOULD be marked as having received a BYE") has no entry left to
    /// remove.
    ///
    /// `members` is floored, so the test sends too and uses a low bandwidth:
    /// a wrongly removed sender entry then moves the schedule.
    #[test]
    fn a_repeated_bye_for_the_same_source_does_not_leave_the_group_twice() {
        let mut session = RtpSession::new(
            &StreamConfig {
                rtcp_bandwidth: 1.0,
                ..config()
            },
            0.5,
        );
        establish(&mut session, 7, addr(PEER));
        let mut out = [0_u8; 64];
        session.send(&[0_u8; 20], 160, &mut out).expect("room");

        let mut first = [0_u8; 256];
        let n = goodbye_packet(&mut first, 7, b"call ended");
        assert_eq!(
            session.rtcp_receive(&mut first[..n], addr(PEER_RTCP), Duration::ZERO, 0),
            RtcpReceived::Goodbye {
                reason: b"call ended"
            }
        );
        let Due::Wait(after_first) = session.rtcp_due(Duration::ZERO, 0.5) else {
            panic!("nothing is due at the instant the session opened");
        };

        let mut second = [0_u8; 256];
        let n = goodbye_packet(&mut second, 7, b"call ended again");
        assert_eq!(
            session.rtcp_receive(&mut second[..n], addr(PEER_RTCP), Duration::ZERO, 0),
            RtcpReceived::Goodbye {
                reason: b"call ended again"
            },
            "the far end saying goodbye twice is still goodbye, reason and all"
        );
        let Due::Wait(after_second) = session.rtcp_due(Duration::ZERO, 0.5) else {
            panic!("nothing is due at the instant the session opened");
        };
        // the repeat still folds its size into the average (§6.3.3), which
        // moves the interval by a sixteenth of the difference at most;
        // losing this end's own sender entry a second time would cut it to
        // the 2.5s floor instead
        assert!(
            after_second * 2 > after_first,
            "a repeated BYE moved the schedule again: {after_first:?} became {after_second:?}"
        );

        // a third repeat has to be just as idempotent as the second — the
        // guard is "has this source departed", not "has it departed exactly
        // once already"
        let mut third = [0_u8; 256];
        let n = goodbye_packet(&mut third, 7, b"call ended a third time");
        assert_eq!(
            session.rtcp_receive(&mut third[..n], addr(PEER_RTCP), Duration::ZERO, 0),
            RtcpReceived::Goodbye {
                reason: b"call ended a third time"
            }
        );
        let Due::Wait(after_third) = session.rtcp_due(Duration::ZERO, 0.5) else {
            panic!("nothing is due at the instant the session opened");
        };
        assert!(
            after_third * 2 > after_second,
            "a third repeated BYE moved the schedule again: {after_second:?} became {after_third:?}"
        );
    }

    /// The same repeated BYE on a call this end is sending on: §6.3.4 takes
    /// the far end out of the sender table once, and a second pass would take
    /// this end's own entry with it, collapsing the interval to the floor.
    #[test]
    fn a_repeated_bye_does_not_take_this_ends_own_sending_with_it() {
        let mut session = RtpSession::new(
            &StreamConfig {
                rtcp_bandwidth: 1.0,
                ..config()
            },
            0.5,
        );
        let mut out = [0_u8; 64];
        session.send(&[0_u8; 20], 160, &mut out).expect("room");
        establish(&mut session, 7, addr(PEER));

        let mut first = [0_u8; 256];
        let n = goodbye_packet(&mut first, 7, b"call ended");
        assert_eq!(
            session.rtcp_receive(&mut first[..n], addr(PEER_RTCP), Duration::ZERO, 0),
            RtcpReceived::Goodbye {
                reason: b"call ended"
            }
        );
        let Due::Wait(after_first) = session.rtcp_due(Duration::ZERO, 0.5) else {
            panic!("nothing is due at the instant the session opened");
        };

        let mut second = [0_u8; 256];
        let n = goodbye_packet(&mut second, 7, b"call ended");
        assert_eq!(
            session.rtcp_receive(&mut second[..n], addr(PEER_RTCP), Duration::ZERO, 0),
            RtcpReceived::Goodbye {
                reason: b"call ended"
            }
        );
        let Due::Wait(after_second) = session.rtcp_due(Duration::ZERO, 0.5) else {
            panic!("nothing is due at the instant the session opened");
        };
        // the repeat still folds its size into the average (§6.3.3), which
        // moves the interval by a sixteenth of the difference at most; losing
        // this end's own sender entry would cut it to the 2.5 s floor
        assert!(
            after_second * 2 > after_first,
            "a repeated BYE removed this end's own sender entry: {after_first:?} became {after_second:?}"
        );
    }

    /// §6.3.2 puts this participant in its own member table for as long as
    /// the session lasts, so a BYE crossing ours must not take the count to
    /// zero.
    #[test]
    fn a_goodbye_crossing_our_own_leaves_the_local_participant_counted() {
        let mut session = session();
        establish(&mut session, 7, addr(PEER));

        let mut out = [0_u8; 256];
        session
            .send_bye(&mut out, Duration::from_secs(10), b"hanging up", 0.5)
            .expect("room");
        let scheduled = session.next_rtcp_deadline();

        let mut incoming = [0_u8; 256];
        let n = goodbye_packet(&mut incoming, 7, b"hanging up too");
        let arrived = Duration::from_millis(10_100);
        assert_eq!(
            session.rtcp_receive(&mut incoming[..n], addr(PEER_RTCP), arrived, 0),
            RtcpReceived::Goodbye {
                reason: b"hanging up too"
            }
        );
        assert_eq!(
            session.next_rtcp_deadline(),
            scheduled,
            "the far end's goodbye removed this participant from its own session"
        );
    }

    /// (a) after a BYE, `follow` and `resync` must count the new source
    /// again (§6.3.3).
    #[test]
    fn a_source_that_returns_under_a_new_ssrc_after_a_bye_is_counted_again() {
        let quiet = StreamConfig {
            rtcp_bandwidth: 0.01,
            ..config()
        };
        let mut session = RtpSession::new(&quiet, 0.5);
        establish(&mut session, 7, addr(PEER));

        let mut incoming = [0_u8; 256];
        let n = goodbye_packet(&mut incoming, 7, b"restarting");
        assert_eq!(
            session.rtcp_receive(&mut incoming[..n], addr(PEER_RTCP), Duration::ZERO, 0),
            RtcpReceived::Goodbye {
                reason: b"restarting"
            }
        );
        let Due::Wait(after_bye) = session.rtcp_due(Duration::ZERO, 0.5) else {
            panic!("nothing is due at the instant the session opened");
        };

        session.follow(99);
        establish(&mut session, 99, addr(PEER));
        let Due::Wait(after_return) = session.rtcp_due(Duration::ZERO, 0.5) else {
            panic!("nothing is due at the instant the session opened");
        };

        assert!(
            after_return > after_bye,
            "the source that returned under a new SSRC was not counted as \
             a member again: {after_bye:?} became {after_return:?}"
        );
    }

    /// The other side of the same reset: a far end that changes its SSRC
    /// without a BYE is still the one remote participant a call has, so
    /// following its new SSRC must not add it to the count a second time.
    /// Were it added, every change would stretch the report interval.
    #[test]
    fn a_source_that_changes_its_ssrc_without_a_bye_is_not_counted_twice() {
        let quiet = StreamConfig {
            rtcp_bandwidth: 0.01,
            ..config()
        };
        let mut session = RtpSession::new(&quiet, 0.5);
        establish(&mut session, 7, addr(PEER));
        let Due::Wait(before) = session.rtcp_due(Duration::ZERO, 0.5) else {
            panic!("nothing is due at the instant the session opened");
        };

        for ssrc in [99, 100, 101] {
            session.follow(ssrc);
            establish(&mut session, ssrc, addr(PEER));
        }
        let Due::Wait(after) = session.rtcp_due(Duration::ZERO, 0.5) else {
            panic!("nothing is due at the instant the session opened");
        };

        assert_eq!(
            after, before,
            "three changes of SSRC with no BYE were counted as three more members"
        );
    }

    /// (b) a recvonly or held peer's BYE matches the SSRC its reports named.
    #[test]
    fn a_bye_from_a_source_known_only_through_rtcp_is_still_a_departure() {
        let mut session = session();
        assert_eq!(session.remote_ssrc(), None, "nothing has arrived over RTP");

        let mut report = [0_u8; 256];
        let n = round_trip_report(&mut report, 7);
        assert_eq!(
            session.rtcp_receive(&mut report[..n], addr(SIGNALLED_RTCP), Duration::ZERO, 0),
            RtcpReceived::Report,
            "the recvonly peer's report is heard, and counts it as a member"
        );

        let mut incoming = [0_u8; 256];
        let n = goodbye_packet(&mut incoming, 7, b"never sent a packet");
        assert_eq!(
            session.rtcp_receive(
                &mut incoming[..n],
                addr(SIGNALLED_RTCP),
                Duration::from_millis(1),
                0
            ),
            RtcpReceived::Goodbye {
                reason: b"never sent a packet"
            },
            "a source known only through RTCP still has to be recognized as departed"
        );
    }

    /// (c) once this session has sent its own BYE, a BYE received from the
    /// far end is counted up (§6.3.7 bullet two), not removed (§6.3.4).
    #[test]
    fn a_bye_received_after_this_session_has_left_grows_membership_rather_than_shrinking_it() {
        let quiet = StreamConfig {
            rtcp_bandwidth: 0.01,
            ..config()
        };
        let mut session = RtpSession::new(&quiet, 0.5);
        establish(&mut session, 7, addr(PEER));

        let mut out = [0_u8; 256];
        session
            .send_bye(&mut out, Duration::from_millis(1), b"hanging up", 0.5)
            .expect("room");
        let Due::Wait(before) = session.rtcp_due(Duration::from_millis(2), 0.5) else {
            panic!("nothing is due the instant after hanging up");
        };

        let mut incoming = [0_u8; 256];
        let n = goodbye_packet(&mut incoming, 7, b"hanging up too");
        assert_eq!(
            session.rtcp_receive(
                &mut incoming[..n],
                addr(PEER_RTCP),
                Duration::from_millis(3),
                0
            ),
            RtcpReceived::Goodbye {
                reason: b"hanging up too"
            }
        );

        let Due::Wait(after) = session.rtcp_due(Duration::from_millis(4), 0.5) else {
            panic!("nothing is due right after the crossing goodbye");
        };
        assert!(
            after > before,
            "a bye crossing this session's own should have grown, not \
             shrunk, the membership the next interval is computed from: \
             {before:?} became {after:?}"
        );
    }

    #[test]
    fn a_malformed_rtcp_datagram_is_reported_rather_than_panicking() {
        let mut session = session();
        assert!(matches!(
            session.rtcp_receive(
                &mut b"not rtcp".to_owned(),
                addr(PEER_RTCP),
                Duration::ZERO,
                0
            ),
            RtcpReceived::Malformed(_)
        ));
    }

    #[test]
    fn a_report_without_a_cname_is_believed() {
        // as a browser writes one between its Regular packets: an RR alone
        let mut session = session();
        establish(&mut session, 7, addr(PEER));
        let mut report = vec![0x81, 201, 0, 7];
        report.extend_from_slice(&7_u32.to_be_bytes());
        report.extend_from_slice(&session.outbound.ssrc.to_be_bytes());
        report.extend_from_slice(&[64, 0, 0, 9]);
        report.extend_from_slice(&[0; 16]);
        assert_eq!(
            session.rtcp_receive(&mut report, addr(PEER_RTCP), Duration::from_secs(1), 0),
            RtcpReceived::Report
        );
        assert_eq!(session.far_reports, 1, "its report on this stream counts");
    }

    #[test]
    fn an_rtcp_report_from_another_address_is_dropped_not_believed() {
        // an SSRC is in the clear in every packet of the call, so naming
        // ours in a report block proves nothing about who is sending it
        let mut session = session();
        establish(&mut session, 7, addr(PEER));

        let mut incoming = [0_u8; 256];
        let n = round_trip_report(&mut incoming, 99);
        let arrival_ntp = 0xb710_8000_u64 << 16;

        assert_eq!(
            session.rtcp_receive(
                &mut incoming[..n],
                addr(IMPOSTOR),
                Duration::ZERO,
                arrival_ntp
            ),
            RtcpReceived::ForeignAddress
        );
        assert_eq!(
            session.round_trip_time(),
            None,
            "nothing in it was believed"
        );

        // while the same report from the peer's own RTCP port is: §11 puts
        // it one above the RTP port, so the port differs and the host does
        // not
        assert_eq!(
            session.rtcp_receive(
                &mut incoming[..n],
                addr(PEER_RTCP),
                Duration::ZERO,
                arrival_ntp
            ),
            RtcpReceived::Report
        );
        assert_eq!(
            session.round_trip_time(),
            Some(Duration::new(6, 125_000_000))
        );
    }

    #[test]
    fn rtcp_pins_the_port_its_first_report_arrived_from() {
        let mut session = session();
        establish(&mut session, 7, addr(PEER));
        let mut incoming = [0_u8; 256];
        let n = round_trip_report(&mut incoming, 99);

        assert_eq!(
            session.rtcp_receive(&mut incoming[..n], addr(PEER_RTCP), Duration::ZERO, 0),
            RtcpReceived::Report
        );
        // same host, another port: one peer sends its reports from one
        // socket, so this is somebody else
        assert_eq!(
            session.rtcp_receive(
                &mut incoming[..n],
                addr("198.51.100.7:40001"),
                Duration::ZERO,
                0
            ),
            RtcpReceived::ForeignAddress
        );

        // a re-INVITE that moves the far end opens the latch again
        session.relocate(addr(IMPOSTOR));
        assert_eq!(
            session.rtcp_receive(&mut incoming[..n], addr(IMPOSTOR), Duration::ZERO, 0),
            RtcpReceived::Report
        );
    }

    #[test]
    fn a_stream_that_never_receives_rtp_does_not_hand_rtcp_to_whoever_speaks_first() {
        // one-way paging, a held call, listen-only monitoring: no inbound
        // audio ever arrives, so the RTP latch stays open for the whole
        // call and there is no race to win -- the first speaker would
        // simply keep the session
        let mut session = session();
        let mut incoming = [0_u8; 256];
        let n = round_trip_report(&mut incoming, 99);
        let arrival_ntp = 0xb710_8000_u64 << 16;

        assert_eq!(
            session.rtcp_receive(
                &mut incoming[..n],
                addr(IMPOSTOR),
                Duration::ZERO,
                arrival_ntp
            ),
            RtcpReceived::ForeignAddress
        );
        assert_eq!(
            session.latched(),
            None,
            "and nothing is coming to settle it"
        );
        assert_eq!(session.round_trip_time(), None);

        // the address the answer named is heard, since with no media it is
        // the only thing the session knows about the far end
        assert_eq!(
            session.rtcp_receive(
                &mut incoming[..n],
                addr(SIGNALLED_RTCP),
                Duration::ZERO,
                arrival_ntp
            ),
            RtcpReceived::Report
        );
        assert_eq!(
            session.round_trip_time(),
            Some(Duration::new(6, 125_000_000))
        );
    }

    #[test]
    fn an_impostor_ahead_of_the_first_rtp_packet_does_not_win_the_race() {
        // §6.3.1 holds the first report back 2.5 seconds while audio starts
        // at once, so anyone who has read the answer has that long to get a
        // report in before the media settles where the peer is
        let mut session = session();
        let mut incoming = [0_u8; 256];
        let n = round_trip_report(&mut incoming, 99);
        let arrival_ntp = 0xb710_8000_u64 << 16;

        assert_eq!(
            session.rtcp_receive(
                &mut incoming[..n],
                addr(IMPOSTOR),
                Duration::ZERO,
                arrival_ntp
            ),
            RtcpReceived::ForeignAddress
        );
        assert_eq!(session.round_trip_time(), None);

        establish(&mut session, 7, addr(PEER));
        assert_eq!(
            session.rtcp_receive(
                &mut incoming[..n],
                addr(PEER_RTCP),
                Duration::ZERO,
                arrival_ntp
            ),
            RtcpReceived::Report,
            "and the peer it tried to impersonate is not shut out by it"
        );
        assert_eq!(
            session.round_trip_time(),
            Some(Duration::new(6, 125_000_000))
        );
    }

    #[test]
    fn an_rtcp_latch_taken_before_rtp_gives_way_to_where_the_media_turned_out_to_be() {
        let mut session = session();
        let mut incoming = [0_u8; 256];
        let n = round_trip_report(&mut incoming, 99);
        let arrival_ntp = 0xb710_8000_u64 << 16;

        // a report arrives from the answer's address before any audio does
        assert_eq!(
            session.rtcp_receive(&mut incoming[..n], addr(SIGNALLED_RTCP), Duration::ZERO, 0),
            RtcpReceived::Report
        );

        // and then the media turns up from the address the peer's NAT
        // allocated, which is the better of the two
        establish(&mut session, 7, addr(PEER));
        assert_eq!(
            session.rtcp_receive(
                &mut incoming[..n],
                addr(PEER_RTCP),
                Duration::ZERO,
                arrival_ntp
            ),
            RtcpReceived::Report
        );
        assert_eq!(
            session.round_trip_time(),
            Some(Duration::new(6, 125_000_000))
        );

        // the earlier address does not speak for the call any more
        assert_eq!(
            session.rtcp_receive(
                &mut incoming[..n],
                addr(SIGNALLED_RTCP),
                Duration::ZERO,
                arrival_ntp
            ),
            RtcpReceived::ForeignAddress
        );
    }

    // The address a latch gives way to is pinned exactly, port included, the
    // same as one taken from nothing: a second port on the very host RTP
    // just settled on does not inherit the trust the first one earned.
    #[test]
    fn a_latch_that_gave_way_to_rtp_still_pins_the_exact_port_it_moved_to() {
        const PEER_OTHER_PORT: &str = "198.51.100.7:16386";

        let mut session = session();
        let mut incoming = [0_u8; 256];
        let n = round_trip_report(&mut incoming, 99);
        let arrival_ntp = 0xb710_8000_u64 << 16;

        // a report arrives from the answer's address before any audio does
        assert_eq!(
            session.rtcp_receive(&mut incoming[..n], addr(SIGNALLED_RTCP), Duration::ZERO, 0),
            RtcpReceived::Report
        );

        // RTP settles the call on the peer's real address, which moves the
        // latch there too
        establish(&mut session, 7, addr(PEER));
        assert_eq!(
            session.rtcp_receive(
                &mut incoming[..n],
                addr(PEER_RTCP),
                Duration::ZERO,
                arrival_ntp
            ),
            RtcpReceived::Report
        );

        // a report from another port on that same host is not the address
        // that just earned the latch
        assert_eq!(
            session.rtcp_receive(
                &mut incoming[..n],
                addr(PEER_OTHER_PORT),
                Duration::ZERO,
                arrival_ntp
            ),
            RtcpReceived::ForeignAddress,
            "a second port on the host RTP settled on was let through \
             without ever having reported"
        );
    }

    #[test]
    fn rtcp_multiplexed_onto_the_rtp_port_arrives_from_the_address_the_audio_uses() {
        // RFC 5761 §4: one socket for both, so the reports come from the
        // very address the audio does, ports and all
        let mut session = session();
        establish(&mut session, 7, addr(PEER));
        let mut incoming = [0_u8; 256];
        let n = round_trip_report(&mut incoming, 99);
        let arrival_ntp = 0xb710_8000_u64 << 16;

        assert_eq!(
            session.rtcp_receive(&mut incoming[..n], addr(PEER), Duration::ZERO, arrival_ntp),
            RtcpReceived::Report
        );
        assert_eq!(
            session.round_trip_time(),
            Some(Duration::new(6, 125_000_000))
        );
        assert_eq!(
            session.rtcp_receive(
                &mut incoming[..n],
                addr(IMPOSTOR),
                Duration::ZERO,
                arrival_ntp
            ),
            RtcpReceived::ForeignAddress
        );
    }

    #[test]
    fn a_datagram_that_is_not_rtcp_does_not_move_the_reporting_interval() {
        // §6.3.3 folds "each compound RTCP packet received" into
        // avg_rtcp_size, and §6.3.1 divides by it -- so a datagram that
        // never parsed must not reach it, or a peer sets this session's own
        // report cadence with 1200 octets of nothing
        let quiet = StreamConfig {
            // low enough that the five-second floor is not what decides the
            // interval, leaving avg_rtcp_size the only thing that can move it
            rtcp_bandwidth: 1.0,
            ..config()
        };
        let mut untouched = RtpSession::new(&quiet, 0.5);
        let mut fed = RtpSession::new(&quiet, 0.5);

        for _ in 0..8 {
            assert!(matches!(
                fed.rtcp_receive(&mut [0_u8; 1200], addr(PEER_RTCP), Duration::ZERO, 0),
                RtcpReceived::Malformed(_)
            ));
        }

        assert_eq!(
            fed.rtcp_due(Duration::ZERO, 0.5),
            untouched.rtcp_due(Duration::ZERO, 0.5)
        );
    }

    #[test]
    fn send_bye_writes_a_compound_packet_with_the_reason_and_this_sessions_ssrc() {
        let mut session = session();
        let mut out = [0_u8; 256];
        let n = session
            .send_bye(&mut out, Duration::ZERO, b"hanging up", 0.5)
            .expect("room");

        let compound = CompoundPacket::parse(&out[..n]).expect("a compound packet");
        let mut packets = compound.packets();
        assert!(matches!(
            packets.next(),
            Some(RtcpPacket::ReceiverReport(_))
        ));
        assert!(matches!(
            packets.next(),
            Some(RtcpPacket::SourceDescription(_))
        ));
        let Some(RtcpPacket::Goodbye(bye)) = packets.next() else {
            panic!("a goodbye third");
        };
        assert_eq!(bye.sources().collect::<Vec<_>>(), [0x0102_0304]);
        assert_eq!(bye.reason(), Some(&b"hanging up"[..]));
    }

    #[test]
    fn rtcp_due_waits_until_its_own_deadline_and_then_says_send() {
        let mut session = session();
        let Due::Wait(deadline) = session.rtcp_due(Duration::ZERO, 0.5) else {
            panic!("a brand new session has nothing due yet");
        };
        assert_eq!(session.rtcp_due(Duration::ZERO, 0.5), Due::Wait(deadline));
        assert_eq!(session.rtcp_due(deadline, 0.5), Due::Send);
    }

    #[test]
    fn building_a_report_reschedules_the_next_deadline_forward() {
        let mut session = session();
        let Due::Wait(first) = session.rtcp_due(Duration::ZERO, 0.5) else {
            panic!("not due yet");
        };
        let (_, next) = session
            .build_report(&mut [0_u8; 256], first, 0, 0.5, None)
            .expect("room");
        assert!(next > first, "the schedule moves forward, not back");
    }

    #[test]
    fn is_rtcp_tells_a_built_report_apart_from_an_rtp_packet_for_rtcp_mux() {
        // RFC 5761 §4: demultiplexing a socket carrying both by payload type
        let mut session = session();
        let mut out = [0_u8; 256];
        let (n, _) = session
            .build_report(&mut out, Duration::ZERO, 0, 0.5, None)
            .expect("room");
        assert!(crate::rtcp::is_rtcp(&out[..n]));

        let rtp = datagram(7, 100, 8);
        assert!(!crate::rtcp::is_rtcp(&rtp));
    }

    /// The two ends of a secured call, each with the key the other will use
    /// to open what it sends — RFC 4568 §7.1.1's two master keys.
    fn secured_pair() -> (RtpSession, RtpSession) {
        let policy = Policy::new(Suite::AesCm80);
        let ours = || Master::new(&[0x11; 16], &[0x22; 14]);
        let theirs = || Master::new(&[0x33; 16], &[0x44; 14]);

        let mut caller_config = config();
        caller_config.remote = addr(PEER);
        let caller = RtpSession::protected(
            &caller_config,
            0.5,
            Security::new(policy, ours(), policy, theirs()),
        );

        let mut peer_config = config();
        peer_config.ssrc = 0x0a0b_0c0d;
        peer_config.remote = addr(SIGNALLED);
        peer_config.cname = "peer@198.51.100.7".to_string();
        let peer = RtpSession::protected(
            &peer_config,
            0.5,
            Security::new(policy, theirs(), policy, ours()),
        );
        (caller, peer)
    }

    #[test]
    fn a_secured_stream_carries_audio_end_to_end() {
        let (mut caller, mut peer) = secured_pair();
        assert_eq!(caller.rtp_overhead(), 10);

        let mut wire = vec![0_u8; 64];
        for packet in 0..4 {
            let len = caller
                .send(b"eight ok", 160, &mut wire)
                .expect("room for the tag");
            assert_eq!(len, 12 + 8 + 10);
            assert_ne!(
                wire.get(12..20),
                Some(&b"eight ok"[..]),
                "the payload went out in the clear"
            );
            let mut received = wire.get(..len).unwrap_or_default().to_vec();
            let outcome = peer.receive(&mut received, addr(SIGNALLED), Duration::ZERO);
            // A.1's probation: the first packet of a source is decrypted and
            // authenticated but not yet played
            let expected = if packet == 0 {
                Received::Dropped(Discard::Probation)
            } else {
                Received::Queued
            };
            assert_eq!(outcome, expected, "packet {packet}");
        }
        let Pull::Packet(frame) = peer.pull(Activity::Speech) else {
            panic!("nothing came out of the buffer");
        };
        assert_eq!(frame.payload, b"eight ok");
    }

    // "Unencrypted RTP arriving on a secured session is dropped, never
    // accepted as a fallback" — a plain packet has no tag, so what it does
    // have gets read as one and fails
    #[test]
    fn a_plain_packet_on_a_secured_stream_is_dropped() {
        let (_, mut peer) = secured_pair();
        // too short to hold a tag at all once one is subtracted
        assert_eq!(
            peer.receive(&mut datagram(7, 100, 8), addr(SIGNALLED), Duration::ZERO),
            Received::Dropped(Discard::Insecure(SrtpError::Malformed))
        );
        // and long enough that its last ten octets are read as a tag, which
        // is not one
        let mut plain = RtpSession::new(&config(), 0.5);
        let mut wire = vec![0_u8; 64];
        let len = plain
            .send(b"sixteen bytes ok", 160, &mut wire)
            .expect("room");
        let mut received = wire.get(..len).unwrap_or_default().to_vec();
        assert_eq!(
            peer.receive(&mut received, addr(SIGNALLED), Duration::ZERO),
            Received::Dropped(Discard::Insecure(SrtpError::NotAuthentic))
        );
    }

    /// A stream opened the way DTLS-SRTP opens one: the description agreed it
    /// is secured, and the handshake that keys it has not finished.
    fn awaiting_session() -> RtpSession {
        let mut waiting = config();
        waiting.remote = addr(PEER);
        RtpSession::awaiting(&waiting, 0.5, Policy::new(Suite::AesCm80))
    }

    #[test]
    fn a_stream_waiting_for_its_keys_sends_no_audio() {
        let mut session = awaiting_session();
        let mut wire = vec![0_u8; 64];
        assert_eq!(
            session.send(b"eight ok", 160, &mut wire),
            Err(BuildError::NotKeyed)
        );
        assert!(session.awaiting_keys());
        assert!(
            wire.iter().all(|&octet| octet == 0),
            "a refused packet still wrote itself into the caller's buffer"
        );
    }

    #[test]
    fn a_stream_waiting_for_its_keys_sends_no_reports_and_no_goodbye() {
        // a report carries this end's canonical name (RFC 3550 §6.5.1) and a
        // goodbye says who is leaving: neither goes out in the clear on a
        // stream that asked to be encrypted
        let mut session = awaiting_session();
        let mut out = [0_u8; 256];
        assert_eq!(
            session.build_report(&mut out, Duration::ZERO, 0, 0.5, None),
            Err(RtcpBuildError::NotKeyed)
        );
        assert_eq!(
            session.send_bye(&mut out, Duration::ZERO, b"", 0.5),
            Err(RtcpBuildError::NotKeyed)
        );
    }

    #[test]
    fn a_stream_waiting_for_its_keys_believes_nothing_that_arrives() {
        let mut session = awaiting_session();
        assert_eq!(
            session.receive(&mut datagram(7, 100, 8), addr(PEER), Duration::ZERO),
            Received::Dropped(Discard::NotKeyed)
        );
        let mut report = [0_u8; 256];
        let n = round_trip_report(&mut report, 0x0a0b_0c0d);
        assert_eq!(
            session.rtcp_receive(
                report.get_mut(..n).expect("the report"),
                addr(PEER_RTCP),
                Duration::ZERO,
                0
            ),
            RtcpReceived::NotKeyed
        );
    }

    #[test]
    fn a_stream_waiting_for_its_keys_sizes_a_buffer_for_the_profile_it_will_get() {
        // the profile is chosen inside the handshake, so the overhead a
        // caller sizes against before it finishes is the most it could be —
        // and it does not grow when the keys land
        let mut session = awaiting_session();
        assert_eq!(session.rtp_overhead(), 10);
        assert_eq!(session.rtcp_overhead(), 14);
        let policy = Policy::new(Suite::AesCm80);
        assert!(session.keyed(Security::new(
            policy,
            Master::new(&[0x11; 16], &[0x22; 14]),
            policy,
            Master::new(&[0x33; 16], &[0x44; 14]),
        )));
        assert_eq!(session.rtp_overhead(), 10);
        assert_eq!(session.rtcp_overhead(), 14);
    }

    #[test]
    fn keys_arriving_open_a_stream_that_was_waiting_for_them() {
        let policy = Policy::new(Suite::AesCm80);
        let ours = || Master::new(&[0x11; 16], &[0x22; 14]);
        let theirs = || Master::new(&[0x33; 16], &[0x44; 14]);

        let mut caller = awaiting_session();
        assert!(caller.keyed(Security::new(policy, ours(), policy, theirs())));
        assert!(!caller.awaiting_keys());

        let mut peer_config = config();
        peer_config.ssrc = 0x0a0b_0c0d;
        peer_config.remote = addr(SIGNALLED);
        peer_config.cname = "peer@198.51.100.7".to_string();
        let mut peer = RtpSession::protected(
            &peer_config,
            0.5,
            Security::new(policy, theirs(), policy, ours()),
        );

        let mut wire = vec![0_u8; 64];
        for packet in 0..2 {
            let len = caller.send(b"eight ok", 160, &mut wire).expect("room");
            let mut received = wire.get(..len).unwrap_or_default().to_vec();
            let expected = if packet == 0 {
                Received::Dropped(Discard::Probation)
            } else {
                Received::Queued
            };
            assert_eq!(
                peer.receive(&mut received, addr(SIGNALLED), Duration::ZERO),
                expected,
                "packet {packet}"
            );
        }
        let Pull::Packet(frame) = peer.pull(Activity::Speech) else {
            panic!("nothing came out of the buffer");
        };
        assert_eq!(frame.payload, b"eight ok");
    }

    #[test]
    fn the_first_packet_after_the_keys_is_the_first_packet_of_the_stream() {
        // nothing was spent while the stream waited, so the sequence number
        // and the timestamp are still the ones it was configured with: there
        // is no gap for the far end to read as loss
        let mut session = awaiting_session();
        let mut wire = vec![0_u8; 64];
        for _ in 0..3 {
            assert!(session.send(b"eight ok", 160, &mut wire).is_err());
        }
        let policy = Policy::new(Suite::AesCm80);
        assert!(session.keyed(Security::new(
            policy,
            Master::new(&[0x11; 16], &[0x22; 14]),
            policy,
            Master::new(&[0x33; 16], &[0x44; 14]),
        )));

        let mut plain = RtpSession::new(&config(), 0.5);
        let mut reference = vec![0_u8; 64];
        let plain_len = plain.send(b"eight ok", 160, &mut reference).expect("room");
        let len = session.send(b"eight ok", 160, &mut wire).expect("room");
        assert_eq!(len, plain_len + 10, "the tag, and nothing else, differs");
        // the header is the part that must match: sequence number and
        // timestamp, in the clear in both
        assert_eq!(wire.get(2..12), reference.get(2..12));
    }

    #[test]
    fn a_stream_that_never_agreed_to_be_secured_refuses_keys() {
        // the one thing this path must not become: a way for encryption to
        // appear on a call the far end negotiated in the clear
        let mut session = session();
        let policy = Policy::new(Suite::AesCm80);
        assert!(!session.keyed(Security::new(
            policy,
            Master::new(&[0x11; 16], &[0x22; 14]),
            policy,
            Master::new(&[0x33; 16], &[0x44; 14]),
        )));
        assert_eq!(session.rtp_overhead(), 0, "it took them anyway");
        let mut wire = vec![0_u8; 64];
        assert!(
            session.send(b"eight ok", 160, &mut wire).is_ok(),
            "a plain stream stopped sending"
        );
    }

    #[test]
    fn a_stream_that_already_has_keys_refuses_more() {
        // re-keying is RtpSession::rekey_local and rekey_remote, which keep
        // the packet index RFC 3711 §9.1 requires them to keep; this path
        // would restart it
        let (mut caller, _) = secured_pair();
        let policy = Policy::new(Suite::AesCm32);
        assert!(!caller.keyed(Security::new(
            policy,
            Master::new(&[0x55; 16], &[0x66; 14]),
            policy,
            Master::new(&[0x77; 16], &[0x88; 14]),
        )));
        assert_eq!(caller.rtp_overhead(), 10, "the shorter tag was installed");
    }

    #[test]
    fn a_packet_from_the_wrong_key_never_reaches_the_buffer() {
        let (mut caller, _) = secured_pair();
        let policy = Policy::new(Suite::AesCm80);
        let mut stranger = RtpSession::protected(
            &config(),
            0.5,
            Security::new(
                policy,
                Master::new(&[0x55; 16], &[0x66; 14]),
                policy,
                Master::new(&[0x77; 16], &[0x88; 14]),
            ),
        );

        let mut wire = vec![0_u8; 64];
        let len = caller.send(b"eight ok", 160, &mut wire).expect("room");
        let mut received = wire.get(..len).unwrap_or_default().to_vec();
        assert_eq!(
            stranger.receive(&mut received, addr(SIGNALLED), Duration::ZERO),
            Received::Dropped(Discard::Insecure(SrtpError::NotAuthentic))
        );
        assert!(matches!(stranger.pull(Activity::Speech), Pull::Empty));
    }

    // A datagram from an address this stream has not latched onto is refused
    // either way. Refused only after SRTP has taken it, it has already spent
    // its index in the replay list, so a copy sent from anywhere ahead of the
    // genuine packet turns the genuine one into a replay
    #[test]
    fn a_copy_from_another_address_does_not_spend_the_genuine_packets_index() {
        let (mut caller, mut peer) = secured_pair();
        flow(&mut caller, &mut peer, 2);

        let mut wire = vec![0_u8; 64];
        let len = caller.send(b"eight ok", 160, &mut wire).expect("room");
        let mut copy = wire[..len].to_vec();
        assert_eq!(
            peer.receive(&mut copy, addr(IMPOSTOR), Duration::ZERO),
            Received::Dropped(Discard::ForeignAddress)
        );
        let mut genuine = wire[..len].to_vec();
        assert_eq!(
            peer.receive(&mut genuine, addr(SIGNALLED), Duration::ZERO),
            Received::Queued,
            "the packet from the peer was refused because a copy of it had \
             arrived from somewhere else first"
        );
    }

    #[test]
    fn a_buffer_with_no_room_for_the_tag_is_refused_before_anything_is_spent() {
        let (mut caller, _) = secured_pair();
        // twelve of header and eight of payload fit; the ten of tag do not,
        // and the refusal is stated in the caller's terms rather than in what
        // the builder saw after SRTP's share was set aside
        let mut cramped = vec![0_u8; 20];
        assert_eq!(
            caller.send(b"eight ok", 160, &mut cramped),
            Err(BuildError::Short { need: 30, got: 20 })
        );

        // the sequence number travels in the clear, so what the refused call
        // did or did not spend can be read straight off the wire
        let mut roomy = vec![0_u8; 64];
        caller.send(b"eight ok", 160, &mut roomy).expect("room");
        assert_eq!(roomy.get(2..4), Some(&1000_u16.to_be_bytes()[..]));
        caller.send(b"eight ok", 160, &mut roomy).expect("room");
        assert_eq!(roomy.get(2..4), Some(&1001_u16.to_be_bytes()[..]));
    }

    #[test]
    fn a_secured_report_is_read_at_the_other_end() {
        let (mut caller, mut peer) = secured_pair();
        assert_eq!(caller.rtcp_overhead(), 14);

        let mut wire = vec![0_u8; 256];
        let (len, _) = caller
            .build_report(&mut wire, Duration::ZERO, 0x1234_5678_9abc_def0, 0.5, None)
            .expect("room");
        assert_ne!(
            wire.get(8..12),
            Some(&[0_u8; 4][..]),
            "the sender info went out in the clear"
        );
        let mut received = wire.get(..len).unwrap_or_default().to_vec();
        assert_eq!(
            peer.rtcp_receive(&mut received, addr(SIGNALLED_RTCP), Duration::ZERO, 0),
            RtcpReceived::Report
        );
    }

    // The RTCP half of the copy above. SRTCP records a report's index the
    // moment its tag verifies, so a copy from a host the origin check refuses
    // anyway, let through SRTCP first, turns the genuine report into a replay
    #[test]
    fn a_report_copied_from_another_address_does_not_spend_the_genuine_reports_index() {
        let (mut caller, mut peer) = secured_pair();
        flow(&mut caller, &mut peer, 2);

        let mut wire = vec![0_u8; 256];
        let (len, _) = caller
            .build_report(&mut wire, Duration::ZERO, 0, 0.5, None)
            .expect("room");
        let mut copy = wire.get(..len).unwrap_or_default().to_vec();
        assert_eq!(
            peer.rtcp_receive(&mut copy, addr(IMPOSTOR), Duration::ZERO, 0),
            RtcpReceived::ForeignAddress
        );
        let mut genuine = wire.get(..len).unwrap_or_default().to_vec();
        assert_eq!(
            peer.rtcp_receive(&mut genuine, addr(SIGNALLED_RTCP), Duration::ZERO, 0),
            RtcpReceived::Report,
            "the report from the peer was refused because a copy of it had \
             arrived from another host first"
        );
    }

    #[test]
    fn a_plain_report_on_a_secured_stream_is_refused() {
        let (_, mut peer) = secured_pair();
        let mut plain = RtpSession::new(&config(), 0.5);
        let mut wire = vec![0_u8; 256];
        let (len, _) = plain
            .build_report(&mut wire, Duration::ZERO, 0, 0.5, None)
            .expect("room");
        let mut received = wire.get(..len).unwrap_or_default().to_vec();
        assert!(matches!(
            peer.rtcp_receive(&mut received, addr(SIGNALLED_RTCP), Duration::ZERO, 0),
            RtcpReceived::Insecure(_)
        ));
    }

    /// Pass `packets` of protected audio from one end to the other, which is
    /// what makes the receiver latch onto the sender's SSRC — without that,
    /// a BYE names a source it has never heard of.
    fn flow(caller: &mut RtpSession, peer: &mut RtpSession, packets: usize) {
        let mut wire = vec![0_u8; 64];
        for _ in 0..packets {
            let len = caller.send(b"eight ok", 160, &mut wire).expect("room");
            let mut received = wire.get(..len).unwrap_or_default().to_vec();
            peer.receive(&mut received, addr(SIGNALLED), Duration::ZERO);
        }
    }

    #[test]
    fn a_secured_goodbye_is_read_at_the_other_end() {
        let (mut caller, mut peer) = secured_pair();
        flow(&mut caller, &mut peer, 2);
        let mut wire = vec![0_u8; 256];
        let len = caller
            .send_bye(&mut wire, Duration::ZERO, b"done", 0.5)
            .expect("room");
        let mut received = wire.get(..len).unwrap_or_default().to_vec();
        assert_eq!(
            peer.rtcp_receive(&mut received, addr(SIGNALLED_RTCP), Duration::ZERO, 0),
            RtcpReceived::Goodbye { reason: b"done" }
        );
    }

    #[test]
    fn a_secured_event_carries_the_digit() {
        let (mut caller, mut peer) = secured_pair();
        let mut wire = vec![0_u8; 64];
        let event = Outgoing {
            report: EventReport {
                event: 5,
                end: false,
                volume: 10,
                duration: 160,
            },
            timestamp: 500_000,
            marker: true,
        };
        let len = caller.send_event(event, 101, &mut wire).expect("room");
        assert_eq!(len, 12 + 4 + 10);
        let mut received = wire.get(..len).unwrap_or_default().to_vec();
        // the event's payload type has to be one this stream believes
        assert!(matches!(
            peer.receive(&mut received, addr(SIGNALLED), Duration::ZERO),
            Received::Dropped(Discard::PayloadType(101))
        ));
    }

    #[test]
    fn an_unsecured_stream_is_exactly_what_it_was() {
        let mut session = session();
        assert_eq!(session.rtp_overhead(), 0);
        assert_eq!(session.rtcp_overhead(), 0);
        let mut wire = vec![0_u8; 64];
        let len = session.send(b"eight ok", 160, &mut wire).expect("room");
        assert_eq!(len, 20);
        assert_eq!(wire.get(12..20), Some(&b"eight ok"[..]));
    }

    // -- RTP/AVPF (RFC 4585) and reduced-size RTCP (RFC 5506) ----------------

    use crate::avpf::{FeedbackPacket, Negotiated, RTPFB, ReceivedRtcp, ReducedSize, RtcpForm};

    const FAR: u32 = 0x0a0b_0c0d;

    fn nack_only() -> Negotiated {
        Negotiated {
            generic_nack: true,
            trr_interval: Duration::ZERO,
            reduced_size: false,
        }
    }

    /// A session running feedback, with the far end's stream established at
    /// 100 and 101.
    fn with_feedback(negotiated: Negotiated) -> RtpSession {
        let mut session = session();
        session.use_feedback(negotiated, Duration::ZERO, 0.5);
        establish(&mut session, FAR, addr(PEER));
        session
    }

    fn arrive(session: &mut RtpSession, sequence: u16, at: Duration) {
        assert_eq!(
            session.receive(&mut datagram(FAR, sequence, 8), addr(PEER), at),
            Received::Queued
        );
    }

    /// Every sequence number the Generic NACKs of one datagram ask for, read
    /// the way the far end reads them.
    fn nacked(datagram: &[u8], reduced_size: bool) -> Vec<u16> {
        let received = ReceivedRtcp::parse(datagram, &ReducedSize::new(reduced_size))
            .expect("a datagram the far end accepts");
        received
            .feedback()
            .flat_map(|message| match message {
                FeedbackPacket::GenericNack(nack) => {
                    assert_eq!(nack.media_ssrc(), FAR, "about the far end's stream");
                    assert_eq!(nack.sender_ssrc(), 0x0102_0304);
                    nack.lost().collect::<Vec<_>>()
                }
                FeedbackPacket::Other { .. } => Vec::new(),
            })
            .collect()
    }

    #[test]
    fn a_gap_is_reported_at_once_in_an_early_compound_packet() {
        let mut session = with_feedback(nack_only());
        let loss = Duration::from_millis(300);
        arrive(&mut session, 104, loss);
        assert_eq!(
            session.rtcp_due(loss, 0.5),
            Due::Send,
            "two members: no dither, the Early packet goes at t0"
        );
        let mut out = [0_u8; 512];
        let (len, next) = session
            .build_report(&mut out, loss, 0, 0.5, None)
            .expect("room");
        let wire = out.get(..len).unwrap_or_default();
        assert!(
            CompoundPacket::parse(wire).is_ok(),
            "compound: no report has gone yet"
        );
        assert_eq!(nacked(wire, false), vec![102, 103]);
        assert!(next > loss);
        let (_, counts) = session.feedback().expect("feedback runs");
        assert_eq!(counts.nacks_sent, 1);
        assert_eq!(counts.packets_nacked, 2);
        assert_eq!(counts.early_packets, 1);
    }

    #[test]
    fn a_packet_that_turns_up_before_its_nack_goes_is_not_asked_for() {
        let mut session = with_feedback(nack_only());
        let loss = Duration::from_millis(300);
        arrive(&mut session, 104, loss);
        arrive(&mut session, 102, loss);
        assert_eq!(session.rtcp_due(loss, 0.5), Due::Send);
        let mut out = [0_u8; 512];
        let (len, _) = session
            .build_report(&mut out, loss, 0, 0.5, None)
            .expect("room");
        assert_eq!(nacked(out.get(..len).unwrap_or_default(), false), vec![103]);
    }

    #[test]
    fn after_an_early_packet_the_next_loss_waits_for_the_regular_one() {
        let mut session = with_feedback(nack_only());
        let first = Duration::from_millis(300);
        arrive(&mut session, 104, first);
        assert_eq!(session.rtcp_due(first, 0.5), Due::Send);
        let mut out = [0_u8; 512];
        let (_, regular) = session
            .build_report(&mut out, first, 0, 0.5, None)
            .expect("room");
        let second = Duration::from_millis(400);
        arrive(&mut session, 107, second);
        assert_eq!(
            session.rtcp_due(second, 0.5),
            Due::Wait(regular),
            "allow_early is spent until the next Regular packet (RFC 4585 §3.5.2)"
        );
        assert_eq!(session.rtcp_due(regular, 0.5), Due::Send);
        let (len, _) = session
            .build_report(&mut out, regular, 0, 0.5, None)
            .expect("room");
        assert_eq!(
            nacked(out.get(..len).unwrap_or_default(), false),
            vec![105, 106]
        );
    }

    #[test]
    fn an_early_packet_goes_in_reduced_size_once_a_compound_one_has() {
        let mut session = with_feedback(Negotiated {
            reduced_size: true,
            ..nack_only()
        });
        let Due::Wait(regular) = session.rtcp_due(Duration::ZERO, 0.5) else {
            panic!("nothing due yet");
        };
        assert_eq!(session.rtcp_due(regular, 0.5), Due::Send);
        let mut out = [0_u8; 512];
        let (len, _) = session
            .build_report(&mut out, regular, 0, 0.5, None)
            .expect("room");
        assert!(
            CompoundPacket::parse(out.get(..len).unwrap_or_default()).is_ok(),
            "the first packet is compound, whatever was negotiated (RFC 5506 §4.3)"
        );
        let loss = regular + Duration::from_millis(100);
        arrive(&mut session, 105, loss);
        assert_eq!(session.rtcp_due(loss, 0.5), Due::Send);
        let (len, _) = session
            .build_report(&mut out, loss, 0, 0.5, None)
            .expect("room");
        let wire = out.get(..len).unwrap_or_default();
        assert_eq!(wire.get(1), Some(&RTPFB), "the NACK comes first");
        assert_eq!(
            ReceivedRtcp::parse(wire, &ReducedSize::new(true)).map(|received| received.form()),
            Ok(RtcpForm::ReducedSize)
        );
        assert_eq!(nacked(wire, true), vec![102, 103, 104]);
        let (_, counts) = session.feedback().expect("feedback runs");
        assert_eq!(counts.reduced_size_packets, 1);
    }

    #[test]
    fn a_reduced_size_packet_is_read_only_where_it_was_negotiated() {
        let negotiated = Negotiated {
            reduced_size: true,
            ..nack_only()
        };
        // the far end: its stream is established here, and it sends a NACK
        // about this session's own SSRC in reduced size
        let packet = {
            let entries = [crate::avpf::NackEntry { pid: 7, blp: 1 }];
            let nack = [crate::avpf::GenericNackBuilder {
                sender_ssrc: FAR,
                media_ssrc: 0x0102_0304,
                entries: &entries,
            }];
            let mut out = [0_u8; 64];
            let len = crate::avpf::ReducedSizeBuilder { nacks: &nack }
                .write(&mut out)
                .expect("room");
            out.get(..len).unwrap_or_default().to_vec()
        };

        let mut agreed = with_feedback(negotiated);
        assert_eq!(
            agreed.rtcp_receive(&mut packet.clone(), addr(PEER), Duration::ZERO, 0),
            RtcpReceived::Feedback
        );
        let (_, counts) = agreed.feedback().expect("feedback runs");
        assert_eq!(counts.nacks_received, 1);
        assert_eq!(counts.packets_asked_for, 2);

        let mut without = with_feedback(nack_only());
        assert!(matches!(
            without.rtcp_receive(&mut packet.clone(), addr(PEER), Duration::ZERO, 0),
            RtcpReceived::Malformed(_)
        ));
    }

    #[test]
    fn after_the_first_report_avpf_leaves_rfc_3550s_five_seconds_behind() {
        let mut plain = session();
        let mut fed = session();
        fed.use_feedback(nack_only(), Duration::ZERO, 0.5);
        let mut out = [0_u8; 512];
        let mut gap = |session: &mut RtpSession| {
            let Due::Wait(first) = session.rtcp_due(Duration::ZERO, 0.5) else {
                panic!("nothing due yet");
            };
            assert_eq!(session.rtcp_due(first, 0.5), Due::Send);
            let (_, next) = session
                .build_report(&mut out, first, 0, 0.5, None)
                .expect("room");
            (first, next.saturating_sub(first))
        };
        let (plain_first, plain_gap) = gap(&mut plain);
        let (fed_first, fed_gap) = gap(&mut fed);
        assert!(plain_gap >= Duration::from_secs(4), "{plain_gap:?}");
        // an empty report of about sixty octets in 800 octets a second
        // shared out by §6.2: a tenth of a second, not RFC 3550's five nor
        // AVPF's own initial one
        assert!(
            fed_gap < Duration::from_millis(500),
            "Tmin is zero after the first packet (RFC 4585 §3.4 d): {fed_gap:?}"
        );
        assert!(
            fed_first < plain_first,
            "and one second, not two and a half, before it"
        );
    }

    #[test]
    fn a_caller_away_for_a_minute_comes_back_to_one_report_not_every_one_missed() {
        let mut session = with_feedback(nack_only());
        let mut out = [0_u8; 512];
        let Due::Wait(first) = session.rtcp_due(Duration::ZERO, 0.5) else {
            panic!("nothing due yet");
        };
        assert_eq!(session.rtcp_due(first, 0.5), Due::Send);
        let _ = session
            .build_report(&mut out, first, 0, 0.5, None)
            .expect("room");
        let back = first + Duration::from_secs(60);
        assert_eq!(session.rtcp_due(back, 0.5), Due::Send);
        let (len, next) = session
            .build_report(&mut out, back, 0, 0.5, None)
            .expect("room");
        assert!(len > 0);
        assert!(next > back, "{next:?} after coming back at {back:?}");
        assert_eq!(session.rtcp_due(back, 0.5), Due::Wait(next));
    }

    #[test]
    fn trr_int_suppresses_a_regular_packet_with_nothing_to_carry() {
        let mut session = with_feedback(Negotiated {
            trr_interval: Duration::from_secs(10),
            ..nack_only()
        });
        let mut out = [0_u8; 512];
        let Due::Wait(first) = session.rtcp_due(Duration::ZERO, 0.5) else {
            panic!("nothing due yet");
        };
        assert_eq!(session.rtcp_due(first, 0.5), Due::Send);
        let (len, second) = session
            .build_report(&mut out, first, 0, 0.5, None)
            .expect("room");
        assert!(len > 0, "the first Regular packet is full");
        assert_eq!(session.rtcp_due(second, 0.5), Due::Send);
        let (len, _) = session
            .build_report(&mut out, second, 0, 0.5, None)
            .expect("room");
        assert_eq!(len, 0, "within trr-int and nothing to say: suppressed");
        let (_, counts) = session.feedback().expect("feedback runs");
        assert_eq!(counts.suppressed, 1);
    }
}
