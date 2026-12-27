// SPDX-License-Identifier: AGPL-3.0-only OR LicenseRef-Sipral-Commercial
// Copyright (c) 2026 Sipral

//! The RTCP half: reports both ways, keyframes asked for and the asking of
//! the far end, and holes reported.

use std::collections::{BTreeSet, VecDeque};
use std::net::{IpAddr, SocketAddr};
use std::time::{Duration, Instant};

use super::{
    Protection, VideoEvent, VideoRtcp, VideoRtcpDiscard, VideoRtcpReceived, VideoSession,
    VideoStreamConfig, VideoTransmit,
};
use crate::avpf::{
    AvpfConfig, AvpfTimer, FeedbackPacket, FirSeen, FirSequence, FullIntraRequestBuilder,
    GenericNackBuilder, NackEntry, PictureFeedback, PictureFeedbackSupport, PictureLossIndication,
    ReceivedRtcp, ReducedSize, RegularPacket,
};
use crate::rtcp::{
    CNAME, ChunkBuilder, CompoundBuilder, GoodbyeBuilder, ReceiverReportBuilder, ReportBlock,
    RtcpPacket, SdesItem, SenderInfo, SenderOrReceiver, SenderReportBuilder,
    SourceDescriptionBuilder,
};
use crate::rtcp_stats::{ReceptionTracker, round_trip_time};
use crate::rtcp_timer::{Due, IntervalTimer};
use crate::video::RateControl;

/// The most entries of one Generic NACK: 256 octets, which with the reports
/// around them stays well within one packet.
const MAX_NACKS: usize = 64;

/// How long a FIR's number is repeated before the next is a new command. A
/// target ignores a repetition (RFC 5104 §4.3.1.1), so a keyframe lost whole,
/// of which nothing arrived to say so, needs another number.
const FIR_REPEATED: Duration = Duration::from_millis(1500);

/// How long after a keyframe left a repeated FIR still speaks of the time
/// before it arrived, unless the round trip is longer.
const KEYFRAME_IN_FLIGHT: Duration = Duration::from_millis(500);

/// `T_rr_interval` (RFC 4585 §3.4): the time between two reports that carry no
/// feedback. Without one, a video's share of the bandwidth has them leave every
/// few tens of milliseconds, all through the call. Feedback is not held back by
/// it.
const REPORTS_APART: Duration = Duration::from_secs(1);

/// The least time between two keyframes the far end has the encoder write.
const KEYFRAME_SPACING: Duration = Duration::from_millis(300);

/// The least between two sendings of one packet the far end reports missing,
/// where a round trip is shorter or not known yet: the repeat of a report
/// asks for nothing the first did not.
const AGAIN_AFTER: Duration = Duration::from_millis(100);

/// How long a hole stands before it is reported: a packet that only arrived
/// behind its neighbour fills it by then, and a report of it would have the
/// far end send the packet twice. No less than the first, and as much as the
/// packets out of order were lately seen to be late by, up to the second.
const OUT_OF_ORDER: Duration = Duration::from_millis(10);
const OUT_OF_ORDER_MOST: Duration = Duration::from_millis(80);

/// The most holes that stand unreported, and the most remembered as
/// reported: past it the oldest are not worth a report, the picture being
/// asked for whole by then.
const MAX_STANDING: usize = 256;

/// The longest a hole is waited for because the far end sends again what is
/// reported missing, and how many reports in a row it has to leave
/// unanswered before it is taken not to.
const HOLE_WAIT_MOST: Duration = Duration::from_secs(1);
const UNANSWERED: u8 = 3;

/// What a report says of this end's own sending: an SR when anything left
/// since the last report or in the interval before it (RFC 3550 §6.4), so
/// that reports closer together than frames do not flicker to an RR.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum Sent {
    Nothing,
    BeforeLastReport,
    SinceLastReport,
}

/// Where this end stands in the RTP session.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum Standing {
    /// It has sent nothing, so it has no goodbye to say (RFC 3550 §6.3.7).
    Silent,
    Heard,
    /// It said goodbye.
    Gone,
}

/// The RTCP half of a stream.
#[derive(Debug)]
pub(super) struct Rtcp {
    cname: String,
    to: VideoRtcp,
    /// Where the far end's RTCP comes from, on a port of its own.
    from: Option<SocketAddr>,
    timer: IntervalTimer,
    /// RFC 4585's schedule, once any feedback was agreed.
    avpf: Option<AvpfTimer>,
    pub(super) feedback: PictureFeedbackSupport,
    pub(super) reception: ReceptionTracker,
    packets_sent: u32,
    octets_sent: u32,
    sent: Sent,
    standing: Standing,
    we_sent: bool,
    member_known: bool,
    pub(super) round_trip: Option<Duration>,
    pending: Pending,
    fir: FirSequence,
    fir_seen: FirSeen,
}

/// Feedback waiting for the next RTCP packet.
#[derive(Debug, Default)]
struct Pending {
    /// Holes noticed, oldest first, with when each has stood long enough to
    /// be reported.
    standing: VecDeque<(u16, Instant)>,
    /// How long a hole stands where that is more than [`OUT_OF_ORDER`]: as
    /// packets out of order were lately seen to need.
    late_by: Duration,
    /// Holes reported lately, oldest first, with when each was.
    reported: VecDeque<(u16, Instant)>,
    /// How long a packet reported missing lately took to come again, where
    /// the far end sends them again, and how many reports in a row it has
    /// left unanswered.
    again_took: Option<Duration>,
    unanswered: u8,
    /// Holes not reported yet. Those filled or given up by the time a packet
    /// goes are left out of it.
    nacks: BTreeSet<u16>,
    keyframe: bool,
    /// When the present FIR number first went out, while a repeat may still
    /// keep it.
    fir: Option<Instant>,
}

/// The far end asking for keyframes.
#[derive(Debug, Default)]
pub(super) struct Asks {
    last: Option<Instant>,
    /// Whether one more came too soon after that and waits its turn.
    pub(super) waiting: bool,
}

impl Asks {
    pub(super) fn deadline(&self) -> Option<Instant> {
        self.last
            .filter(|_| self.waiting)
            .map(|last| last + KEYFRAME_SPACING)
    }
}

const fn any(feedback: PictureFeedbackSupport) -> bool {
    feedback.nack || feedback.pli || feedback.fir
}

/// The feedback that has a way to travel.
fn carried(feedback: PictureFeedbackSupport, rtcp: VideoRtcp) -> PictureFeedbackSupport {
    if rtcp == VideoRtcp::Off {
        PictureFeedbackSupport::default()
    } else {
        feedback
    }
}

impl Rtcp {
    pub(super) fn new(config: &VideoStreamConfig, unit_interval: f64) -> Self {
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
        let mut rtcp = Self {
            cname: config.cname.clone(),
            to: config.rtcp,
            from: None,
            timer: IntervalTimer::new(config.rtcp_bandwidth, first_report, unit_interval),
            avpf: None,
            feedback: PictureFeedbackSupport::default(),
            reception: ReceptionTracker::new(),
            packets_sent: 0,
            octets_sent: 0,
            sent: Sent::Nothing,
            standing: Standing::Silent,
            we_sent: false,
            member_known: false,
            round_trip: None,
            pending: Pending::default(),
            fir: FirSequence::new(config.fir_sequence),
            fir_seen: FirSeen::new(),
        };
        rtcp.agree(config.rtcp, config.feedback, Duration::ZERO, unit_interval);
        rtcp
    }

    /// Run under what a pair of descriptions agreed, `at` on the schedule's
    /// clock. Once on RFC 4585's schedule the stream stays there: without
    /// feedback it is RFC 3550's with a shorter minimum.
    fn agree(
        &mut self,
        to: VideoRtcp,
        feedback: PictureFeedbackSupport,
        at: Duration,
        unit_interval: f64,
    ) {
        if self.to != to {
            self.to = to;
            self.from = None;
        }
        self.feedback = carried(feedback, to);
        if !self.feedback.nack {
            // those noticed and not yet ripe as well: they would be reported
            // once they were
            self.pending.standing.clear();
            self.pending.reported.clear();
            self.pending.nacks.clear();
        }
        if any(self.feedback) && self.avpf.is_none() {
            let first = self.timer.use_feedback_minimum(unit_interval);
            self.avpf = Some(AvpfTimer::new(
                AvpfConfig {
                    trr_interval: REPORTS_APART,
                    // a call is two members
                    point_to_point: true,
                },
                at,
                first,
            ));
        }
    }

    /// Whether anything is ever to be sent.
    const fn runs(&self) -> bool {
        !matches!(self.to, VideoRtcp::Off) && !matches!(self.standing, Standing::Gone)
    }

    /// The jitter of the source being received.
    pub(super) fn jitter(&self) -> Duration {
        Duration::from_secs(u64::from(self.reception.jitter())) / super::VIDEO_CLOCK_RATE
    }

    /// The far end's RTP comes from `host` now.
    pub(super) fn moved_to(&mut self, host: IpAddr) {
        self.from = self.from.filter(|from| from.ip() == host);
    }

    pub(super) const fn moved(&mut self) {
        self.from = None;
    }

    /// One RTP packet left, `payload` octets of it past the fixed header.
    pub(super) fn sent_rtp(&mut self, payload: usize) {
        if !self.we_sent {
            self.we_sent = true;
            self.timer.note_local_sender();
        }
        if self.standing == Standing::Silent {
            self.standing = Standing::Heard;
        }
        // §6.4.1: the counts wrap
        let payload = u32::try_from(payload).unwrap_or(u32::MAX);
        self.packets_sent = self.packets_sent.wrapping_add(1);
        self.octets_sent = self.octets_sent.wrapping_add(payload);
        self.sent = Sent::SinceLastReport;
    }

    /// The far end sent RTP: a member, and a sender (§6.3.3).
    pub(super) fn heard_rtp(&mut self) {
        if !self.member_known {
            self.member_known = true;
            self.timer.note_member();
            self.timer.note_sender();
        }
    }

    /// Holes noticed at `now`: reported once they have stood long enough.
    pub(super) fn missed(&mut self, entries: &[NackEntry], now: Instant) {
        for missing in entries.iter().flat_map(NackEntry::lost) {
            if self.pending.standing.len() >= MAX_STANDING {
                self.pending.standing.pop_front();
            }
            self.pending.standing.push_back((missing, now));
        }
    }

    /// Whether the oldest report has gone unanswered for the longest a hole
    /// is waited for, by `now`.
    fn has_unanswered(&self, now: Instant) -> bool {
        self.pending
            .reported
            .front()
            .is_some_and(|&(_, reported)| now.saturating_duration_since(reported) > HOLE_WAIT_MOST)
    }

    /// How long a hole stands before it is reported.
    fn stands(&self) -> Duration {
        OUT_OF_ORDER.max(self.pending.late_by)
    }

    /// When the oldest hole noticed has stood long enough.
    pub(super) fn ripe_at(&self) -> Option<Instant> {
        let &(_, noticed) = self.pending.standing.front()?;
        Some(noticed + self.stands())
    }

    /// Move the holes that have stood long enough by `now`, and are among
    /// those still `open`, to the ones to report, and say whether any was.
    /// Each of them was a loss, after which the next stand an eighth less
    /// over the least.
    fn ripen(&mut self, open: &[u16], now: Instant) -> bool {
        let mut any = false;
        while self.ripe_at().is_some_and(|ripe| ripe <= now) {
            let Some((missing, _)) = self.pending.standing.pop_front() else {
                break;
            };
            if open.contains(&missing) && self.pending.nacks.insert(missing) {
                any = true;
                self.pending.late_by -= self.pending.late_by / 8;
                if self.pending.reported.len() >= MAX_STANDING {
                    self.pending.reported.pop_front();
                }
                self.pending.reported.push_back((missing, now));
            }
        }
        // a report nothing came of in the longest a hole is waited for
        while let Some(&(_, reported)) = self.pending.reported.front()
            && now.saturating_duration_since(reported) > HOLE_WAIT_MOST
        {
            self.pending.reported.pop_front();
            self.pending.unanswered = self.pending.unanswered.saturating_add(1);
            if self.pending.unanswered >= UNANSWERED {
                self.pending.again_took = None;
            }
        }
        any
    }

    /// A packet arrived at `now`, and whether it says anything of how long
    /// holes are to be waited for. One that fills a hole not reported yet
    /// was only out of order, and so was one that fills a reported hole
    /// sooner than the report can have been answered: the next holes stand
    /// a quarter longer than it was late by. One that fills a reported hole
    /// later is the far end sending it again, and took that long.
    pub(super) fn filled(&mut self, sequence: u16, now: Instant) -> bool {
        let found = |holes: &VecDeque<(u16, Instant)>| {
            holes.iter().position(|&(missing, _)| missing == sequence)
        };
        let stands = self.stands();
        let pending = &mut self.pending;
        let out_of_order = if let Some(at) = found(&pending.standing) {
            pending
                .standing
                .remove(at)
                .map(|(_, noticed)| now.saturating_duration_since(noticed))
        } else if let Some(at) = found(&pending.reported) {
            let Some((_, reported)) = pending.reported.remove(at) else {
                return false;
            };
            let since = now.saturating_duration_since(reported);
            match self.round_trip {
                Some(trip) if since < trip * 3 / 4 => Some(since + stands),
                None if since < OUT_OF_ORDER_MOST => None,
                _ => {
                    pending.unanswered = 0;
                    pending.again_took = Some(match pending.again_took {
                        Some(took) if since < took => {
                            took.saturating_sub(took.saturating_sub(since) / 8)
                        }
                        _ => since,
                    });
                    return true;
                }
            }
        } else {
            None
        };
        if let Some(late) = out_of_order {
            let wanted = (late + late / 4).min(OUT_OF_ORDER_MOST);
            pending.late_by = pending.late_by.max(wanted);
        }
        false
    }

    /// How long a hole is worth waiting for: until a packet reported missing
    /// has had the time to come again and a quarter more, where the far end
    /// sends them again; nothing where it does not.
    pub(super) fn hole_wait(&self) -> Duration {
        self.pending.again_took.map_or(Duration::ZERO, |took| {
            (self.stands() + took + took / 4).min(HOLE_WAIT_MOST)
        })
    }

    /// Whatever was to be asked for is of a stream that is no more.
    pub(super) fn forget_feedback(&mut self) {
        self.pending = Pending::default();
    }

    /// A keyframe arrived whole: whatever asked for one is answered.
    pub(super) const fn keyframe_came(&mut self) {
        self.pending.keyframe = false;
        self.pending.fir = None;
    }

    /// A frame arrived broken. It may have been the answer to the last FIR,
    /// so the next is a new command and not a repetition of that one.
    pub(super) const fn frame_broke(&mut self) {
        self.pending.fir = None;
    }

    /// Where the next RTCP packet goes, RTP going to `rtp`. On a port of its
    /// own: where the far end's was heard from, or, before any was, the port
    /// described at the host its RTP really comes from.
    fn destination(&self, rtp: SocketAddr) -> SocketAddr {
        match self.to {
            VideoRtcp::Muxed | VideoRtcp::Off => rtp,
            VideoRtcp::SeparatePort(described) => self.from.unwrap_or(described),
        }
    }

    /// The far end's RTCP came from `from` and was read.
    fn heard_from(&mut self, from: SocketAddr) {
        if matches!(self.to, VideoRtcp::SeparatePort(_)) {
            self.from = Some(from);
        }
    }
}

impl VideoSession {
    /// Go on under the RTCP and the feedback a re-negotiation agreed.
    /// `unit_interval` is a fresh draw on `[0, 1)`, for a stream that had no
    /// feedback until now.
    pub fn set_rtcp(
        &mut self,
        to: VideoRtcp,
        feedback: PictureFeedbackSupport,
        now: Instant,
        unit_interval: f64,
    ) {
        let at = self.clock(now);
        self.rtcp.agree(to, feedback, at, unit_interval);
        self.inbound.set_nack(self.rtcp.feedback.nack);
    }

    /// The application's decoder cannot go on without a keyframe: ask the far
    /// end for one, by PLI or FIR if the descriptions agreed either, or say
    /// [`VideoEvent::KeyframeNeeded`] so the caller asks by SIP INFO.
    pub fn request_keyframe(&mut self, now: Instant) {
        self.want_keyframe(now);
    }

    pub(super) fn want_keyframe(&mut self, now: Instant) {
        self.counted.keyframes_needed = self.counted.keyframes_needed.saturating_add(1);
        let feedback = self.rtcp.feedback;
        if !(feedback.pli || feedback.fir) {
            self.say_once(VideoEvent::KeyframeNeeded);
            return;
        }
        self.rtcp.pending.keyframe = true;
        self.schedule_feedback(now);
    }

    /// Say something that need not be said twice in a row.
    fn say_once(&mut self, event: VideoEvent) {
        let said = self
            .events
            .iter()
            .any(|waiting| core::mem::discriminant(waiting) == core::mem::discriminant(&event));
        if !said {
            self.events.push_back(event);
        }
    }

    /// The far end's decoder needs a keyframe, by the word of something other
    /// than its RTCP: a SIP INFO (RFC 5168), or a picture that starts again
    /// after a hold.
    pub fn keyframe_requested(&mut self, now: Instant) {
        let too_soon = self
            .asks
            .last
            .is_some_and(|last| now.saturating_duration_since(last) < KEYFRAME_SPACING);
        if too_soon {
            self.asks.waiting = true;
            return;
        }
        self.asks = Asks {
            last: Some(now),
            waiting: false,
        };
        self.counted.keyframes_requested = self.counted.keyframes_requested.saturating_add(1);
        self.say_once(VideoEvent::KeyframeRequested);
    }

    /// Let through the keyframe request that waited its turn.
    pub(super) fn release_asks(&mut self, now: Instant) {
        if self.asks.deadline().is_some_and(|at| at <= now) {
            self.keyframe_requested(now);
        }
    }

    /// Feedback became worth sending at `now`: an Early packet at once in a
    /// two-party call, unless one has gone since the last Regular packet
    /// (RFC 4585 §3.5.2), in which case it rides the next Regular one.
    pub(super) fn schedule_feedback(&mut self, now: Instant) {
        let at = self.clock(now);
        if let Some(avpf) = self.rtcp.avpf.as_mut() {
            // keyframe requests and holes stay useful until answered: no
            // T_max_fb_delay, so nothing is discarded
            let _ = avpf.feedback(at, None, 0.0);
        }
    }

    /// The holes to report: noticed, not reported yet, and still open.
    fn nacks(&self) -> Vec<NackEntry> {
        if self.rtcp.pending.nacks.is_empty() {
            return Vec::new();
        }
        let mut entries = NackEntry::pack(
            self.inbound
                .missing()
                .into_iter()
                .filter(|missing| self.rtcp.pending.nacks.contains(missing)),
        );
        entries.truncate(MAX_NACKS);
        entries
    }

    /// When the next RTCP packet is due, on the caller's clock; `None` while
    /// none is to be sent.
    pub(super) fn rtcp_deadline(&self) -> Option<Instant> {
        if !self.rtcp.runs() || self.is_mute() {
            return None;
        }
        let at = match self.rtcp.avpf.as_ref() {
            Some(avpf) => {
                let waiting = &self.rtcp.pending;
                let next = if waiting.keyframe || !waiting.nacks.is_empty() {
                    avpf.next_regular()
                } else {
                    avpf.next_unprompted()
                };
                avpf.next_early().map_or(next, |early| early.min(next))
            }
            None => self.rtcp.timer.next_deadline(),
        };
        self.epoch.checked_add(at)
    }

    /// Have the holes that have stood long enough by `now` reported: in an
    /// Early packet where one may go.
    pub(super) fn report_holes(&mut self, now: Instant) {
        if self.rtcp.ripe_at().is_none_or(|ripe| ripe > now) && !self.rtcp.has_unanswered(now) {
            return;
        }
        let open = self.inbound.missing();
        if self.rtcp.ripen(&open, now) {
            self.schedule_feedback(now);
        }
        self.inbound.wait_for_holes(self.rtcp.hole_wait());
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
        // before the keys nothing about the call leaves in the clear, and the
        // schedule stands still so that nothing is owed when they come, or when
        // a path does
        if !self.rtcp.runs() || self.is_mute() {
            return None;
        }
        self.report_holes(now);
        let at = self.clock(now);
        let nacks = self.nacks();
        let pending =
            self.inbound.ssrc.is_some() && (self.rtcp.pending.keyframe || !nacks.is_empty());
        let regular = match self.rtcp.avpf.as_mut() {
            None => match self.rtcp.timer.due(at, unit_interval) {
                Due::Send => true,
                Due::Wait(_) => return None,
            },
            Some(avpf) => {
                let early = avpf.next_early().is_some_and(|early| early <= at);
                if early {
                    avpf.early_sent();
                }
                if early && pending {
                    false
                } else if avpf.next_regular() <= at {
                    let next = self.rtcp.timer.calculated_after_report(unit_interval);
                    // a video stream sends no extended reports, so a minimal
                    // compound packet is the full one
                    match avpf.regular_at(at, pending, next, unit_interval) {
                        RegularPacket::Full | RegularPacket::Minimal => true,
                        RegularPacket::Suppressed => return None,
                    }
                } else {
                    return None;
                }
            }
        };
        let plain = self.build_rtcp(now, ntp, &nacks, false)?;
        let datagram = self.protect_rtcp(plain)?;
        if self.rtcp.standing == Standing::Silent {
            self.rtcp.standing = Standing::Heard;
        }
        if regular {
            self.rtcp.sent = match self.rtcp.sent {
                Sent::SinceLastReport => Sent::BeforeLastReport,
                Sent::BeforeLastReport | Sent::Nothing => Sent::Nothing,
            };
            self.rtcp.timer.sent(at, datagram.len(), unit_interval);
        } else {
            self.rtcp.timer.observe(datagram.len());
        }
        Some(VideoTransmit {
            datagram,
            to: self.rtcp_destination(),
        })
    }

    fn rtcp_destination(&self) -> SocketAddr {
        let to = self.rtcp.destination(self.destination);
        match self.inbound.latch {
            // behind a NAT the address described leads nowhere: RTP showed the
            // real host, and the far end's own RTCP will show the port
            Some(rtp)
                if self.rtcp.from.is_none()
                    && rtp.ip() != self.signalled.ip()
                    && matches!(self.rtcp.to, VideoRtcp::SeparatePort(_)) =>
            {
                SocketAddr::new(rtp.ip(), to.port())
            }
            _ => to,
        }
    }

    /// The goodbye a stream ends with (RFC 3550 §6.6), after which it sends
    /// nothing. `None` for one that never sent anything, which has none to
    /// say (§6.3.7).
    pub fn goodbye(&mut self, now: Instant, ntp: u64) -> Option<VideoTransmit> {
        self.drop_queued();
        let silent = self.rtcp.standing == Standing::Silent;
        let runs = self.rtcp.runs() && !self.is_mute();
        self.rtcp.standing = Standing::Gone;
        if silent || !runs {
            return None;
        }
        self.rtcp.pending = Pending::default();
        let plain = self.build_rtcp(now, ntp, &[], true)?;
        Some(VideoTransmit {
            datagram: self.protect_rtcp(plain)?,
            to: self.rtcp_destination(),
        })
    }

    fn protect_rtcp(&mut self, plain: Vec<u8>) -> Option<Vec<u8>> {
        match &mut self.protection {
            Protection::Open(security) => {
                let len = plain.len();
                let mut packet = plain;
                packet.resize(len + security.rtcp_overhead(), 0);
                let protected = security.protect_rtcp(&mut packet, len).ok()?;
                packet.truncate(protected);
                Some(packet)
            }
            Protection::Awaited(_) => None,
            Protection::Clear => Some(plain),
        }
    }

    /// The compound packet itself, with the feedback that waits for it taken
    /// out of waiting.
    fn build_rtcp(
        &mut self,
        now: Instant,
        ntp: u64,
        nacks: &[NackEntry],
        bye: bool,
    ) -> Option<Vec<u8>> {
        let remote = self.inbound.ssrc;
        let rtp_timestamp = self.timestamp_at(now);
        let rtcp = &mut self.rtcp;
        let block = remote.map(|ssrc| rtcp.reception.block(ssrc, &self.inbound.source, ntp));
        let reports: &[ReportBlock] = block.as_slice();
        let items = [SdesItem {
            kind: CNAME,
            text: rtcp.cname.as_bytes(),
        }];
        let chunks = [ChunkBuilder {
            ssrc: self.ssrc,
            items: &items,
        }];
        let sdes = SourceDescriptionBuilder { chunks: &chunks };
        let report = if rtcp.sent == Sent::Nothing {
            SenderOrReceiver::Receiver(ReceiverReportBuilder {
                ssrc: self.ssrc,
                reports,
            })
        } else {
            SenderOrReceiver::Sender(SenderReportBuilder {
                ssrc: self.ssrc,
                info: SenderInfo {
                    ntp,
                    rtp_timestamp,
                    packet_count: rtcp.packets_sent,
                    octet_count: rtcp.octets_sent,
                },
                reports,
            })
        };
        let leaving = [self.ssrc];
        let mut compound = CompoundBuilder::new(report, sdes);
        if bye {
            compound = compound.with_bye(GoodbyeBuilder {
                sources: &leaving,
                reason: &[],
            });
        }
        // feedback is about a source: none can be addressed before one is heard
        let nacks = match remote {
            Some(media_ssrc) if !nacks.is_empty() => Some(GenericNackBuilder {
                sender_ssrc: self.ssrc,
                media_ssrc,
                entries: nacks,
            }),
            _ => None,
        };
        let keyframe = remote.filter(|_| rtcp.pending.keyframe);
        let repeated = rtcp
            .pending
            .fir
            .filter(|first| now.saturating_duration_since(*first) < FIR_REPEATED);
        let fir_entry = keyframe.filter(|_| !rtcp.feedback.pli).map(|media_ssrc| {
            repeated
                .and_then(|_| rtcp.fir.repeat(media_ssrc))
                .unwrap_or_else(|| rtcp.fir.request(media_ssrc))
        });
        let fir_entries = fir_entry.as_slice();
        let fir = (!fir_entries.is_empty()).then_some(FullIntraRequestBuilder {
            sender_ssrc: self.ssrc,
            entries: fir_entries,
        });
        let pli = keyframe
            .filter(|_| rtcp.feedback.pli)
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
        rtcp.pending.nacks.clear();
        if keyframe.is_some() {
            rtcp.pending.keyframe = false;
            rtcp.pending.fir = fir.is_some().then(|| repeated.unwrap_or(now));
        }
        Some(out)
    }

    /// Whether RTCP from `host` can be the far end's. A call's RTCP comes from
    /// the host its RTP does, on whichever port, or from the one its
    /// description names for it; before any RTP, a secured stream leaves the
    /// question to the key, and one that follows its source to the agent before
    /// it.
    fn hears_rtcp_from(&self, host: IpAddr) -> bool {
        if self.inbound.following {
            return true;
        }
        let described =
            matches!(self.rtcp.to, VideoRtcp::SeparatePort(remote) if remote.ip() == host);
        described
            || match self.inbound.latch {
                Some(latched) => latched.ip() == host,
                None => {
                    self.destination.ip() == host || matches!(self.protection, Protection::Open(_))
                }
            }
    }

    /// Take an RTCP datagram that arrived from `from` at `now`, the wall clock
    /// then being `arrival_ntp`.
    pub fn receive_rtcp(
        &mut self,
        datagram: &[u8],
        from: SocketAddr,
        now: Instant,
        arrival_ntp: u64,
    ) -> VideoRtcpReceived {
        if !self.hears_rtcp_from(from.ip()) {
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
        // this end sends compound packets only, but a request for a keyframe that
        // comes by itself is not worth a frozen picture (RFC 5506 §3.4.2), and
        // neither is one behind a report without a CNAME
        let received = match ReceivedRtcp::parse_unnamed(plain, ReducedSize::new(true)) {
            Ok(received) => received,
            Err(error) => return VideoRtcpReceived::Dropped(VideoRtcpDiscard::Malformed(error)),
        };
        // §6.3.3 counts the packet as it arrived
        self.rtcp.timer.observe(datagram.len());
        self.rtcp.heard_from(from);
        self.read_reports(&received, now, arrival_ntp);
        self.send_missing_again(&received, now);
        if self.asks_for_keyframe(&received, now) {
            self.keyframe_requested(now);
        }
        VideoRtcpReceived::Read
    }

    /// Have the packets the far end reports missing go again (RFC 4585
    /// §6.2.1), where Generic NACKs were agreed: as they left, under the
    /// number they left with, so that an SRTP receiver takes each as the
    /// packet it never had. Not while the round trip says a queue is filling
    /// up on the way: it lost them because it is full, and a repeat would be
    /// lost with the rest, or take the place of a packet that has not left.
    fn send_missing_again(&mut self, received: &ReceivedRtcp<'_>, now: Instant) {
        if !self.rtcp.feedback.nack || self.rate.as_ref().is_some_and(RateControl::is_queueing) {
            return;
        }
        let spacing = self
            .rtcp
            .round_trip
            .map_or(AGAIN_AFTER, |trip| trip.max(AGAIN_AFTER));
        for feedback in received.feedback() {
            if let FeedbackPacket::GenericNack(nack) = feedback
                && nack.media_ssrc() == self.ssrc
            {
                self.out.send_again(nack.lost(), spacing, now);
            }
        }
    }

    fn read_reports(&mut self, received: &ReceivedRtcp<'_>, now: Instant, arrival_ntp: u64) {
        let Some(compound) = received.compound() else {
            return;
        };
        let mut moved = false;
        let remote = self.inbound.ssrc;
        for packet in compound.packets() {
            let blocks = match packet {
                RtcpPacket::SenderReport(report) => {
                    if Some(report.ssrc()) == remote {
                        self.rtcp
                            .reception
                            .on_sender_report(report.info(), arrival_ntp);
                    }
                    report.reports()
                }
                RtcpPacket::ReceiverReport(report) => report.reports(),
                RtcpPacket::Goodbye(goodbye) => {
                    if goodbye.sources().any(|leaving| Some(leaving) == remote) {
                        self.inbound.departed = true;
                    }
                    continue;
                }
                _ => continue,
            };
            for block in blocks.filter(|block| block.ssrc == self.ssrc) {
                let round_trip = round_trip_time(&block, arrival_ntp);
                self.rtcp.round_trip = round_trip.or(self.rtcp.round_trip);
                // more received than expected, from duplicates, counts as none lost
                self.counted.far_lost = Some(u32::try_from(block.cumulative_lost).unwrap_or(0));
                // the far end counts a packet that went twice as one expected,
                // and as none lost if either arrived: with those that went again
                // added to both, the rate is judged on the share lost of all
                // that left
                let trip = self.rtcp.round_trip.unwrap_or(AGAIN_AFTER);
                let again = self.out.again_reported(trip, now);
                let highest = block
                    .extended_highest_sequence
                    .wrapping_add(u32::try_from(again % (1 << 32)).unwrap_or(0));
                let lost = block
                    .cumulative_lost
                    .saturating_add(i32::try_from(again).unwrap_or(i32::MAX));
                moved |= self
                    .rate
                    .as_mut()
                    .is_some_and(|rate| rate.on_report(highest, lost, round_trip, now));
            }
        }
        if moved {
            self.follow_rate(now);
        }
    }

    /// Whether a datagram asks this stream for a keyframe, however many times
    /// over.
    fn asks_for_keyframe(&mut self, received: &ReceivedRtcp<'_>, now: Instant) -> bool {
        // a repeat of a FIR asks for nothing new, unless the keyframe that
        // answered it has had time to arrive: then it did not
        let in_flight = self.rtcp.round_trip.map_or(KEYFRAME_IN_FLIGHT, |trip| {
            trip.saturating_mul(2).max(KEYFRAME_IN_FLIGHT)
        });
        let answer_lost = self
            .out
            .keyframe_left
            .is_some_and(|left| now.saturating_duration_since(left) > in_flight);
        let mut asked = false;
        for picture in received.picture_feedback() {
            if !picture.asks(self.ssrc) {
                continue;
            }
            // heard whatever the descriptions said: Asterisk names no feedback
            // and makes a FIR all the same of a request the far end of its
            // bridge sent it by SIP INFO, and there is nobody else to tell
            asked |= match picture {
                PictureFeedback::Pli(_) => true,
                PictureFeedback::Fir(fir) => fir.entry_for(self.ssrc).is_some_and(|entry| {
                    self.rtcp.fir_seen.is_new(fir.sender_ssrc(), entry) || answer_lost
                }),
            };
        }
        asked
    }
}
