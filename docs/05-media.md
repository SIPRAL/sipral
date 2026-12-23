<!--
SPDX-License-Identifier: AGPL-3.0-only OR LicenseRef-Sipral-Commercial
Copyright (c) 2026 Sipral
-->

# Media: sipral-rtp and sipral-media

Signalling either works or it does not, and when it does not there is a trace
that says why. Media is different: it degrades, and the user calls it "the app
sounds bad". This is where a SIP stack is actually judged, and it is the part
that is written in-house rather than assembled.

## What crosses the seam

`sipral-ua` and `sipral-media` do not call each other and do not depend on each
other ([01-architecture.md](01-architecture.md)). Two values pass between them,
and the application carries both:

```rust
/// What the negotiation settled on. Built in `sipral-core::sdp` out of the
/// offer and the answer, and consumed by whatever owns the media — in this
/// tree that is `MediaSession` in the `sipral` facade, which is what turns a
/// plan into an RTP session and a codec. Emitted again, unchanged but for the
/// fields that moved, after every re-INVITE or UPDATE that changes the
/// session.
pub struct MediaPlan {
    pub local: SocketAddr,          // where to receive; the caller chose it
    pub remote: SocketAddr,         // where to send, from the answer's c= and m=
    pub codec: NegotiatedCodec,     // payload type to send with, clock rate, channels, fmtp
    pub codec_in: u8,               // the payload type it arrives with: our own number for it
    pub direction: Direction,       // sendrecv, sendonly, recvonly, inactive
    pub dtmf: Option<u8>,           // telephone-event payload type to send with, when agreed
    pub dtmf_in: Option<u8>,        // and the one events arrive with
    pub rtcp: RtcpPlan,             // muxed, a second port, or off
    pub keying: Option<Keying>,     // SDES material, or a DTLS fingerprint
    pub voip_metrics_xr: bool,      // whether this stream should send RFC 3611 XR reports
}

/// And back the other way, before an offer is written: what this build can
/// actually do. An agent build has no device and no device rate, so it answers
/// a shorter list than a softphone does.
pub struct MediaCapabilities {
    pub codecs: Vec<NegotiatedCodec>,
    pub dtmf: bool,
    pub rtcp_mux: bool,
    pub srtp: SrtpSupport,
    pub voip_metrics_xr: bool,      // whether to ask the peer for RFC 3611 XR reports
}
```

A format both descriptions list under one number is that format. A dynamic
payload type the peer lists under a number ours does not is matched by what it
maps to — encoding, clock rate and channels — since RFC 3264 §6.1 keeps the
offer's number in an answer only as a SHOULD (RFC 4317 §2.3 answers iLBC as 99
to an offer of 97). Each end then sends with the other's number and takes in
its own (§5.1), which is why the plan carries both.

Neither mentions a socket, a device, a thread or a codec implementation, which
is what lets one `sipral-ua` drive a softphone and an agent that puts PCM on a
socket. Both live in `sipral-core::sdp`, next to the offer/answer machinery that
produces them. The media crates do not read them: `sipral-media` names no
Sipral crate in its manifest, `sipral-rtp` only `sipral-core` for the RFC
4585 and RFC 5506 attributes, and the `sipral`
facade is what turns a plan into the arguments they take. That is what keeps
the seam a shared vocabulary rather than a call.

## sipral-rtp

### RTP

RFC 3550. Sequence numbers with wraparound, timestamps per clock rate,
contributing sources parsed and ignored. Marker bit on talk spurt start, which
is the audio profile's rule (RFC 3551 §4.1), not RFC 3550's. There is no SSRC
collision handling (§8.2): the two directions of a call are keyed apart, so a
collision is not a reuse of keystream, and a stream follows the one remote
source it latched onto.

**Symmetric RTP always.** Send from the port we receive on, and latch onto the
source address of the first valid packet. This single behaviour, together with
`rport`, is what makes most NAT traversal unnecessary. On a call using ICE the
latch follows the far end until a pair is selected, and holds from then on
(`docs/06-nat.md`, ICE in the full role).

A re-negotiation that moves the far end's media address opens the latch
again, and the next valid packet from the new address closes it. A packet
from the address it left that is read afterwards — in flight when the
re-INVITE was — is played but does not close the latch, until half a second
of them says the far end is sending from there still. Nor does it decide the
stream's source for good: what sends from the new address may be another
sender altogether — a PBX handing a call's media to the phone at the other end
of it, as Asterisk's `direct_media` does — and when the latch closes there
under another SSRC, the stream starts again under that one rather than
refusing all of it as a second source.

A second source with no re-negotiation at all is refused as one, packet by
packet, until it has sent three in a row from the latched address, in
sequence, with nothing from the source being listened to in between -- 60 ms
of 20 ms packets. Then the stream starts again under it, through probation
like any new source, with its sequence, jitter buffer and reception report
begun afresh. A PBX that bridges two calls' RTP itself does exactly this:
Asterisk's native bridge sends a packet of its own and then forwards the
other end's stream under that end's SSRC. A stray packet, or two sources
taking turns, never moves the stream.

Validation before anything else: version, payload type in the negotiated set,
plausible SSRC, length. The one widening of that set is G.711's other law: a
call agreed on one companding law also takes the other's static payload type,
because a peer that answers with one law and sends the other is real, and
`sipral::MediaSession` decodes such a frame with the law its payload type
names rather than refusing it as silence. Packets from an unexpected source after latching are
dropped, not merged — and dropped first, ahead of that validation and ahead of
SRTP, since the address is the one check that reads nothing out of the
datagram. A copy that SRTP had already taken would have spent its index in the
replay list, and the genuine packet from the peer would then be the one refused.

### RTCP

The wire format — SR, RR, SDES, BYE, the compound-packet rules of §6.1, and
telling RTCP apart from RTP on a muxed socket (RFC 5761 §4) — is
`sipral-rtp::rtcp`. Deciding when to send one and what to make of one that
arrived is `RtpSession` in `sipral-rtp::endpoint`, backed by two modules that do
the RFC's own bookkeeping: `rtcp_timer::IntervalTimer` for §6.2's transmission
interval and §6.3's join/leave/reconsideration state machine, and
`rtcp_stats::ReceptionTracker` for §6.4.1's report-block arithmetic and the
round-trip calculation of A.3 and A.8. Driving both, per call, is `MediaSession`
and `MediaEngine` in the `sipral` facade.

**What is generated.** `RtpSession::build_report` writes one compound packet:
an SR when this session has sent RTP since the previous report
(`Outbound::sent_since_report`), an RR otherwise — never both, and never an SR
from a stream that sent nothing in the last interval, which is one interval
stricter than §6.4 (see the departures below) — carrying a
reception report block for the remote source once one is known
(`ReceptionTracker::block`: fraction lost and cumulative lost over the
interval since the last report per §6.4.1/A.3, interarrival jitter per A.8,
and LSR/DLSR from the last SR heard from that source), plus an SDES chunk
naming this session's own CNAME (`StreamConfig::cname`, defaulted to
`sipral@<local-ip>` in `sipral::session` when the application does not choose
one — RFC 3550 §6.5.1's "user@host" form). The CNAME chunk is unconditional:
every compound packet built here carries one, which is what §6.1 requires of
all of them. Hanging up sends one more packet that is not on this schedule:
`RtpSession::send_bye` builds a BYE (§6.6) for this stream's own SSRC with an
empty reason, from `MediaSession::goodbye`, queued in
`MediaEngine::farewells` because the call and its session are already gone by
the time there is anything left to send it from (see the doc comment on
`MediaEngine::poll_farewell`). §6.3.7 lets a session below fifty members send
that BYE immediately without resetting who it counts as members and senders
(`IntervalTimer::sent_bye`); only a session past that threshold executes the
full reset the RFC also allows (`IntervalTimer::leaving`) — a distinction
`RtpSession::bye_should_back_off` exposes, though a two-party call never
crosses it.

**When, and how often.** `MediaEngine::poll_rtcp` asks each call in turn
whether its deadline has passed (`MediaSession::rtcp_deadline_passed`); the
actual send-or-wait decision, with the reconsideration §6.3.6 describes, is
`RtpSession::rtcp_due` over `IntervalTimer`, which is §6.2's calculated
interval and §6.3's state for it: the sender share of §6.3.1 point 1 (A.7's
`RTCP_SENDER_BW_FRACTION`: a quarter of the RTCP bandwidth divided among
senders and the rest among everyone else while senders are at most a quarter
of the members, all of it divided among every member once they are more — so
on a two-party call the split holds only until either side sends RTP), a
five-second floor once the session is no longer new and half of that for the
very first report (§6.2), a running average of compound-packet sizes that both
sent and received packets fold into (`IntervalTimer::observe`, counting the
UDP payload only — see the departures below), the interval's own random draw
scaled to
`[0.5, 1.5)` and divided by `e - 3/2` to undo reconsideration's bias (§6.3.1
point 5, A.7), and reverse reconsideration — pulling the next deadline
forward — when a member's BYE arrives (§6.3.4, `IntervalTimer::remove_member`).
The random draw itself is `Draws::unit` in `sipral::session`: a seeded
SplitMix64 generator, deliberately not a source of secrecy, since a
predictable report time leaks nothing but when the next report goes. That
includes the very first report: `MediaSession::open` draws from it before
`RtpSession::new`/`RtpSession::protected` are ever called, rather than
handing the constructor a fixed number, so the first interval is randomised
exactly like every later one and two calls opened from the same catalogue do
not schedule their first report at the same point in it.
The one number that scaling starts from is `MediaConfig::rtcp_bandwidth`,
five hundred octets per second by default — five percent of a
two-party narrowband call's roughly ten-kilo-octet-a-second wire rate, which
is also small enough that the five-second §6.2 floor, not the
bandwidth-derived figure, is what actually sets the cadence for a call this
size. In practice that puts a report on the wire roughly every two to a
little over six seconds once the session has settled — the exact figure moves
with each random draw and with which side has sent since the last one — and
the very first one sooner, inside half that span.

**What it reads back.** `RtpSession::rtcp_receive` parses the compound packet
and refuses to believe any of it unless it came from the address this stream
has latched RTCP onto (`rtcp_origin_accepted` — see its doc comment for why
that check runs before anything in the packet is trusted). For every SR or RR
inside, the block naming this session's own SSRC gives the round-trip time
(`RtpSession::note_round_trip`, `rtcp_stats::round_trip_time`, §6.4.1's
`A - LSR - DLSR` from A.3, `None` until the peer has echoed an SR of ours); an
SR from the remote source is separately remembered
(`ReceptionTracker::on_sender_report`) so this session's own next report can
carry that source's LSR and DLSR. A BYE naming the remote SSRC — matched
against whichever identifier this session actually has for it,
`Inbound::source` when RTP set one or `Inbound::rtcp_source` when only RTCP
ever has, which is all a recvonly peer or a call on hold ever gives it —
drops it from the interval timer's membership and sender counts once
(§6.3.4) and is reported to the caller as `Arrival::Goodbye` from
`MediaSession::receive_control`
(or from `MediaSession::receive`, which hands it RTCP on a muxed socket) —
audio is assumed to stop, but the call itself ends only when signalling says
so, which is `sipral-ua`'s decision, not this crate's. "Once" is load-bearing:
`Inbound::departed` marks the source as gone (§6.2.1's "the entry SHOULD be
marked as having received a BYE") so a repeated BYE for it — a retransmission,
or a duplicate the network made — is still reported but no longer removes
anything: not a second member, and not a second sender, which on a call this
end is sending on would be this end's own entry. Underneath that,
`IntervalTimer::remove_member` never counts below one, the local participant
itself (§6.3.2). Once this end has sent its own BYE, though, a BYE arriving
afterwards is not removed at all: §6.3.4's own rule for a received BYE
excludes "the case when an RTCP BYE is to be transmitted", and
`IntervalTimer::is_departing` — set by `RtpSession::send_bye`, whichever of
its two branches ran — switches the handling to §6.3.7 bullet two instead,
which counts the departure up rather than down
(`IntervalTimer::note_bye_while_departing`): a far end's BYE crossing ours on
the wire grows the count the next interval is computed from, rather than
shrinking it. An incoming SDES is parsed
(`rtcp::SourceDescription`) but nothing here reads its content; only its
presence is required, to keep the compound packet the shape §6.1 demands.

**What reaches the application.** `MediaSession::statistics` returns
`StreamStatistics`: the negotiated codec, `Quality` from the jitter buffer
(packet counts, loss, jitter and delay, measured from arrival times rather
than from RTCP, so it stands even on a call that negotiated none), the
`round_trip: Option<Duration>` read back above, and this session's own send
counters. `StreamStatistics::score` folds the worst of loss, round trip and
buffer delay into one 0-to-100 number for a screen — explicitly not a MOS,
which its doc comment says outright — and `StreamStatistics::is_suffering`
answers whether the call is in trouble right now. None of this arrives as an
event on its own: it is polled, cheaply, at whatever rate the application
wants, except at the end of a call, where `MediaEvent::Ended` carries one
final `StreamStatistics` snapshot so the record of how a call sounded outlives
the session. The one thing that does arrive as news mid-call is
`Arrival::Goodbye` above, and — correlated with RTCP's silence but not derived
from it — `MediaEvent::Stalled` when audio itself stops arriving.

**Whether it happens at all.** RFC 3556's `b=RS:0` and `b=RR:0`, on either
side, turn RTCP off for a stream entirely (`sdp::plan::rtcp_refused`), the
same as a media port of 65535 with no `a=rtcp` line to say where RTCP would
go. `a=rtcp-mux`, agreed by both sides, shares the RTP port instead of the
classic even/odd pair (`RtcpPlan::Muxed`, RFC 5761 §4) — told apart from RTP
on the wire by `rtcp::is_rtcp`'s read of §4's reserved packet-type span.
`sdp::plan::RtcpPlan` carries the outcome into `MediaPlan::rtcp`.

**Where this departs from RFC 3550 §6.2 and the rules built on it.** Four
places, plainly:

1. §6.2 sizes the RTCP bandwidth as a fraction of the session's own bandwidth
   — the bit rate the negotiated codec actually uses. This stack does not read
   that back out of the negotiation: the default is sized for a 64 kbit/s
   codec and is not derived per call from `MediaPlan::codec` or from a
   negotiated `b=AS`/`b=RS`/`b=RR`; of those, only `b=RS:0` together with
   `b=RR:0` is read, and only as "off". An application running a stream at a
   very different rate sets `MediaConfig::rtcp_bandwidth` itself, per call,
   through `place_with`/`answer_with`.
2. §6.2 counts the UDP and IP headers in every bandwidth and packet-size
   figure, and §6.3.1 defines `avg_rtcp_size` to include them. The sizes
   `IntervalTimer` averages do not: `RtpSession::rtcp_receive` hands
   `IntervalTimer::observe` the datagram's length, and
   `RtpSession::build_report` hands `IntervalTimer::sent` the octets it wrote,
   so the average runs 28 octets (IPv4) or 48 (IPv6) short of what §6.2 means,
   while `RTCP_BANDWIDTH` is derived from a rate that does include headers. On
   a two-party call this changes nothing observable — the size-derived
   interval is well under the five-second floor either way — but the two
   figures are not in the same units.
3. §6.3.5 ("Timing Out an SSRC") asks a participant assumed gone — nothing
   heard from it in five calculated intervals — to be dropped from membership
   even without a BYE, and a sender silent for two intervals to be dropped
   from the sender count. Nothing here runs either sweep: `IntervalTimer` only
   loses a member or a sender when a BYE actually arrives (§6.3.4, above), and
   this session's own `we_sent`, which §6.3.8 clears after two intervals
   without RTP, is set by `IntervalTimer::note_local_sender` and cleared only
   by `IntervalTimer::leaving` — the branch of `RtpSession::send_bye` reserved
   for a session past the fifty-member backoff threshold; the ordinary path,
   `IntervalTimer::sent_bye`, leaves `we_sent` as it was, since nothing below
   that threshold asks a session to forget who was sending. The consequence
   is bounded for the two-party
   call this crate targets — a far end that stops sending without a BYE is
   `MediaEvent::Stalled`'s job to notice, not the RTCP scheduler's — but the
   interval timer's own counts will not reflect it, which matters the day this
   scheduling code is asked to serve more than two members.
4. §6.4 issues an SR when a site "has sent any data packets during the
   interval since issuing the last report or the previous one". The choice in
   `RtpSession::build_report` looks at the last interval only, because every
   report clears `Outbound::sent_since_report`: a stream that falls silent
   sends RRs one interval sooner than §6.4 says.

### RTCP feedback: RTP/AVPF and reduced size

**Asked for per call, and agreed by the profile.** `CodecCatalog::with_feedback`
(off by default) makes an offer name the feedback profile beside the one it
would have named — `RTP/AVPF`, `RTP/SAVPF` under SDES, `UDP/TLS/RTP/SAVPF`
under DTLS — with `a=rtcp-fb:* nack` and `a=rtcp-rsize`. It is off for the
reason multiplexing is: the profile is on the `m=` line, RFC 4585 §4.1 gives an
answerer no way to take such a stream on RTP/AVP, and a peer that knows only
RTP/AVP refuses it. An offer that arrives naming a feedback profile is answered
on it whatever the catalogue says, since the answer keeps the offer's
transport; with the flag on, the answer also keeps the `nack` and `trr-int`
lines this stack does and `a=rtcp-rsize` when it was offered (RFC 4585 §4.2,
`sipral::feedback`). **A stream whose offer and answer both name a feedback
profile runs RFC 4585's RTCP** from its first report, whether or not a single
`a=rtcp-fb` line was agreed (`RtpSession::use_feedback`): Generic NACKs when
both named `nack` for the codec or `*`, a `trr-int` when either did (the longer
of the two when both), reduced size when both said `a=rtcp-rsize`.

**The schedule.** RFC 3550's interval is computed as before but with AVPF's
minimum — one second before the first report, none after it (RFC 4585 §3.4 d)
— and `avpf::AvpfTimer` owns the deadlines: the Regular packet at `tn`, full,
minimal while `trr-int` has not elapsed and feedback is waiting, or suppressed
while it has not and nothing is; and the Early packet (§3.5.2). A packet that
arrives more than one ahead of the highest seen leaves the ones between it
missing (at most sixty-four, and a jump past sixty-four is a restart rather
than a loss); with NACKs agreed they are reported at once in an Early packet
while `allow_early` holds — a call has two members, so `T_dither_max` is zero —
and otherwise in the next Regular packet. One that turns up before its NACK
goes is taken off the list. An Early packet is sent in reduced size once a
compound one has gone and both ends said `a=rtcp-rsize` (RFC 5506 §4); every
Regular packet stays compound. A reduced-size packet arriving is read only on a
stream that agreed to it, and refused as malformed on any other.

**Nothing is sent again.** A NACK asks for packets back, and retransmitting
them belongs to a payload format of its own (RFC 4588) that a voice call does
not negotiate; resending a packet under its own sequence number is not
something RFC 4585 asks of a sender either. What each side found missing is
counted instead — `StreamStatistics::feedback` says what was agreed and
`feedback_counts` what was sent and received — which is what a quality monitor
reads.

### RTCP XR and voice quality reports

RFC 3611 defines the Extended Report packet type (§2, `rtcp::XR` = 207 in
the compound) and the VoIP Metrics Report Block it carries (§4.7):
`rtcp_xr::VoipMetricsBlock`, read and written by `rtcp_xr::XrPacket` and
`rtcp_xr::XrPacketBuilder` the same way every other RTCP packet type in
this crate is. `RtcpPacket::ExtendedReport` is its own variant rather than
folded into `RtcpPacket::Other`, so a peer's XR packet can be told apart
from one this crate does not define. The far end's own block about this
session's stream is kept (`RtpSession::far_voip_metrics`) and becomes the
RFC 6035 report's `RemoteMetrics` set — see below.

**Negotiation.** §5's `a=rtcp-xr` attribute, with the `voip-metrics` token,
decides whether a stream sends the block at all: `sipral-core`'s
`sdp::plan::MediaCapabilities::voip_metrics_xr` writes it into every offer
this stack makes (on by default — every build of this crate can generate
and read the block), and the facade's answer (`sipral`'s `MediaEngine`)
writes the same line whenever those capabilities ask for it, since §5.2
lets "the answerer ... include the 'rtcp-xr' attribute in its response ...
to request that the offerer send the corresponding XR blocks" and the
offer's own line asks only the answerer to send: without it a call this
end answered never heard what the far end measured of its audio, and its
quality report had no `RemoteMetrics` set to write.
`sdp::plan::MediaPlan::voip_metrics_xr` reads it back
off whichever description asked for it — the peer's, since §5.2 has each
side's own line request the block *from the other party* — falling back
from the media level to the session level per §5.1, and
`sipral-ua::session::carried` repeats this end's own line across a hold or
an unrelated re-INVITE the same way `rtcp-mux` already is.
`RtpSession::build_report` reads the negotiated flag off `StreamConfig`
and appends an XR packet to the compound only when it is set.

**What the block reports, and how it is measured.** `voip_metrics::GminTracker`
implements RFC 3611 Appendix A.2's event-driven burst/gap classification
verbatim — the state names (`c11`, `c13`, ...) match the appendix's own
pseudocode so a reviewer can check the two side by side — fed by
`playout::JitterBuffer` exactly once per sequence number as its fate is
resolved: `Received` or `Lost` at `JitterBuffer::pull`, `Discarded` or
`Lost` at a window jump in `JitterBuffer::slide` and when playout starts
past packets it will not play, `Received` or `Lost` for a frame given up
or an empty slot skipped in a pause, and `Discarded` for everything the
window held, `Lost` for every slot still empty in it, when
`JitterBuffer::restart` or `JitterBuffer::reformat` throws it out. Every
packet the buffer counts in `Quality::discarded_overflow` is therefore in
§4.7.1's discard rate. A frame given up in a pause is not: §4.7.1 names
what makes a discard — "late or early arrival, under-run or overflow" — and
a frame of a pause that arrived in time and was dropped by choice is none
of them, nor is it missed by the ear. A packet counted lost that turns up
within 512 sequence numbers of the playout point is recounted as a
discard, since §4.7.1 has late arrival among a discard's causes and asks
that the lateness that makes a loss be "significantly greater" than the
lateness that makes a discard; one that turns up later than that stays
lost, and a second copy of a packet is a duplicate, which §4.7.1 counts in
neither. `Gmin` is fixed at its RFC-recommended 16 for the life of the
stream, a change of codec included (§4.7.2), and the tracker's counts
outlive a change of codec the way the buffer's own counters do. They start
again when `RtpSession::follow` or `RtpSession::resync` takes on another
source, as the RFC 3550 reception statistics do: §4.7.1's rates are of the
packets "from the source ... since the beginning of reception", and the
block names the source it reports on. Round-trip delay is
this session's own `round_trip_time`; end-system delay is §4.7.3's "nominal
value of the jitter buffer delay plus the accumulation/encoding and
decoding / playout delay associated with the codec": the buffer's
`Quality::target_delay` (the block's own nominal jitter buffer delay) plus
one packet time, the frame an encoder accumulates before it can send
(G.711, the one codec rated, has no look-ahead to add); jitter buffer sizing comes from
`playout::Quality`; every signal-related field (§4.7.4) is RFC 3611's own
`127` "unavailable" sentinel, since nothing in this crate measures a
signal or noise level over decoded audio.

**The R factor and MOS.** `emodel::evaluate` is a simplified ITU-T G.107
E-model: it takes G.107's own default value for every transmission
parameter this crate cannot observe (§7.7's own "R = 93.2" baseline at
every default) and computes only what a call actually measured — the
delay impairment `Id` from one-way delay — G.107's mouth-to-ear `Ta`,
taken as §4.7.3's "(RTD + ESD(A) + ESD(B)) / 2" with this end's
end-system delay and the far end's from its own VoIP Metrics block, `0`
until one arrives; G.107's `Idd` is zero up to 100 ms, so on a short
path the buffer's wait shows in the rating only once the sum crosses
it — and the codec/loss impairment
`Ie,eff` from the codec's G.113 Appendix I `Ie`/`Bpl` pair and the
share of packets that never reached the decoder: the loss rate and the
discard rate together, since §4.7.1 keeps the two apart only to say where
the damage was done — "Both have equal effect on the quality of the voice
stream". Before that was read, a slow earpiece whose buffer sat at two
seconds and discarded thousands of packets for overflow still rated R 93
and MOS-LQ 4.4 (`docs/19-numbers.md`). A fast earpiece whose buffer runs
dry still does, and stays literal to §4.7.1 on purpose: its rates are
shares of packets, and a frame played as nothing because nothing had
arrived yet is no packet lost or discarded — the packet arrives, late for
its frame, and is played in the next one. Where that degradation shows is
where an application reads a call's quality: `Quality::underruns` counts
those frames, and the C ABI carries the count as
`sipral_stream_stats_t::frames_underrun`. A frame of silence played for a
packet lost on the way, with nothing behind it yet to conceal it from, is
no under-run: `Quality::silenced` counts those, beside it, and the lost
packet is in `Quality::lost` as well. `Quality::loss_rate` takes under-runs
as it takes a concealed one, and `StreamStatistics::score` and
`StreamStatistics::is_suffering`, and the C ABI's `loss_rate`, `score` and
`suffering`, are read from it. `emodel::codec_quality_model` tabulates G.113
Appendix I for G.711, without concealment (`Bpl` 4.3) and with it (`Bpl`
25.1), and Appendix IV, Table IV.4, for G.722 at 64 kbit/s (`Ie,wb` 5,
`Bpl,wb` 5.1, the simpler of the two concealments it lists). G.722 is rated
by the wideband E-model of G.107.1: `R` on its extended scale, up to 129,
with `Idd` scaled by 1.29 and no weight for bursty loss, which Table IV.4
does not cover; the R field and both scores carry Annex A's `R / 1.29`, so
a clean G.722 call reports R 96 and MOS 4.5 where a clean G.711 call reports
R 93 and MOS 4.4. The facade (`Codec::quality_model` in `sipral`) maps this
crate's own codec catalogue onto it, PCMU and PCMA to the concealed entry,
since the stack conceals every lost frame and G.107 Table 3, Note 5, asks
for the `Bpl` of the concealment in use, and `None` for Opus and G.729,
which G.113 does not rate as this stack plays them — RFC 3611 §4.7.5's own
answer for a metric this stack cannot honestly compute is the sentinel, not
a guess, and `emodel::evaluate` returns exactly that when handed `None`.

**Where it surfaces.** `RtpSession::voip_metrics` assembles the whole
block — independent of whether XR reporting was negotiated, since the
same figures also feed the RFC 6035 quality report below — and
`MediaSession::statistics` carries it as `StreamStatistics::voip_metrics`,
`None` until a source is known. `sipral-ffi`'s `sipral_stream_stats_t`
carries the same figures at its tail, each `voip_*` member paired with a
`has_voip_*` flag for the fields RFC 3611 can report as unavailable.

**The RFC 6035 report.** When a call ends, `MediaEngine::release` builds
`sipral_ua::QualityReportMetrics` from the stream's `VoipMetricsBlock` and
its own wall-clock span (`MediaSession::quality_report_metrics`,
`MediaSession::session_span`) and hands it to
`UserAgent::send_quality_report`, which publishes it as a `VQSessionReport:
CallTerm` (RFC 6035 §4.6.1) over a PUBLISH (RFC 3903) with `Event:
vq-rtcpxr`, `Content-Type: application/vq-rtcpxr`, when the call's account
named a collector (`Account::quality_report_uri`) — a no-op otherwise, so
nothing is sent for the common case of an account that never asked. The
PUBLISH's own `Expires: 0` closes its published state at once: the report
describes a call that has already ended and nothing refreshes it, and a
collector that never answers has cost this end one datagram, never a
retry. `MediaEvent::QualityReportSent` says whether the attempt went out,
raised only when there was a collector to publish to at all. `LocalMetrics`
is always written. `RemoteMetrics` is what the far end measured of the
stream this end sent it, and the far end says so in its own RTCP XR VoIP
Metrics block about this end's source: `RtpSession::rtcp_receive` keeps the
last block whose "SSRC of source" is this session's own
(`RtpSession::far_voip_metrics`), `MediaSession::quality_report_metrics`
carries it as `QualityReportMetrics::remote`, and the report writes the set
from it — the call's span and codec, the far end's jitter buffer, loss,
burst and gap figures, its delays, its signal and noise levels and
residual echo return loss where it measured them (RFC 6035 asks for the
latter from XR in exactly this set), and its ratings, every RFC 3611
"unavailable" left out rather than written. A call whose far end sent no
such block has no `RemoteMetrics` set: zeros under that name would claim a
measurement nobody made.

### Jitter buffer

The component that decides whether calls sound good, and therefore ours.

Adaptive, not fixed. It tracks the arrival-time distribution and targets the
delay that keeps the underrun rate below a threshold, rather than a delay
someone configured once. Design targets:

- **Target delay** is a high percentile of recent jitter, with fast growth on
  a burst and slow shrink after it, so a single bad second does not cost a
  minute of extra latency.
- **Adjustment happens in silence.** Time scaling during talk spurts is audible;
  stretching or dropping a pause is not. Silence detection drives the
  adjustment schedule.
- **A pause is not path delay.** Some senders stop their RTP clock while they
  are quiet, against RFC 3550 §5.1, so every packet after the pause looks late
  by all of it. The first packet of a talk spurt (the marker bit, RFC 3551
  §4.1) that looks later than the target allows for is taken as a new start
  for the delay measurement: its own lateness can only lengthen a pause the
  sender chose. Seen from FreeSWITCH at the start of a DTLS-SRTP call.
- **A new timestamp base is not jitter.** Interarrival jitter (RFC 3550
  §6.4.1) is kept per source, so a new SSRC starts it from zero; on the same
  SSRC, two arrivals whose transit times differ by more than two seconds of the
  stream's clock (A.1's misordering allowance) are read as the sender moving
  to another timeline, as a PBX does between early media and the answered
  call, and the difference enters neither `Quality::jitter`, the report
  block's jitter, nor the delay target: taken as transit, a random new base
  reads as hours of jitter.
- **A digit is neither loss nor delay.** RFC 4733 events share the audio's
  SSRC and sequence numbers, and every packet of one carries the instant it
  began (§2.2.1), so only the first packet of a timestamp is timed for
  `Quality::jitter` and the delay target; the report block's jitter takes
  them all, as §2.5.2.2 asks. A packet of the source under a payload type
  this end did not plan is ignored for playout (RFC 3550 §5.1) but still
  counted as received, so an event under an unexpected number is not loss.
- **A stream that comes back further on starts there.** When playout has run
  dry and the next packet is some sequence numbers ahead, those numbers are
  counted lost and playout starts at the packet, rather than concealing the
  gap and keeping it as delay. A packet stranded in front of such a gap, one
  that came too early to start on and is then older than anything after it
  by more than the target, is dropped unplayed for the same reason. Packets
  held together with no such gap are all played, however many — up to a
  bound. Seen from
  Asterisk on a DTLS-SRTP call, at the start and again after a resume.
- **A backlog is skipped, not kept.** Packets that pile up while nobody pulls
  — a receive loop that waited for a device to open, early media nobody was
  playing yet — are the far end talking, and left to the pauses they would
  be given back a frame at a time. A far end that never pauses, or a
  detector that never finds the pause, would keep them as delay for the rest
  of the call: a 57 s call on a real PBX ended 1.56 s behind a 100 ms target.
  So more than 200 ms over the top of its dead band, the buffer moves the
  playout point up to the top of the band on the next pull, in speech or
  not, and counts what it skipped as discarded for overflow; with the
  longest delay jitter may ask for, that bounds the delay a listener can be
  kept behind by.
- **Reordering is normal**, not an error. Late packets that still fit the window
  are inserted.
- **Duplicates are dropped** on sequence number, cheaply.
- **The buffer never grows without bound.** A stalled consumer discards, and
  reports it.
- **A pause keeps a frame in hand, so either clock can be the fast one.**
  The earpiece and the far end count out a second on two crystals, and
  which is faster is not known until a frame has slipped. A slow earpiece
  shows its slip as a packet more than the target, and a pause drops it. A
  fast one shows it as a packet fewer, and at the one-frame target a clean
  path gets, a packet fewer is none at all: the first sign of the slip would
  be the buffer running dry and a frame of silence played wherever that
  fell, in a word as readily as in a pause. A stretch below the target
  cannot catch that, since below one is empty. So a pause never leaves fewer
  than two packets queued, the one about to be played and one in hand: a
  fast earpiece's slip takes the one in hand, and the next pause stretches
  it back, where nobody hears it. A far end that sends nothing in its pauses
  empties the buffer in every one of them, and the next spurt, starting in
  what the earpiece still hears as a pause, waits for its second packet
  rather than starting on one and being stretched on the next pull: a
  stretch there is a frame the codec conceals from the last audio it
  decoded, the end of the spurt before, played just ahead of the new one.
  The pause's dead band is two packets wide
  above that floor, as it is above any target, so a pull that lands either
  side of an arrival from one frame to the next is not answered with a
  stretch and then a shrink; a clean path's queue therefore sits at two or
  three packets where it sat at one or two. That frame of delay is bought in
  a pause; being a frame long is inaudible, being a frame short is a gap.
  Found by measurement: `scripts/lab.sh drift`, which holds calls with
  each earpiece's clock set off by a known skew, heard a fast earpiece's
  every frame of drift as a 20 ms gap before this, one every eighty seconds
  at 250 ppm (`docs/19-numbers.md`).
- **An earpiece that takes two frames at once keeps its frame in hand on
  both.** A device callback twice a packet long pulls twice at the same
  instant, for the two packets that arrived since the one before. The
  evidence that audio is still arriving, which a stretch waits for, is the
  packets that arrived and that the pulls have not yet caught up with,
  rather than whether one arrived since the last pull: counted that way,
  the second pull of the pair never had any, never stretched, and a queue
  that the first pull left at its floor was drained by the second, so the
  next pair ran dry. And the pause's dead band is a packet wider for every
  frame past the first that the earpiece takes at once, which the buffer
  reads off the fewest pulls it sees between two arrivals — two, for such
  a device, since no packet arrives between two pulls at one instant: the
  queue such an earpiece sees moves by two from one pull to the next, and
  a band two packets wide answered a pull either side of an arrival with a
  stretch and then a shrink.
- **A fast earpiece keeps in hand what it will slip in a spurt.** One frame
  in hand covers a slip of one frame inside a talk spurt, which is what any
  real pair of clocks makes: 2000 ppm slips one every ten seconds. A skew
  fast enough to slip more than that takes the frame in hand and then runs
  dry in the middle of a word, and only the pause before the spurt can be
  stretched to prevent it. So the buffer measures the earpiece's pace
  against the far end's — the pulls made between arrivals, against the
  frames of the far end's clock the arrivals move on by, over the runs in
  which that clock ran unbroken, so a pause the far end took, with or
  without its timestamps running through it, is left out — and the length
  of the far end's recent spurts, in frames played between a verdict of
  speech and one of silence. A pause then keeps in hand the frames that
  pace slips over a spurt that long, and half a frame over, rounded up;
  one, as before, until the measure is long enough to say more than the
  pull either side of each run can put into it. An earpiece that takes two
  frames at once keeps the second of them in hand as well once it keeps
  more than one, since a spurt that has spent what was in hand ends with
  next to nothing queued. A far end that sends nothing in its pauses gets
  the same frames in hand by the wait its next spurt starts with.
- **What is kept in hand for the pace is bounded, at 100 ms.** Every clock
  a device runs at needs a frame or two: measured, a laptop's loudspeaker
  ran 3 ppm off its own machine's crystal and that crystal 9 ppm off true
  time, and the widest a device may be off and meet its bus's
  specification is 2500 ppm, USB full speed's ±0.25 % (USB 2.0 §7.1.11;
  `docs/19-numbers.md`). The budget (`playout::DRIFT_BUDGET_MS`, five
  frames of 20 ms) carries 2500 ppm through a spurt of twenty seconds and
  5000 ppm through one of ten, with the frame about to be played, half a
  frame for where the pulls land and the second frame of a two-frame
  earpiece on top; in the crate's own simulations of `scripts/lab.sh
  drift`, carried through the facade's codec and detector, no frame runs
  dry anywhere up to ±10 000 ppm, either callback length. A skew past
  that is no pair of clocks but a stream played at the wrong rate — a
  device run at a rate other than the one the stream was opened at — and
  the buffer does not chase it with delay: at 500 000 ppm the lab's
  second-long spurts called for 340 ms in hand, past the 150 ms of one-way
  delay ITU-T G.114 finds acceptable for most conversations, which would
  have hidden a broken device behind a call nobody can talk over. It keeps
  the budget, runs dry for the rest, and counts every frame it played as
  nothing, so the call's loss rate, `StreamStatistics::is_suffering` and
  the C ABI's `frames_underrun` say what is wrong. A slow earpiece past any
  real clock piles packets up faster than its pauses can give them back,
  and its buffer fills to its ring, two seconds, and throws the oldest out
  for overflow, which RFC 3611's discard rate, the ratings and the score
  all see. The delay a path's jitter calls for is another matter, bounded
  by the buffer's longest delay alone.
- **The detector's hangover is a pause the buffer cannot stretch.** The
  verdict the buffer moves on comes from the facade's detector of speech
  on decoded audio (`sipral_media::vad`), which holds speech for 200 ms
  after the last frame that scored as speech, so a word's closures are not
  called pauses. The first ten frames of every pause are called speech,
  and the buffer stretches only the rest. At any skew a device runs at
  that is ample. At 500 000 ppm, which needs every pull of a pause
  stretched, the start of each pause ran dry instead: the lab counted 122
  frames run dry in two minutes, all in the far end's pauses, where the
  crate's simulation with exact verdicts counted 31; the same simulation
  through the facade's own detector counted 123, and with verdicts that
  hold speech ten frames past the tone, 133. Those frames are in the far
  end's own quiet, are heard by nobody, and are counted.
- **A buffer that runs dry in a spurt starts again at once.** The caller's
  verdict after a frame the buffer had nothing for is on that frame of
  silence, not on the far end. While the first packet held carries on from
  the last one played on the far end's clock, it is no pause: playout
  starts again at the target and nothing is stretched, since every frame
  waited on top of the one already lost is another cut out of the far end's
  words. The frames in hand are made up in the next real pause.
- **Every frame played as nothing is counted.** A frame of silence played
  because the buffer ran dry while the far end was still sending is an
  under-run: `Quality::underruns` counts it, and `Quality::loss_rate` — the
  share of the last ten seconds or so that the listener did not get from
  the far end — takes it as it takes a concealed frame. What tells an
  under-run from the far end's own pause is the packet playout carries on
  with: one that follows the last packet played on the far end's clock,
  no marker and a timestamp exactly as many frames on as its sequence
  number, says every frame of silence between them was one the far end had
  sent and the earpiece asked for too soon; a packet lost on the way was
  due in one of them and is counted lost instead. RTCP-XR does not see an
  under-run (`What the block reports`, above).

Measured against the exit criterion in [10-roadmap.md](10-roadmap.md): mean
opinion score under simulated loss and jitter, compared side by side with a
reference stack on the same impaired network, using `tc netem` profiles that are
committed with the tests. `interop/harness`'s own audio quality gate
(`docs/11-testing.md`) is the automated half of that measurement: segmental SNR
on the frames that arrive and a check for a discontinuity at either edge of a
concealed gap, on every netem profile the lab runs, rather than a score read
once by ear.

The algorithm is derived from the published literature on adaptive playout,
including the NetEq design as described in its papers. No implementation is
read while writing it; see [02-clean-room.md](02-clean-room.md).

### Packet loss concealment

Loss on a real mobile network is not exceptional. Concealment is per codec:

- Opus has in-band forward error correction and its own concealment, and
  both are used. Each packet can carry a low-bitrate copy of the frame
  before it (RFC 7587 §3.3, the SILK layer's LBRR frame). When the jitter
  buffer finds a frame missing and the packet after it is already held
  (`JitterBuffer::following`) and carries a copy — read from that packet's
  first header bits with RFC 6716's range decoder,
  `sipral_media::opus::carries_fec` — the lost frame is decoded from the copy
  rather than concealed; it is played as `Playback::Concealed` and counted in
  `StreamStatistics::fec_recovered`, beside `Quality::lost`, which still
  counts the network's losses. Opus's own concealment fills the rest: a run
  of losses longer than one, a packet that came too late to be held, a frame
  whose packet carried no copy. On the sending side the encoder decides
  frame by frame whether a copy is worth its bits, by the loss it is told to
  expect: 5 % until the far end's first reception report about this end's
  audio, then the fraction lost each report gives, believed at once when it
  rises and halfway each report when it falls, at most 30 %
  (`pipeline::expected_loss`). A clean link stops paying for copies after
  the first report. Its bitrate is libopus's own choice for the rate, about
  35 kbit/s on speech at 48 kHz, and the copy is paid for out of it rather
  than on top. Measured between two stacks over the lab's `lossy` and
  `mobile` profiles (`docs/19-numbers.md`, 4 October 2026), the copies
  rebuild 37 % and 39 % of the frames lost, which is nearly every loss the
  copies can reach: a loss followed by another loss, or by a packet carrying
  no copy, cannot be rebuilt.
- G.711 has neither. Pitch-based waveform extension for short gaps, with
  amplitude decay into silence for long ones, and a smoothed cross-fade when the
  stream resumes. Bounded: past a few frames, concealment sounds worse than
  comfort noise. The pitch is only ever estimated over audio that is
  contiguous in time: the frame after a hole — frames concealed, or
  silence or comfort noise played while the jitter buffer had nothing —
  starts the history again, since a history joined across a hole can look
  periodic where the signal is not, and the next gap would repeat that
  false period with a click at its first sample. A frame the jitter buffer
  plays to stretch a pause is no hole: nothing the far end sent is missing,
  and the history goes on across it. What starts again is the audio, not
  the pitch: a 10 ms frame holds a single cycle of a voice at 100 Hz, too
  little to measure one, so a gap that opens that soon after another
  repeats the longest whole number of cycles of the pitch measured before
  the first gap that the new audio holds. Once the history holds 22.5 ms —
  the longest period in range and a 2.5 ms window — the search reaches
  every voice pitch again, from a shorter window rather than over a
  shorter range of lags.

### DTMF

RFC 4733 telephone-event: correct event codes, volume, duration, the end bit and
its two retransmissions (the final packet goes out three times in total, RFC
4733 §2.5.1.4). On receive, the redundant packets for one event
collapse into a single reported digit, which is the bug everyone ships at least
once.

**Offered on every clock the offer's codecs run on.** Events "MUST use the
same sequence number and timestamp base as the regular audio channel"
(§2.5.1.2), so an offer names
`telephone-event` once per clock rate among its codecs
(`MediaCapabilities::dtmf_payloads`): Opus at 48 000 and the 8 000 that
G.722's RTP clock, PCMU and PCMA share. An offer that named only the first
codec's clock left a PBX settling on PCMU with no events it could agree to,
and the digits went in-band.

**What the schedule costs, and where it lives.** `sipral-rtp` writes the packet
and knows what §2.1 does to the sequence number and the timestamp; it never
sees a frame boundary, so it cannot know when the next one is due. The facade
does, and drives it one packet per captured frame — which §2.5.1.2 names as the
natural choice, "the spacing between non-event audio packets". Two consequences
are properties rather than details:

- **A digit replaces the audio for as long as it lasts.** §2.1 has an event use
  the audio stream's own sequence numbers and timestamps, so both cannot be on
  the wire at once. The two repeats of the closing packet report a duration
  already reported and so move the audio clock by nothing; the frame of real
  time each takes is accounted for as silence.
- **Keys queue.** Somebody entering an extension presses four of them faster
  than four digits can be sent, and all four have to arrive. So a key pressed
  while another is going out waits its turn, and the pause between them —
  40 ms is the floor RFC 4733 §2.5.2.1 takes from ITU-T Q.24, and 60 is what is
  held — needs no timer in the application. The queue is bounded at
  thirty-two, and a dial string with a character no keypad has queues nothing
  at all, because half an extension is worse than none: it reaches somebody.

A digit shorter than 40 ms is refused where it is asked for rather than sent
and not heard, as is one longer than ten seconds, and a call whose
negotiation settled on no telephone-event payload type gets the key in its
audio instead of losing it ("Digits in the audio", below). Both bounds are
read through `sipral_ua::dtmf`, the same
validation a digit sent by INFO goes through, so neither sending form takes a
length the other refuses; a digit *received* by INFO shares only the ceiling
(`docs/04-ua.md`), because reading how long a peer already held a key needs
no floor of its own. The hundred-millisecond default a length of zero asks
for is shared the same way sending's bounds are — `sipral_ua::dtmf`'s own
`DEFAULT_DTMF_MS`, which `sipral::DEFAULT_DIGIT` reads rather than keeping a
copy of the same number.

**A digit dialled the instant the call is answered can be lost at the far
end.** Media may flow as soon as the 2xx arrives (RFC 3264), and Sipral
sends it then, but some phones drop everything until the ACK reaches them:
baresip enables its RTP receiver only on the ACK. Through a proxy that
Record-Routes, the ACK takes the long way while the digit goes straight
there. An application that dials on answer, an IVR's first key for one,
waits for the far end's first audio, which such a phone sends from the
same step that enables its receiver. The lab's harness does the same.

**The other way a digit crosses, and where the two meet.** `sipral-ua` has
its own INFO-based DTMF (`docs/04-ua.md`), sent and received
without ever touching the media path this crate owns. What `sipral-ua`
raises for an incoming one is `UaEvent::DtmfReceived`, not a `MediaEvent` —
that layer has no media of its own to make one of. This crate is what joins
the two: `MediaEngine::poll_event` reads that event off the signalling
stream before it ever reaches the application, folds it into the same
`MediaEvent::DigitReceived` an RFC 4733 event produces, and queues it where
the media events already are — so the `UaEvent` itself is never forwarded as
`Event::Signalling`. One new member, `DigitSource`, says which of the two
carried it; everything else about the event — `digit`, `event`, `held` — reads
the same regardless, with `held` at `None` for the one INFO body that carries
no duration at all (`application/dtmf`) — not `Duration::ZERO`, which stays
what a peer sending the other body actually said with its own `Duration=0`.
An application that only ever watched `MediaEvent::DigitReceived`
for RFC 4733 keeps working unchanged: the new member is additive, and nothing
changes what was already there.

### Digits in the audio

Some far ends never offer `telephone-event`: a gateway in front of an old
exchange, an interactive voice system behind a transcoding hop. For them the
digit is what ITU-T Q.23 made it, two tones in the voice band, and the
facade handles it both ways (`crates/sipral/src/inband.rs`, over
`sipral_media::inband`).

**Hearing one.** `MediaConfig::dtmf_detection` (`DtmfDetection`) says when
the far end's audio is listened to: `Auto`, the default, on exactly the calls
that negotiated no telephone event, which is when such a far end has no other
way to send a key; `Always` on every call; `Off` never. The detector runs on
the frame being played, before anything of this end's is mixed into it, at 8
or 16 kHz — a call at another rate (Opus's 48 kHz) is converted down to 16 on
the way, with the converter built the first time something listens. A digit
is reported once, when it ends, as `MediaEvent::DigitReceived` with
`source: DigitSource::InBand` and `held` the length it sounded. On a call that
also negotiated named events, a far end may send one press both ways, so a
digit heard in the audio is held back `IN_BAND_DIGIT_HOLD` (250 ms) and one
that the RFC 4733 events also carried within sixty milliseconds of it is not
reported a second time; the event wins, because its timing is the sender's
own. `MediaEngine::set_dtmf_detection` changes the mode for one call, before
its media exists as well as after.

**Sending one.** `MediaSession::send_dtmf` and `dial` on a call with no
telephone event write the digits into the outgoing audio in place of the
microphone, each for its length and 60 ms of silence after it; what was a
`NoDtmf` refusal before is now the digit the far end can hear.
`MediaSession::dial_in_band` does the same on any call, for the far end that
negotiated events and listens only to the audio. Digits are written at the
codec's own rate, and a digit in the audio waits behind one going out as an
event rather than sounding under it. Silence suppression never swallows a
frame carrying a digit.

### Call progress and who answered

A call this end places can be told to listen (`MediaConfig::progress`, or
`MediaEngine::detect_progress` straight after placing it), with a
`ProgressDetection`: a network's tones (`ToneRegion`: the CEPT countries,
North America, the United Kingdom — E.180 Supplement 2), whether to decide
who answered (`AmdConfig`, every limit configurable) and whether to listen
for the machine's beep (`BeepConfig`, for `beep_window` after the verdict,
thirty seconds by default). Everything heard is a `MediaEvent::Progress`
carrying a `CallProgress`:

- `Tone` and `SpecialInformation`, from the first frame of early media on,
  each tone once, timed from the first frame listened to. Tones are listened
  for until answer, and after answer for as long as the answering-machine
  detector is still deciding, which is what catches a gateway that answers
  to play an intercept.
- `AnsweredBy`, the verdict — `Human`, `Machine` or `NotSure` — with the rule
  that decided and what it was decided from. The deciding starts at the 2xx:
  the engine tells the session when a call it placed is answered.
- `Beep`, after a verdict of `Machine`, with its frequency, its length and
  when it ended after answer — when the machine starts recording, which is
  when a message should start.

Listening costs a few detectors a frame while it lasts, and nothing once
it has come to its end (`MediaSession::is_detecting_progress`).

A voice agent that places calls acts on the verdict in `sipral-agents`:
`dial` joins the call to the agent for a person, and for a machine hangs up,
connects at the beep to leave a message, or connects anyway, as the call's
`MachinePolicy` says (`docs/24-voice-agents.md`, "Calls the agent places").

### The consent tone

`ConsentTone` is a beep repeated while a call is being recorded — 1400 Hz,
200 ms, every fifteen seconds and at −18 dBm0 unless configured, each checked
against what a codec here carries. It starts with the recording, its first
beep at once, and stops with it. It is mixed into what goes to the far end
before the recording's tap, so the recording's own side is the evidence that
it was played, and — unless `local` is off — into what this end plays, after
the tap, so the far end's side of the file is not beeped over. Whether the
parties have to be told is a matter of where they are, so it is off unless
set: `MediaConfig::consent_tone`, `MediaEngine::set_consent_tone` or
`MediaSession::set_consent_tone`.

### SRTP

Written in-tree from RFC 3711, over two borrowed primitives: the `aes` block
cipher and, for the two AEAD suites below, `aes-gcm`, for the reasons
`THIRD-PARTY-NOTICES.md` gives. Counter mode and f8, HMAC-SHA-1, the key
derivation, the implicit packet index of §3.3.1 and the replay window of
§3.3.2 are all here, proved against the test vectors in the RFC's own
Appendix B. Linking libsrtp2 was the earlier plan and was dropped: it is C,
this crate denies `unsafe`, and a memory-safe stack that hands every arriving
packet to a C parser is not one.

Seven suites: RFC 4568's three — `AES_CM_128_HMAC_SHA1_80`,
`AES_CM_128_HMAC_SHA1_32` and `F8_128_HMAC_SHA1_80`, with the first as the
baseline — RFC 6188's `AES_256_CM_HMAC_SHA1_80` and `_32`, the same two
transforms under a 256-bit key and RFC 6188's own `AES_256_CM_PRF` key
derivation, and RFC 7714's `AEAD_AES_128_GCM` and `AEAD_AES_256_GCM`, which
tie confidentiality and integrity into one AES-GCM call instead of pairing a
cipher with a separate HMAC — a 128- or 256-bit key, a twelve-octet salt
where the other five use fourteen, and a sixteen-octet tag embedded in the
ciphertext rather than appended after it. RFC 7714 §11 derives their session
keys with RFC 3711's PRF, which is defined over a fourteen-octet salt, and
does not say how the twelve-octet one fills it; it is widened the way the
SRTP stacks a call meets widen it, two zero octets after it, which the lab's
baresip is the proof of. `UNENCRYPTED_SRTP`,
`UNENCRYPTED_SRTCP` and `UNAUTHENTICATED_SRTP` are honoured where a peer
insists for the five non-AEAD suites — an AEAD suite is always both,
inherently, and has nothing for those parameters to turn off; SRTCP's tag
stays at its suite's own width whatever the suite says about SRTP's, because
§5.2 forbids shortening a MAC suite's SRTCP tag below eighty bits, and RFC
7714 §9 keeps both at sixteen octets for the AEAD ones. Key material is
zeroised on drop. Unencrypted RTP arriving on a secured session is dropped,
never accepted as a fallback.

An SDES offer carries two `a=crypto` lines, tagged 1 and 2 and strongest
first: `AEAD_AES_256_GCM`, then `AES_CM_128_HMAC_SHA1_80`, each with a master
key of its own (§6.1's "MUST be unique ... with respect to other master keys
in the entire SDP message"). Two and not all four the stack could offer,
because every line is in the INVITE, and so in the INVITE that answers a
server's digest challenge: with `AEAD_AES_128_GCM` and
`AES_256_CM_HMAC_SHA1_80` as well, that request passes RFC 3261 §18.1.1's
1300 octets, needs a stream transport a phone registered over UDP alone does
not have, and never leaves — the lab's Asterisk showed exactly that.
*Answering* one stays bound to RFC 4568 §5.1.2's own rule instead: the
offerer's own order of preference, the first line this stack understands
and can be held to, not this stack's own ranking of the suites on offer — so
a peer that lists `AES_CM_128_HMAC_SHA1_80` first is answered with that suite
even though this stack would itself have preferred `AEAD_AES_256_GCM`.
`AEAD_AES_128_GCM`, `AES_256_CM_HMAC_SHA1_80` and `_32`,
`AES_CM_128_HMAC_SHA1_32` and `F8_128_HMAC_SHA1_80` are accepted the same way
when a peer offers them; none is this end's own offer.

DTLS-SRTP negotiates the same four `AES_CM`/`AEAD_AES_128/256_GCM` suites
that SDES offers — `SRTP_AEAD_AES_256_GCM` (`0x0008`) and `_128_GCM`
(`0x0007`) alongside RFC 5764's original two — and prefers the strongest one
both ends share, unlike SDES: RFC 5764 §4.1.1 leaves the server's choice
among a client's offered profiles to the server's own policy, so two calls
placed with this stack settle on `AEAD_AES_256_GCM`; a peer that only ever
offers the two AES-128-CM profiles from RFC 5764 still completes on one of
those.

What the lab's peers settle on, from the suite each SRTP flow names on its
result line: baresip takes `AEAD_AES_256_GCM` both ways, answering the SDES
offer with it and settling the DTLS-SRTP handshake on it; Asterisk 22.10.1
answers the SDES offer with `AES_CM_128_HMAC_SHA1_80`, and Asterisk and
FreeSWITCH 1.10.12 both settle DTLS-SRTP on it too, as the lab configures
them.

The session owns it rather than the caller. `RtpSession::protected` takes the
two master keys the negotiation produced — one for each direction, because RFC
4568 §7.1.1 forbids using one key for both — and from then on everything built
goes out protected and everything arriving is verified before any of it is
believed. The caller's only new obligation is a buffer larger by
`rtp_overhead()`, and a buffer that is not is refused before a sequence number
is spent. Leaving protect and unprotect to the caller would have been less
code here and one more thing for every integrator to get wrong in the same
way.

SDES key exchange through `a=crypto` in SDP for the common case, and
DTLS-SRTP for the peers that require it and refuse SDES — a browser talking
WebRTC directly, and some carrier session border controllers. Both are
reachable from a call; which one a call uses is `SrtpPolicy`, and the two
never appear in the same description, because a description carrying both has
agreed to neither.

The way in was decided on 10 September 2026: **written in-tree**, because
`rustls` carries no DTLS and the alternatives are single-maintainer crates. The DTLS 1.2 state machine comes from RFC 6347 — both roles
per `a=setup` (RFC 4145), the record layer with its epoch and anti-replay
window, fragmentation and retransmission of the handshake flights, the
`use_srtp` extension and the key export of RFC 5705, the peer's self-signed
certificate checked against `a=fingerprint` and against nothing else, no
renegotiation and no resumption. The primitives it needs — P-256 for ECDHE and
ECDSA, AES-GCM, SHA-256, HMAC, and checking an RSA signature — are not written
here: a constant-time
elliptic curve is the one place a home-grown implementation is a risk rather
than a virtue, so they come from the permissively licensed crate family that
already supplies AES, each listed in the notices. The random values a
handshake needs come from the engine's own seed, which the application draws
from the operating system's entropy; a seed that is not is a handshake that
is not. The code is reviewed adversarially before it ships under the
commercial licence. An application that already runs DTLS of its own can
still export its keys per RFC 5705 and hand them to the engine through the
seam SDES uses, which costs one function and keeps the gateway case cheap.

**What the handshake is made of.** `crates/sipral-dtls` holds DTLS 1.2 for
either end of a DTLS-SRTP call, and a call reaches it through the facade's
`dtls` feature. Underneath, each piece
tested on its own: the TLS 1.2 PRF with SHA-256, the master secret and RFC
7627's extended master secret, the Finished `verify_data` and the record key
block; the RFC 5705 exporter and the key layout of RFC 5764 §4.2 for
`SRTP_AES128_CM_HMAC_SHA1_80` and `_32`, and RFC 7714 §14.2's
`SRTP_AEAD_AES_128_GCM` and `_256_GCM`, each exported at its own key and salt
width; the record layer with its epoch and
48-bit sequence number, AES-128-GCM protection per RFC 5288 and the
anti-replay window of RFC 6347 §4.1.2.6; handshake fragmentation to a path MTU
and reassembly bounded in message length, pieces and memory; strict codecs for
every message of an `ECDHE_ECDSA_WITH_AES_128_GCM_SHA256` or
`ECDHE_RSA_WITH_AES_128_GCM_SHA256` handshake, with
HelloVerifyRequest cookies and the `use_srtp`, `supported_groups`,
`ec_point_formats`, `signature_algorithms`, `extended_master_secret` and
`renegotiation_info` extensions; P-256 keys made from randomness the caller
supplies; and a self-signed certificate written in DER, the key — P-256 or
RSA — read out of a peer's, and fingerprints — `sha-256` written, `sha-1` also read — compared in
constant time.

On top of that, `Connection`: the client and server state machines, sans-I/O
in the shape of the rest of the tree — datagrams and the time in; datagrams, a
timeout and events out. It does what DTLS-SRTP needs and nothing more. Both
ends present a certificate (RFC 5763 §5): a server always asks for the
client's, a client refuses a server that does not ask, and each checks the
other's against the fingerprints its signalling carried — those under the
most preferred hash offered, as RFC 8122 §5.1 has it — and against nothing
else. A server exchanges a stateless HelloVerifyRequest cookie before doing
any work, and until the cookie comes back reads nothing but a whole
ClientHello and answers nothing that does not parse. `use_srtp` is required in
both hellos; the server chooses, in its own order of preference, from the
client's list, and no MKI is ever agreed. Flights go out again on RFC 6347
§4.2.4.1's timer — one second, doubled, capped at sixty, six attempts — and a
peer that sends its previous flight again is answered with the last flight
sent, never by processing its flight a second time. Finished is the only
handshake message accepted protected and the only one not accepted in the
clear, so it can only come from whoever holds the keys, and the SRTP keys and
any application data are released only once the peer's Finished has been
verified against the transcript. A failure sends one fatal alert naming why;
`close_notify` is answered; renegotiation is refused with `no_renegotiation`,
as RFC 8827 §6.5 requires; an invalid record is dropped without a word. Which
end is the client comes from `a=setup` through `setup::dtls_role`, a pure
function of RFC 4145's table: the active end sends the ClientHello.

This end's own key is always P-256, and it signs with nothing else; the
peer's may be RSA as well. FreeSWITCH, left as it ships, certifies its
DTLS-SRTP end with an RSA-4096 key, and a peer like that cannot be keyed with
at all otherwise: as a client it withholds its certificate from a request
that names ECDSA alone, and as a server it can choose no suite a client
offering only `ECDHE_ECDSA` would take. So a server asks for either kind
(`ecdsa_sign` and `rsa_sign`, each with SHA-256), and a client offers
`ECDHE_RSA_WITH_AES_128_GCM_SHA256` after the ECDSA suite and holds the
server's certificate to the kind of key the suite it chose names (RFC 8422
§2.1, §2.2). An RSA signature is checked as RSASSA-PKCS1-v1_5 over SHA-256,
by rebuilding the whole padded block and comparing it rather than parsing
it, under a key of 2048 bits at least (RFC 9325 §4.5) and 8192 at most. The
arithmetic is the `rsa` crate's, which is used to verify and never to sign
or decrypt.

The join — the `a=fingerprint` and `a=setup` lines, the RFC 7983
demultiplexing, `SrtpPolicy` and `MediaSession` — is described in the sections
that follow, and the lab keys calls with it against both Asterisk and
FreeSWITCH. One choice shapes every peer the join meets: the extended master secret is required, because RFC 7627 §5.4 requires
a session without it to disable RFC 5705, the exporter every DTLS-SRTP key
comes out of. RFC 5764 and RFC 8827 never mention the extension, so a peer
whose TLS library predates RFC 7627 is one this crate will not key SRTP with.
Such a peer still gets encrypted media: SDES (RFC 4568), its keys in the SDP
over TLS signalling, needs no exporter, and the lab's FreePBX 16, whose
OpenSSL 1.0.2 has no extended master secret, passes with it
(`11-testing.md`).

Two choices in the layers below the handshake go the way a reader might not
expect. When two fragments of one handshake message disagree — and in epoch 0
neither is authenticated — the later one replaces what was held: keeping the
first would let one forged fragment arriving ahead of the genuine message
refuse that message and every retransmission of it, whereas now an injector
has to keep pace with every retransmission instead of winning once. For the
same reason, when the octets reassembly holds run out, a message takes its
room from messages held further ahead, the furthest first: two forged
fragments announcing the longest message allowed, numbered past the flight,
would otherwise fill the budget and refuse the genuine flight for good. And a
hello's extensions are checked for a duplicate type by sorting the types
once, not by searching the list per extension, which on a 64 KiB block of
empty extensions was a hundred million comparisons for one datagram.

### SRTP through the facade

Everything above is the crate. The `sipral` crate is what joins it to a call:
`CodecCatalog::with_srtp` says what one call does about keys, and it sits on
the catalogue rather than on `MediaConfig` because it decides what goes into
an offer, which is what the rest of the catalogue is. Per call, not per stack,
for the reason D6 gives in
[13-client-requirements.md](13-client-requirements.md), which is where every
letter-and-number requirement this page cites is written out: an attended
transfer holds two calls at once and the consultation leg does not have to
agree with the call it stands in for.

| `SrtpPolicy` | The offer this end writes | A plain offer arriving | An offer arriving on `RTP/SAVP` |
|---|---|---|---|
| `NotOffered` — **the default** | `RTP/AVP`, no key in the body | answered plainly | answered, with a key of our own |
| `Offered` | `RTP/SAVP`, one `a=crypto` per suite | answered plainly | answered, with a key of our own |
| `BestEffort` | `RTP/AVP`, one `a=crypto` per suite: keyed if the answer takes a line, plain if it takes none | answered plainly; one on `RTP/AVP` carrying a line we take is answered with a key | answered, with a key of our own |
| `Required` | `RTP/SAVP`, one `a=crypto` per suite | **refused, 488** | answered, with a key of our own |
| `DtlsOffered` | `UDP/TLS/RTP/SAVP`, `a=fingerprint` | answered plainly | answered the way it was keyed: a fingerprint with ours, crypto lines alone with SDES |
| `DtlsRequired` | `UDP/TLS/RTP/SAVP`, `a=fingerprint` | **refused, 488** | a fingerprint is answered with ours, crypto lines alone **refused, 488** |
| `DtlsOrSdes` | `RTP/SAVP`, `a=fingerprint` **and** the `a=crypto` lines | **refused, 488** | answered the way it was keyed: a fingerprint with ours, crypto lines alone with SDES |

A plain offer is one on `RTP/AVP`, whatever certificate it names. A
session-level `a=fingerprint` is there for the streams on a DTLS profile (RFC
8122 §5, RFC 8866 §5.13), and one on the stream itself says the far end would
encrypt if the answer took it up, which no policy here does: the answer names
no certificate and the call is plain, or refused where the policy requires
keys.

**Why the default is off.** `a=crypto` carries the master key in the SDP body,
so over plain UDP or TCP it travels in the clear and anyone on the path can
decrypt the media — RFC 4568 §7 makes the mechanism depend on the signalling
being protected. Whether it is protected, this crate cannot see: `sipral-ua`
offers no way to ask which protocol a bound transport speaks, and the
application, which bound it, is the only one that knows. The second half is
`docs/06-nat.md`'s rule — a mechanism that only helps against a peer that
supports it is negotiated, never assumed. An offer on `RTP/SAVP` to a PBX that
does not do SRTP has its stream refused outright, and the PBX this project is
tested against is such a PBX, so the call that was meant to be encrypted is a
call with no audio in it. The offer is therefore off until an application
turns it on, per call.

**Why answering is not off with it.** The default is about what this end
writes. A peer that has already put `RTP/SAVP` and a key in front of us has
asked for encryption; refusing there would turn a call that would have worked,
encrypted, into a silent one, and buys nothing. So every policy answers a
secure offer with a key, `DtlsRequired` with a handshake's alone, and only the
ones that require keys refuse a plain offer.

A fingerprint is the stream's own or the session's, which stands for every
stream without one (RFC 8866 §5.13).

**An offer that wants encryption and cannot have it.** A policy that asks for
keys, every one but `NotOffered`, refuses with 488 an INVITE on `RTP/SAVP`
whose lines give none it can use: `MediaError::UnusableKeying`, or
`SrtpRequired` for crypto lines under `DtlsRequired`. So it does one to be
keyed by a handshake whose RTCP would have a port of its own
(`DtlsNeedsRtcpMux`), which one association cannot key (RFC 5764 §4.2);
`DtlsOrSdes` takes the crypto lines there, if it has them. Answered instead,
the call would be up with its one stream refused, or waiting for keys that
never come.

**Why `BestEffort` exists beside `Offered`.** `Offered` names `RTP/SAVP`, and
a PBX that does not do SRTP rejects a stream on a profile it does not know
(RFC 4568 §7.4) — 488, and no audio. `BestEffort` is the "SRTP optional" of
desk phones: the same crypto lines on `RTP/AVP`, which such a PBX takes while
ignoring the lines, and which a PBX that does SDES answers with a line of its
own. RFC 4568 writes the attribute for the secure profiles, so this is
interoperability rather than a standard; whether the call ended up encrypted
is `MediaEngine::encryption`'s answer, never an assumption. The suites offered
are the catalogue's or the account's (`with_srtp_suites`), and one suite —
`AES_CM_128_HMAC_SHA1_80` alone — keeps an authenticated INVITE under RFC 3261
§18.1.1's 1300 bytes where two would not.

**Best effort is never a plain call nobody chose.** An answer with no
`a=crypto` line is plain; an answer whose lines give no key — none parses,
none names a suite this end offered, one names a tag it never wrote — is a far
end that meant to encrypt and a negotiation that failed, so the call ends with
`MediaError::UnusableKeying` and a BYE whose `Reason` is 488 "No usable SRTP
key". Answering, an offer on `RTP/AVP` whose lines this end cannot take is
refused with 488 (`MediaEngine::answer` returns `UnusableKeying`), and a
re-offer like it is refused as any other; one with no line at all is answered
plainly.

**Why `Offered` and `Required` are two settings.** They write the same offer,
and a peer that refuses `RTP/SAVP` leaves the call with no audio under both —
this stack does not follow a refusal with a plain re-offer. They differ in one
place, and it is the place where a downgrade would otherwise be silent: an
offer that arrives without keys. Under `Offered` it is answered, and a caller
who would rather have a plain call than none gets one. Under `Required` it is
not: `MediaEngine::answer` refuses the INVITE with 488 Not Acceptable Here
(RFC 3261 §21.4.26) and returns `MediaError::SrtpRequired`, which the C ABI
answers `SIPRAL_STATUS_SECURITY_POLICY`; and a plain re-offer inside a live
call is rejected with 488 rather than accepted, which is the case that
matters, because the alternative is a call that started encrypted, stopped
being encrypted, and told nobody. A call this end placed under `Required`
and answered in the clear by a far end that wrote its own description is
acknowledged and then hung up (RFC 3261 §13.2.2.4), its BYE carrying
`Reason: SIP;cause=488` (RFC 3326), after `MediaEvent::Failed` with the same
error. Until 29 September 2026 the INVITE was left ringing for the
application to refuse, which put the one decision the policy exists to make
back in the application's hands.

**DTLS-SRTP falling back to SDES.** `DtlsOrSdes` is for the deployment that
wants the handshake's keys wherever the far end can do it and still wants
encryption where it cannot. The offer is one `RTP/SAVP` stream carrying both
the fingerprint and `a=setup:actpass` and the crypto lines, asking for
`a=rtcp-mux` for the DTLS half (RFC 5764 §4.2): a peer that does DTLS-SRTP
answers with its own fingerprint and the call is keyed by the handshake, and a
peer that knows only SDES ignores the fingerprint and answers a crypto line,
as RFC 4568 has it answer any. `RTP/SAVP` rather than RFC 5764 §8's
`UDP/TLS/RTP/SAVP`, because the SDES-only peer this exists for refuses a
stream on a profile it does not know, and every DTLS-SRTP peer the lab runs
reads the fingerprint on either. Answering, it follows the offer: a
fingerprint is answered with ours, crypto lines alone with SDES, and a plain
offer is refused as under `Required`. The calls that fall back carry what SDES
costs over a signalling transport somebody else can read (RFC 4568 §7).

**The policy per account, and the suites it allows.**
`MediaEngine::set_account_srtp` lays an `AccountSrtp` — a policy, a list of
suites, or both — over the engine's catalogue for every call of one account:
the offer a call placed from it writes, and the answer an INVITE addressed to
it gets. A call placed with a catalogue of its own says the rest for itself;
through the C ABI a call may name a stricter policy than its account's and
never a looser one (`SIPRAL_STATUS_SECURITY_POLICY`), while the stack's own
policy stays a default a call overrides. `CodecCatalog::with_srtp_suites`
names the transforms a call runs, most preferred first, in the three places a
suite is chosen: the `a=crypto` lines an SDES offer carries, one each and in
that order; the offered lines an SDES answer takes, still in the offerer's
order (RFC 4568 §5.1.2) but only among these; and the protection profiles a
DTLS-SRTP handshake offers as a client and chooses among as a server (RFC 5764
§4.1.1), of the four there are profiles for. That is how an account turns
RFC 7714's GCM profiles off, or asks for them first: unset, an SDES offer names
`AEAD_AES_256_GCM` then `AES_CM_128_HMAC_SHA1_80` and a handshake offers all
four strongest first. A list naming none of the four DTLS-capable suites is
refused before a DTLS policy writes a fingerprint (`MediaError::DtlsProfile`).
Every crypto line is in the INVITE, so a long list costs octets RFC 3261
§18.1.1 counts against a datagram.

**The encryption report.** `MediaSession::encryption` — and
`MediaEngine::encryption` for a call — says for each stream whether it is
encrypted now, how its keys were exchanged (`SrtpKeying::Sdes` or `Dtls`),
which suite it runs, and whether the exchange authenticated the far end. A
DTLS-SRTP stream is authenticated once its handshake finishes, because the far
end's certificate had to match the fingerprint its signalling carried (RFC
8122 §5.1); an SDES stream never is, because its key is exactly as authentic
as the signalling transport that carried it, which this layer cannot see. The
C ABI carries the same facts on `SIPRAL_EVENT_KIND_MEDIA_STARTED`,
`_MEDIA_CHANGED` and `_MEDIA_SECURED`, and answers
`sipral_media_encryption_at` at any time.

**Where the key comes from.** The engine's own seed, and not the endpoint's.
`MediaEngine::new` takes thirty-two bytes of its own; each key is one block of
`SHA-256(media seed || counter)`, with a counter that never repeats, which is
also what RFC 4568 §7.1.2 needs when it requires the answer's key to differ
from the offer's.

They are a second draw rather than a slice of the first because the endpoint's
seed is written in clear into every replay recording (`docs/18-replay.md`).
One generator for both would have put every key the stack will ever offer into
every recording it makes — including recordings taken to diagnose something
else entirely, by somebody who was told the file holds only what a capture
holds. The C ABI refuses the two seeds being equal, since `sipral_stack_create`
is the one place that can see both.

**Nothing that carries key material derives `Debug`.** RFC 4568 §9.2 says the
SDP "MUST be protected", and a `{:?}` on a live stack is not protection — it
reaches every call at once, and it lands in a file that is kept. The rule is
not "remember to redact when you print a description": that is a rule a user
agent, a call, an engine and an event each have to follow, and the first one
that forgets prints every key on the machine.

So the redaction sits at the bottom, on the four types that actually hold the
material, and every holder above them may derive `Debug` freely. `Attribute`
prints an `a=crypto` line with its tag and suite and `<redacted>` where the key
was — the line is worth seeing when a negotiation has gone wrong, and neither
of those two is secret. `KeyLine` is the deprecated `k=` line (§5.12), which
this stack never writes and never reads a meaning from, but which a
description parsed from a peer keeps: it prints nothing at all. `KeySalt` is
the key itself. `Push` is not key material but is the same shape of secret — a
token that wakes a device, which RFC 8599 §4.1 keeps off every request but
REGISTER for that reason. `scripts/check.sh` refuses a build in which any of
the four grows a derive or loses its own.

`Display` on the SDP types is a different matter and does write the key: that
is the wire format, and the wire format is what these values came from.

**A poor media seed costs the whole of the encryption** — an attacker who can
guess those thirty-two bytes can derive every master key this stack will ever
offer — and nothing about a call made with one looks wrong. That is the same
bargain the rest of the tree makes about entropy, and this is the place where
losing it is silent. The key itself lives in `KeySalt`, which has no `Debug` worth the name
and zeroises on drop; the engine's own `Debug` prints every `a=crypto` line
with its keying information replaced, since that is the last place the same
material is still text.

**When a re-negotiation moves the keys.** RFC 4568 §7.1.4 makes a re-offer an
opportunity to re-key, and the new keys reach the running stream: `adopt`
compares each direction against the one it is running and hands `RtpSession`
what moved, so the far end's answer to a hold, a resume or a session refresh
is heard, and so is a far end that re-keys in a re-offer of its own — which
this facade answers, as "Re-offers on a secured call are answered here" below
explains. Three things about the answer direction are worth stating, because
getting any of them wrong is silent.

*It is per direction.* Each end keys what it sends, so an answer that moves
only the far end's key must leave our own sending context alone, and the other
way round. A comparison on the whole of the keying restarts the untouched half.

*It compares the key material, not the terms around it.* A line may keep its
`inline:` and change only the crypto suite — `AES_CM_128_HMAC_SHA1_80` giving
way to `_32` keeps all thirty octets and shortens only the tag. §4.3.1 derives
the session keys from the master key, the salt and the packet index and from
nothing else, so those two lines produce the same keystream. The transform
follows; the packet index does not restart, because restarting it would spend
that keystream a second time. A new master key is the opposite case: the index
starts again, since §9.1 asks only that (key, SSRC, index) never repeat and a
key that has never been used cannot repeat one.

*The key being replaced outlives the answer by a little.* The far end names
its new key in SDP and then starts using it, and the two cross on the wire, so
everything still in flight is under the key being replaced. The receive
context that was replaced keeps opening packets for 250 of them and is dropped
the moment one authenticates under the new key. Trying twice is sound only
because a failed attempt leaves the datagram untouched — §3.3's order is
replay window, then tag, then decrypt — and a change that decrypted first
would break this without any test noticing.

**DTLS-SRTP, and the window it opens.** The handshake in `sipral-dtls` is
joined to a call behind the `dtls` feature, which is on by default. A
catalogue set to `SrtpPolicy::DtlsOffered` or `DtlsRequired` writes
`UDP/TLS/RTP/SAVP` with `a=fingerprint` and `a=setup`, the handshake runs on
the media path, and the keys it exports open the same `Security` an
`a=crypto` line would have. Which of the two transforms it opens is the
handshake's to choose (RFC 5764 §4.1.2), not the signalling's, which is why
`MediaEvent::Secured` carries it.

What is new about it is the window. SDES keys a stream before its session is
opened; DTLS-SRTP agrees in the signalling that a stream is protected and
produces the keys a round trip later. So `RtpSession` has a third state
between "in the clear" and "keyed": `awaiting`, in which nothing goes out and
nothing arriving is believed. Every builder answers `BuildError::NotKeyed` and
every arrival is dropped as `Discard::NotKeyed`, and the refusal is decided
before the packet is written rather than after, so a refused frame never sits
in the caller's buffer in the clear. `MediaSession::is_encrypted` reads that
state rather than the plan: for the length of a handshake it says no, because
for the length of a handshake nothing has been encrypted.

Three refusals go with it, each for a failure that would otherwise be silent.
Two `a=setup` values RFC 4145 §4.1 has no row for are refused where they are
read, because two ends that both believe they are the server wait for each
other until the handshake gives up. A call that agreed DTLS-SRTP and did not
agree `a=rtcp-mux` is refused with `MediaError::DtlsNeedsRtcpMux`: RFC 5764
§4.2 would put a second association on the RTCP port and this stack runs one.
And a DTLS server has no flight to retransmit, so its connection would never
time out at all — the facade gives every handshake the budget the client's own
schedule spends, and reports `MediaError::DtlsHandshake` when it runs out.
Inside `sipral-dtls` a flight the far end retransmits is answered by sending
this end's again, and it does not move the point at which this end gives up:
that prompt arrives in the clear, before there are keys, so anybody who can
send from the far end's address could forge it, and a stream of them used to
hold a handshake open for ever.

**Whose records the handshake takes.** Nothing before the fingerprint check
authenticates anything, so the first handshake record decides whom the
handshake is run with, and the session latches on its address. Without ICE only
the host the signalling named may close that latch — any port on it, the rule
RTCP already keeps — because one octet from anywhere used to be enough: a
stranger who read the port out of the description closed it on their own address, and the
far end's records were dropped until the handshake gave up. This end's flights
go to the latched address while RTP has no latch of its own, which it cannot
have before there are keys to authenticate a packet with; they used to go to
the signalled port whatever port the far end was sending from. The latch
follows the pair ICE selects, and a re-negotiation that moves the far end's
media address opens it again. `docs/06-nat.md` says what is left and why only
ICE closes it.

**A far end that starts over.** Some peers begin a new DTLS association on
every re-negotiation — Asterisk does, with a fresh ClientHello on the hold and
`a=connection:new` on the resume — and RFC 6347 §4.2.8 says what a server does
then: it "SHOULD proceed with a new handshake but MUST NOT destroy the existing
association until the client has demonstrated reachability". The session runs
the new handshake beside the old one, the cookie exchange first, so nothing
costly is spent on a ClientHello whose sender cannot receive; the call keeps
the old keys throughout; and when the new one finishes, with the far end's
certificate checked against the same fingerprint, each direction moves to its
new key the way a re-key does, the old receive context kept for the packets
already in flight under it. One that never finishes is dropped without a word,
the call still on the keys it had: its prompt arrives in the clear, and
reporting it would hand anybody who can send from the far end's address a way
to fail any call. The running connection used to take that ClientHello and
ignore it, and the far end waited for a handshake that never came, with the
call silent from the first re-offer on. Only as the server: a client whose
server wants a new association is not told so by anything it could act on.

**One certificate per call.** The engine makes its key and certificate once and
renews them a day before they run out, which a desk phone or an agent running
for months reaches every month. A call keeps the one it first described itself
with for as long as it lasts: its handshake presents that certificate and every
later description of it names that fingerprint. A renewal between a call's
offer and its answer used to hand the handshake the new certificate, whose hash
was not the fingerprint the far end had been given (RFC 8122 §5.1: the far end
"MUST NOT establish the connection"), and a running call's next re-offer
named a certificate RFC 8842 §3.1 reads as a new association.

Without the `dtls` feature there is no handshake and no certificate: a plan
that comes back keyed that way is refused with `MediaError::NoDtlsSrtp` rather
than opened in the clear on a secure profile, and `Capabilities::srtp_keying`
says so before a call is placed rather than after one has failed.

Nor does it half-honour a crypto line. One master key to a line, because one
context opens one key; and RFC 4568 §6.3's defaults, so `UNENCRYPTED_SRTP`,
`UNENCRYPTED_SRTCP`, `UNAUTHENTICATED_SRTP` and a key derivation rate are
refused where they are read rather than ignored where they would matter. `WSH`
is allowed through and ignored, which §6.3.6 permits in as many words.

**Re-offers on a secured call are answered here.** Whatever the far end
re-offers on a secured call — a hold, a resume, a session refresh, a codec
change — `sipral-ua` hands it up instead of answering it itself, because the
answer has to carry something only the holder of the keys can write. Under
SDES that is a crypto line naming the tag it accepted, with this end's own key
(§5.1.2), and the key is the one this end is already sending under: §7.1.4
lets an answerer change its key and warns in the same breath that the offerer
cannot read it until the answer arrives, and a hold is no reason to open that
window. That key is read off the running plan, which holds the one line the
two ends agreed on, and not off this end's last description: an offer this end
wrote carries a line per suite, and the far end may have taken any of them. It
is repeated only while the re-offer is answered under that line's suite; one
that moves to another suite is answered with a key drawn for it, at its width
(§6.1 fixes the width per suite, and a key belongs to its suite). An answer
line whose key is not its suite's width is never written, since its reader
must take it as invalid: the stream is refused instead. Under DTLS-SRTP it is this end's fingerprint and the role the running
association gives it (RFC 8842 §5.3; see "The DTLS roles" below). The user
agent's own answer used to carry neither. The end that asked for the hold then
read a secured stream with no key on it: the hold never reached its media, and
on the wire the answer had withdrawn the key or the certificate.

The direction stays the user agent's. It narrows whatever answer it is handed
to a hold this end has asked for, so a codec change or a session refresh from
the far end does not take a call off hold behind its user's back — the answer
this facade writes is `sendrecv` narrowed by the offer (RFC 3264 §6.1), and
without that second narrowing it would say this end was listening again, and
the stream here would start sending into a call its user believed was on
hold.

What that stream sends while this end holds the far end is silence. RFC 3264
§8.4 leaves it `sendonly`, so the far end keeps receiving a stream and its
watchdog keeps quiet, but the party on hold hears nothing of the room it was
put on hold from: `MediaSession::capture` encodes a frame of zeros in place
of the microphone from the moment the user agent reports the hold in force
(`SessionChanged` with `hold.local`) until it reports the resume
(`MediaSession::is_holding`). The application's processor still runs on the
microphone, so its measure of the room is current at the resume, and a digit
or the consent beep is written into the silence as it would be into speech.
A `sendonly` this end answered to the far end's `recvonly` is not a hold and
carries the microphone.

Silence is for frames that come from a microphone. An application whose
frames are what the held party is to hear — hold music, an announcement, a
voice agent saying it will be back — says so with `MediaConfig::held_audio`:
`HeldAudio::Silence`, the facade's default, since it cannot tell a
microphone from music, or `HeldAudio::Captured`, which sends what
`MediaSession::capture` is handed through the hold as it would outside one;
`MediaSession::set_held_audio` chooses for one call. The C ABI does the same
(`sipral_stack_config_t::held_audio`, ABI 0.36): `SIPRAL_HELD_AUDIO_DEFAULT`
and `SIPRAL_HELD_AUDIO_SILENCE` are silence in either mode — in application
mode too, since the frames handed `sipral_media_capture` there are often a
microphone's, through the library's own platform audio pumps or the
application's — and `SIPRAL_HELD_AUDIO_APPLICATION` sends the frames the
application hands over. The recording keeps silence for this side through a
hold either way, as it always has.

Among the re-offers handed up are the ones that change the security of a call
in progress: a transport profile that moved, an `a=crypto` line that appeared
or disappeared. An account under a *required* policy refuses them with 488
rather than finding out afterwards. Only the presence of the line counts, not
its value: a peer is entitled to re-key on a re-offer, and a re-key reaches
the media session by its own path.

One consequence of that, real and not hidden. A re-offer that keeps `RTP/SAVP`
and drops the crypto line is refused — 488, the session standing — under
*every* policy, not only *required*, where once the audio limped on under the
keys already in use. Such an offer is malformed in any case (§5.1.2 requires
the attribute on a secure profile), so refusing it is the honest answer, but a
peer that used to get away with it is now told no.

**A running stream keeps its kind of keying.** In the clear, by SDES keys from
the descriptions, or by a DTLS-SRTP handshake: each is a different state of the
stream, and one that has sent under one of them has no way to carry on under
another. A re-offer that would move it — encryption turned off under a policy
that only offered it, a plain call re-offered DTLS-SRTP, SDES giving way to a
handshake — is answered 488 and reported as `MediaError::KeyingChanged`, and an
answer that does the same is not adopted. They used to be adopted: the stream
went on sending SRTP to a far end now expecting RTP, or answered as a DTLS
client and never sent a ClientHello, and the plan later certificates are
compared against was left with nothing in it, so a certificate that went away
in one re-offer came back as another in the next without being refused.

### A WebRTC line

A PBX hands out a WebRTC line in the shape a browser describes its audio:
Asterisk's `webrtc=yes` endpoint, FreeSWITCH's WebRTC profile, a gateway in
front of a WebRTC service. The media underneath is what this stack already
runs — DTLS-SRTP, ICE in either role, RTP and RTCP on one port, Opus — so what
such a line asks for is a description, and `CodecCatalog::with_webrtc` (off by
default) is that description for one audio stream:

| Line | What it says | Where it comes from |
|---|---|---|
| `m=audio ... UDP/TLS/RTP/SAVPF` | DTLS-SRTP with RTCP feedback | RFC 5764 §8, RFC 5124 |
| `a=fingerprint`, `a=setup:actpass` | the certificate and the role left to the answer | RFC 8122, RFC 8842 |
| `a=ice-ufrag`, `a=ice-pwd`, `a=candidate` | ICE, as `IcePolicy::Offered` | RFC 8839 |
| `a=rtcp-mux`, `a=rtcp-mux-only` | RTCP on the RTP port and on no other | RFC 5761, RFC 8858 §4.2 |
| `a=rtcp-fb:* nack`, `a=rtcp-rsize` | the feedback this stack does | RFC 4585, RFC 5506 |
| `a=group:BUNDLE 0`, `a=mid:0` | the stream, alone in a BUNDLE group | RFC 8843 §7.2, RFC 5888 |
| `a=extmap:1 urn:ietf:params:rtp-hdrext:sdes:mid` | the header extension that carries the tag | RFC 8843 §9.1, RFC 8285 |
| `a=msid:<id> audio`, `a=ssrc:<ssrc> cname:<cname>` | the source the stream sends from | RFC 8830 §2, RFC 5576 §4.1 |

On, `CodecCatalog::srtp` is `DtlsRequired` whatever was set, so a plain offer
is refused 488 and an answer keyed any other way ends the call;
`CodecCatalog::ice` is `Offered` where it was `Off`, and `CodecCatalog::feedback`
is on. The `a=ssrc` line names the SSRC and CNAME the stream will send, and the
`a=msid` identifier is drawn from the `o=` line's session id, so neither says
anything the description did not already. A hold, a resume or an ICE restart
offers the same lines again. Per account it is `AccountSrtp::webrtc`
(`MediaEngine::set_account_srtp`), and through the C ABI
`sipral_account_config_t::webrtc` (`docs/08-ffi.md`, ABI 1.4). A build without
the `dtls` feature has no `with_webrtc` and refuses the account setting with
`MediaError::NoDtlsSrtp`.

**An offer that bundles is answered as RFC 8843 asks, by any catalogue.** The
setting decides what this end offers and requires; answering is the offer's
to shape (`sipral::webrtc`). Each accepted stream gets its `a=mid` back; the
BUNDLE group in the answer holds the tags of the streams the offer bundled and
this end accepted, in the offer's order, so the first is the one the offerer
suggested (§7.3.1), and a refused stream is left out of it (§7.3.3). In a
bundled stream the MID extension is answered under the offer's own number
(§9.1), `a=rtcp-mux` is answered whatever the catalogue says about mux, since
a bundled stream has no other choice (§9.3.1.2), and `a=rtcp-mux-only` is said
back where the offer said it. Outside a group, an offer with
`a=rtcp-mux-only` is answered with `a=rtcp-mux` and never with
`a=rtcp-mux-only` (RFC 8858 §4.3). A bundled audio stream also names its
source. The rest of a browser-shaped offer is read past: `a=rtcp-fb` values
this stack does not do (`transport-cc`, `goog-remb`), other header extensions,
`a=msid-semantic` and the far end's own `a=ssrc` lines are not answered and
change nothing. The profile stays the offer's, as it always has, so
`UDP/TLS/RTP/SAVPF` is answered on `UDP/TLS/RTP/SAVPF` by a catalogue that
answers DTLS at all.

**One stream, so one transport already.** BUNDLE exists to put several `m=`
sections on one 5-tuple. With one audio section the stream already has its
own, and RFC 7983's first-octet rule already tells STUN, DTLS and RTP or RTCP
apart on it (`sipral_nat::demux`), so nothing in the media path changes.
What the far end may still need is the tag inside the packets: when both
descriptions map the MID extension to the same number, the first
`sipral_rtp::MID_PACKETS` (fifty, a second of 20 ms packets) RTP packets carry
it in a one-byte header extension (RFC 8285 §4.2; the two-byte form for a
number above 14 or a tag above 16 octets), and every RTCP report carries it as
the `MID` SDES item (RFC 8843 §15.1), beside the CNAME
(`RtpSession::announce_mid`). Incoming header extensions are skipped, as RFC
3550 §5.3.1 has a receiver that does not know them do.

**Over UDP the INVITE does not fit a datagram.** With the lines above, the
lab's first INVITE was 1298 bytes and the one that answered Asterisk's
challenge 1442, past RFC 3261 §18.1.1's 1300, so the stack moves it to a stream
(`UaEvent::TransportWanted`). A PBX hands such lines out over a WebSocket,
where nothing of this arises; on a UDP line the account needs TCP to the same
server, or `DatagramLimit::without_stream_bytes` (the C ABI's
`datagram_without_stream_bytes`) for a server that takes UDP alone.

**Proven in the lab** (`scripts/lab.sh webrtc`, 22 October 2026; Asterisk
22.10.1, FreeSWITCH 1.10.12 behind Kamailio 6.1.4). An account set as a
WebRTC line registered at Asterisk's `webrtc=yes` endpoints over UDP and over
a WebSocket, called the echo, and was called back by Asterisk into the echo:
on all four calls Asterisk's own description was `UDP/TLS/RTP/SAVPF` with ICE,
`a=rtcp-mux`, `a=msid` and a BUNDLE group — answering ours as `BUNDLE 0` with
`a=mid:0`, offering its own as `BUNDLE audio-0` with `a=mid:audio-0` — and
each was keyed by DTLS-SRTP (`AES_CM_128_HMAC_SHA1_80`), carried on the pair
ICE chose, and had about 115 of its 150 frames of tone back from the echo.
Asterisk wrote no MID extension, so the tag never rode the packets there.
The same account called FreeSWITCH's echo through Kamailio and was answered
with DTLS-SRTP and ICE and no BUNDLE group, which a single stream needs none
of; FreeSWITCH drops every ICE candidate in a private range unless its
profile's `apply-candidate-acl` says otherwise, and the lab's says
`rfc1918.auto`. FreeSWITCH's WebSocket bindings, what a browser reaches, are
not in the lab.

### A browser at the other end

A browser's SIP client registers over a WebSocket and describes its audio as
the WebRTC line above does; the difference is the far end's media stack, which
is now the browser's own and not a PBX's. `scripts/lab.sh browser`
(`docs/11-testing.md`) puts headless Chrome, Firefox and WebKit in turn, each
with JsSIP in the page, on both of the lab's WebSocket servers, and the
stack's WebRTC line beside it. Two things in the stack did not hold against
Chromium when it was the first, and both are fixed:

- **Its ClientHello does not fit a datagram.** Chromium 156 offers DTLS 1.3
  beside 1.2 (`supported_versions`), with the hybrid X25519MLKEM768 group and
  a 1258-octet `key_share`: a 1413-octet ClientHello, sent in two fragments of
  1175 and 238 octets. The server of `sipral-dtls` read only a ClientHello
  that came whole while its cookie exchange was listening, so the browser's
  went unanswered and every call where the stack was the DTLS server stayed
  silent. It now puts one fragmented ClientHello together first (at most 8
  KiB, one message), then answers it as before; a server that does not do
  DTLS 1.3 ignores `supported_versions` (RFC 8446 §4.2.1), so the handshake
  is DTLS 1.2 on `TLS_ECDHE_ECDSA_WITH_AES_128_GCM_SHA256`, with Chromium as
  the client and as the server alike.
- **`0.0.0.0` is not a hold when ICE carries the stream.** A browser that
  trickles writes `c=IN IP4 0.0.0.0` and port 9 into a description with no
  candidate in it yet (RFC 8840 §4.1.1), and the stack read that as RFC 3264
  §8.4's old hold: the call came up, ICE chose a pair, DTLS keyed it, and
  this end sent nothing. On a stream with `a=ice-ufrag` and port 9 the
  address now says nothing about direction; `0.0.0.0` with a real port is
  still a hold (`SessionDescription::holds_by_address`, used by the media
  plan and by the user agent's hold state). A media plan or a hold state
  whose own end runs no ICE reads the placeholder as a hold as well
  (`SessionDescription::carries_ice` on this end's stream).

What else the browser sends is taken as it was. Its host candidates are
random `.local` names (mDNS) unless the page is told otherwise; a candidate
that names a host is dropped (RFC 8839 §5.1) and the browser is found by the
checks it sends, as a peer-reflexive candidate, which is how the stack's
calls came up with Chromium's defaults. The lab writes the addresses
instead (`--disable-features=WebRtcHideLocalIpsWithMdns`), since Asterisk 22
tries to send to the name and never completes ICE, and so that what is
trickled is a candidate either end pairs. Its STUN checks carry
`GOOG-NETWORK-INFO` (0xC057), comprehension-optional and passed over. Its
offer lists Opus, RED, G.722, G.711, CN and telephone-event with
`transport-cc` feedback, `a=extmap-allow-mixed`, `a=rtcp-xr:rcvr-rtt=all`
and four header extensions; the lab's catalogue answers G.711 with CN and
telephone-event and, of the extensions, the MID one alone, under the offer's
number. Each SRTP profile it offers is
taken: `AEAD_AES_256_GCM` where the stack is the DTLS server and chooses,
`AES_CM_128_HMAC_SHA1_80` where Chromium is and does.

**Firefox and WebKit.** Firefox 162 (Mozilla's release build) and WebKit
27.2 (Playwright's build, the engine of Safari 27.2) were added to the step
on 9 December 2026. One thing in the stack did not hold against Firefox, and
it is fixed:

- **The session id of `o=` stays under 2^63 - 1.** RFC 3264 §5 has it
  representable as a 64-bit signed integer and RFC 8829 §5.2.1 has it less
  than 2^63 - 1; the stack drew all 64 bits of a call's token, so about one
  description in two carried an id past that. Chrome and WebKit took it;
  Firefox refuses any id from 2^63 up, offer or answer ("Invalid owner
  session id specified for o="), so a call with it failed whichever end
  offered, and JsSIP ended it at once. The id is now the token's first 64
  bits brought under the limit.

What else Firefox sends is taken as it was, and the lab's run prints it as a
`note` through Kamailio, where it reaches the stack: its fingerprint stands
at session level rather than on the stream (RFC 8122 §5 allows either, and
the stack reads both); it gathers TCP candidates (RFC 6544) and trickles
them with the rest, which the stack, gathering and pairing UDP alone (the one
transport RFC 8839 §5.1 defines), passes over; and an offer of its own
carries RTCP candidates, component 2, beside `a=rtcp-mux`, the fallback RFC
5761 §5.1.3 has an offer carry, while the stack answers multiplexed and pairs
component 1 alone. It writes its addresses rather than `.local` names when
`media.peerconnection.ice.obfuscate_host_addresses` is off, as the lab sets
it. WebKit writes its addresses to a page that captures, and nothing it sends
needed anything of the stack. Two things in the lab's page are the browsers'
and not the stack's: Firefox runs no audio graph without an audio output, so
the lab gives it PulseAudio's null sink; and WebKit gives an audio graph that
takes a received G.711 track before samples are decoded from it silence for
the rest of the call, so the page takes the track in once `getStats()`
reports decoded samples. WebKit's `getStats()` also withholds candidate
addresses, giving their type and port alone.

**What it is not.** Video, data channels, several streams in one group and
SFU or simulcast lines are out: this is a SIP stack carrying audio. Trickled
candidates are the 1.4 item beside this one (`docs/10-roadmap.md`, Phase 7).

## Ringing with media

`MediaEngine::ring` and `MediaEngine::ring_with` are `MediaEngine::place` and
`MediaEngine::place_with`'s mirror on the other side of the call: an incoming
INVITE this stack has not answered yet, put through the same offer/answer
machinery `answer`/`answer_with` use, and sent in a 183 rather than a 200 OK.
The session opens the moment `ring_with` returns — not on the ACK, which is
how `answer_with` opens one, because a 183 is never acknowledged the way a
2xx is and there is no later event to hang it on — so the far end hears
whatever the application plays on the session before anybody answers, and
`MediaEvent::Started` follows exactly as it does after `answer`.

`UserAgent::ring` already decides, from the INVITE's own `Require` or
`Supported`, whether the 183 goes out reliably (RFC 3262 §3); `ring_with`
does not add a policy of its own here, it only writes what goes in the body.

**An INVITE that carried no offer is not rung with media**:
`MediaError::NoDescription`, with nothing sent. The offer this end would
have to make instead has one legal place among the responses, RFC 3261
§13.2.1's "first reliable non-failure message", and RFC 6337 §3.1.2 keeps
it out of every other response — so an unreliable 183 may not carry it at
all. A reliable one may, but then RFC 3262 §5 puts the far end's answer in
the PRACK, and nothing hands a PRACK's body to this engine: the session
would never open, and nothing would say so. `answer`/`answer_with` stay the
way to take such a call.

**A later `answer` or `answer_with` on the same call reuses that session and
that description.** There is no second negotiation: the catalogue and the
configuration `ring_with` recorded stay this call's own, the `o=` session id
and version are unmoved, and neither `local` nor `media` given to `answer`/
`answer_with` at that point is read — ringing with media already settled
both. What changes is only whether anything goes in the 200 OK, and that is
exactly what RFC 3262 §5 and RFC 6337 §3.1.1 say, for the two ways the 183
could have gone out:

- **Sent reliably.** §5: "the UAS MUST delay sending the 2xx until the
  provisional response is acknowledged" — `UserAgent::answer` already does
  that regardless of what body it is given, holding the 2xx until the PRACK
  arrives. RFC 6337 §3.1.1's UAS rule #2 covers the body: "After the UAS has
  sent the answer in a reliable provisional response ... the UAS should not
  include any SDPs in subsequent responses." The 183 already carried the
  real answer, so the 200 OK that follows the PRACK carries none.
- **Sent unreliably.** RFC 3261 §13.2.1 makes the answer to an offer real
  only in a reliable non-failure message; an unreliable 183 is, in RFC
  6337's words, "only a preview of the answer that will be coming." The
  offer/answer exchange is not complete yet, and the 200 OK — the exchange's
  first reliable non-failure response — is where it has to finish: it
  repeats the same description, unchanged, rather than writing a new one.

Both cases end with exactly one session for the call and exactly one
`MediaEvent::Started`, whichever of `ring_with`/`ring` or `answer`/
`answer_with` came first. The ACK that confirms the call does not also
produce a `MediaEvent::Changed`: `settle` compares the plan already running
against the one the confirmation leaves in place, and an ACK that carries no
body of its own — the ordinary case, since the description was already
settled — leaves that comparison equal. A `Changed` still follows whenever a
description that arrives afterward actually disagrees with what is running,
the 200 OK that repeats a different body after an unreliable 183 included.

**Ringing with media twice on one call is refused**, with the same error
`answer` uses for a call in the wrong state: once early media has been
offered, that is a one-way door, not a value to keep changing while the
call is still ringing. A plain `UserAgent::ring` with no description — a
180 — first is no obstacle. One that carried a description the application
wrote itself is, and for the RFC's reason rather than this engine's: RFC 3261
§13.2.1 allows only "that same exact answer" in any other response to the
INVITE, and RFC 6337 §3.1.1 has every description in those responses
identical, so an answer this engine writes after it would be a second,
different one. `UserAgent::has_described` is what `ring_with` asks, and the
refusal is the same error, with nothing sent.

`sipral_call_ring_media` (`docs/08-ffi.md`) is the C entry point, and the one
place SRTP on an incoming call's own terms was still missing before it:
`sipral_call_answer_media` reads no configuration of its own, so a call this
stack describes the media of had no way to choose anything but the stack's
SRTP policy until it could ring with one first.

## Transfers with media

`MediaEngine::accept_transfer` and `MediaEngine::accept_transfer_with` are
`MediaEngine::place` and `MediaEngine::place_with`'s mirror for the call a
transfer becomes: an offer written from a catalogue — this engine's default,
or one `accept_transfer_with`'s `CallMedia` names for this call alone, D6's
reason — against `local`, and `UserAgent::accept_transfer` placing it. The new
call is managed exactly as one `place` placed: nothing about how its session
opens or how `MediaEvent::Started` follows is different, because nothing
downstream of `UserAgent::accept_transfer` returning a `CallHandle` can tell
the two apart.

The one thing `place`'s caller has that `accept_transfer`'s does not is a
target: `place` reads it from wherever the application keeps a directory,
`accept_transfer`'s comes from the REFER that was accepted, before either
engine method runs. That is why the destination override, fork policy and
header fields that ride on `place`'s `OutgoingCall` reach `accept_transfer`
through `OutgoingExtras` instead (`sipral-ua`, `docs/04-ua.md`) — the same
three fields, without the target `OutgoingCall` requires and `accept_transfer`
has no legitimate value to put in it. `sipral_call_accept_transfer`
(`docs/08-ffi.md`) is the C entry point, reading `sipral_call_config_t` the
same way `sipral_call_place` does apart from `target`, which the REFER already
named and a second one from `config` is refused.

## What the end of a call sends

RFC 3550 §6.6 has a participant that leaves send an RTCP BYE, and the engine
produces it at the moment the call ends rather than leaving it to the
application. It has to be that moment: a call that ends is taken out of the
engine in the same breath as the event reporting it, so a packet still held in
its session is one nobody can reach afterwards. The bytes are copied out and
wait in `MediaEngine::poll_farewell`, which hands over one at a time like every
other poll here, alongside the handle of the call that has ended. A goodbye
that is never polled is a far end left to wait out its own timeout.

Across the C ABI this is `sipral_stack_poll_farewell(stack, out_call,
out_packet)`, a stack-level call rather than one more of the
four on a media handle: by the time there is a goodbye to hand over, the call
it belonged to has already ended, its media handle already answers
`SIPRAL_STATUS_WRONG_STATE`, and only the stack still knows the call was ever
there. `crates/sipral-ffi/src/stack.rs` gathers what `poll_farewell` produced
into a queue of its own during every `sipral_stack_poll`, before the ended
call's handle is forgotten — which is also where the `CallHandle` a farewell
names becomes the `sipral_handle_t` the application already has for that call,
stale as it now is. `docs/08-ffi.md` says when to call it.

## What a re-negotiation keeps

A re-INVITE settles on a plan, and one of two things happens to the media.

If the codec did not move, the running session takes the new plan in place —
the address, the direction, the record of what became of each candidate, and
whatever keys moved, on the terms the SRTP section above sets out.

If the codec did move, the session is **re-formatted, not replaced**. The
stream carries on: the same synchronization source, the sequence number and
timestamp it has reached, both SRTP contexts with their rollover counter and
SRTCP index, the octet and packet totals, the reception tracker, the RTCP
interval and the CNAME. Everything measured in the old codec's units is
rebuilt — the coder, the frame length, the payload buffer, the voice
detectors, the de-jitter buffer — and the cumulative counters inside the
buffer survive that rebuild, because they belong to the call.

Two of those are not housekeeping, and both fail silently:

- RFC 3550 §5.1 has a source that resets its counters read as a different
  source. A stream that rewound its sequence number is heard as somebody else
  arriving mid-call.
- Under SRTP the packet index is `2^16 · ROC + SEQ`. A rewind under an
  unchanged master key hands a second packet a keystream already spent, which
  is the two-time pad RFC 3711 §9.1 calls catastrophic. Nothing about it is
  audible and nothing about it shows in a capture.

Carried across too, because they are the call's and not the negotiation's: the
render delay and the device the application set at run time, the events it has
not collected yet, the digits this end still owes — rescaled into the new
clock's ticks, since a digit measured in the old one would last half as long
or twice as long — and the processor the application attached, which it has no
second chance to hand over because nothing warns it a re-negotiation is
coming. The processor is kept and `reset`, which is the case
`Processor::reset` names: the echo path it has learned describes a signal that
no longer exists.

The recording follows too, into the same file. A file has a rate of its own,
fixed when it started, and the two directions are converted to it on the way
in, so a codec at another rate changes only what they are converted from: a
call that moves from G.711 to G.722 mid-recording leaves one file at 8 kHz,
with the frame one direction was holding at the change written at the old
rate first.

The timestamp continues in the new clock rate rather than being converted,
which is RFC 7160's case. The source has not changed, so a receiver reads the
discontinuity as one; drawing a fresh source to announce it would cost an
RTCP BYE and explain less. Early media is the same path and not a rarity: a
183 with SDP opens the session and the 200 OK naming another codec
re-formats it seconds later.

**Buffers.** A session holds two 1500-octet scratch buffers. No RTP packet
this build produces gets past twelve octets of header, 1275 of payload and ten
of tag — 1297 at the top, and that top is the largest Opus frame, so it is the
bound where the codec is linked and a generous one where it is not: twenty
milliseconds of G.711 is 160 octets of payload. A protected compound report is
thirty-nine octets under the same roof, so SRTP fits in what was already
there. `RtpSession` subtracts its
own overhead from whatever buffer it is handed and refuses a short one before
a sequence number is spent, so a buffer that stopped being big enough would be
a refused frame with a reason on it rather than a truncated packet.

## A codec change this end asks for

`MediaEngine::change_codecs(agent, call, codecs, now)` offers a live call again
on another codec list (RFC 3264 §8.3.2), and `sipral_call_change_codecs` is the
same from C. Only the codecs move. The offer is the description this end last
wrote for the call with its `m=` formats and its `a=rtpmap` and `a=fmtp` lines
replaced, so everything else is carried as it stands: the address, the
transport profile, the SDES key or the DTLS fingerprint, the ICE credentials
and candidates, multiplexing. A key drawn afresh would be a re-key nobody
asked for, in the middle of a change about something else; a fingerprint
written afresh is what RFC 8842 §3.1 reads as asking for a new DTLS
association, which this stack does not start; new ICE credentials are a
restart, which `MediaEngine::restart_ice` offers on purpose, carrying all the
rest the same way (`docs/06-nat.md`). A hold carries all of them unchanged for the same reasons, and the
codec change is the second re-offer this end writes, so it behaves the same —
down to the one line both rewrite, `a=setup`, which the next paragraph is
about. Which way the call flows is the user agent's to write
(`UserAgent::change_formats`): a held call stays held through the change, and
`resume` takes it off hold on the new list.

The third re-offer moves the address instead: `MediaEngine::readdress(agent,
call, local, public, now)` (`sipral_call_media_readdress` from C) describes the
call at the media socket the application bound after the network changed, with
only `c=` and the port on `m=` rewritten and everything above carried as it
stands, but for an SDES key, which is drawn afresh so that both ends restart
its counter (RFC 4568 §7.1.4); `o=` keeps all but its version (RFC 3264 §8).
The DTLS association
survives it, since a datagram transport lets one span several 5-tuples (RFC
8842 §3.2), so `a=setup` goes as `actpass` with the fingerprint the call
already has. A call running ICE is offered with a restart whose candidates are
the new socket's, and sends nothing until a pair of them has passed its check;
a record that arrives there first is heard only from an address a check has
vouched for. `docs/16-lifecycle.md` has when it is asked for and in what order.

**The DTLS roles.** RFC 8842 §5.5 asks every subsequent offer for
`a=setup:actpass`, and every re-offer this stack writes carries it — the hold,
the resume, the codec change and the ICE restart alike — including one made from a
description that was last an answer and so said `active` or `passive`.
`actpass` hands the far end the choice again, and §5.3 has an answerer that
keeps the association answer with "an attribute value that does not change
the previously negotiated DTLS roles". This stack answers the far end's
re-offers the same way, which to `actpass` is simply the role it has; a fresh
answer to `actpass` says `active`, and a server that said so would be asking
to become the client.

A far end that takes the other role is asking for a new association (§3.1),
which this stack, running one per call, does not start, and it is refused by
name as a moved certificate is. An answer that takes it is reported as
`MediaError::DtlsRoleChanged` and not adopted, so the stream keeps running on
the association it has. A re-offer that leaves this end only the other role —
the concrete value an older peer still writes, which §5.3 asks an answerer to
understand — is answered 488 and reported by the same name, and the session
stands (RFC 3261 §14.2). A re-offer naming another certificate is refused the
same way, as `MediaError::DtlsFingerprintChanged`; §5.3 has an answerer that
will not start the association the offer asks for refuse it, and answering it
and then declining to follow would leave the far end on an association this
end never joined.

The one description that goes out with a concrete role is a session refresh.
RFC 4028 §7.4 has it repeat the last description byte for byte, `o=` version
included, so a refresh made from an answer carries the role that answer took —
and a concrete role in an offer leaves RFC 4145 §4.1 exactly one answer, the
role already in force.

**Payload types keep their codec.** §8.3.2: "the mapping from a particular
dynamic payload type number to a particular codec within that media stream
MUST NOT change for the duration of a session." A catalogue numbers its
dynamic formats from 96 in order, which is right for a call's first
description and wrong for a later one — the same list without Opus hands
Opus's number to whatever comes next, and `telephone-event` moves whenever the
list in front of it does. So each call keeps every binding either end has
written on its stream, those in an offer that was refused included, and the
change is renumbered against them before it goes: a codec already bound keeps
its number, and one new to the call gets a number nothing has had.
`telephone-event` on another clock is another format and gets its own. All
thirty-two dynamic numbers taken is `MediaError::NoPayloadType`, never a
number reused.

**The list becomes the call's own when the far end accepts it.** A refusal
(`UaEvent::SessionChangeFailed`) leaves the call on the list it had, as RFC 3261
§14.1 leaves the session; a 491 goes out again by itself, and the change is
still on its way while it does. What the answer settled on arrives the way any
re-negotiation's does, as `MediaEvent::Changed` with the codec on it.

**A re-offer this end can take nothing from is refused.** The same exchange
from the other side: an offer from the far end naming no codec this call's
catalogue holds is answered 488, which is what RFC 3261 §14.2 has a UAS do with
a session description it cannot accept, and the session stands. Answering it
with the stream refused instead — port zero, which RFC 3264 §6 allows for a
stream — would be accepting it, and would leave the call without audio for the
rest of its life over a codec the far end merely proposed. An offer that took
the stream away itself is still answered, because that one asked for it.

## sipral-media

The pipeline between the codec and whatever produces or consumes samples.

- **Resampling** between the device rate and the codec rate, with a fixed-quality
  polyphase filter. Rate mismatch, not bandwidth, is what usually makes a call
  sound thin.
- **Clock drift correction.** The capture device and the far end do not agree
  on what a second is. Left uncorrected, the buffer drifts to an underrun over
  a long call.
- **Mixing** for conferencing and for local tones — the arithmetic lives here
  (`sipral_media::mix`), and the facade's own use of it, joining two calls
  into a local conference of three, is below ("A local conference of two
  calls").
- **Codecs.** G.711 A-law and µ-law written in-tree, a couple of hundred lines
  and public domain as an algorithm. G.722 written in-tree as well: this used
  to say "linked from an unrestricted implementation", and there is not one.
  The library everyone reaches for is spandsp's, which `docs/02-clean-room.md`
  forbids by name; the Rust crate that looks free of it keeps spandsp's
  headers and its comments word for word. So it is implemented from the
  Recommendation, which is what a specification is for — a filter pair, two
  ADPCM sub-bands and about a dozen tables. Opus linked, and the codec worth
  defaulting to where the far end has it — behind a compile-time feature that
  is on, for the reason below. G.729 for the carrier that insists, written
  in-tree the same way, because the common implementation is GPL and the base
  patents are reported expired: the encoder and the decoder are here
  (`sipral_media::g729`, below), offered in a call where the application's
  codec order names `G729`, and never in the default offer.

  G.722's RTP clock rate is 8000 while it samples at 16000 (RFC 3551 §4.5.2),
  so a twenty-millisecond frame is 320 samples, 160 octets and 160 timestamp
  ticks. Any code that keeps one constant for "samples in a frame" and "ticks
  in a frame" is correct for G.711 and wrong here.
- **Echo cancellation, gain control, noise suppression** are attached at a seam,
  not implemented here. This is signal processing research, it exists under a
  permissive licence, and rewriting it would buy nothing that a customer pays
  for. What that costs is described below, because a seam nothing can reach is
  not a seam.
- **Voice activity detection and comfort noise**, needed by the jitter buffer's
  adjustment schedule and by silence suppression where a carrier expects it.

### G.729: the decoder, bit-exact against Annex A

Both halves are there; this section is the decoder, the next the encoder.

`sipral_media::g729::Decoder` turns a ten-octet frame into eighty samples
(`decode`), a frame that never arrived into eighty concealed ones
(`conceal`), and an RTP payload of several frames into all of them
(`decode_into`). It is written from the Recommendation's text (06/2012)
with Annex A's reduced-complexity postfilter; the bitstream is the same for
the main body and Annex A (A.1), so it decodes either encoder's streams.

G.729 is defined bit-exactly in sixteen-bit fixed point, and its text does
not print the software that defines it (§2.4), so two kinds of thing came
from elsewhere, and `docs/02-clean-room.md` is why the line between them is
drawn where it is. The trained tables the text does not print — the LSP
codebooks and MA predictor, the gain codebooks and their maps, the
interpolation filter — were copied mechanically from the software annex's
table file and nothing else in it was read; `g729/tables.rs` names each one
and says where it came from. Everything the text leaves open in the
arithmetic — how a product rounds, which signal the postfilter's pitch
search correlates, what a constant printed to three decimals is to the bit —
was settled against the ITU's conformance streams, which are data. Where the
streams and the text disagree, the streams win, since §2.4 makes the
software they came from normative, and the code says so at each place:
`β`'s bounds and starting value, the decoder's starting LSPs, the missing
bound on a concealed pitch gain, the octaves-per-decibel constant of the
gain predictor, and the rounding of a handful of others.

The conformance streams and their reference outputs are not in the tree —
the publication reserves them — and the tests that read them are ignored
unless asked for; the module documentation says how to point them at a copy.
Against Release 3's Annex A set, every sample of every stream matches:

| Stream | Frames | What it exercises | Result |
|---|---|---|---|
| `ALGTHM` | 35 | conditional parts of the algorithm | identical, 2800 of 2800 samples |
| `ERASURE` | 300 | frame erasures, 60 of them | identical, 24000 of 24000 |
| `FIXED` | 120 | the fixed codebook | identical, 9600 of 9600 |
| `LSP` | 2232 | the LSP quantizer | identical, 178560 of 178560 |
| `OVERFLOW` | 384 | overflow in the synthesis filter | identical, 30720 of 30720 |
| `PARITY` | 300 | the pitch parity check, 60 failures | identical, 24000 of 24000 |
| `PITCH` | 1835 | the pitch search | identical, 146800 of 146800 |
| `SPEECH` | 3750 | generic speech | identical, 300000 of 300000 |
| `TAME` | 128 | the taming procedure | identical, 10240 of 10240 |
| `TEST` | 176 | a mixture | identical, 14080 of 14080 |

Two behaviours no stream reaches are chosen from the text rather than
checked: the LSF stability check's floor and ceiling are the nearest values
to 0.005 and 3.135, and a stream that loses its very first frame conceals it
with the shortest delay the codebook has, because §4.3's zero is not a delay.
Annex B's SID frames and the frames between them are decoded too — see
"G.729: Annex B, bit-exact" below.

### G.729: the encoder, bit-exact against Annex A

`sipral_media::g729::Encoder` turns eighty samples into a ten-octet frame
(`encode`), or a buffer of several frames into an RTP payload
(`encode_into`). It is Annex A's reduced-complexity encoder (A.3): the
input's 140 Hz high-pass, the LP analysis over a 30 ms window reaching 5 ms
ahead, the LSP quantizer with its two MA predictors, the weighting filter
fixed at `γ = 0.75`, the open-loop pitch search on decimated weighted speech,
the closed-loop search by correlation alone, the depth-first search of the
fixed codebook, and the gain quantizer with its preselection. It allocates
nothing per frame.

Annex A describes its encoder in a few sentences and leaves nearly all of
the fixed point to the software it makes normative — how the open-loop
search favours a lower delay, which pulse pairs the depth-first search
tries, how the gain preselection draws its clusters. The procedure here is
the one the Annex A conformance inputs are encoded with: every one of the
seven encodes to its reference stream bit for bit, and the code says at
each step where the streams and the text part ways — the second stage of
the LSP quantizer is searched against the quantizer's output rather than
rearranged candidate by candidate, the filtered adaptive-codebook vector is
the weighted synthesis filter run from rest rather than the convolution of
equation 44, the open-loop search's thresholds are five and seven and its
weights a quarter and a fifth. The trained tables it needs beyond the
decoder's — the preselection's slopes, offsets and thresholds — came the
same mechanical way as the others, and the window, the lag window, the
grid and the maps are checked against the formulas the text gives.

| Input | Frames | Result |
|---|---|---|
| `ALGTHM.IN` | 35 | identical to `ALGTHM.BIT`, every bit |
| `FIXED.IN` | 120 | identical to `FIXED.BIT` |
| `LSP.IN` | 2232 | identical to `LSP.BIT` |
| `PITCH.IN` | 1835 | identical to `PITCH.BIT` |
| `SPEECH.IN` | 3750 | identical to `SPEECH.BIT`, and decoded, identical to `SPEECH.PST` |
| `TAME.IN` | 128 | identical to `TAME.BIT` |
| `TEST.IN` | 176 | identical to `TEST.BIT` |

What the streams do not reach is not checked, and is listed so that nobody
takes it for checked. The taming procedure — the encoder holding its pitch
gain below one while an error in its past excitation could be growing — is
never engaged by any input, `TAME.IN` included: its bound peaks near 8900
against a limit of 60000, and every stream encodes the same without it. Nor
do the streams reach the LP recursion's instability test, the Chebyshev
evaluation's floor, the impulse response's halving before the codebook
search, or the exact value of the preselection's inverse slope. None of
them is confirmed by a stream, and the modules say so where each is
written.

### G.729: Annex B, bit-exact

Annex B is G.729's silence compression: a voice activity detector at the
encoder, and for the frames it finds silent either a two-octet SID frame —
fifteen bits describing the background's spectrum and level — or nothing at
all, while both ends synthesise the same comfort noise from the last SID.
`Encoder::with_dtx` makes an encoder that does this; `Encoder::encode`
returns `Encoded::Speech`, `Encoded::Sid` or `Encoded::Nothing`, and an
encoder made with `Encoder::new` returns speech every time, as before. The
decoder takes all four things a frame can be: `decode` for speech,
`decode_sid` for a SID frame, `untransmitted` for a frame the far end did
not send, and `conceal` for one that was lost — concealed as speech after
speech, and as the pause going on inside a pause (B.4.5). `decode_into`
decodes a SID frame at the end of a payload when there is room for its
eighty samples.

Annex B's text describes its algorithms in outline — the detector's
features and its fourteen decision regions, the DTX's Itakura tests, the
comfort noise as a random excitation mixed with Gaussian noise — and leaves
the fixed point, and in places the procedure itself, to the software it
makes normative (B.5). The procedure here is the one the ITU's Annex B
conformance streams are produced with, and it departs from the text where
they do:

- **The detector's boundaries** are not Table B.1's. The Implementers'
  Guide (10/2017) records that the software's fourteen boundaries differ
  from the table and that the streams follow the software; it prints only
  the first (`a1 = −14680` against 23488). The rest are the ones under
  which every frame of all four inputs is classified as the streams have
  it.
- **The detector's averages** start from the frames above fifteen decibels
  as the text says, with the noise's full-band energy ten decibels and its
  low-band energy twelve below their average rather than by Table B.1's
  three cases; they are updated only when the frame is within three
  decibels of the noise, its second reflection coefficient below 0.75 and
  its spectral distance below 83, and the fourth smoothing stage also needs
  that coefficient below 0.6 — the conditions Appendix II quotes from the
  software (II.5.1, II.5.3). The long-term minimum of B.3.3 is kept over
  sixteen stretches of eight frames.
- **The DTX's thresholds** are 0.6 dB for a changed filter and 0.4 dB for
  sending the frame's own filter rather than the past average, where the
  text prints 1.20226 and 1.12202 (0.8 and 0.5 dB); with the text's values
  the four inputs send their SID frames at other frames than the streams
  do. A SID frame may follow the last one from the third silent frame, not
  the second, and the autocorrelations the DTX keeps are taken before the
  lag window, where B.4.1.1 says "including the bandwidth expansion".
- **The SID's spectrum** is searched in two stages as B.4.2.2 says, with
  four first-stage candidates across the two predictors; the first stage's
  error is scaled by a per-predictor weight from the software's table file,
  which the text does not mention, and the second is weighted by the LSF
  weights and the square of each predictor's current-frame weight.
- **The comfort noise** is the text's ingredients in another arrangement:
  the Gaussian part is added to the adaptive-codebook vector before the
  pulses' gain is solved for, where B.24 to B.26 mix it in afterwards, and
  the generator starts from its own seed and is put back at every speech
  frame, at both ends.
- **A pause whose first SID frame is lost** takes its level from the last
  speech frame's excitation, as B.4.5 says, but keeps the spectrum of the
  last SID frame received, where B.4.5 says the last speech frame's LSPs:
  `tstseq6` loses such a SID, and with the speech frame's LSPs its next
  ten frames decode differently.

Against Release 3's Annex B set for Annex A, every stream matches:

| Stream | Frames: speech, SID, not sent, lost | What it is checked for | Result |
|---|---|---|---|
| `tstseq1.bin` → `tstseq1a.bit` | 998: 485, 85, 428, 0 | the encoder with DTX | identical, every frame's type and every bit |
| `tstseq2.bin` → `tstseq2a.bit` | 273: 130, 13, 130, 0 | the same | identical |
| `tstseq3.bin` → `tstseq3a.bit` | 856: 302, 79, 475, 0 | the same | identical |
| `tstseq4.bin` → `tstseq4a.bit` | 800: 472, 62, 266, 0 | the same | identical |
| `tstseq1a.bit` → `tstseq1a.out` | 998, as above | the decoder | identical, 79840 of 79840 samples |
| `tstseq2a.bit` → `tstseq2a.out` | 273, as above | the same | identical, 21840 of 21840 |
| `tstseq3a.bit` → `tstseq3a.out` | 856, as above | the same | identical, 68480 of 68480 |
| `tstseq4a.bit` → `tstseq4a.out` | 800, as above | the same | identical, 64000 of 64000 |
| `tstseq5.bit` → `tstseq5a.out` | 46: 45, 1, 0, 0 | a single SID frame | identical, 3680 of 3680 |
| `tstseq6.bit` → `tstseq6a.out` | 100: 74, 6, 18, 2 | losses, one of them a pause's first SID frame | identical, 8000 of 8000 |

`tstseq5` and `tstseq6` come as streams only, with no input to encode.
Two input files are not a whole number of frames (`tstseq2.bin` and
`tstseq3.bin` end fourteen and forty-four octets into a frame); the
encoder takes the whole frames, as the reference streams do.

What no stream reaches is not checked: the detector's frame count running
out of a word after 32767 frames (five and a half minutes) and starting
again from 256, the DTX's LP recursion becoming unstable, and an LP filter
whose LSPs cannot all be found, which falls back on the last speech frame's
LSPs at the encoder's analysis and on the last frame's quantized ones for
a SID. These follow the text where it says anything, and the modules say
so where each is written.

### G.729 in a call

`Codec::G729` is in every build and in no default offer.
`CodecCatalog::new` offers everything else the build has; a site or a call
that wants G.729 names it (`CodecCatalog::with_order(&["G729", ...])`, or
`G729` in the C ABI's codec list), and only then does it go on the `m=`
line. It is narrowband and eight kilobits, worse to the ear than G.711 and
far worse than G.722 or Opus, and RFC 3264 §6.1 lets the far end's own order
pick among what both sides list — so a G.729 in every offer is a G.729 call
with every peer that happens to prefer it, which is not a default anyone
should get without asking.

On the wire it is RFC 3551 §4.5.6's format: payload type 18, `G729/8000`,
ten octets a ten-millisecond frame, as many frames to a packet as the frame
length cuts — two at the default twenty milliseconds, twenty octets behind
the header. A catalogue that names G.729 takes a frame length only in whole
tens of milliseconds, and refuses any other where it is set. Payloads that
arrive are read by their length: whole frames, and then at most one
two-octet Annex B SID frame; any other length is not a G.729 payload and the
frame it displaced is concealed. A lost frame is concealed by the codec's
own §4.4 concealment, inside the decoder's state, rather than by the
waveform concealer G.711 and G.722 use.

**Annex B is used where both ends allow it.** RFC 4856 §2.1.9 (RFC 3555
§4.1.9 before it) reads a `G729` line with no `annexb` parameter as
`annexb=yes`, and RFC 3551 §4.5.6 has a receiver accept comfort-noise
frames unless their use was restricted — `annexb=no` is that restriction.
So the parameter is each end's statement about what it will take:

- **An offer** says `annexb=yes` unless the catalogue was built with
  `CodecCatalog::with_g729_annex_b(false)` — from C,
  `sipral_stack_config_t::g729_annex_b` set to `SIPRAL_TOGGLE_OFF`
  (`docs/08-ffi.md`) — when it says `annexb=no`. It is always written out,
  never left to the default.
- **An answer** follows the offer: `annexb=yes` only where the offer said
  yes or nothing and the catalogue allows it, `annexb=no` otherwise
  (`CodecCatalog::answered_fmtp`). It is the one G.729 parameter the facade
  states rather than echoes.
- **This end's encoder** uses Annex B — a SID frame when a pause starts or
  its background changes, nothing while it goes on — only where the
  catalogue allows it and both descriptions did, since each says what that
  end will receive. A re-negotiation that changes either description
  restarts the encoder with Annex B on or off.
- **This end's decoder** plays a SID frame whatever was said: the codec's
  own comfort noise, shaped by the SID's spectrum at its level, and carried
  on through every frame the far end then does not send and through a lost
  one inside the pause (B.4.5). The jitter buffer running dry in a pause is
  that case, and plays as comfort noise rather than as silence. Nor is it a
  stalled stream: a far end whose background does not change — a muted
  microphone, say — sends one SID frame and then nothing for as long as the
  pause lasts, so while the decoder is in a pause the far end announced,
  `MediaEvent::Stalled` waits on its RTCP reports rather than on its audio,
  and a stream whose reports stop as well is reported as ever. What the
  facade cannot do is B.4.5's recovery of a pause whose first SID frame was
  lost: RTP has no frame that says "not sent", so a buffer that runs dry
  right after speech is a pause and a stream that stopped alike, and it
  plays as silence until the next SID frame or speech arrives.

On the wire, a payload is what RFC 3551 §4.5.6 allows: speech frames and at
most one SID frame after them. With DTX on, a frame length of several G.729
frames can straddle a transition, and each case is cut this way: frames with
nothing to send before the first that has something are left out of the
payload and its timestamp moved past them; a SID frame followed by speech in
the same packet — a pause ten milliseconds long — gives way to the speech;
after a SID frame nothing more is sent in that packet. A packet with nothing
to send is not sent, the RTP timestamp still moving by its length, and the
first packet after one carries the marker bit (RFC 3551 §4.1), whether or
not the application asked for silence suppression; the facade's own
suppression stands aside on a stream whose encoder does Annex B, since the
detector has to hear every frame.

One gap remains in what a description says, and it is harmless now: a
re-offer inside a call that the user agent answers by itself (a hold, say)
echoes the offer's `annexb`, because that layer does not know codecs. With
Annex B allowed — the default — that echo is exactly what the facade would
have written. With it off, the echo can say `yes` where the facade would
have said `no`; the answer then permits the far end to send SID frames,
which this end decodes anyway, and this end's encoder still does not use
Annex B, since the catalogue's word is asked first.

What is established about it, in three tiers:

| | What | How |
|---|---|---|
| Bit-exact | Annex A's decoder and encoder, and Annex B over them: the voice activity detector, the DTX and SID, the comfort noise | every ITU Annex A and Annex B conformance stream and input, bit for bit (above) |
| Interoperable | a call offered G.729 alone, through the lab's Asterisk to its echo extension and back | `interop/harness`'s own `g729` flow: this end's encoder, Asterisk passing the frames through untranscoded, this end's decoder hearing the tone. The offer says `annexb=yes` and Asterisk 22.10.1 answers `annexb=no`, so the lab proves the answer turning Annex B off on the wire — every frame sent as speech, no SID — and not SID frames crossing a server |
| Tested in-tree | Annex B in a call: `annexb` in offers and answers, SID frames and silence on the wire, comfort noise played, speech after a pause | two-stack tests between this stack and itself, both ways and with Annex B off at either end |

G.113 rates G.729 in Table I.4 only with Annex B, and a call runs Annex B
only where both ends allowed it, which the codec on its own does not say. So
`Codec::quality_model` answers `None` for it, the way it does for G.722: an
XR VoIP Metrics report on a G.729 call carries the R factor and MOS
"unavailable" sentinel rather than numbers rated for a configuration the call
may not be running.

### Opus is behind a feature, and the feature is on

libopus is the one part of the audio path that is licensed rather than
written, and the licence that matters is not the BSD one on the source. Three
companies run a patent pool over Opus; the list of patents is public, it names
IP phones as a category, and it is priced per unit. A library distributed on
its own is not who that pool says it approaches — a desk phone with this stack
inside it is, and the exposure there is the customer's. So the codec is a
Cargo feature: `opus` on `sipral-media`, carried up by `sipral` and by
`sipral-ffi`, so that a product which must not contain libopus leaves it out
when it compiles rather than turns it off when it runs.
`THIRD-PARTY-NOTICES.md` carries the licensing position itself.

On by default, because a default decides only for whoever did not choose, and
whoever did not choose is either an open-source user or a licensee who
configures the build anyway. The one place where leaving it on would put the
codec into a product quietly is the precompiled artefacts — the binaries
somebody downloads instead of compiling — so there the default is off. Every
script under `scripts/package/` builds `sipral-ffi` without `opus` and with
every other default kept, reading that list out of the crate's own
`Cargo.toml`. The variant with libopus is built only when `--with-opus` asks
for it, and its name says so: `CSipral-opus.xcframework.zip`, the wheel
distribution `sipral-opus`, the NuGet package `Sipral.Opus`,
`sipral-opus.aar`. The halves that pack natives built elsewhere refuse ones
built for the other variant, and `scripts/check.sh` reads the XCFramework it
packages for libopus's own symbols and fails on any.

A build without it offers G.722 and the two G.711 laws — and G.729 where an
order names it, as every build does — and it needs no cmake
and no C++ toolchain, because nothing compiles libopus from source: on a bare
machine that build is a Rust compiler and nothing else. Nothing else about it
is a special case. There is no `sipral_media::opus` and nothing links
libopus; `Codec::ALL` is four long; a codec order naming `opus` is refused
where it is set, by name, exactly as one naming G.723 is; and an offer that
names Opus and nothing else ends as no common codec, on the ordinary path.
Across the C ABI the `SIPRAL_FEATURE_OPUS` bit is clear and
`sipral_codec_count` answers four, while `SIPRAL_CODEC_OPUS` is still 4: a
number that has left the header is spent for good, whatever the build behind
it can encode. The bit, the name `sipral_codec_name` gives 4 and the number a
stream reports are all read from the codec catalogue and never from
`sipral-ffi`'s own copy of the feature — that copy can be off over a facade
that linked the codec, and an ABI that answered from it would deny a codec the
build can negotiate. (`Codec::ALL` is six long without Opus now that L16 is
in it, and `sipral_codec_count` answers six.)

### L16 in a call

RFC 3551 §4.5.11's L16 — the samples, big-endian — is a codec here at two
rates, one channel each: `Codec::L16Narrowband` (`L16/8000`) and
`Codec::L16Wideband` (`L16/16000`). Neither is offered unless a codec order
names it by that rate-qualified name, for the reason G.729 is not: a peer's
preference decides among what both ends list, and 128 or 256 kbit/s is a
site's choice, not a default. Both go on a dynamic payload type with the rate
on the `a=rtpmap` line; the static 10 and 11 are 44.1 kHz and not taken. A
description is read back as L16 only at the same rate and one channel, so an
end offering `L16/8000` and one offering `L16/16000` share no L16 and settle
on what else they share. The payload grows with the frame, so a frame length
whose L16 payload would not fit the datagram a session builds (1275 octets of
payload, as for the largest Opus frame) is refused where it is set: 39 ms is
the longest at 16 kHz and 79 ms at 8, so the usual 20 and 30 ms are taken and
40 is refused at 16 kHz. Concealment is the same waveform concealer G.711
uses.

## Recording a call

`MediaSession::start_recording_with(sink, &RecordingOptions)` writes both
directions of a call to a `RecordingSink` (anything `Write + Seek + Send`);
`start_recording(sink)` is the same with the defaults, mixed WAV at the
call's rate. Every option is independent of the codec the call is on:

- `format`: `RecordingFormat::Wav`, sixteen-bit PCM in RIFF/WAVE that becomes
  RF64 past four gibibytes (`sipral_media::formats::wav`), or
  `RecordingFormat::OggOpus` where the `opus` feature is on
  (`RecordingFormat::ogg_opus()` answers which): RFC 7845 through
  `formats::ogg_opus`, twenty-millisecond packets, the pre-skip read off the
  encoder's own lookahead (`opus::Encoder::pre_skip`), the stream's serial
  number drawn from the call's own randomness (RFC 3533 §4 has it "created
  randomly"), and the last page trimmed to exactly the audio recorded — the
  encoder is run past its lookahead on silence first, so the file does not
  end short of the last word.
- `layout`: `RecordingLayout::Mixed`, one channel with each direction at
  half level (the sum reaches full scale only where both did), or `Stereo`,
  **this end on the left and the far end on the right**.
- `sample_rate`: the file's own; the call's when it starts unless named. WAV
  takes 8 to 48 kHz, Ogg Opus Opus's five rates. Both directions are
  converted to it with `sipral_media::resample`, which is also why a
  recording carries on through a codec change (above).
- `bitrate`, for Ogg Opus.
- `checkpoint`, five seconds by default: see below.

What goes in is what went out and what was played: the captured frame after
the application's processor, a digit and the consent beep, and the frame
decoded for the earpiece. A direction that stops producing — a stalled
device — is written against silence, so the file stays on the call's
timeline. **This end is silence while the microphone is muted and while the
call is on hold**, and each of those frames is in the file, in its place: a
muted microphone reaches the call as frames of silence (in device mode the
engine's mute, the stack's or the call's own, zeroes them before the call
encodes them), and while the stream is anything but two-way — a hold from
either end — the recorder writes this end's frames as silence whatever the
microphone hands it, since the conversation has nothing of this end then.
The far end's side is what was played, as ever.

**How a recording ends.** Stopped, the call ending, the engine dropped, or
the recorder dropped for any other reason: each finishes the file the same
way, the WAVE header written with the real lengths, the Ogg stream's last
page marked as its end. A sink that fails part-way is let go with
`MediaEvent::RecordingStopped`, and the call carries on.

**What a crash leaves.** A process that dies finishes nothing. Every
`checkpoint`, a WAVE file's header is rewritten with the lengths reached so
far and an Ogg stream's page is written out, each flushed: a file abandoned
mid-call plays up to its last checkpoint. The WAVE file holds the audio after
that point too, past the length its header states, where a player does not
look and an editor finds it; the Ogg stream ends at its last whole page
without the page that marks its end, which players read as a stream that
stops there.

## The processor seam, and the frame that is hard to produce

`sipral-media`'s `Processor` is one attachment point for all three of echo
cancellation, gain control and noise suppression, because a real
implementation is usually one component: gain control has to run on what
cancellation left behind, not on the raw capture, and noise suppression the
same.

A processor is `Send`. The session it is attached to has a lock of its own and
is reached from the threads that carry the call's audio as well as from the one
that runs signalling, so whatever the processor owns has to be able to move
between them; `docs/08-ffi.md` has the reasoning. It runs with that session
held, so a processor that reaches back into its own call through the C ABI — by
the call's media handle or by its stack — is refused rather than left waiting
for itself.

**Through a `MediaEngine` it can reach, and there it would wait for itself, and
must not.** That is a rule of the `Processor` trait itself, stated in its own
doc comment, and not a check the engine makes: `MediaEngine::session` and
`SessionShare::with` refuse a thread that is already inside the call's own
session, but `MediaEngine::handle_timeout`, `MediaEngine::poll_rtcp` and
anything else that walks every session in turn to do its own work take each
one's lock without asking whether the calling thread already holds it, because
that is not a question those methods have ever had reason to ask — the poll
thread that ordinarily calls them is never also inside a frame. A processor
that keeps a handle on the engine and calls one of them from inside `process`
or `reset` is the one caller that changes that, and it deadlocks: the session
its own frame is running on is in that walk too, and the lock it would wait for
is the one it is already holding, with no status to say so the way the C ABI's
`SIPRAL_STATUS_BUSY` does.

The trait takes two frames covering the same span of time — the microphone's,
and the far end's audio as it left the loudspeaker while that microphone was
open. Only the second is hard to produce, and producing it is the work this
project has to do whoever writes the canceller:

- The far-end frame was handed out by `MediaSession::playback` some
  milliseconds ago, through a device ring, a driver and whatever the hardware
  adds. The echo in the microphone is *that* frame, not the one about to be
  played next.
- Handing a canceller the wrong frame is not weaker cancellation, it is none.
  An adaptive filter given a reference that does not correlate with its input
  diverges, and the call gets worse than it would have been with nothing
  attached.

So `MediaSession` keeps the recent past of the loudspeaker and hands back the
slice that lines up, at a distance the application sets with
`set_render_delay`. That number is the device's render-to-capture delay, which
only the platform knows, and no two of them report it the same way: WASAPI
answers it per stream in one call, CoreAudio has four properties per
direction spread over two kinds of object and a rate to convert them by, and
PipeWire hands each stream a `pw_time` whose three parts are in two different
rates. `sipral-io-coreaudio` assembles it; `sipral-io-wasapi` reads it;
`sipral-io-pipewire` reads it every quantum and adds it up.
There is no portable guess worth making, so the stack does not make one — the
default is zero, which pairs a capture with the frame played immediately
before it, and a delay above half a second is refused rather than believed,
because nothing between a loudspeaker and a microphone in the same room takes
that long.

Everything is allocated when a processor is attached and not before. A build
with nothing attached — which is every headless one, where there is no
loudspeaker and therefore no echo — keeps no history and copies no frames.

Two consequences worth stating, because they are the kind of thing that is
discovered from a complaint:

- **Silence suppression and the recording tap both see the processed audio**,
  not the raw microphone. Suppression measuring uncancelled echo would hold
  the stream open through the far end's own talking, and a recording of the
  raw capture would not be a recording of the call.
- **The application's own capture buffer is never edited.** The processed
  frame comes back from the session's buffer, so whatever the application
  metered, drew or kept is what it handed over.

### Where the canceller itself comes from

Not from this tree, and on two of the three desktop platforms not from a
dependency either:

| Platform | Where it comes from |
|---|---|
| macOS, iOS | The voice-processing audio unit `sipral-io-coreaudio` is built on. It is the unit or it is nothing, so it is there whenever a stream is, and nothing reaches the seam |
| Windows | The endpoint's own capture-side processing, which applies to a stream declared `AudioCategory_Communications` and to no other kind. `sipral-io-wasapi` declares it on every stream it opens, in both directions, and reports whether Windows accepted the declaration — but no further, because no further is reportable |
| Linux | PipeWire's `libpipewire-module-echo-cancel`, when the session has loaded it — which is the desktop's decision, not the stream's. It adds a source and a sink to the graph, and a call is cancelled when `sipral-io-pipewire`'s two streams are routed through that pair. Where the session has not loaded it, the seam |
| Any build wanting its own | The seam. A permissively licensed component is attached by the application, and `THIRD-PARTY-NOTICES.md` grows a row for it |

The seam exists for the last two rows and for anyone who wants a different one
from what the platform provides. It is not a placeholder for work this project
owes on the first two.

### Attaching one from C

`sipral_media_attach_processor(media, process, user_data)` is the seam at the
C ABI: `process` is called from inside `sipral_media_playback` (to learn what
the loudspeaker was just given) and inside `sipral_media_capture` (to run the
frame just captured), on whichever thread called the one that triggered it,
with `sipral_processor_frame_t::reset` clear. `sipral_media_reset_processor`
calls it once more with `reset` set instead, and every buffer and every
length null and zero, the moment a device change or a codec change mid-call
asks the attached processor to forget what it has learned.
`sipral_media_detach_processor` stops it being called at all and releases the
loudspeaker history kept for it. `docs/08-ffi.md`'s "Media across the
boundary" has the threading contract in full — in particular, the one rule
that is not obvious from C: the callback runs with this call's media locked
and must never call back into the handle it was attached through.

### A reference implementation: webrtc-audio-processing

`crates/sipral-aec-webrtc` is a `Processor` over `webrtc-audio-processing`
(BSD-3-Clause), PulseAudio's repackaging of the AEC3 echo canceller, gain
controller and noise suppressor out of Google's WebRTC — the "any build
wanting its own" row of the table above, written rather than left as an
exercise. `THIRD-PARTY-NOTICES.md` has the full chain of what it links and
under what licence; the short version is that the whole chain is
BSD-3-Clause or Apache-2.0, and none of it enters `sipral`/`sipral-ffi`
unless an application depends on this crate itself.

**Outside this workspace's default build.** `webrtc-audio-processing-sys`'s
`bundled` feature vendors and compiles PulseAudio's C++ library with meson
and ninja, which nothing else in this tree asks a machine for; building it
alongside every other crate on every machine that runs `cargo build
--workspace` would put a C++ toolchain and two more build tools on a list
that has stayed short on purpose. `crates/sipral-aec-webrtc/Cargo.toml`
explains the exclusion and `scripts/check.sh` builds, tests, lints and
licence-checks it as its own step regardless — not skipped when the tools
are missing, failed, the same as every other build prerequisite this tree
already assumes.

**Ships its own licence texts.** Outside the workspace also means outside
`THIRD-PARTY-LICENSES.txt` at the workspace root, which `tools/license-gen`
generates from `sipral`/`sipral-ffi`'s own dependency graph and this crate
is never part of. `crates/sipral-aec-webrtc/THIRD-PARTY-LICENSES.txt` is the
same tool's `--aec` mode instead, over this crate's own `Cargo.lock` and the
C++ sources `webrtc-audio-processing-sys` vendors or fetches — every one of
this crate's own third-party licence texts, kept current by
`scripts/check.sh`'s step for this crate the same way the workspace root's
file is. Ship it, or an equivalent notice screen, alongside any binary that
links this crate, whether or not the same binary also ships
`THIRD-PARTY-LICENSES.txt` for `sipral`/`sipral-ffi`.

**Two conversions on every frame.** `sipral_media::Processor` works in
`i16`, the width an RTP payload is decoded to; `webrtc-audio-processing`
works in `f32` normalised to `[-1.0, 1.0]`. And the two libraries cut a
frame at different lengths: this one fixes its own at ten milliseconds,
fixed by the library itself and not configurable, while a call's frame is
whatever its catalogue cuts: twenty milliseconds by default, but
`CodecCatalog::with_frame_length` can set any whole millisecond for G.711
and G.722, so `WebrtcAec::process` can be handed a frame that is not a
multiple of ten milliseconds. `WebrtcAec::process` documents both
conversions and what it does with such a frame.

**Measured**, with `crates/sipral-aec-webrtc/examples/erle.rs`: a broadband
synthetic far end (three tones summed under a slow amplitude envelope, not
a single sine, which an adaptive filter converges on for reasons special to
a pure tone) fed back as the near end at a quarter its own level — about
-12 dB, a plausible direct acoustic coupling from a laptop's own
loudspeaker into its own microphone — with no delay, since the delay a real
device adds is exactly what `MediaSession::set_render_delay`'s own alignment
already removes before a processor is ever reached. Run at 16 kHz, 20 ms
frames, over the last six of eight seconds once AEC3 has had time to adapt:
**36.1 dB of
echo return loss enhancement** — the echo's energy falls by a factor of
about 4,000. The figure is this synthetic signal's, not a room's or a
device's, and moves with both; `docs/11-testing.md` is where a real-device
or real-room figure belongs once one is measured.

On Linux the canceller is a module of the PipeWire session, not something a
stream asks for. A stream's `media.role` of `Communication`, which
`sipral-io-pipewire` sets on every stream, lets a session manager's rules tell
a call from music and does nothing else; there is no per-stream switch. The
module is loaded by a fragment in `pipewire.conf.d` (per user,
`~/.config/pipewire/pipewire.conf.d/`, or for the machine,
`/etc/pipewire/pipewire.conf.d/`):

```
context.modules = [
    {   name = libpipewire-module-echo-cancel
        args = {
            capture.props  = { node.name = "echo-cancel-capture" }
            source.props   = { node.name = "echo-cancel-source" }
            sink.props     = { node.name = "echo-cancel-sink" }
            playback.props = { node.name = "echo-cancel-playback" }
        }
    }
]
```

or, on a desktop running `pipewire-pulse`, by `pactl load-module
module-echo-cancel`. Either way the graph gains an `Audio/Source` and an
`Audio/Sink` — `echo-cancel-source` and `echo-cancel-sink` with the names
above, which is what that fragment produced on Debian 13's PipeWire 1.4 —
and the module's own two streams sit between them and the real microphone and
speaker. A call is cancelled when its capture stream reads `echo-cancel-source`
and its playback stream plays into `echo-cancel-sink`: made the session's
defaults, so `DeviceChoice::System` finds them, or named with
`StreamConfig::on`. The module's `library.name` argument picks the canceller;
Debian's `libspa-0.2-modules` ships `aec/libspa-aec-webrtc` and a pass-through,
`aec/libspa-aec-null`. `sipral-io-pipewire` does not report whether the node a
stream landed on is one of these, so an application that needs to know checks
the names it configured.

The first two rows are not the same kind of certainty — and the third is a
third kind, the session's rather than the stream's or the endpoint's — and an
application that
treats them as one will ship an echo it cannot explain. On Apple's platforms
the canceller is the unit the device crate opens. On Windows the processing
belongs to the endpoint and its driver: the category is set with
`IAudioClient2::SetClientProperties`, between activating the client and
initialising it, which is the only window in which it is accepted — and after
that Windows has no per-stream way of saying whether anything is cancelling. A
person can switch the enhancements off in the sound settings, and an endpoint
whose driver ships none reports nothing missing. So `CaptureStream::category`
says what was asked and what Windows said to the asking, and stops there;
anything but `Category::Communications` means there is no system processing at
all, and the application's own is the only kind there will be.

The delay the seam needs comes from the device crates and is not assembled
the same way by any two of them. PipeWire's is in `pw_time`, which
`pw_stream_get_time_n` fills and which `pipewire/stream.h` documents part by
part: `delay`, from the stream to the edge of the graph — every filter and
resampler on the way and the device's own latency — counted at the graph's
rate, and `queued` and `buffered`, what waits in the stream and in its
resampler, counted at the stream's. `sipral-io-pipewire` reads it on the
realtime thread after every quantum, where the call is RT safe, and
`CaptureStream::render_delay` adds the playback stream's and the capture
stream's into one `RenderDelay`, because a PipeWire node is one direction
and a call has two streams. Through a virtual cable on Debian 13's PipeWire
1.4, a 48 kHz stream reported 21.3 ms on the way out — 1,024 frames queued,
one quantum — and nothing on the way in: a cable has no device latency, and
the figure on real hardware is the one worth measuring. WASAPI keeps it in
one property per stream,
`IAudioClient::GetStreamLatency`, and a call wants both directions added.
CoreAudio has no such property at all: the figure is the device's own latency,
its safety offset, the frames in its IO buffer, and the latency of the stream
on that side — four properties, asked per direction, with the header explicit
that the device's and the stream's are summed rather than one standing for the
other. `sipral_io_coreaudio::Stream::latency` does that arithmetic for the two
device objects the unit reports it is on — the speaker's output side at the
speaker's rate, and the microphone's input side at the microphone's, because on
a Mac those are usually two objects — and `RenderDelay` keeps the parts, so
that a device which answered for three of them can be told from one that
answered for four. A device that answers for none gives zero, which is what a
session that was never told a delay already assumes.

The figure is what the devices say, not a timed acoustic round trip, and it
moves with the machine and with the stream. Read through `Stream::render_delay`
on an Intel MacBook Pro running macOS 12.7, with a narrowband stream open on its
built-in speakers and built-in microphone — two device objects, both at
44.1 kHz — it comes to 115 ms: 21 ms out (930 frames: 325 of device latency, a
safety offset of 93, an IO buffer of 512) and 94 ms in (4,162 frames: 9, 57 and
4,096). The same two devices report 34 ms while nothing has them open. The
difference is the microphone's IO buffer, which the voice-processing unit
raises from 512 frames to the 4,096 the stream sets as its largest slice. An
earlier reading on a MacBook Air, with nothing open, came to about a hundred
milliseconds, most of it the two streams' own latency, with the speakers at
44.1 kHz and the microphone at 48 kHz, so even the arithmetic has to be done per
direction. That is the case for asking the devices rather than assuming a
number.

## What device I/O owns, and does not

`sipral-io-*` crates deliver and consume frames at a fixed size and rate, and
nothing else. Device enumeration, hot-plug, default-device changes, Bluetooth
hands-free transitions, `AVAudioSession` categories and interruptions, WASAPI
exclusive mode: all of that is platform work, and all of it is where time
disappears on this kind of project. It is budgeted as such and it is kept out of
every other crate.

### Volume, mute and the level meter

They live here, and they are applied to the frames rather than to the operating
system's own volume control. Every platform offers one — CoreAudio's device
volume, WASAPI's `IAudioEndpointVolume` and `ISimpleAudioVolume` — and none of
them belongs to a call: the first two are shared with everything else the person
is listening to, the third is one setting for a whole process however many
streams it has, and all of them are remembered after the call ends and after the
process dies. Turning a call down should not turn a film down, and it should not
still be down tomorrow. What this crate does to the samples belongs to the stream
and goes when the stream goes.

It is applied at the device end of the ring rather than at the caller's. The
rings hold sixteen frames, so a gain applied on the way in would be heard a third
of a second after the slider moved, and a mute has to be silent on the next frame
the device asks for. The cost is one multiply, one shift and one clamp per sample,
in the loop that was copying them anyway.

Gain saturates, and says how often. Above unity a loud sample leaves the
sixteen-bit range; it stops at the end rather than wrapping round it, and the
samples that landed there are counted, because a gain set too high is otherwise
a distortion nobody can attribute to the setting that caused it. The range
itself is clamped rather than refused: below zero is silence, above four is four.

A muted direction keeps running. The microphone still fills the ring, with
silence, and the speaker still drains it. Stopping the frames instead would make
unmuting replay everything that had piled up behind the mute, and would starve
whatever above is pacing itself on frames arriving.

The meter is the loudest sample over a tenth of a second, held for between one
window and two, and the caller polls it — nothing is pushed. Reporting the peak
since the last poll would make the number depend on how often the interface
asks, which is how a bar ends up flickering on one machine and never falling on
another. Per frame it costs a comparison per sample, in the same pass the gain
is already making, and four relaxed atomic operations; a poll is two atomic
loads and changes nothing, so any number of callers at any rate see the same
answer.

### When the device goes

A stream reports the loss of the device under it as an event the caller polls
for, and stops. On Windows this is exact: every WASAPI call answers
`AUDCLNT_E_DEVICE_INVALIDATED` once the endpoint has gone, and the audio thread
writes that down before it leaves — starting and stopping included, so an
endpoint that went while the stream was stopped is reported by the start that
finds it gone, not only by a buffer pass that never comes. On macOS the stream
asks the hardware layer whether each of the two device objects under it is
still alive — the speaker's and the microphone's, which on a Mac are usually
not the same object — and losing either is losing the stream. That is a
property read rather than an inference from silence. On Linux every stream
names its node — the system's route is resolved to the session's default node
as the stream opens — and is connected with `PW_STREAM_FLAG_DONT_RECONNECT`
and `node.dont-fallback`: together they tell the session manager to take the
stream down when its node goes rather than move it, and the stream reports the
state change it did not ask for. Both are needed — WirePlumber 0.5, given only
the first, left a stream whose node had been removed without a word — and so
is the naming: a stream left to follow the default, asked not to be
reconnected, was linked to the new default beside the old one when the default
changed, a microphone hearing two rooms. A node gone between the crate naming
it and `pw_stream_connect` reaching the daemon is a fourth case the state
change alone misses: `target.object` is a property, not something the daemon
checks against anything, and `node.dont-fallback` leaves a target it cannot
find unlinked rather than rerouted, which is no state change at all — so
`sipral-io-pipewire` looks the node up again itself the moment the stream
reports itself connected, and reports the same loss immediately rather than
leaving it for the next `recover` to notice by accident. `interop/pipewire/run.sh`
checks all four, by pulling a virtual cable out from under open streams, by
moving the default under one, and by pulling one out from under a stream that
has not opened yet. On iOS it reports nothing,
because there
the route belongs to `AVAudioSession` and its changes are delivered to the
application; anything else would be a guess dressed as a fact.

What follows is defined rather than silent. The stream stops: what the
microphone had already captured can still be read out, nothing further arrives,
and the speaker's ring fills up and takes no more — a caller that ignores the
event finds a stream that has plainly stopped, not one that appears to be
working. Recovering reopens on the stream's own device choice, resolved against
the machine as it is then, and carries the volume, the mute and the meter handle
across. It is a call the application makes rather than something the crate does
by itself, because whether the audio should move to the laptop speaker, wait for
the headset to come back, or end the call is the application's decision.

### Saved selections

A device is chosen one of three ways, and what separates them is what happens
when it is not there. The system's route is whatever the operating system is
routing calls to. A named device is that device or nothing. A *preference* is a
saved identity — `Device::uid` on macOS, the endpoint identifier on Windows,
the node's `node.name` on Linux, all of which survive a replug and a reboot
where a device number does not — and
falls back to the system's route when the machine does not have it. On Linux
the graph's own numeric ids are reused the moment a node goes, so
`sipral-io-pipewire` never hands one out, and it looks a named node up in the
registry before opening on it: the session manager's answer to a
`target.object` it cannot find is the default node, which is right for a
preference and wrong for a named device. On Windows
that includes an endpoint the machine still knows but cannot play through:
unplugged, disabled and absent endpoints keep their identifiers in the registry,
so the preference asks the endpoint's state rather than only whether the
identifier resolves. A preference is what a selection read out of a
configuration file should be, and it is what makes recovery from an unplugged
headset land somewhere instead of failing.

What the crate does not promise: it cannot stop the operating system changing
the default device behind the application's back, and it cannot move a running
stream onto another device. CoreAudio accepts a device only on an uninitialised
unit, and a WASAPI client is bound to the endpoint it was activated on. PipeWire
could move a stream, and `sipral-io-pipewire` tells it not to, for the reason
above. All three are answered the same way — the default-changed event says
the machine moved, and reopening is what re-applies the selection. On Linux
the default is the `default.audio.sink` and `default.audio.source` keys of the
session's `"default"` metadata object, which is what `DeviceMonitor` watches.

### The built-in engine: device mode

Everything above is one device, one stream, one direction at a time, and it
stays that way. What sits on top of it is `sipral-audio`: the engine that
lists the devices, opens the chosen ones, keeps them open, and pumps every
call between them — the piece a softphone otherwise writes for itself, once
per application, and gets wrong once per rule below. It depends on the
facade and on the platform crates; nothing depends on it but `sipral-ffi`,
and only for the stack that asks. The core stays device-free, and the
application that pumps its own frames still can.

One thread, one tick every twenty milliseconds. Whatever the microphone has
captured is resampled to each call's own rate (`sipral-media`'s resampler,
one lane per call and direction, with a queue on the far side because a
resampler does not produce whole frames) and encoded, and the packet goes
out through the application's transmit function; each call's playback is
pulled at its own rate, resampled to the loudspeaker's and summed into the
frame the loudspeaker is written, wide and then clamped. Each packet is
lent to the transmit function rather than handed over, and a session's is
copied out of its lock into one the pump's thread keeps, so carrying a call
allocates nothing once it is running; nor does a tick of the pump. The
pump's thread asks the platform for the class audio runs in before its
first tick — the Mach time-constraint policy on macOS and iOS (a frame
period, 6 ms of computation within 16 ms), Pro Audio with the multimedia
class scheduler on Windows, and on Android the urgent-audio priority, the
most an application's thread may take, `SCHED_FIFO` being for AAudio's own
callback threads — and the engine says what it got
(`Engine::pump_scheduling`). What it does not avoid is the call's own
session lock, which the thread that receives the call's packets takes too;
everything done under it is bounded (`sipral::share`). The devices are
asked for 48 kHz and taken at whatever they answer. A ring tone — the
application's own samples, looped or once — goes to the ringer's stream, or
into the loudspeaker's sum when the ringer is that same device or the
platform cannot open a second output. A loudspeaker is kept two frames
ahead and no more; a microphone is drained every tick, however many frames
it has. With no microphone the calls are still fed silence, so the far end
hears a stream and not a gap; with no loudspeaker the calls are still pulled
every tick, so their jitter buffers drain and their echo reference moves.

The engine is written against three traits — a backend that lists and opens,
a capture stream, a playback stream — and every rule it keeps is tested
against a backend made of fakes, with no device in the room:

- a device's handle is the engine's, issued once and never reused; a
  refresh keeps it, an unplugged device keeps its row marked absent, and a
  role that is running is not reopened by a refresh;
- a device with no channels in a direction is listed with the count and
  refused for that direction; a handle never issued is refused before any
  platform call; so is a device that is not plugged in;
- a change the engine made and one the operating system made carry
  different origins, and a role the application put on a device does not
  follow the default when the system moves it, so nothing above can loop;
- the gain and the mute of a direction are the engine's and are applied to
  whatever stream the direction is on next;
- the ring has an output of its own;
- the devices open with the first call placed or answered
  (`Engine::expect`) or the first ring and close with the last, or only
  when the application says, for the platforms whose frameworks say when
  audio is the application's. Opened as the call is placed rather than when
  its media starts, they are running when a far end that answers with a
  recorded greeting starts speaking. A call ringing here has them made
  ready, not opened (`Engine::incoming`), until it is answered or gone;
- nothing the stack's poll does waits on a device. A call's media starting
  starts the pump at once, on no device if none has opened yet: silence to
  the far end, and the far end's audio pulled at its own pace and held, its
  newest second and a half, each frame counted
  (`Engine::frames_without_device`), while the devices open on a thread of
  their own — a USB headset under the voice unit was seen to take a second
  and a half — and the next service after they answer puts them under the
  call. What was held plays first, so a greeting is heard from its start,
  and the loudspeaker catches up with the far end by skipping the quiet
  frames of what was held; whatever a far end with no pause in it has left
  behind after eight seconds is dropped at once. A call's echo canceller is
  told the held audio as part of the loudspeaker's delay, since what it
  hears as rendered was pulled that much before it played. A device lost or
  a default moved is reopened the same way. The
  last call's media ending stops the pump, which hands back what the next
  one needs and only then lets its devices go, on its own thread, so a BYE
  the hangup queued leaves with the poll's transmit drain rather than after
  the teardown, which on macOS has been seen to wait for the main thread.
  The next open waits, a bounded time, for that teardown, so the platform's
  one voice unit is never opened twice, and `deactivate` waits for it at
  most the probe wait;
- a platform call is made from a thread the engine can walk away from, and
  a driver that does not answer within the probe wait is a timeout, with the
  driver's thread left to finish when it likes and asked nothing more until
  it does;
- a device pulled out from under a role is reported as the system's doing,
  reopened on the system's route as the engine's, and the selection is kept
  as a preference honoured when the device returns;
- nothing in the pump needs an instruction the oldest supported machine
  lacks: integer resampling, integer mixing, and `scripts/check.sh` refuses
  a `target-cpu` or `target-feature` anywhere in the tree.

What each platform gives it: on macOS and iOS the voice-processing unit is
duplex and there is one per process, so the microphone and the loudspeaker
are the two halves of one stream, opened together with each half on its own
device — on macOS the microphone is named on the unit's input element apart
from the loudspeaker's, without moving the system's default input — and the
old unit is closed, and the pump confirms it let go, before the new one is
opened on a device change: two alive at once is what blocks inside the
framework, and `sipral-io-coreaudio` refuses a second one outright. A ring
on a device other than the loudspeaker's plays through a plain output unit
beside the call's, never a second voice-processing unit. Within a call the
process's one unit is not made again: a voice stream that closes leaves its
unit stopped and uninitialised for the next one to configure again, because
in October 2026 a new unit opened after an old one was taken down was seen,
under the guard allocator, to read freed memory on the framework's own
property-listener thread within a few rounds of activation, whatever the
order or the spacing of stop, uninitialise and dispose; on macOS 27.0.1,
120 units made one after another the same way no longer did. A unit whose
device was lost, or that would not uninitialise, is disposed of, and so is
the one a recovery replaces.

A voice-processing unit lowers what other applications play on its
loudspeaker from the moment it is made until it is disposed of, initialised
or not, running or not: by default to a volume of 0.18 on a Mac's own
speakers (about -15 dB), and by 60 dB on a virtual device, the amount
depending on the route. So it lives only while a call needs it. Once no
call is attached, expected or ringing here, the engine has
`sipral-io-coreaudio::release` dispose of the unit kept between streams,
after the devices have closed, and a closed engine does the same; the next
call builds a unit again. In a call the unit asks for the system's least
ducking (`kAUVoiceIOProperty_OtherAudioDuckingConfiguration` at its minimum
level, without the advanced ducking that follows the voices): 0.63 on the
same speakers (about -4 dB), 38 dB on the virtual device, from macOS 14 and
iOS 17; earlier systems duck by their own measure. The advanced ducking was
measured too, and between voices it settles at the same minimum rather than
letting the other sound back up.

A call that rings here has the unit built before it is answered: while it
rings and nothing is open, and again when a device is chosen, the echo
cancellation switched, or a device comes, goes or is made the default
meanwhile, the engine has `sipral-io-coreaudio::prepare` build it, or move
the one kept, onto the chosen devices on a thread of its own, and an open
waits for that as for a teardown; a call placed opens its devices as it is
placed. The framework builds a new unit on the system's default devices and
then moves each half: on a USB DECT headset chosen beside the Mac's own
microphone that took 3.4 seconds, stopped the headset twice and dropped its
radio link with it, at the start of the call. Prepared, the same open took
1.1 seconds with the headset started once and never stopped, and through the
engine the loudspeaker ran 0.4 seconds after the call was attached. The
interruption to whatever else plays on the devices while the unit is built
moves with it, to while the call rings; the unit made ready captures
nothing, and a call that rings and goes unanswered lets it go. The capture
callback renders exactly the frames it is told of, into a buffer that holds
a whole device slice converted to the stream's rate, or not at all. On iOS
the route is the audio session's, so only the loudspeaker role is chosen.
The system cancels the echo. On Windows an
endpoint is one direction, so all three roles open streams of their own,
each asked for as a communications stream; whether Windows took it as one is
what the engine reports as system echo cancellation, and where it did not
the application attaches a canceller to each call at the seam above with the
two streams' latencies as its reference. The endpoint list carries channel
counts read from each endpoint's mix format without initialising a client
on it. On Android, from API level 28, `sipral-io-aaudio` opens AAudio
voice-communication streams (the input preset is the platform's echo
canceller) and a ringtone stream for the ringer; the loudspeaker role is a
call route (`AudioManager`'s communication device) rather than a device a
stream is opened on, and the list, the defaults and the route come from
`AudioManager` through the Kotlin binding's shim (`docs/15-mobile.md`,
"Device mode on Android"). Linux has no backend yet — `sipral-io-pipewire`
links a library the packaged Python wheel must not require — and neither
does an Android phone below API level 28, whose calls the Kotlin layer's
own `CallAudio` carries over `AudioRecord` and `AudioTrack`; on both the
engine says so before a stack is created, and the application pumps as it
always has.

## Per call, not per process (D6)

`sipral` never opens a device, so it cannot enumerate one or answer "which
headset is this call on" from a device object. What it *can* do is carry the
identity the application already has for one — `MediaConfig::device` is an
opaque string, set once when a call is placed or answered
(`MediaEngine::place_with`, `MediaEngine::answer_with`) and changeable mid-call
with `MediaSession::set_device`, the same shape as
`MediaSession::set_render_delay` and for the same reason: a Bluetooth headset
reconnects mid-call, not only before one starts. Reading it back is
`MediaSession::device`, on the call's own session — not a side table an
application would otherwise have to keep from drifting out of step with the
call table itself.

The codec catalogue and the rest of `MediaConfig` — the render delay, the
stall threshold, the RTCP bandwidth share — follow the same rule. An engine
keeps one of each as its site policy, and every call takes it by default;
`MediaEngine::place_with` and `MediaEngine::answer_with` name a catalogue and
a configuration for one call alone. This is what an attended transfer needs:
`UserAgent::consult` holds two calls on one engine at once, and a global codec
order or a global device identity would make the second call a race against
whichever one touches the global last. A call's recording sink
(`MediaSession::start_recording`) and its stall watchdog were already per-call
in storage, one instance per session; what device selection needed was
somewhere to carry an identity that never existed at all.

## The engine explains its negotiations (D5)

A live call already reports what it settled on
(`MediaEvent::Started`/`MediaEvent::Changed`, and `MediaSession::codec`). What
it did not say is why every other candidate was not it, and "PCMU was chosen"
by itself does not distinguish a peer that never offered anything better from
a site policy that ranked something better below it — which is exactly the
distinction B6's failure story turns on.

`MediaSession::codec_candidates` answers this per call, from
`CodecCatalog::candidates`: for every codec the call's own catalogue could
have offered, whether it is the one chosen, was never named by the far end's
own description of the stream, or was named but ranked below the codec that
won (RFC 3264 §6.1's rule on the far end's listed order). It is computed once,
at the point `MediaEngine` works out the plan, from the two descriptions and
the catalogue that produced them — not reconstructed afterwards from
whatever state happens to still be around, which is the one place a
reconstruction could disagree with what the negotiation actually did.

The transport half of D5 — which flow a request left on, and why a request
was promoted onto a stream transport or refused — is `sipral-core`'s
diagnostic record (`docs/14-diagnostics.md`), already answered without this
crate's help. Which port carries RTCP, muxed or its own, is already on
`MediaSession::plan().rtcp`. The NAT half is answered where the decision is
made: which address a call was described by is in the description itself,
and a stack that asks a STUN server says what each socket learned as
`SIPRAL_EVENT_KIND_NAT_MAPPING` (`docs/06-nat.md`).

On a call running ICE the path is a decision the call makes, and
`MediaSession::path_candidates` explains it the way `codec_candidates`
explains the codec: every candidate pair the agent's checklist held and every
relay it held (`PathCandidate`), each with what became of it
(`PathOutcome`) — the pair selected and the relay it runs through; a pair
whose check was never answered, or that the far end refused with a STUN error
(the code), or whose answer came back from somewhere else (RFC 8445
§7.2.5.2.1, a NAT rewriting it); a relayed pair the relay would not let the
far end through for, with the TURN server's reason; a pair that worked and was
outranked by the one selected, or that another was nominated ahead of (§8.1.2
takes the unfinished ones off the checklist at the selection); a pair never
checked, discarded by the pair limit or overtaken by the end of its
checklist; and a relay held and unused, given back (§8.3.1), or lost with the
server's reason. The agent writes each outcome down as the transaction that
decides it ends (`IceAgent::pair_report`, `IceAgent::relay_report`), so the
list survives the checklist it describes; a restart (RFC 8445 §9) starts it
again with the new session. A call not using ICE has one path, the address
its description named, and an empty list.

## Real-time text in a call

RFC 4103 puts T.140 on an RTP session of its own, so a call's text has a port
of its own: `CallMedia::text(address)` gives a call the second socket the
application bound for it, on `place_with`, `ring_with`, `answer_with` or
`accept_transfer_with`. The offer then carries RFC 4103 §7's own stream beside
the audio — `m=text <port> RTP/AVP 100 98`, `t140/1000` on 98 inside
`red/1000` on 100 with `a=fmtp:100 98/98/98` (two redundant generations, which
§4 recommends because a lost packet loses what was typed rather than a few
milliseconds of sound) — and an offered `m=text` is answered on it, with `red`
kept only where the offer carried it over `t140`. Each end sends with the
payload numbers the other's description gave (RFC 3264 §5.1) and receives
under its own, and holds its characters a second to the far end's `cps`. The
stream says `b=RS:0` and `b=RR:0` (RFC 3556 §2): it sends no RTCP and ignores
what arrives, since the call's audio stream already reports on the path.

`MediaSession::send_text` queues what is typed — a CR LF, CR or LF becomes the
LINE SEPARATOR T.140 uses, and BACKSPACE erases at the far end — and the
sender in `sipral_rtp::rtt` gathers it into one block every 300 ms.
`MediaSession::poll_text` (or `MediaEngine::poll_text` for every call at once)
hands out what is due, to send from the text socket, and
`MediaSession::receive_text` takes what arrives on it; like the audio, the
stream latches onto where the far end's text comes from and sends there from
then on. What was typed arrives as `MediaEvent::TextReceived`, in order:
characters as they are, an erasure as U+0008, a new line as U+2028, an alert
as U+0007, and one U+FFFD for each block that no redundant copy recovered once
the receiver has waited a second for it (RFC 4103 §5.3) — so a single lost
packet costs nothing, and three in a row cost one block. A re-offer that
refuses the stream closes it; one that holds the call stops the sending the
way it stops the audio.

**Not on a keyed call, nor with ICE.** The stream is plain `RTP/AVP` and has
no candidates, so a call whose catalogue offers SRTP or ICE does not offer it,
and an offer whose audio is keyed is answered without it: typed text is
exactly what an encrypted call is encrypted to hide, and a stream no
candidate describes would not reach a peer behind a NAT that ICE is there for.
The text socket is described by the call's own `c=` with its own port, so a
call described by a public address (`CallMedia::public_address`) needs the
text socket reachable at that address's host too.

## Recording a call to a recorder

SIPREC (RFC 7866) records a call on a recording server (an SRS) rather than
on this machine. `MediaEngine::record_to(agent, call, RecordTo::new(server,
this_end, far_end), now)` places the recording session for a call whose audio
is running: a call of its own to the server, from the call's account, whose
INVITE carries `Require: siprec`, `+sip.src` and RFC 7865 metadata beside the
offer (`docs/04-ua.md`, "Recording sessions"). The offer has two sendonly
streams on the codec the call is using, labelled `1` for this end's audio and
`2` for the far end's (§7.1.1), each on a socket of its own the application
bound — `this_end` and `far_end` — and the metadata names the call, its two
parties by address of record and display name, and which stream each sends.
The INVITE is too large for a datagram (RFC 3261 §18.1.1), so
`RecordTo::to_address` names a stream transport to the server; recorders
listen on TCP or TLS for the same reason.

**The audio is copied, not re-encoded.** Once the server has answered, every
packet this end sends is copied to the first stream and every packet it takes
from the far end — after SRTP has verified and opened it — to the second, the
SRC as a forwarding translator (§8.2.1.1): the same payload, payload type,
marker and timing, under a source and a numbering of each stream's own, offset
once so that loss, reordering and pauses in the original stay where they were.
Named events and comfort noise are not offered to the server and are not
copied. `MediaSession::poll_recording` (or `MediaEngine::poll_recording` for
every call) hands out each copy with the socket to send it from, whether it
is the far end's (`RecordingDatagram::far_end`) and the server's address for
its stream; one nobody collects for a second is dropped,
the oldest first. A stream the server refused gets nothing.

**The recording follows the call.** A hold changes who sends, and the server
is told in fresh metadata (§7.1.1.1: "Media stream direction changes in the CS
are conveyed in the metadata"): a party that is not sending is listed as
sending nothing, and nobody as receiving from it. A call that replaces the
recorded one (RFC 3891, `UaEvent::CallReplaced`) takes the recording over: its
far end becomes the second party under a new identifier, the server is told,
and the copies move to its audio as soon as its session runs. When the
recorded call ends the recording session is hung up, `stop_recording_to` hangs
it up earlier, and when the server hangs up the copies stop. The recording
session's own answer, refusal and end are `UaEvent`s on the handle
`record_to` returned, like any call's.

A codec change in the recorded call is offered to the server on both streams
(§7.1.1.1 changes a recorded stream with a new offer) and the copies follow
it.

**An encrypted call is recorded encrypted** (RFC 7866 §12.2). When the recorded
call is keyed with SRTP, SDES or DTLS-SRTP alike, both streams are offered as
`RTP/SAVP` with an RFC 4568 `a=crypto` line per suite the account's calls
offer that protects at least as well as the suite the recorded call runs — a
key at least as long and an authentication tag at least as long — each
stream with keys of its own drawn from the engine's media seed. §12.2 has the
recording protected at least as well as the call, and a server offered a
weaker suite beside the call's would be free to take it; when none of the
account's suites is that strong, the call's own suite is offered alone, and a
call whose handshake has not named its suite yet is offered what the account
offers. Each stream's copies are protected under this end's key for the line
the server's answer took, and a stream the server refused, answered as plain
RTP, or answered with a line that was not offered or cannot be held to gets
nothing: the copies never leave the encryption behind. A re-offer for a codec
change carries the same keys, and a stream keyed again by a line that has
keyed it before — the one it had, or one it went back to after the server
moved it — takes up the protector that line had and its place in the
keystream: a protector is kept for every line a stream has used, for the life
of the recording, because one built afresh would start its rollover counter
at zero and, past a wrap of the sequence numbers, send an index the key had
already covered. Copies that move to a call that
replaced the recorded one, or to a stream the server took back, carry their
numbering on rather than starting it over, so no SRTP index goes out twice
under one key (RFC 3711 §9.1). So do copies of a far end that starts a new
source, and a packet that arrives after one numbered past it is not copied:
protected behind the last, it would repeat that index or read to the server
as a rollover it never saw, and every copy after it would fail there. An
unencrypted call is recorded as plain
`RTP/AVP`, and so is an encrypted one on an account that says it may be
(`AccountSrtp::recording_in_clear`, `recording_in_clear` in
`sipral_account_config_t`). A recording offered in the clear, for a call that
was not encrypted, copies nothing of an encrypted call that replaces the
recorded one, unless the account says it may. The keys travel in the recording session's
signalling, which is why a recorder listens on TLS. This end offers SDES
only: the SRC is the offerer of a recording session (§7.1), and a DTLS-SRTP
handshake on the copies' sockets, which only send, is not offered.

## A local conference of two calls

Nothing like a SIP conference server, and nothing that reaches `sipral-ua`:
`MediaEngine::join(a, b)` pairs two calls this engine already placed or
answered, and from the next frame each one's own driving loop pumps through
`MediaEngine::mix` instead of `MediaSession::playback`/`MediaSession::capture`
directly, each far end hears the other's far end and this end's own
microphone, mixed. Neither far end's own signalling ever names the other —
from either one's dialog, this still looks like an ordinary two-party call —
and this stack sends no `Refer-To` and opens no third dialog. `MediaEngine`'s
own module doc calls itself "the join" for a different reason entirely (the
seam between signalling and media); this is a second, unrelated use of the
word, and the source of `crates/sipral/src/join.rs` says so before anything
else.

`MediaEngine::join` refuses a pair whose two sessions do not share a sample
rate and a frame length (`MediaError::JoinIncompatible`). Nothing in the
mixer resamples: the samples it decodes out of one session have to line up,
index for index, with the ones it decodes out of the other, and two codecs
only agree on that when they cut a frame the same way. The check runs once,
when the pair is made — the same moment a call's catalogue and configuration
are otherwise fixed for its whole life (D6, above) — not on every frame.

### Levels

Every sum the mixer forms is two sources at half scale apiece, which is the
reasoning the facade's call recorder (`crates/sipral/src/record.rs`, reached
through `MediaSession::start_recording`) already carries for the same
problem: two full-scale sources summed at unity is a
sum that does not fit in the sixteen bits a sample has, and a mixer that let
it clip could never undo the clip afterwards. Halved first, the loudest two
sources can ever sum to is full scale, never past it, at the cost of six
decibels nobody notices on a phone call — and, unlike a limiter that eases a
gain toward the level that would have fit over some tens of milliseconds,
with no state that has to be carried from one frame to the next to get
there. `sipral_media::mix::sum_scaled_into` is the primitive this reduces
to, the same one that had been sitting in `sipral-media` unused until this.

### Recording

A joined call's own recording, if one is running
(`MediaSession::start_recording`), keeps a recording of the conference it
was actually in rather than of the two legs it would have carried alone: the
mixer sends each far end `mic` mixed with the *other* far end's decoded
frame, through the same `MediaSession::capture` a recording's `captured`
half is always fed from, so what the file keeps is what actually went out
rather than the raw microphone.

### Ending

A call that ends while it is still joined takes the pairing down with it —
`MediaEngine::release` un-pairs both calls before anything else, the moment
`UaEvent::CallEnded` arrives, and tells the surviving call with
`MediaEvent::Unjoined` — rather than leaving `MediaEngine::mix` to discover
later that half a pair is gone. `MediaEngine::leave` does the same thing on
request, for a pairing that is still ending on purpose rather than because a
call did.

### Across the C ABI

`sipral_call_join`/`sipral_call_leave` record the pairing, on the stack's own
call handles, the same shape as `sipral_call_change_codecs` and every other
entry point that reaches `MediaEngine` through the stack's lock. Driving a
frame does not: `sipral_media_mix` takes two *media* handles, the same kind
`sipral_media_playback`/`sipral_media_capture` do, and never touches the
stack — checking that the pair named was actually joined would mean taking
the stack's lock on every frame, which is exactly what a media handle exists
to avoid (`docs/08-ffi.md`), so it trusts the caller the same way every other
media entry point already does. The two sessions it does lock are locked in
a fixed order, by handle value rather than by which one the caller named
first, so that two threads mixing the same pair with the arguments swapped
wait for each other instead of deadlocking.

`MediaEvent::Unjoined` crosses too, as `SIPRAL_EVENT_KIND_MEDIA_UNJOINED` on
the survivor's own `call`: an application driving the pair through
`sipral_media_mix` alone, with no reason to touch the stack's own event
queue otherwise, still gets told the moment it needs to stop calling
`sipral_media_mix` on that pair and go back to driving the survivor directly.

## A local conference of any number of calls

The pair above is two calls at one rate, halved and summed. `LocalConference`
(`crates/sipral/src/local_conference.rs`, made by
`MediaEngine::local_conference`) is the general case, over
`sipral_media::nway`: any number of calls, each on its own codec, rate and
frame, and this end or not, every member hearing everybody but itself.

### The mixer

`sipral_media::nway::Mixer` is sans I/O and runs on a 20 ms tick its caller
drives. Every member's tick of input is resampled up to 48 kHz, scaled by its
input gain and added into one wide sum; each member then hears that sum
minus its own contribution, scaled by its output gain, held under full scale
by a soft limiter of its own (1 ms attack, 80 ms release, a ceiling at three
quarters of full scale, a curve rather than a clamp above it) and resampled
down to its own rate. One sum and one subtraction per member keeps a tick
linear in the number of members, and the sum is wide enough that the
subtraction is exact at the most members and the highest gain allowed.
Nothing allocates once a member has joined. Who is talking comes from an
energy detector with hysteresis per member — two ticks over −40 dBFS to
start, twenty under −46 dBFS to stop — ranked by a smoothed level, loudest
first; a muted member is never listed. A tap records the whole mix at a rate
of the caller's choosing.

### Calls in it

A call joins at the rate its codec decodes to and with its own frame: a
10 ms frame is read twice a tick, 40 and 60 ms every second and third tick,
and 30 ms every tick and a half, so each call keeps its own packetisation.
The conference reaches each session through its `SessionShare` and holds no
engine, so the thread that ticks it is the thread that carries audio, as
for a single call; a call in a conference is driven by it alone, which is
why a call already paired with `MediaEngine::join` is refused
(`sipral-ffi` enforces both ways). A member on hold is mixed as silence
either way — the session sends nothing to a far end this end holds, and a
far end that holds this end sends nothing — and the others go on hearing
each other. A member whose codec moves under it is seated again at its new
rate with the controls it had; one whose media ends leaves on the next tick.
Joins, departures and their reasons, the talkers and a recording that
stopped by itself are `ConferenceChange`s, oldest first.

A call's own controls kept outside the conference go into it with the call:
`LocalConference::filter` puts a `MemberFilter` in the member's path, whose
`said` sees every frame the call says before it is mixed and whose `heard`
every frame it is owed before it is encoded, at the call's own rate, on top
of the conference's member controls. The audio engine hands each call's
own gain, mute and meter over this way (`sipral_audio::CallControls`), so a
call muted with `sipral_audio_call_set_muted` stays muted after it joins.
A frame silenced in `said` never reaches the mixer, so a call muted that way
is not listed as talking either.

### Recording

`LocalConference::start_recording` writes the tap through the call recorder
(`crates/sipral/src/record.rs`), in WAV or Ogg Opus, as one channel: the
whole mix is already one signal, so it goes in as both halves of a mixed
recording, each of which the recorder halves. A stereo layout is refused.

### Across the C ABI

`sipral_local_conference_*` (`docs/08-ffi.md`). In device mode the audio
engine carries the conference as one entry in place of its members —
`CallAudio::capture_each` lets that one entry hand the pump packets named
after each member's call — and in application mode the application ticks it
and polls its packets. Changes arrive as
`SIPRAL_EVENT_KIND_LOCAL_CONFERENCE_CHANGED`.
