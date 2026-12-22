<!--
SPDX-License-Identifier: AGPL-3.0-only OR LicenseRef-Sipral-Commercial
Copyright (c) 2026 Sipral
-->

# Testing

The sans-I/O core exists so that this document can be short and the tests can be
boring. Almost everything is deterministic and runs without a network.

## Time is given, never read

A guarantee rather than a habit, because everything else here rests on it:
**no library code in `sipral-core`, `sipral-ua`, `sipral-rtp`, `sipral-media`,
`sipral-nat` or `sipral-dtls` reads the machine's clock.** Time arrives as a
parameter — `receive(input, now)`, `handle_timeout(now)` — and leaves as
`poll_timeout()`. The one exception in library code is `sipral_ua::Runtime`,
the reference loop over real sockets, which is where a clock belongs and
which is behind the `reference-loop` feature, off by default, so that
nothing links it by accident.

`scripts/check.sh` enforces it. Everything from a file's first `#[cfg(test)]`
is cut, modules that are nothing but tests are skipped by name, and a single
`Instant::now()` anywhere else fails the gate with the file and line. Tests may
read the clock; they have to get a starting point somewhere.

Two things follow, and they are the reason it is worth a check. A test drives a
week of registration refreshes in a millisecond, so retransmission schedules are
verified rather than waited for. And a recorded session replays to the same
bytes, which is what makes a failure caught in the field into a test that stays
(`docs/13-client-requirements.md`, D2).

## Bad networks are fixtures, not arguments

`interop/impairment/` holds the shapes of bad link a call is measured over, one
file each, and `scripts/lab.sh netem` runs them. They are committed rather than
typed because a threshold measured against a profile that lives in somebody's
shell history is a threshold nobody can reproduce.

Four of them: bursty loss with jitter and reordering; a mobile leg losing two
per cent in bursts on a link whose delay moves; a geostationary carrier, where
the interesting failure is arithmetic rather than audio, since a retransmission
schedule tuned on a fast path gives up before a satellite answers; and a link
that disappears for eight seconds in the middle of the call.

The last is the one worth having, and it is the one an easy simulator does not
produce. Loss and delay held constant for the length of a call are a bad line,
not an interruption. What it asks is not whether audio survived — eight seconds
of nothing cannot be concealed — but whether the stack is still there
afterwards: the dialog kept, no timer having fired into the gap and torn the
session down, and a buffer that goes back to the target it had rather than
staying where the gap left it.

**A profile declares what must be true after it is applied, and the runner reads
it back.** `tc` accepts settings the kernel then discards in silence: on a 3.10
kernel `delay` goes and `loss` stays. A run whose impairment never happened is
byte for byte a clean run, and it passes. That is worse than no run, so the
runner refuses to report a pass when what the profile asked for is not in the
qdisc, and says the run proves nothing instead.

For the outage, reading the qdisc back is not enough, and it was the only check
until a run on a 6.12 kernel passed without the outage touching the call. The
eight seconds were timed from the container starting; that host took longer to
get the call sending, so they fell on the REGISTER and the INVITE, whose
retransmissions outlasted them, and the call ran clean. The qdisc said `loss`
throughout, because the loss was applied — to nothing. So the outage now waits
until audio is visibly leaving through the qdisc before it cuts the link, and
afterwards netem's own drop counter has to show that it took at least four
seconds of the call's packets. A run where it did not says so and proves
nothing; it is never reported as a pass.

`lossy`, `mobile` and `satellite` do apply on a 6.12 kernel — `tc`'s own
distribution tables (`normal.dist` and the rest) ship at a multiarch path
(`/usr/lib/x86_64-linux-gnu/tc/`, not `/usr/lib/tc/`) that a current
`iproute2` finds without help, and a run's own qdisc read-back, `REQUIRE`,
confirms it every time. What did not apply, on any kernel, was the
impairment reaching the audio these three profiles measure — see below.

## What a field failure is answered by

Eleven failures a softphone built on another stack meets in the field, each
held to something that runs and fails if the guarantee breaks. Where the
failure is in-process, a unit or facade test holds it; where it needs a real
network, `scripts/lab.sh robust` does, on the lab's own containers, with the
link made bad the way the failure needs. Test names are the functions, in the
file named.

| Failure in the field | What guarantees it here |
|---|---|
| A C ABI call from a thread the library was never told about, under load, crashes the process | `crates/sipral-ffi/src/robust.rs`, `threads_nobody_registered_calling_under_load_get_a_status_never_a_crash`: eight unregistered threads call a mix of entry points on one stack while it is destroyed under them; every call gets a status, never `SIPRAL_STATUS_PANIC`, and every call after the destroy is a stale handle |
| A SUBSCRIBE right after the account is added, or on a transport that died, crashes or silently never goes | `robust.rs`, `a_subscription_asked_for_the_moment_its_account_exists_goes_and_is_reported` and `a_subscription_on_a_transport_that_has_died_is_told_never_a_crash`: the SUBSCRIBE leaves and an event says where it stands; on a closed TCP or TLS connection it is refused with a reason or reported as an event |
| Registered, then DNS disappears, and nothing says so | `crates/sipral-ua/src/lifecycle.rs`, `losing_the_resolver_untrusts_the_bindings_that_needed_one_and_no_others`, and `crates/sipral-ffi/src/lifecycle.rs`, `losing_the_resolver_untrusts_only_the_bindings_that_needed_one`: each binding whose registrar is a name is announced unverified at once (`UaEvent::Unverified`, `SIPRAL_EVENT_KIND_REGISTRATION_CHANGED`), a literal one is left alone; `crates/sipral-ua/src/runtime.rs`, `a_name_the_resolver_cannot_answer_is_reported_and_not_dropped`: the reference loop's own resolver failing tells the agent and the application instead of dropping the question; `a_name_that_does_not_exist_leaves_the_registrations_trusted`: one name a far end wrote that exists nowhere reaches the application and is not taken for the resolver going, which the loop decides by asking again for a registrar's own name |
| A capability the build lacks is accepted and does nothing | `robust.rs`, `every_feature_this_build_lacks_is_refused_where_it_is_asked_for_never_ignored`: every optional feature's setting is `SIPRAL_STATUS_NOT_SUPPORTED` when `sipral_capabilities` says it is absent and anything else when present, run in the default build and in the one without default features |
| Busy lamps for extension 10 and extension 100 mix up | `crates/sipral-ffi/src/subscription.rs`, `extensions_ten_and_a_hundred_keep_their_lamps_apart`: two subscriptions on one account, each notification, lamp and refresh kept to its own dialog |
| A string without a NUL terminator is read past its end | `robust.rs`, `no_text_crosses_the_boundary_without_its_length_or_a_terminator` walks the whole declared surface: every text pointer in either direction has its length beside it, and the few static names handed out without one are NUL-terminated; `text_handed_in_is_read_for_its_length_and_not_to_a_nul`. `docs/08-ffi.md`, "The shape", states the rule |
| An INVITE carrying ICE grows past 1500 bytes, is sent as a datagram, fragments, and the NAT drops the fragments | `scripts/lab.sh robust`, the fragments run (`interop/harness-c`'s `robust` mode against `interop/robust/listener.py`): the harness's egress drops every IP fragment, a 1600-byte control datagram is shown not to arrive, and INVITEs with ICE at exactly 1300, 1301 and 1600 bytes go out as a datagram, over TCP and over TCP; no datagram over 1300 bytes is ever written. In-process: `crates/sipral-core/src/endpoint/tests.rs`, `a_request_too_large_for_a_datagram_moves_to_a_stream` |
| A TCP or TLS connection that is accepted and never answered, or whose path goes dark, holds a call for as long as the operating system retransmits | `robust.rs`, `a_stream_that_takes_the_invite_and_never_answers_ends_the_call_at_timer_b`, over TCP and TLS: the call ends at 32000 ms, unreachable, with the INVITE written once; `scripts/lab.sh robust`, the silent and dark runs: the same over a real connection, once with the peer silent and once with every segment to it dropped after the handshake |
| The move from UDP to TCP (RFC 3261 section 18.1.1) happens a few bytes early or late | `crates/sipral-core/src/endpoint/tests.rs`, `the_move_to_a_stream_happens_at_1301_bytes_and_not_one_byte_sooner`: every size from 1296 to 1305 bytes, written in full (`Compaction::Never`), a datagram up to 1300 and a stream from 1301; `a_request_over_the_line_that_fits_once_compact_goes_compact_over_the_datagram` and `allow_is_left_out_only_of_a_request_compact_does_not_fit` for the compact form written before the move; `crates/sipral-core/src/endpoint/config.rs`, `with_no_known_mtu_the_line_is_1300`; and the lab's fragments run at 1300 and 1301 on a real link |
| A storm of INVITEs at one line lets one call's CANCEL or refusal reach another | `robust.rs`, `an_invite_storm_at_one_line_keeps_every_call_to_itself`: 120 INVITEs inside one millisecond, each sent twice, every call its own, every CANCEL and refusal reaching only its call, and the rate floor refusing on the wire past it without touching the calls admitted |
| A UTF-8 display name split between two TCP segments is decoded half at a time | `robust.rs`, `a_display_name_cut_between_two_reads_arrives_whole`: an INVITE over TCP cut inside every multi-byte character of the caller's name, and the name arrives whole; the `framer` fuzz target asserts the same for any input, comparing each display name read in the fuzzer's pieces with the one read a byte at a time, from a seed cut mid-character |

Three more from the same list, held the same way:

| Need | What guarantees it here |
|---|---|
| NAT, STUN and transport settings change on a running stack, without creating it again | `crates/sipral-ffi/src/nat.rs`, `the_servers_are_replaced_on_a_running_stack_and_asked_at_once` and `stun_starts_on_a_stack_created_without_it` (`sipral_stack_stun_servers`); `crates/sipral-ffi/src/resolve.rs`, `a_retargeted_account_registers_at_the_new_address` (`sipral_account_retarget`); `crates/sipral-ffi/src/lifecycle.rs`, `rebind_points_the_account_at_a_new_contact_before_the_next_register` (`sipral_account_rebind`); a transport is opened or replaced with `sipral_stack_transport_bind` at any time |
| Events are stamped to the millisecond | `robust.rs`, `an_event_is_raised_at_the_millisecond_its_deadline_names`: a retransmission due at 500 ms goes at a poll at 500 and not at 499, and Timer B's end is raised by the poll at 32000 ms and not by the one at 31999; `docs/14-diagnostics.md`, "What an entry carries" |
| A CANCEL is never sent before a provisional response (RFC 3261 section 9.1) | `robust.rs`, `a_hangup_before_any_provisional_holds_the_cancel_until_one_arrives`, `a_hangup_held_for_a_provisional_goes_on_a_ringing_as_on_a_trying` and `a_hangup_before_any_provisional_to_a_silent_peer_sends_no_cancel_and_still_ends` |

A STUN server list rides the same step: `scripts/lab.sh robust` runs the NAT
pair's call with the first STUN server dead, and both ends — the C harness
calling, the Rust harness answering — have to report the server in use moving
before their mapping counts.

## The audio quality gate

Packet counts say a call connected and ended; they say nothing about whether
what crossed it was still the tone. `interop/harness/src/quality.rs` does:
segmental SNR on the frames that arrived, and a check for a discontinuity at
either edge of a concealment gap, against the lab's own fixed 350 Hz + 440 Hz
tone (`Playtones`/`tone_stream`, see the module's own doc for why that and not
an echo of what this end sent). `scripts/lab.sh netem` turns it on
(`SIPRAL_AUDIO_GATE`) for `Flow::Call`, and a profile whose audio does not
hold up fails the same way a connection that never came up does — the result
line names which: a click, or a segmental SNR under the floor.

Building it surfaced the reason `lossy`, `mobile` and `satellite` had never
actually exercised it. `tc netem` only ever shapes egress, and the comment
above this section used to read that as enough on the strength of an echo
that does not exist (`quality.rs`'s own module doc says why one was tried at
the far end and abandoned). Shaping only this container's own egress never
touched a single frame of the tone it received: every run of the three
non-outage profiles passed with the same audio a clean run has, because the
call it measured was, in every way that mattered, a clean one. `scripts/lab.sh`
now redirects this container's own ingress through an `ifb` device
(`interop/impairment/README.md`'s own "Both directions" section) and applies
the same `NETEM` there, so the link is bad both ways, the way a real one is —
and only once that redirect existed did any of the three ever produce a
concealed frame, a lost packet the far end's own tone shows on this end's
receive side, or a click.

**Segmental SNR**, `MIN_SEGMENTAL_SNR_DB` in `quality.rs`: **10 dB.** Measured
on the lab VM, several runs of each profile, `Flow::Call` alone: a clean run
and `satellite` (0.5% loss) sit at 34.4 dB every time — the fitted tone's own
residual, not measured degradation. `lossy` (4% bursty loss) stayed at
32–34 dB across a dozen runs. `mobile` (2% bursty loss on a link whose delay
moves) is the one that varies, 15–34 dB depending on how the loss bursts land
against the spurts, with one run down to 14.8 dB the lowest of everything
measured. The floor sits under that by four decibels, and clearly above what
a run actually broken produces: a synthetic 60% loss profile, run only to see
where the gate gives out, scored 9.4 dB and clicked besides.

**Splice continuity**, `CLICK_FLOOR` and `CLICK_MARGIN_FRACTION`: **900 and
0.6**, making the threshold at a splice `steepest + 900 + 0.6 * steepest`,
`steepest` the largest step the fitted tone takes anywhere in its cycle
(`2·A·sin(ω/2)` per sinusoid, summed). The first version measured a splice
against the reference's own step *at that instant*, and failed four `mobile`
calls in ten. Every flagged splice, read sample by sample, was smooth: one
played 1442 across the splice and then 1786, 1762 and 1721, another 2008 and
then 1834 and 1416 — steps as large as the ones after them, against a
reference step of 165 and 193 because the reference happened to sit at a
peak there. Concealment is not phase-locked to the tone, so by the time a gap
ends the audio played can be a quarter of a cycle from the reference, and a
threshold built from the reference's slope at that point is measuring where
the reference is in its cycle, not whether the audio jumped. A jump no larger
than the tone's own slope is not a discontinuity wherever it falls; a real
one, the played signal leaping by something of the order of its amplitude,
clears the steepest-step threshold. `quality.rs` carries both shapes as
tests, the smooth resume at a peak among them. Measured after the change on
the lab VM: 31 calls on `mobile` and `lossy`, 176 splices checked, no click,
segmental SNR between 18.9 and 34.4 dB.

**A click shows its waveform.** The result line carries `worst splice N% of
its threshold`, how near the call came to clicking, and a call that fails on
a click prints each one under the failure: the eight samples before the
splice and sixteen from it, as played and as the fitted tone, and the twelve
frames that led up to it — `P` a packet loud enough to be the tone, `p` one
that is not, `C` a lost packet concealed, `S` a pause stretched by the
jitter buffer (`Playback` reports both as `Concealed`; the harness tells them
apart by the buffer's own count), `N` comfort noise, `_` silence — each with
its loudness, and the splice's own frame in brackets. The list ends on the
frame the splice was scored on, which is its own only once a run's fit is
complete: a splice in a run's first five frames is scored with them, when
the fit is, so the frames after it are listed too.

A `lossy` run on 25 September failed on one click and the three runs after
it passed, the day the jitter buffer had changed how it holds a frame in
pauses, so the two playouts were measured against each other on the lab VM:
the harness built at the commit before that change and at the one after it,
the same lab and the same evidence, alternating build by batch of five
`lossy` and five `mobile` calls, one `scripts/lab.sh netem` at a time. A
short call checks only a handful of splices, so the same comparison was also
run on thirty-second calls — the two profiles with `DWELL_MS=30000`, copies
kept off the tree for the measurement — which check ten times as many. Then
the build with the fix below, the same way. Each cell is calls that failed on
a click, of calls run:

| build | `lossy` | `mobile` | `lossy`, 30 s | `mobile`, 30 s | splices checked | clicks | nearest smooth splice |
|---|---|---|---|---|---|---|---|
| before the playout change | 1 of 30 | 0 of 30 | 0 of 9 | 0 of 9 | 1508 | 1 | 57% |
| after it | 0 of 30 | 0 of 30 | 1 of 9 | 0 of 9 | 1624 | 2 | 54% |
| after it, with the fix | 0 of 29 | 0 of 29 | 0 of 24 | 0 of 24 | 3515 | 0 | 50% |

Two more calls on the fixed build, one per profile, are not in the table:
the proxy refused both with `482 Request merged` before any audio flowed.

The playout change made no difference: one `lossy` call in 39 failed on a
click on either build (Fisher's exact test, two-sided, p = 1.0; per splice,
1 in 1508 against 2 in 1624, p = 1.0, though the two are the way into and
out of one gap), no `mobile` call did on either, and
the two failures were two shapes of one fault older than both builds. The
one before the change:

```text
splice into concealment: jump 6396 against a threshold of 5744 (the tone's steepest step 3027)
  played -132 -2108 -4092 -5628 -6908 -7420 -7420 -6396 | 0 8 69 217 445 678 948 1056 ...
  tone   -144 -2036 -3886 -5487 -6645 -7205 -7067 -6203 | -4661 -2566 -110 2470 4915 ...
  frames C2378 P3704 P4446 P4157 P3954 P3927 C3692 C2329 C720 C0 P3343 [C2808]
```

Four frames lost, one received, one more lost; the played audio drops from
-6396 to 0 in one sample and climbs back through a fade, where the tone went
on to -4661. The one after it:

```text
splice into concealment: jump 7992 against a threshold of 5696 (the tone's steepest step 2998)
  played -5884 -8316 -9340 -9852 -9340 -8316 -5884 -3132 | 4860 6648 7405 7642 6855 ...
  tone   -5930 -7909 -9156 -9532 -8988 -7567 -5402 -2701 | 270 3217 5851 7911 9198 ...
  frames P4446 P4157 P3954 _0 _0 _0 _0 P3954 [C3362] P3848 P4446 C3388
```

Four frames of silence while the jitter buffer ran dry, one received, one
lost — the three frames after it are there because the run had only just
begun, and its splices were scored when its fit completed; the concealment opens at 4860 where the tone was at 270, and the
splice out of it clicked as well (6659), since the extension the stream was
cross-faded back from restarted its one-frame period on that same jump. Both
are real clicks, and both are the G.711 concealer's
(`crates/sipral-media/src/plc.rs`): it
kept the audio from before a hole — frames it concealed, or silence it never
saw — and joined the frame after the hole straight on. The lab's tone repeats
every five frames, so after a hole of four the resumed frame matched the one
before the hole exactly, one frame back in that joined history; the next loss
took that as a one-frame period and opened on the resumed frame's first
sample instead of continuing from its last — after a gap long enough to fade
to silence, the start of the fade. The frame after any hole now starts the
history again (`Concealer::received` after a gap, `Coder::interrupted` for
silence and comfort noise), and `plc.rs` and `crates/sipral/src/tests.rs`
carry both shapes as tests over the tone's phases, and the same hole filled
with comfort noise packets, each failing without the fix by a jump of the
order the lab measured.

The rate a single full lab run meets this is low — one `lossy` call in 60
short ones before the fix, 1.7%, under 9% at 95% confidence — but it was
never noise: each flagged splice, read sample by sample, is a jump of about
the tone's whole amplitude, clearing the threshold by 11%, 40% and 17%,
while no smooth splice in any of these calls came nearer than 57% of it. The
thresholds stay as they are; loosening them would have hidden this. With
only two calls that clicked before the fix, the calls after it cannot show a
lower rate at any useful confidence on their own (no click in 3515 splices
against three in 3132 before it, p = 0.10 — and two of the three are one
gap, so counted by gap it is two against none, p = 0.22); what shows the fix is the
mechanism, reproduced in the tests and read off the evidence above.

`blackout` is different in kind: the outage silences the far end's tone for
whole seconds at once, which `MediaSession` reports as `Playback::Silence`
rather than concealment, so no splice is checked either side of it and
segmental SNR is unaffected on whatever does arrive — a long gap is not what
this gate is for, `interop/impairment/blackout.sh` is. Redirecting ingress
through `ifb` changed that profile too, in a different way: its own outage
check used to cut and read `$link` alone, which — once `$link` also carried
the ingress `handle ffff:` qdisc this section's own fix added beside the
netem one — made `tc -s qdisc show dev "$link"` print two "Sent" lines where
the check expected one, failing the arithmetic outright rather than the
impairment. `blackout.sh` now cuts both `$link` and `$ifb` and reads the
outage back from `$ifb` alone, the ingress side, which is what governs
whether this end actually heard the silence rather than merely failed to
send into it.

## Layers of testing

**Unit, with a fake clock.** Every transaction and dialog state machine is
driven by feeding bytes and advancing time explicitly. Timer A retransmission,
timer B timeout, the `CANCEL` versus `200 OK` race, a fork producing three early
dialogs: all of these are ordinary tests, not integration scenarios.

**Corpus.** The 49 RFC 4475 torture messages under `fixtures/rfc4475/`, byte for
byte from the archive in the RFC's Appendix A, one directory per section and a
manifest with the expected outcome of each. The 13 valid parser cases must parse
and round trip byte for byte; the 22 invalid ones must be rejected without a
panic and without unbounded work; the 14 semantic cases are well formed and test
what the transaction and UA layers do with them, not the parser.

A rejection is either the parser refusing the message or `RawMessage::validate`
refusing a field in it, and the corpus does not distinguish: both end with the
message not acted on, and which one happens depends on whether the fault is in
the framing or in a field. What a live endpoint does with the second kind is
answer 400 naming the field, before anything matches a transaction to it
(RFC 3261 §8.2.x); an ACK is dropped instead, because nothing answers an ACK.
The corpus test calls `validate` directly rather than through an endpoint, so
what it proves is the judgement, and `endpoint::tests` proves the answer. Three messages carry a per-message outcome that differs
from their group's — `insuf`, `multi01` and `mcl01` sit in the application
section but their RFC text asks for a 400 outright — with the reason written
beside them in the manifest.

The semantic cases, and those three, are also fed whole to a user agent in
`crates/sipral-ua/src/rfc4475_tests.rs`, over the transport each one's `Via`
names, and what goes back on the wire is held to the RFC's paragraph for it:
416 for the two Request-URI schemes, 405 for the five REGISTERs (this stack is
not a registrar), 420 for `bext01`, 415 for `invut`, 406 for `sdp01`, 400 for
`multi01` and for `inv2543` (it names no `Contact`), 200 for `zeromf` and
`badbranch`, 400 for `mcl01` over UDP (refused as a message, then answered
statelessly from the fields that can still be read; over a stream the
connection goes instead), 400 for `insuf` (it has no `From`, `To` or
`Call-ID` to copy, so the answer carries the `Via` that routes it and the
`CSeq` the client matches it on, and invents nothing for the rest), and
nothing at all for `bcast`.

`scripts/check.sh` verifies every file's hash, so the corpus cannot drift, and
`crates/sipral-core/tests/rfc4475.rs` reads the manifest rather than repeating
it. The hash check runs near the top of the gate, before anything is built.

**Recorded-session replay.** Sessions captured in the lab or in the field,
replayed against the stack byte for byte in the format `docs/18-replay.md`
defines. `fixtures/replay/` holds the first of them; an interoperability bug
found in the field joins it on the day it is found, and does not regress
again.

**Fuzzing.** `cargo fuzz` (libFuzzer). The fuzz crate lives under `fuzz/`,
outside the workspace, with its own `rust-toolchain.toml` pinned to a nightly
date and its own lockfile, so the rest of the tree keeps its stable pin.

Thirty-four targets, one per door an attacker's bytes come through.

The four over SIP itself. `parse` walks every typed accessor after a
successful parse, because a message that parses can still hold a field nobody
can read and reading it is what the stack does next. `framer` takes the first
byte of the input as its read size, so one input covers both "the whole
message at once" and "one byte at a time". `builder` feeds arbitrary bytes in
as header values and asserts the result parses back with exactly the fields
that went in: what it is really testing is that a caller's data cannot become
structure. `sdp` asserts that a description which parses, written back out,
parses again into exactly the same description — a body travels through a call
inside messages that get forwarded, so one that changes meaning by passing
through here is a bug even when nothing crashes — and then answers the offer,
since an answer is derived from the offer and a strange offer is the shortest
way to a strange answer.

Ten more, added once it was clear how much of the receive path the first four
never reached. `crypto` takes an `a=crypto` line through the syntax parser and
then through the policy reader that decodes its key material, which `sdp`
never calls into. `replay` takes the recording format, which is a text file a
person hand-edits and mails as an attachment. `dialoginfo` takes the
`application/dialog-info+xml` body a SUBSCRIBE gets back, through a
hand-rolled reader with bounds of its own on nesting, element count and value
length. `mwi` takes the `application/simple-message-summary` body a
`message-summary` NOTIFY carries, through the same shape of reader, bounded on
the document, the line, the class name and the message counts instead.
`headless` takes the control channel a voice agent connects on, frame
reassembly and JSON decode together, cut into arbitrary reads. `rtcp` takes a
compound packet and every typed accessor the receive path calls on one.
`rtp_dtmf` takes a stream of datagrams through the packet parser and the RFC
4733 event receiver behind it, where the timestamps, the end bits and the
reordering are all the sender's to choose. `srtp_unprotect` takes forged and
truncated packets through SRTP and SRTCP unprotect with a fixed key: almost
everything fails authentication, which is the point — what is under test is
the length arithmetic, the header parse, the rollover estimate and the replay
window, all of which run before the check. Its input is a run of datagrams,
an octet of length in front of each, driven through one unprotector per
suite rather than one packet through a fresh one: the window and the
estimate are the only state an unprotector keeps between packets, and a
fresh one for every input reaches neither of them. `stun` takes a datagram
through the message parser and every accessor a binding client or an ICE
agent calls, since STUN and media share a port by design. `turn` takes the stream framer
and ChannelData both ways they arrive, delimited and self-delimiting.

Three for DTLS, whose peer's bytes are read before anything in them is
authenticated. None covers the seam a call goes through now that the
handshake is joined to one: `sipral_nat::classify` sorting a hostile datagram
on the media port and `MediaSession::receive` routing it. A target for that —
a session opened awaiting its keys, and a run of datagrams from alternating
addresses — is the one that should exist and does not. `dtls_record` takes a run of datagrams, two octets of length in
front of each, through the record reader, the handshake fragment reader and
one reassembler kept across the run, through AES-GCM open behind one replay
window, and into a server and a client `Connection` built from fixed keys —
the server without a cookie exchange, so a ClientHello the fuzzer finds
reaches the handshake. Its seeds are the two sides of a real handshake between
those same two ends, so a seed takes the server, or the client, to its
Finished before the fuzzer has changed an octet. `dtls_handshake` takes a
message type and a body through the message parser and asserts that a body
which parses writes back as the same octets, since a handshake signs a hash of
what it received; then through what a handshake reads next from that message:
the cookie check, the certificate's key and fingerprint, the key exchange
point, the signatures. `dtls_connection` keeps both ends honest and gives the
fuzzer the path between a real client and a real server instead: one octet
configures the pair (the server's cookie exchange, datagrams small enough to
fragment every flight, which SRTP profiles each end accepts, whether the client
expects a certificate the server does not hold), and the rest is a program
that delivers, drops, duplicates, reorders, truncates and flips bits in what
each end sent, slips datagrams of its own in, lets time pass, and closes or
sends application data from either end. Past not panicking it asserts that an
end connects at most once and reports nothing after it failed or closed, that
application data arrives only at a connected end and is accepted only from
one, that two ends which both connected exported mirrored SRTP keys under one
profile both accept, and that a client expecting another certificate never
connects. Its five seeds are whole handshakes — with the cookie exchange,
fragmented, with a lost ClientHello, data and a close — and the two refusals,
no common profile and the wrong fingerprint; its first five-minute run, on 7
October 2026, executed 8,063 inputs and found nothing. That count is low
because every input makes two P-256 keys and signs two handshakes.

One more, added for `sipral-ua`'s own INFO-based DTMF (`docs/04-ua.md`).
`dtmf_info` takes
a `Content-Type` and a body — the first byte says how many of the rest name
the header, capped at what is left, and the remainder is the body — through
`sipral_ua::dtmf::parse_info`, the reader an incoming INFO answers 200, 415
or 400 with. Neither body it reads has an RFC of its own (`docs/04-ua.md`),
so nothing but this parser's own bound on the accepted characters and on how
long a tone lasts says what a peer may claim, and this is what proves it
never panics on a claim that breaks it.

And one for the ICE agent itself. `stun` and `turn` above read a message;
`ice` drives the state machine over them, where a datagram is not merely
parsed but changes what the agent believes about its peer. It builds an agent
the way the agent insists on being built — `new`, `add_stream`, `gather`,
`set_remote`, none of which is fuzzed, because an agent that never reached
`gather` answers `Received::Foreign` to everything and would fuzz nothing —
and then feeds it arbitrary datagrams from a source the input chooses, topping
up the transaction-id pool and taking the clock forward between them. It
asserts what the agent must never do rather than only that it does not panic:
every probe leaves from a socket it was given, `send` appends to the caller's
buffer instead of overwriting it, and a datagram the agent reports as
`Foreign` has not moved the selected pair.

And one for the lite role's own state machine, which `ice` above never
drives directly: `IceAgent` reaches `LiteAgent` only across a simulated
network in `sipral-nat`'s own tests, not with a fuzzer's bytes. `ice_lite`
builds a `LiteAgent` the way the crate insists on being built — `new`, and
`restart` on the input's say-so, mid-run, under credentials the target keeps
signing requests against, old and new — and feeds `answer_binding_request`
arbitrary datagrams for both components from a source the input chooses. Past
authentication is the same seam `ice` fuzzes for the full role: every byte of
it runs before anything has proven who the peer is. What it asserts beyond
not panicking is the one invariant a lite agent has no checklist to fall back
on for: an answer parses back as STUN, a datagram this agent did not answer
has not moved the component's valid pair, and a session that started
controlled never becomes controlling, since RFC 8445 §6.1.1 makes a full
peer's role controlling unconditionally and this is the only peer a lite
agent's answering side ever hears from at all (§8.2 — two lite agents
exchange no connectivity checks).

And one for the TURN client, since `turn` reads only its
framing. `turn_client` is a program: a configuration byte, then instructions
that answer the last request the client sent, hand it a datagram of the
fuzzer's own, move the clock, or ask it to permit, bind or send. An answer is
written with the request's own method and transaction id, so no input is
spent guessing ninety-six random bits, and it can be signed with the key the
configured credential derives under either password algorithm, so the paths
behind the integrity check are reached — allocation, refresh, permissions,
channels, stale nonces, the algorithm a challenge offers. It asserts that
every control message the client writes parses, that a range handed back
indexes the datagram it came from, that a send appends to the caller's buffer,
and that no instruction raises events without end. A configuration over TCP
takes every answer and every datagram of the fuzzer's as a stream instead, in
two reads cut where the input's first byte says, so the reassembly decides
where one message ends; a range handed back must index the frame it came in,
and a stream that stops making sense must have lost the allocation.

The `ice` target's seeds are the reason it reaches anything. A connectivity check is
authenticated before it is acted on, so an unsigned datagram dies at the door
and a coverage-guided fuzzer will not forge an HMAC to get past it: the seeds
carry checks signed with the same password the harness publishes, one of them
nominating, plus a response and a role conflict answering the first
transaction id the harness hands out. Those six seeds alone reach more of the
agent than several hundred thousand random runs did before they existed.

Ten more cover the media path, each driving one piece through its public
entry point rather than through a call: `media_resample` the resampler,
`media_plc` the loss concealer, `media_drift` the drift corrector,
`media_comfort_noise` the comfort-noise payload's decoder, encoder and
generator, `media_vad` the voice-activity detector, `media_g722`,
`media_g729` and `media_opus` each codec's decoder on octets no encoder
produced (and G.722's encoder too), `media_mix` the local mixer's sums, and
`headless_media` the facade's `HeadlessSession` between the socket's frames
and a codec's.

And four for what came with caller verification, recording sessions, text
and RTCP feedback. `stir_identity` takes an `Identity` header field and a
certificate chain through the whole of STIR verification — the header's
grammar, base64url, the PASSporT's JSON, PEM, DER, X.509, TNAuthList and the
path built from the chain, which is also offered as the anchors so a chain
that issues itself gets past path building — since both come from whoever can
reach the SIP port. `multipart` takes a `Content-Type` and a body through the
multipart reader (RFC 5621, RFC 2046 §5.1), and checks that every part lies
inside the input and that the leaf parts, written again, read back the same;
a part that claims to be recording metadata is read as a recording session's
INVITE would read it. `rtt` takes a stream of RTP datagrams through the RFC
4103 receiver, where the sequence numbers, the RFC 2198 redundancy headers
and the octets meant as UTF-8 are all the peer's. `rtcp_fb` takes a datagram
through the RTCP feedback readers, compound and reduced-size, and the same
bytes as an `a=rtcp-fb` value; a Generic NACK that parses is written back and
must come out the same.

And one for the ISUP a carrier gateway carries beside the session
description (SIP-T, SIP-I). `isup` takes any bytes through the ITU-T Q.763
reader, asks every typed accessor — the numbers, the cause, the redirection
information, the indicators — and writes a message of a type whose parts are
read again from those parts with the builder, which has to read back to the
same parts. Its seeds are one message of each type the reader takes apart,
written by the builder, and a carrier's `multipart/mixed` of SDP beside a
REL joins the `multipart` seeds. Its first run was five minutes on 22
October 2026, 2.56 million executions, nothing found; its 24 hours are not
recorded yet.

```sh
./scripts/fuzz.sh 600 parse        # one target, ten minutes
./scripts/fuzz.sh 600              # every target, ten minutes each
```

That is the command to reach for, and it works on a clone that has never
fuzzed. What it runs, for one target, is this — and the `mkdir` is part of
it rather than a detail, because libFuzzer refuses a corpus directory that
does not exist instead of creating one, and on a fresh tree the first of the
two does not:

```sh
cd fuzz
mkdir -p target/corpus/parse       # where the run puts what it finds
cargo fuzz run parse target/corpus/parse corpus/parse -- \
    -max_total_time=600 -max_len=65535 -rss_limit_mb=2048
```

Seeds are committed, under `fuzz/corpus/<target>/`, so that a clone gets
targets with something to start from rather than forty-three runs beginning at
the empty input. `tools/fuzz-seeds` writes them out of the library's own
builders and encoders and puts each one through the reader its target puts
it through — the framer seeds through the framer, the protected runs through
an unprotector holding the target's own key, the DTLS runs through ends built
as the target builds them — so a seed that is not what it claims to be fails
the generator rather than sitting in the corpus doing nothing — the
`turn_client` programs through a client driven the way the target drives
one, each required to end with an allocation. Of the thirty families that
came first, twenty-nine go through that check; the one that does not is `builder`,
whose input is not a message but the five field
values the target cuts it into, so what is checked there is the cut. The
generator also owns the directory: what it does not write, it removes, since
a seed dropped from the generator and left on disk would otherwise pass a
check that only asks whether every target has a directory.

That is also what makes their origin sayable: `fuzz/corpus/README.md` says
where every byte came from, and `scripts/check.sh` holds the directory to
it, shape and content both — every subdirectory a target and every target a
subdirectory, the whole of it under 200 KB, and every byte of every seed
read for an address, a forbidden project's name, an assistant trace and
Romanian, the same four things the rest of the tree is read for. What a run
finds goes somewhere else — the first corpus directory on the command line
above is a scratch under `fuzz/target/`, which is ignored, so a corpus that
grows without bound is not the committed one. The RFC 4475 corpus is a
second seed source worth pointing a long run at; it stays in
`fixtures/rfc4475/`, where its licence is declared.

Bounds: a memory limit and a time limit per run, so a hang is a failure rather
than something to wait out.

The phase 1 exit gate is 24 hours on each target with no crash and no timeout,
counted in CPU-hours. It was run on 21 and 22 September 2026 on a 32-core
Linux machine: every target 48 runs of 30 minutes each, 24 CPU-hours a target
and 432 in all, the eighteen sharing a corpus per target and queued
round-robin so that each had the same share of the machine. About 37 billion
executions, and no crash, no timeout and no run out of memory on any target.
The eight media targets, added after that run, had the same gate on 23
September 2026: 48 runs of 30 minutes each per target, 192 CPU-hours in all,
about 24 billion executions, and nothing found on any of them.
`headless_media`, `media_g729` and `turn_client`, the newest three, had it on
25 September 2026, the same way: 144 runs of 30 minutes, 72 CPU-hours in all,
and not one run that exited with an error or left an input behind. The
executions say how differently those three spend a CPU-hour: about 231
million for `turn_client`, 42 million for `headless_media`, and 0.67 million
for `media_g729`, which decodes every input and encodes the result again, so
its 24 hours reached a far smaller share of its input space than any other
target's did. `ice_lite`, the newest, had it on 27 September 2026, the same
way: 48 runs of 30 minutes, 24 CPU-hours, about 254 million executions, and
not one run that exited with an error or left an input behind. The four
added on 29 September 2026 — `stir_identity`, `multipart`, `rtt` and
`rtcp_fb` — are built and seeded like the rest; their 24-hour run is not
recorded here yet. Nor is that of `sdpfrag`, the reader of trickle ICE's
INFO bodies, added on 22 October 2026, which also writes every body it reads
back and requires it to read as itself; it has had two minutes, 3.2 million
executions, with nothing found. Nor is that of `learned_route`, added on 9
December 2026, which drives the endpoint through a whole call from either
end with the peer's `Contact`, `Record-Route` and target refresh taken from
the input, and reads back every request the dialog then sends — the ACK, a
re-INVITE, UPDATE, INFO, REFER, the BYE — against the Request-URI and `Route`
values RFC 3261 §12.2.1.1 says it carries, the strict-router rewrite
included, and against the next hop the caller was asked to resolve. Outside that gate, `scripts/fuzz.sh` runs each target for as long as it is
given, five minutes each by default — before a release and overnight, not
before every commit, which would add an hour to buy very little. What the gate does
do on every run is **build** all forty-three, under the nightly that `fuzz/` pins, so
that a target cannot rot uncompiled between releases; `cargo test --workspace`
never looks inside `fuzz/`, which is a workspace of its own. The first
inputs to crash a target came from `learned_route` in its first hour, and
both were faults in the endpoint: a 2xx that moved an early dialog's next hop
asked nobody to resolve the new one, and a 2xx to an UPDATE left the remote
target where it was. Each fix has a unit test beside it, and the shape of
each input is one of that target's seeds, so every run starts from it. A
directory of raw crashing inputs replayed by the test suite,
`fixtures/regressions/`, does not exist yet — and the whitelist in the
"provenance" step of `scripts/check.sh` widens on the day it does.

**Media measurement.** Impairment profiles built with `tc netem` and committed
alongside the tests, so a quality claim is reproducible rather than remembered.
Loss, burst loss, jitter, reordering, and combinations of them.

**Live interoperability.** The matrix below, run by hand before a release.

## Fixtures

`fixtures/rfc4475/` holds the IETF corpus. It is public material and is
committed.

`fixtures/replay/` holds recorded sessions in the format `docs/18-replay.md`
defines: the inbound messages of a session, their timing and the seed the run
was drawn from. Each one is a test — replayed, and the bytes, events and
diagnostic record compared against the run that produced it — so a failure
captured once is a failure that cannot come back unnoticed. The format is text
with no binary spelling at all, which is what keeps audio structurally out of
it rather than merely absent; a recording is still a *transcript of what a peer
sent*, so one made against a live system is reviewed by hand before it is
committed, exactly as a capture would be.

Captures from live traffic hold real numbers, real IP addresses and real
Call-IDs. **They are never committed to this repository.** They live in a
separate, permanently private repository, and only anonymised subsets reach this
tree, each one reviewed by hand. `.gitignore` blocks capture files outside
`fixtures/rfc4475/`, and `scripts/check.sh` fails if one appears anyway.

## Interoperability matrix

Run before each release, and recorded with the version of each peer.

| Peer | Configuration | What it proves |
|---|---|---|
| Kamailio | lab, as deployed | registration and routing through a proxy |
| OpenSIPS | lab, its own step only | a second opinion on the same: Kamailio and OpenSIPS share an ancestor but have diverged for fifteen years, so a rule both of them route the same way is not one implementation's private reading of it |
| FreeSWITCH | lab, as deployed | full call features, transfer, hold |
| Asterisk | `chan_pjsip`, container, defaults | the configuration most integrators actually have; transfer against a second implementation |
| FusionPBX | 5.6.5, its own database, configuration and Lua scripts on the lab's FreeSWITCH (`interop/fusionpbx`), its own step only | a PBX product built on FreeSWITCH, configured the way its users configure it: every user, SIP profile and dialplan read out of its database |
| baresip | built from source (`interop/baresip/Dockerfile`), registered at Kamailio as a second lab user | phone to phone: a call whose dialog and media run end to end against a second client stack, not a server, since Kamailio is a proxy and never joins either |
| Carrier A | Romanian, paid account | real trunking, real codecs |
| Carrier B | international, paid account | a second opinion on everything carrier A does |
| Commercial SBC | where access exists | the strict end of the spectrum |

Two carriers rather than one, because the first carrier's quirks are
indistinguishable from correct behaviour until a second one disagrees.

The table above is what the peers are and why each one is here. What each one
actually did, the last time `scripts/lab.sh` ran, is generated rather than
remembered: `scripts/interop-matrix.py` reads a run's own output and writes
the block below, peer by flow by result, with the version of everything it
reached and the day it reached it. `scripts/lab.sh --matrix` regenerates it
after a live run; `scripts/check.sh` regenerates it from
`interop/fixtures/lab-run.log` and fails if what that produces is not what is
committed here. Edit `interop/features.toml` for the feature table below, or
the generator itself — never the block, which the next run overwrites.

<!-- BEGIN GENERATED interop-matrix -->

*Generated by `scripts/interop-matrix.py` from `lab-run.log`, a `scripts/lab.sh` run recorded 2026-12-16. Edit `interop/features.toml` or the source data, then regenerate with `scripts/lab.sh --matrix` — not this block, which `scripts/check.sh` checks against `interop/fixtures/lab-run.log` and overwrites otherwise.*

### Results

| Peer | Version | Flow | Result | Date |
|---|---|---|---|---|
| Kamailio → FreeSWITCH | 6.1.4 (proxy) / 1.10.12 (FreeSWITCH) | register | pass | 2026-12-16 |
| Kamailio → FreeSWITCH | 6.1.4 (proxy) / 1.10.12 (FreeSWITCH) | call | pass | 2026-12-16 |
| Kamailio → FreeSWITCH | 6.1.4 (proxy) / 1.10.12 (FreeSWITCH) | hold and resume | pass | 2026-12-16 |
| Kamailio → FreeSWITCH | 6.1.4 (proxy) / 1.10.12 (FreeSWITCH) | blind transfer | pass | 2026-12-16 |
| Kamailio → FreeSWITCH | 6.1.4 (proxy) / 1.10.12 (FreeSWITCH) | attended transfer | pass | 2026-12-16 |
| Kamailio → FreeSWITCH | 6.1.4 (proxy) / 1.10.12 (FreeSWITCH) | DTMF, RFC 4733 | pass | 2026-12-16 |
| Kamailio → FreeSWITCH | 6.1.4 (proxy) / 1.10.12 (FreeSWITCH) | DTMF, SIP INFO | pass | 2026-12-16 |
| Kamailio → FreeSWITCH | 6.1.4 (proxy) / 1.10.12 (FreeSWITCH) | SRTP | pass | 2026-12-16 |
| Kamailio → FreeSWITCH | 6.1.4 (proxy) / 1.10.12 (FreeSWITCH) | G.729, echoed | pass | 2026-12-16 |
| Kamailio → FreeSWITCH | 6.1.4 (proxy) / 1.10.12 (FreeSWITCH) | MESSAGE, echoed | pass | 2026-12-16 |
| Kamailio → FreeSWITCH | 6.1.4 (proxy) / 1.10.12 (FreeSWITCH) | message waiting indication | pass | 2026-12-16 |
| Kamailio → FreeSWITCH | 6.1.4 (proxy) / 1.10.12 (FreeSWITCH) | DTLS-SRTP, held and resumed | pass | 2026-12-16 |
| Kamailio → FreeSWITCH | 6.1.4 (proxy) / 1.10.12 (FreeSWITCH) | held and resumed, every request compact | pass | 2026-12-16 |
| Kamailio → FreeSWITCH | 6.1.4 (proxy) / 1.10.12 (FreeSWITCH) | SDES on the second line, held, resumed and refreshed by the far end | pass | 2026-12-16 |
| Kamailio → FreeSWITCH | 6.1.4 (proxy) / 1.10.12 (FreeSWITCH) | a challenge for another realm, declined | pass | 2026-12-16 |
| Kamailio → FreeSWITCH | 6.1.4 (proxy) / 1.10.12 (FreeSWITCH) | forked, the second phone answering first | pass | 2026-12-16 |
| Kamailio → FreeSWITCH | 6.1.4 (proxy) / 1.10.12 (FreeSWITCH) | register (C ABI) | pass | 2026-12-16 |
| Kamailio → FreeSWITCH | 6.1.4 (proxy) / 1.10.12 (FreeSWITCH) | call (C ABI) | pass | 2026-12-16 |
| Kamailio → FreeSWITCH | 6.1.4 (proxy) / 1.10.12 (FreeSWITCH) | hold and resume (C ABI) | pass | 2026-12-16 |
| Kamailio → FreeSWITCH | 6.1.4 (proxy) / 1.10.12 (FreeSWITCH) | blind transfer (C ABI) | pass | 2026-12-16 |
| Kamailio → FreeSWITCH | 6.1.4 (proxy) / 1.10.12 (FreeSWITCH) | attended transfer (C ABI) | pass | 2026-12-16 |
| Kamailio → FreeSWITCH | 6.1.4 (proxy) / 1.10.12 (FreeSWITCH) | DTLS-SRTP, held and resumed (C ABI) | pass | 2026-12-16 |
| Kamailio → FreeSWITCH | 6.1.4 (proxy) / 1.10.12 (FreeSWITCH) | held, the application's audio sent on (C ABI) | pass | 2026-12-16 |
| Kamailio → FreeSWITCH | 6.1.4 (proxy) / 1.10.12 (FreeSWITCH) | a server under two realms, both named (C ABI) | pass | 2026-12-16 |
| Kamailio → FreeSWITCH | 6.1.4 (proxy) / 1.10.12 (FreeSWITCH) | a server under two realms, one unnamed, declined (C ABI) | pass | 2026-12-16 |
| Kamailio, routing to three sipral stacks registered at it | 6.1.4 (proxy) | N-way local conference, three calls through the proxy | pass | 2026-12-16 |
| OpenSIPS → FreeSWITCH | 4.0.2 (proxy) / 1.10.12 (FreeSWITCH) | register | pass | 2026-12-16 |
| OpenSIPS → FreeSWITCH | 4.0.2 (proxy) / 1.10.12 (FreeSWITCH) | call | pass | 2026-12-16 |
| OpenSIPS → FreeSWITCH | 4.0.2 (proxy) / 1.10.12 (FreeSWITCH) | hold and resume | pass | 2026-12-16 |
| OpenSIPS → FreeSWITCH | 4.0.2 (proxy) / 1.10.12 (FreeSWITCH) | blind transfer | pass | 2026-12-16 |
| OpenSIPS → FreeSWITCH | 4.0.2 (proxy) / 1.10.12 (FreeSWITCH) | attended transfer | pass | 2026-12-16 |
| OpenSIPS → FreeSWITCH | 4.0.2 (proxy) / 1.10.12 (FreeSWITCH) | DTMF, RFC 4733 | pass | 2026-12-16 |
| OpenSIPS → FreeSWITCH | 4.0.2 (proxy) / 1.10.12 (FreeSWITCH) | DTMF, SIP INFO | pass | 2026-12-16 |
| OpenSIPS → FreeSWITCH | 4.0.2 (proxy) / 1.10.12 (FreeSWITCH) | SRTP | pass | 2026-12-16 |
| OpenSIPS → FreeSWITCH | 4.0.2 (proxy) / 1.10.12 (FreeSWITCH) | G.729, echoed | pass | 2026-12-16 |
| OpenSIPS → FreeSWITCH | 4.0.2 (proxy) / 1.10.12 (FreeSWITCH) | MESSAGE, echoed | pass | 2026-12-16 |
| OpenSIPS → FreeSWITCH | 4.0.2 (proxy) / 1.10.12 (FreeSWITCH) | message waiting indication | pass | 2026-12-16 |
| OpenSIPS → FreeSWITCH | 4.0.2 (proxy) / 1.10.12 (FreeSWITCH) | DTLS-SRTP, held and resumed | pass | 2026-12-16 |
| OpenSIPS → FreeSWITCH | 4.0.2 (proxy) / 1.10.12 (FreeSWITCH) | held and resumed, every request compact | pass | 2026-12-16 |
| OpenSIPS → FreeSWITCH | 4.0.2 (proxy) / 1.10.12 (FreeSWITCH) | register (C ABI) | pass | 2026-12-16 |
| OpenSIPS → FreeSWITCH | 4.0.2 (proxy) / 1.10.12 (FreeSWITCH) | call (C ABI) | pass | 2026-12-16 |
| OpenSIPS → FreeSWITCH | 4.0.2 (proxy) / 1.10.12 (FreeSWITCH) | hold and resume (C ABI) | pass | 2026-12-16 |
| OpenSIPS → FreeSWITCH | 4.0.2 (proxy) / 1.10.12 (FreeSWITCH) | blind transfer (C ABI) | pass | 2026-12-16 |
| OpenSIPS → FreeSWITCH | 4.0.2 (proxy) / 1.10.12 (FreeSWITCH) | attended transfer (C ABI) | pass | 2026-12-16 |
| OpenSIPS → FreeSWITCH | 4.0.2 (proxy) / 1.10.12 (FreeSWITCH) | DTLS-SRTP, held and resumed (C ABI) | pass | 2026-12-16 |
| OpenSIPS → FreeSWITCH | 4.0.2 (proxy) / 1.10.12 (FreeSWITCH) | held, the application's audio sent on (C ABI) | pass | 2026-12-16 |
| Asterisk | 22.10.1 | register | pass | 2026-12-16 |
| Asterisk | 22.10.1 | call | pass | 2026-12-16 |
| Asterisk | 22.10.1 | hold and resume | pass | 2026-12-16 |
| Asterisk | 22.10.1 | blind transfer | pass | 2026-12-16 |
| Asterisk | 22.10.1 | attended transfer | pass | 2026-12-16 |
| Asterisk | 22.10.1 | DTMF, RFC 4733 | pass | 2026-12-16 |
| Asterisk | 22.10.1 | DTMF, SIP INFO | pass | 2026-12-16 |
| Asterisk | 22.10.1 | SRTP | pass | 2026-12-16 |
| Asterisk | 22.10.1 | G.729, echoed | pass | 2026-12-16 |
| Asterisk | 22.10.1 | MESSAGE, echoed | pass | 2026-12-16 |
| Asterisk | 22.10.1 | message waiting indication | pass | 2026-12-16 |
| Asterisk | 22.10.1 | DTMF, RFC 4733, the answer renumbered | pass | 2026-12-16 |
| Asterisk | 22.10.1 | hold with a codec change | pass | 2026-12-16 |
| Asterisk | 22.10.1 | DTLS-SRTP, held and resumed | pass | 2026-12-16 |
| Asterisk | 22.10.1 | held and resumed, every request compact | pass | 2026-12-16 |
| Asterisk | 22.10.1 | inbound, narrowed | pass | 2026-12-16 |
| Asterisk | 22.10.1 | local conference | pass | 2026-12-16 |
| Asterisk | 22.10.1 | one call of two muted on its own | pass | 2026-12-16 |
| Asterisk | 22.10.1 | a hangup while the devices open | pass | 2026-12-16 |
| Asterisk | 22.10.1 | register (C ABI) | pass | 2026-12-16 |
| Asterisk | 22.10.1 | call (C ABI) | pass | 2026-12-16 |
| Asterisk | 22.10.1 | hold and resume (C ABI) | pass | 2026-12-16 |
| Asterisk | 22.10.1 | blind transfer (C ABI) | pass | 2026-12-16 |
| Asterisk | 22.10.1 | attended transfer (C ABI) | pass | 2026-12-16 |
| Asterisk | 22.10.1 | DTMF, RFC 4733 (C ABI) | pass | 2026-12-16 |
| Asterisk | 22.10.1 | DTMF, SIP INFO (C ABI) | pass | 2026-12-16 |
| Asterisk | 22.10.1 | SRTP (C ABI) | pass | 2026-12-16 |
| Asterisk | 22.10.1 | hold with a codec change (C ABI) | pass | 2026-12-16 |
| Asterisk | 22.10.1 | MESSAGE, echoed (C ABI) | pass | 2026-12-16 |
| Asterisk | 22.10.1 | message waiting indication (C ABI) | pass | 2026-12-16 |
| Asterisk | 22.10.1 | G.729, echoed (C ABI) | pass | 2026-12-16 |
| Asterisk | 22.10.1 | DTLS-SRTP, held and resumed (C ABI) | pass | 2026-12-16 |
| Asterisk | 22.10.1 | held, the application's audio sent on (C ABI) | pass | 2026-12-16 |
| Asterisk | 22.10.1 | local conference (C ABI) | pass | 2026-12-16 |
| Asterisk | 22.10.1 | Python agent example | pass | 2026-12-16 |
| Asterisk | 22.10.1 | a REGISTER rewritten by the message hook, read on the wire | pass | 2026-12-16 |
| Asterisk | 22.10.1 | headless socket agent example | pass | 2026-12-16 |
| Asterisk | 22.10.1 | Kotlin agent example | pass | 2026-12-16 |
| Asterisk | 22.10.1 | .NET agent example | pass | 2026-12-16 |
| Asterisk | 22.10.1 | the bridge to a voice agent, called by Asterisk | pass | 2026-12-16 |
| Asterisk | 22.10.1 | a REFER from outside any call, referraloff (C ABI) | pass | 2026-12-16 |
| Asterisk | 22.10.1 | a REFER from outside any call, referral (C ABI) | pass | 2026-12-16 |
| Asterisk | 22.10.1 | SDES required by the account (C ABI) | pass | 2026-12-16 |
| Asterisk | 22.10.1 | DTLS-SRTP required by the account (C ABI) | pass | 2026-12-16 |
| Asterisk | 22.10.1 | SRTP off on the account (C ABI) | pass | 2026-12-16 |
| Kamailio → FreeSWITCH | 6.1.4 (proxy) / 1.10.12 (FreeSWITCH) | SDES required by the account (C ABI) | pass | 2026-12-16 |
| Kamailio → FreeSWITCH | 6.1.4 (proxy) / 1.10.12 (FreeSWITCH) | DTLS-SRTP required by the account (C ABI) | pass | 2026-12-16 |
| Kamailio → FreeSWITCH | 6.1.4 (proxy) / 1.10.12 (FreeSWITCH) | SRTP off on the account (C ABI) | pass | 2026-12-16 |
| sipral, C ABI to C ABI (STIR/SHAKEN) | n/a | a signed call, verified and carried (C ABI) | pass | 2026-12-16 |
| sipral, C ABI to C ABI (STIR/SHAKEN) | n/a | an unsigned call, refused by a strict account (C ABI) | pass | 2026-12-16 |
| sipral, C ABI to C ABI (STIR/SHAKEN) | n/a | a call signed by a certificate nobody trusts, refused (C ABI) | pass | 2026-12-16 |
| Asterisk | 22.10.1 | a call moved to another address | pass | 2026-12-16 |
| Asterisk | 22.10.1 | SIP over a WebSocket | pass | 2026-12-16 |
| Asterisk | 22.10.1 | a call each way on Asterisk's WebRTC line, over UDP | pass | 2026-12-16 |
| Asterisk | 22.10.1 | a call each way on Asterisk's WebRTC line, over a WebSocket | pass | 2026-12-16 |
| Kamailio → FreeSWITCH | 6.1.4 (proxy) / 1.10.12 (FreeSWITCH) | a call on a WebRTC line to FreeSWITCH | pass | 2026-12-16 |
| baresip (phone to phone, via Kamailio) | 4.11.0 (baresip) / 6.1.4 (proxy) | call | pass | 2026-12-16 |
| baresip (phone to phone, via Kamailio) | 4.11.0 (baresip) / 6.1.4 (proxy) | hold and resume | pass | 2026-12-16 |
| baresip (phone to phone, via Kamailio) | 4.11.0 (baresip) / 6.1.4 (proxy) | SRTP, phone to phone | pass | 2026-12-16 |
| baresip (phone to phone, via Kamailio) | 4.11.0 (baresip) / 6.1.4 (proxy) | DTLS-SRTP, phone to phone | pass | 2026-12-16 |
| baresip (phone to phone, via Kamailio) | 4.11.0 (baresip) / 6.1.4 (proxy) | DTMF, RFC 4733 | pass | 2026-12-16 |
| baresip (phone to phone, via Kamailio) | 4.11.0 (baresip) / 6.1.4 (proxy) | DTMF, SIP INFO | pass | 2026-12-16 |
| baresip (phone to phone, via Kamailio) | 4.11.0 (baresip) / 6.1.4 (proxy) | call (C ABI) | pass | 2026-12-16 |
| baresip (phone to phone, via Kamailio) | 4.11.0 (baresip) / 6.1.4 (proxy) | hold and resume (C ABI) | pass | 2026-12-16 |
| baresip (phone to phone, via Kamailio) | 4.11.0 (baresip) / 6.1.4 (proxy) | SRTP, phone to phone (C ABI) | pass | 2026-12-16 |
| baresip (phone to phone, via Kamailio) | 4.11.0 (baresip) / 6.1.4 (proxy) | DTLS-SRTP, phone to phone (C ABI) | pass | 2026-12-16 |
| Asterisk, from behind a NAT (STUN) | 22.10.1 | behind a NAT, through STUN (C ABI) | pass | 2026-12-16 |
| Asterisk, from behind a NAT (STUN) | 22.10.1 | called behind a NAT, through STUN (C ABI) | pass | 2026-12-16 |
| Asterisk, from behind a NAT (STUN) | 22.10.1 | moved behind a NAT, at a registrar that rewrites Contacts (C ABI) | pass | 2026-12-16 |
| Asterisk, behind the lab's RFC 8599 push gateway | 22.10.1 (Asterisk) | woken by a push, the call matched by its Call-ID (C ABI) | pass | 2026-12-16 |
| Asterisk, behind the lab's RFC 8599 push gateway | 22.10.1 (Asterisk) | woken by a push to a token several accounts share, announced on the one it named (C ABI) | pass | 2026-12-16 |
| Asterisk, behind the lab's RFC 8599 push gateway | 22.10.1 (Asterisk) | woken by a push, the call matched by its caller (C ABI) | pass | 2026-12-16 |
| Asterisk, behind the lab's RFC 8599 push gateway | 22.10.1 (Asterisk) | a MESSAGE held for a sleeping phone until it refreshed (C ABI) | pass | 2026-12-16 |
| Asterisk, behind the lab's RFC 8599 push gateway | 22.10.1 (Asterisk) | a push that never arrives, the INVITE answered 480 (C ABI) | pass | 2026-12-16 |
| Asterisk, behind the lab's RFC 8599 push gateway | 22.10.1 (Asterisk) | a push answered late, the announced call reported missing (C ABI) | pass | 2026-12-16 |
| Asterisk, from behind a NAT (STUN) | 22.10.1 | called 330 s after registering, the keep-alive holding the NAT open (C ABI) | pass | 2026-12-16 |
| Asterisk, from behind a NAT (STUN) | 22.10.1 | registered behind a NAT that forgets every mapping, then called (C ABI) | pass | 2026-12-16 |
| Asterisk, from behind a NAT (STUN) | 22.10.1 | registered behind a NAT that moves the signalling socket, then called (C ABI) | pass | 2026-12-16 |
| Asterisk, from behind a NAT (STUN) | 22.10.1 | in a call behind a NAT that forgets, then moves, its mappings (C ABI) | pass | 2026-12-16 |
| headless agent (ICE-lite) | n/a | ICE required, against 172.18.0.5 | pass | 2026-12-16 |
| Asterisk | 22.10.1 | ICE-lite, Asterisk's ICE calling in | pass | 2026-12-16 |
| headless agent (ICE-lite) | n/a | ICE required, against 172.18.0.5 (C ABI) | pass | 2026-12-16 |
| sipral, self-to-self (each behind its own NAT) | n/a | full ICE through two NATs, calling | pass | 2026-12-16 |
| sipral, self-to-self through Kamailio (each behind its own NAT) | 6.1.4 (proxy) | regular, half and full trickle ICE through the proxy and two NATs | pass | 2026-12-16 |
| Asterisk | 22.10.1 | half trickle to an ICE agent that does not trickle | pass | 2026-12-16 |
| sipral, self-to-self (each behind its own NAT) | n/a | full ICE through two NATs, calling, blocked without TURN | pass | 2026-12-16 |
| sipral, self-to-self (each behind its own NAT) | n/a | full ICE through two NATs, calling, via TURN | pass | 2026-12-16 |
| sipral, self-to-self (each behind its own NAT) | n/a | full ICE through two NATs, calling, blocked without TURN (C ABI) | pass | 2026-12-16 |
| sipral, self-to-self (each behind its own NAT) | n/a | full ICE through two NATs, calling, via TURN (C ABI) | pass | 2026-12-16 |
| sipral, self-to-self (each behind its own NAT) | n/a | full ICE through two NATs, calling, via TURN, caller relay only (C ABI) | pass | 2026-12-16 |
| sipral, self-to-self (each behind its own NAT) | n/a | forked to two phones behind a NAT, relayed, calling, via TURN | pass | 2026-12-16 |
| sipral, self-to-self (each behind its own NAT) | n/a | a relay past its credential's expiry, the next relay on the next credential (C ABI) | pass | 2026-12-16 |
| Asterisk | 22.10.1 | agent.py over TLS | pass | 2026-12-16 |
| Asterisk | 22.10.1 | Agent.kt over TLS | pass | 2026-12-16 |
| Asterisk | 22.10.1 | Sipral.Sample.Agent over TLS | pass | 2026-12-16 |
| Asterisk | 22.10.1 | a certificate pinned by its SHA-256 fingerprint, over TLS | pass | 2026-12-16 |
| Asterisk | 22.10.1 | another certificate's fingerprint pinned, refused | pass | 2026-12-16 |
| Asterisk | 22.10.1 | two accounts in one stack, UDP through Kamailio and TLS to Asterisk | pass | 2026-12-16 |
| Asterisk | 22.10.1 | SIP over a secure WebSocket | pass | 2026-12-16 |
| Chrome with JsSIP, through Asterisk (secure WebSocket) | Chrome 159.0.8154.59, JsSIP 3.13.9 / 22.10.1 (Asterisk) | a call each way with a browser through asterisk | pass | 2026-12-16 |
| Firefox with JsSIP, through Asterisk (secure WebSocket) | Firefox 162.0, JsSIP 3.13.9 / 22.10.1 (Asterisk) | a call each way with a browser through asterisk | pass | 2026-12-16 |
| WebKit with JsSIP, through Asterisk (secure WebSocket) | WebKit of Playwright 1.65.2, JsSIP 3.13.9 / 22.10.1 (Asterisk) | a call each way with a browser through asterisk | pass | 2026-12-16 |
| Chrome with JsSIP, through Kamailio (WebSocket, media end to end) | Chrome 159.0.8154.59, JsSIP 3.13.9 / 6.1.4 (proxy) | a call each way with a browser through kamailio | pass | 2026-12-16 |
| Firefox with JsSIP, through Kamailio (WebSocket, media end to end) | Firefox 162.0, JsSIP 3.13.9 / 6.1.4 (proxy) | a call each way with a browser through kamailio | pass | 2026-12-16 |
| WebKit with JsSIP, through Kamailio (WebSocket, media end to end) | WebKit of Playwright 1.65.2, JsSIP 3.13.9 / 6.1.4 (proxy) | a call each way with a browser through kamailio | pass | 2026-12-16 |
| Asterisk | 22.10.1 | a challenged INVITE past 1300 bytes, taken over TCP | pass | 2026-12-16 |
| Asterisk | 22.10.1 | a challenged INVITE past 1300 bytes, trimmed to one SDES suite over UDP | pass | 2026-12-16 |
| Asterisk | 22.10.1 | a challenged INVITE past 1300 bytes, nothing to trim, ended with the limit named | pass | 2026-12-16 |
| Asterisk | 22.10.1 | a challenged INVITE past 1300 bytes, sent over UDP anyway | pass | 2026-12-16 |
| Asterisk | 22.10.1 | best-effort SRTP to an endpoint with SRTP off | pass | 2026-12-16 |
| Asterisk | 22.10.1 | best-effort SRTP to an endpoint with SDES on | pass | 2026-12-16 |
| Asterisk | 22.10.1 | a registrar named by its host name, located by its A record through the lab's DNS | pass | 2026-12-16 |
| Asterisk | 22.10.1 | a server named by a domain, located by an SRV record from the application's resolver | pass | 2026-12-16 |
| Asterisk | 22.10.1 | failover between two servers | pass | 2026-12-16 |
| FreeSWITCH | 1.10.12 | failover between two servers | pass | 2026-12-16 |
| Asterisk | 22.10.1 | P-Asserted-Identity | pass | 2026-12-16 |
| Asterisk | 22.10.1 | the media moved straight between the two stacks by the PBX's re-INVITE | pass | 2026-12-16 |
| Asterisk | 22.10.1 | Diversion | pass | 2026-12-16 |
| Asterisk | 22.10.1 | a 302 followed by the stack | pass | 2026-12-16 |
| FreeSWITCH | 1.10.12 | P-Asserted-Identity | pass | 2026-12-16 |
| FreeSWITCH | 1.10.12 | Diversion | pass | 2026-12-16 |
| FreeSWITCH | 1.10.12 | a 302 followed by the stack | pass | 2026-12-16 |
| a SIP-I carrier gateway scripted from ITU-T Q.763, not a carrier's trunk | n/a | a carrier gateway's calls, the ISUP beside the SDP both ways (C ABI) | pass | 2026-12-16 |
| OpenSSL (DTLS-SRTP alone, no SIP) | Debian 13's package | Sipral client, OpenSSL server, SRTP_AES128_CM_HMAC_SHA1_80 | pass | 2026-12-16 |
| OpenSSL (DTLS-SRTP alone, no SIP) | Debian 13's package | OpenSSL client, Sipral server, SRTP_AES128_CM_HMAC_SHA1_80 | pass | 2026-12-16 |
| OpenSSL (DTLS-SRTP alone, no SIP) | Debian 13's package | Sipral client, OpenSSL server, SRTP_AES128_CM_HMAC_SHA1_32 | pass | 2026-12-16 |
| OpenSSL (DTLS-SRTP alone, no SIP) | Debian 13's package | Sipral client, OpenSSL server, SRTP_AEAD_AES_128_GCM | pass | 2026-12-16 |
| OpenSSL (DTLS-SRTP alone, no SIP) | Debian 13's package | OpenSSL client, Sipral server, SRTP_AEAD_AES_256_GCM | pass | 2026-12-16 |
| OpenSSL (DTLS-SRTP alone, no SIP) | Debian 13's package | OpenSSL client offering two, Sipral server choosing its own preference | pass | 2026-12-16 |
| OpenSSL (DTLS-SRTP alone, no SIP) | Debian 13's package | Sipral client, OpenSSL server with a certificate the signalling did not name | pass | 2026-12-16 |
| OpenSSL (DTLS-SRTP alone, no SIP) | Debian 13's package | OpenSSL client with a certificate the signalling did not name, Sipral server | pass | 2026-12-16 |
| OpenSSL (DTLS-SRTP alone, no SIP) | Debian 13's package | Sipral client offering SHA1_80, OpenSSL server taking only AEAD_AES_128_GCM | pass | 2026-12-16 |
| OpenSSL (DTLS-SRTP alone, no SIP) | Debian 13's package | OpenSSL client offering only SHA1_32, Sipral server taking only SHA1_80 | pass | 2026-12-16 |
| OpenSSL (DTLS-SRTP alone, no SIP) | Debian 13's package | OpenSSL client speaking DTLS 1.0 only, Sipral server | pass | 2026-12-16 |
| OpenSSL (DTLS-SRTP alone, no SIP) | Debian 13's package | Sipral client, OpenSSL server speaking DTLS 1.0 only | pass | 2026-12-16 |
| FusionPBX → FreeSWITCH | 5.6.5 (FusionPBX) / 1.10.12 (FreeSWITCH) | register | pass | 2026-12-16 |
| FusionPBX → FreeSWITCH | 5.6.5 (FusionPBX) / 1.10.12 (FreeSWITCH) | call | pass | 2026-12-16 |
| FusionPBX → FreeSWITCH | 5.6.5 (FusionPBX) / 1.10.12 (FreeSWITCH) | hold and resume | pass | 2026-12-16 |
| FusionPBX → FreeSWITCH | 5.6.5 (FusionPBX) / 1.10.12 (FreeSWITCH) | blind transfer | pass | 2026-12-16 |
| FusionPBX → FreeSWITCH | 5.6.5 (FusionPBX) / 1.10.12 (FreeSWITCH) | attended transfer | pass | 2026-12-16 |
| FusionPBX → FreeSWITCH | 5.6.5 (FusionPBX) / 1.10.12 (FreeSWITCH) | DTMF, RFC 4733 | pass | 2026-12-16 |
| FusionPBX → FreeSWITCH | 5.6.5 (FusionPBX) / 1.10.12 (FreeSWITCH) | DTMF, SIP INFO | pass | 2026-12-16 |
| FusionPBX → FreeSWITCH | 5.6.5 (FusionPBX) / 1.10.12 (FreeSWITCH) | SRTP | pass | 2026-12-16 |
| FusionPBX → FreeSWITCH | 5.6.5 (FusionPBX) / 1.10.12 (FreeSWITCH) | G.729, echoed | pass | 2026-12-16 |
| FusionPBX → FreeSWITCH | 5.6.5 (FusionPBX) / 1.10.12 (FreeSWITCH) | MESSAGE, echoed | pass | 2026-12-16 |
| FusionPBX → FreeSWITCH | 5.6.5 (FusionPBX) / 1.10.12 (FreeSWITCH) | message waiting indication | pass | 2026-12-16 |
| FusionPBX → FreeSWITCH | 5.6.5 (FusionPBX) / 1.10.12 (FreeSWITCH) | DTLS-SRTP, held and resumed | pass | 2026-12-16 |
| FusionPBX → FreeSWITCH | 5.6.5 (FusionPBX) / 1.10.12 (FreeSWITCH) | held and resumed, every request compact | pass | 2026-12-16 |
| FusionPBX → FreeSWITCH | 5.6.5 (FusionPBX) / 1.10.12 (FreeSWITCH) | a call to FusionPBX's own echo | pass | 2026-12-16 |
| a listener that never answers, over a link that drops fragments | n/a | field failures: fragments dropped, a silent and a dark connection (C ABI) | pass | 2026-12-16 |
| sipral, self-to-self (each behind its own NAT) | n/a | STUN failover, the first server dead, C calling and Rust answering | pass | 2026-12-16 |
| Kamailio → FreeSWITCH | 6.1.4 | register, over a bad link (lossy) | pass | 2026-12-16 |
| Kamailio → FreeSWITCH | 6.1.4 | call, over a bad link (lossy) | pass | 2026-12-16 |
| Kamailio → FreeSWITCH | 6.1.4 | register, over a bad link (mobile) | pass | 2026-12-16 |
| Kamailio → FreeSWITCH | 6.1.4 | call, over a bad link (mobile) | pass | 2026-12-16 |
| Kamailio → FreeSWITCH | 6.1.4 | register, over a bad link (satellite) | pass | 2026-12-16 |
| Kamailio → FreeSWITCH | 6.1.4 | call, over a bad link (satellite) | pass | 2026-12-16 |
| Kamailio → FreeSWITCH | 6.1.4 | register, over a bad link (blackout) | pass | 2026-12-16 |
| Kamailio → FreeSWITCH | 6.1.4 | call, over a bad link (blackout) | pass | 2026-12-16 |
| Carrier A | — | — | untested | — |
| Carrier B | — | — | untested | — |
| Commercial SBC | — | — | untested | — |
| 3CX | — | — | untested | — |
| Teams Direct Routing | — | — | untested | — |
| AudioCodes | — | — | untested | — |
| Ribbon | — | — | untested | — |

### Feature status

| Feature | Implemented | Unit-tested | Interop-tested |
|---|---|---|---|
| Registration and refresh | yes | yes | yes |
| Call setup and teardown | yes | yes | yes |
| Hold and resume | yes | yes | yes |
| Blind transfer | yes | yes | yes |
| Attended transfer | yes | yes | yes |
| REFER from outside any call (RFC 3515 §4.1), off unless asked for | yes | yes | yes |
| DTMF, RFC 4733 | yes | yes | yes |
| DTMF, SIP INFO | yes | yes | yes |
| SRTP (SDES) | yes | yes | yes |
| DTLS-SRTP | yes | yes | yes |
| DTLS-SRTP keying material identical to OpenSSL's (RFC 5764 §4.2), both roles | yes | yes | yes |
| DTLS-SRTP refused: wrong fingerprint, no common profile, DTLS 1.0 | yes | yes | yes |
| Codec change while held | yes | yes | yes |
| SIP MESSAGE | yes | yes | yes |
| Message waiting indication | yes | yes | yes |
| Forked call, the second phone answering first | yes | yes | yes |
| Local conference (three-party mix) | yes | yes | yes |
| G.729 (Annex A), offered when named | yes | yes | yes |
| Narrowed inbound offer | yes | yes | yes |
| Python binding | yes | yes | yes |
| Bad-network resilience (audio quality gate) | yes | yes | yes |
| STUN (RFC 5389), from behind a NAT | yes | yes | yes |
| ICE-lite (RFC 8445 §2.5), harness and Asterisk | yes | yes | yes |
| ICE (RFC 8445, full agent role) | yes | yes | yes |
| TURN relay (RFC 8656) | yes | yes | yes |
| G.729 Annex B (SID/DTX) | yes | yes | n/a |
| Headless socket agent | yes | yes | yes |
| Swift binding | yes | yes | not yet |
| Kotlin binding | yes | yes | yes |
| .NET binding | yes | yes | yes |
| PipeWire audio backend | yes | yes | n/a |
| WASAPI audio backend | yes | yes | n/a |
| Call surviving a change of its own address | yes | yes | yes |
| Registrar keep-alive holding a filtering NAT open | yes | yes | yes |
| Field failures: a request too large for a datagram over TCP, a silent connection ended at Timer B | yes | yes | yes |
| STUN server failover | yes | yes | yes |
| A NAT that forgets or moves its mappings, registered and in a call | yes | yes | yes |
| A TURN credential that expires, replaced without recreating the stack | yes | yes | yes |
| SRTP policy per account (SDES required, DTLS-SRTP required, off) | yes | yes | yes |
| STIR/SHAKEN (RFC 8224, RFC 8588), signed and verified | yes | yes | yes |
| SIP over TCP and TLS through the four idiomatic layers | yes | yes | yes |
| A challenged request past the datagram limit: over TCP, trimmed, or ended with the limit named | yes | yes | yes |
| A request past the datagram limit sent over UDP anyway, when the deployment allows it | yes | yes | yes |
| SRTP best effort (SDES offered on RTP/AVP) | yes | yes | yes |
| TLS trust pinned to one certificate's fingerprint | yes | yes | yes |
| Accounts on different transports in one stack (UDP, and TLS on a connection of its own) | yes | yes | yes |
| A call's own mute, gain and meter in the audio engine | yes | yes | yes |
| A server named by a name, located by RFC 3263 | yes | yes | yes |
| Networking run by the library for a C program: sockets, TLS, NAPTR and SRV | yes | yes | not yet |
| A call hung up while its devices open, with nothing waiting for the open | yes | yes | yes |
| Requests written in the compact form (RFC 3261 §7.3.3) | yes | yes | yes |
| A far end's hold, resume and refresh answered on the SDES line in force | yes | yes | yes |
| The password answers only its own server's realm | yes | yes | yes |
| The realms a password answers, named for a server under two, and a decline said | yes | yes | yes |
| What a party this end holds is sent: silence, or the application's audio | yes | yes | yes |
| Local conference of N calls, each on its own codec | yes | yes | yes |
| Caller identity and diversion read from the INVITE | yes | yes | yes |
| A 3xx redirect followed, when the call asks for it | yes | yes | yes |
| SIP over WebSocket, the connection made by the stack (RFC 7118) | yes | yes | yes |
| A PBX WebRTC line: UDP/TLS/RTP/SAVPF, DTLS-SRTP, ICE and BUNDLE (RFC 8843) | yes | yes | yes |
| A call each way with a browser over a SIP WebSocket, trickle ICE (RFC 8838, RFC 8840) | yes | yes | yes |
| A PBX line bridged to a voice agent that answers SIP | yes | yes | yes |
| The far end's media moved by the PBX's re-INVITE (direct media) | yes | yes | yes |
| Trickle ICE (RFC 8838, RFC 8840): regular, half and full, and half trickle to an agent that does not | yes | yes | yes |
| A phone that moves behind a NAT, registered and called again at its new binding | yes | yes | yes |
| Push notifications (RFC 8599): a sleeping phone woken and its call matched, on one account or the one of several a shared token named, a MESSAGE held, a lost and a late push | yes | yes | yes |
| SIP-I: the ISUP beside the SDP (ITU-T Q.763, RFC 3204), both ways | yes | yes | yes |
| A hook that reads and rewrites any SIP message on its way in or out | yes | yes | yes |

<!-- END GENERATED interop-matrix -->

### A live PBX

The container lab runs every server on its defaults. Once, on 29 September
2026, the same tree (ABI 0.32) also ran against a live FreePBX 16 demo system
— Asterisk 18.9-cert13, `chan_pjsip` as FreePBX writes it: `direct_media`,
`rtp_symmetric`, `rewrite_contact` and `send_pai` on every extension, RFC 4733
digits, SDES on some extensions and not others, SIP over UDP on a port other
than 5060. Each stack ran in a container on the PBX host's own network and
registered as one of its existing extensions, so nothing stood between the
two but the PBX; a few calls, no load, no impairment. It is not in the matrix
above, which a run of `scripts/lab.sh` regenerates; it is recorded here.

| Flow | Driven by | Result |
|---|---|---|
| register, and the binding given back | Rust harness | pass |
| call out, to an extension where the Python layer's agent answered and echoed | Rust harness | pass: 101 frames sent, 91 back, 60 audible, MOS-LQ 4.4 |
| hold and resume | Rust harness | pass |
| blind transfer, and attended, the agent handed to a feature code that speaks and hangs up | Rust harness | pass, both; the agent heard 446 and 398 frames after it was handed over, and the PBX ended its call |
| call in: the PBX originates a call that plays a prompt | Python layer's agent | pass: 1507 packets received, 1500 sent back |
| DTMF: the PBX originates a call that sends `1`, `2`, `#` (RFC 4733) | Python layer's agent | pass: the three digits read, and the call hung up on `#` |
| the caller's identity the PBX asserts, with the PBX as the account's trusted peer | Python layer, `CallerIdentity` | pass: `trusted`, `P-Asserted-Identity` the calling extension, with the display name the PBX holds for it, not one the caller sent |
| SDES required, to the echo feature code | Python layer | pass: `AES_CM_128_HMAC_SHA1_80`, encrypted, 422 packets received |

Only the Python layer's agent ran there; the Kotlin, .NET and Swift agents
ran the same day in the container lab above. One thing this run found that the
lab does not show: offering both of the account's SDES suites, the INVITE was
1048 bytes, the PBX challenged it, and with the credentials added it passed
RFC 3261 §18.1.1's 1300. The stack then asked for a stream transport
(`SIPRAL_EVENT_KIND_TRANSPORT_WANTED`), the Python layer signalling over UDP
has none to bind, and the call waited with nothing on the wire and no end
reported. This PBX listens for TCP on another port than for UDP, so a
connection to the same address would not have reached it either. Offering one
suite, the challenged INVITE was 1239 bytes, and the call above passed.

What the stack does about it now: each idiomatic layer signalling over UDP
answers the event itself with a TCP connection (`stream_fallback`, on by
default), to the address the event names or to `stream_server` — here the
PBX's TCP port — and the held retry goes on it. Where no connection can be
had, the INVITE goes again over UDP with `AES_CM_128_HMAC_SHA1_80` alone, which
this PBX answers, and what still does not fit ends with a 513 naming the limit
rather than waiting. The container lab's `datagram` step runs all three.

On 30 September 2026 the same PBX was run again with that in, the same way:
the Python layer, from containers on the PBX host's network, through the lab's
datagram caller (`interop/datagram/caller.py`, which sends a tone and counts
the packets each way) to the echo feature code, and the example agent
registered as an extension for the calls the PBX placed. Nothing was left
registered afterwards.

| Flow | Result |
|---|---|
| SDES offering both suites, challenged, with TCP allowed (`stream_server` at the PBX's TCP port) | pass: the answer to the challenge was 1338 bytes and went over TCP; the call was held 50 s in — past the first keep-alive ping on the connection, which this Asterisk does not answer either — resumed and hung up, both re-INVITEs, their ACKs and the BYE over that connection; 2753 packets sent, 2724 received |
| the same with TCP not allowed (`stream_fallback` off) | pass: the stream refused at once, the INVITE sent again over UDP with `AES_CM_128_HMAC_SHA1_80` alone, 1240 bytes; held, resumed and hung up; 501 packets sent, 496 received |
| one suite and a 250-character display name, TCP not allowed: nothing to trim | pass: ended within a second as `UNREACHABLE`, status and cause 513, "request of 1493 bytes is over the 1300-byte datagram limit" |
| a call out with no SRTP | pass: held, resumed, hung up; 501 packets sent, 495 received |
| call in: the PBX originates a call that plays a prompt | pass: 1513 packets received, 1509 sent back |
| DTMF: the PBX originates a call that sends `1`, `2`, `#` (RFC 4733) | pass: the three digits read and the call hung up on `#`. In the first attempt the PBX hung up as it sent `#`, and the agent printed `1` and `2` only; with the PBX waiting two seconds after `#`, it read all three |

On 1 October 2026 the tree that freezes the C ABI (0.33, every binding
regenerated) ran the same short set against the same PBX, the same way: the
Python layer in a container on the PBX host's network, the library built on
that host from this tree, the datagram caller to the echo feature code and the
example agent registered as an extension. Nothing was left registered
afterwards.

| Flow | Result |
|---|---|
| SDES offering both suites, challenged, with TCP allowed (`stream_server` at the PBX's TCP port) | pass: the answer to the challenge was 1338 bytes and went over TCP; held 50 s in, past the first keep-alive ping, resumed and hung up, the three INVITEs, their ACKs and the BYE over that connection; 2751 packets sent, 2728 received |
| a call out with no SRTP | pass: held, resumed, hung up; 500 packets sent, 495 received |
| register, and the binding given back | pass: one contact while registered, none afterwards |
| call in: the PBX originates a call that plays a prompt | pass: 1513 packets received, 1509 sent back, none lost |
| DTMF: the PBX originates a call that sends `1`, `2`, `#` (RFC 4733), waiting after `#` | pass: the three digits read and the call hung up on `#` |

Later the same day the tree at ABI 0.34 ran against the same PBX, the same
way, with the PBX's configuration untouched: the Python layer's datagram
caller in a container on the PBX host's network, the library built on that
host from this tree, every call to the echo feature code, from the
extensions the earlier runs used. One extension requires SDES
(`media_encryption=sdes`, not optimistic); the others have no SRTP. Nothing
was left registered afterwards.

| Flow | Result |
|---|---|
| registered, a 25 s keep-alive on the account; Opus, PCMU and PCMA offered; digits sent 15 s in, as named events | pass: the offer carried `telephone-event/48000` and `telephone-event/8000`, the PBX answered PCMU with `telephone-event/8000`; the `1` reached the PBX while its prompt played, which it took as the key that starts the echo, and the `2` came back from the echo as a named event; held 60 s in, resumed and hung up, 3156 packets sent and 3133 received; two keep-alives seen on the wire as 4-byte datagrams of CRLF CRLF to the PBX's port, 22.5 s apart (each interval is drawn between 80 and 100 % of the 25 s) |
| SDES offering both suites, challenged, with TCP allowed (`stream_server` at the PBX's TCP port) | pass: the answer to the challenge was 1391 bytes and went over TCP; held 45 s in, past the first keep-alive ping, resumed and hung up, the three INVITEs, their ACKs and the BYE over that connection; 2505 packets sent, 2495 received |
| one suite and a 250-character display name, TCP not allowed, UDP past the limit allowed up to 1600 bytes (`datagram_without_stream_bytes`) | pass: the answer to the challenge went over UDP as one datagram of 1546 bytes, the call came up keyed, was held, resumed and hung up; 301 packets sent, 294 received |
| the same, UDP past the limit not allowed | pass: ended at once as `UNREACHABLE`, status and cause 513, "request of 1546 bytes is over the 1300-byte datagram limit of RFC 3261 section 18.1.1, and no stream transport carried it" |
| SRTP best effort (SDES offered on `RTP/AVP`), to the extension that requires SDES and to one with no SRTP | pass: the first answered with a key and the call ran `AES_CM_128_HMAC_SHA1_80`; the second answered without one and the call ran plain; both held, resumed and hung up rather than refused |
| the registrar named by the PBX's host name and port (`server_uri`, so its A record) | pass: on the PBX host that name resolves to its loopback address, and the account was located there, registered, called the echo and unregistered — a loopback contact to a loopback registrar, which the reachability rule lets through |
| TLS to the PBX's TLS port, trusting its certificate by its SHA-256 fingerprint alone (`TlsTrust.pinned`) | pass: the PBX presents a certificate a public authority issued for its name; pinned by its fingerprint, the account registered over TLS and called the echo; pinned to another fingerprint, every connection was refused as untrusted and nothing registered |

That evening the tree at ABI 0.35 ran against the same PBX, the same way and
with its configuration untouched: the library and the Rust harness built on
the PBX host from this tree, each run in a container on the host's network,
every call to the echo test, from three of the extensions the earlier runs
used, none of them with SRTP. The echo test plays a prompt and starts
echoing on a key, so each call sent `1` as a named event first. Nothing was
left registered afterwards.

| Flow | Driven by | Result |
|---|---|---|
| two lines in one stack: one extension on the stack's UDP socket to the PBX's UDP port, another on a TLS connection of its own (`stream_protocol`) to its TLS port, pinned to the certificate it presents by its SHA-256 fingerprint (`interop/lines/caller.py`) | Python layer | pass: both registered at once, the PBX holding the second contact with `transport=TLS`; a call up on each together for 12 s, 603 packets sent and 560 received on the UDP line, 605 and 561 on the TLS one, 372 and 375 frames audible; both hung up and both bindings taken back |
| one call of two muted on its own: two calls from one extension, both carried by the audio engine over its fake devices with a tone into the microphone, the first muted with its own per-call mute for five seconds and then unmuted (`callmute`, `SIPRAL_ECHO_EXTENSION` the echo test, `SIPRAL_ECHO_KEY=1`) | Rust harness | pass, twice: while muted, its echo read silence in every reading (loudest 0) while the other call's echo carried the tone in every half second (loudest 8931); unmuted, its echo carried the tone in every half second too; 449 packets sent on each call |
| a plain call with digits: registered, Opus, PCMU and PCMA offered, `1` and `2` sent as named events 3 s in, held 12 s in, resumed and hung up | Python layer's datagram caller | pass: PCMU, unencrypted; the `1` started the echo and the `2` came back from it as a named event; 952 packets sent and 947 received |

Read the second row with the fake loudspeaker in mind: it queues nothing, so
the engine pulls each call at twice the frame rate and every other frame it
plays is the jitter buffer's own. Against this PBX, which sends in bursts,
the call just unmuted carried the tone in about half of its 100 ms readings
where the other carried it in nearly all; each of its half seconds still
had the tone in it. Against the container lab's Asterisk both read the tone
in every reading.

On 2 October 2026 the tree that writes an oversize request compact, keeps
the account's password to its own server's realm and opens the audio
devices off the stack's lock (still ABI 0.35) ran against the same PBX, the
same way and with its configuration untouched: the library and the Rust
harness built on the second lab machine from this tree, run in one
container on the PBX host's network, from four of the extensions the
earlier runs used — the one that requires SDES and three with no SRTP.
Nothing was left registered afterwards.

| Flow | Driven by | Result |
|---|---|---|
| register, the password answering only the realm the PBX first challenged with | Rust harness | pass: five challenges in the run, every one for the realm `asterisk` and each answered — the REGISTERs and the INVITEs of the two calls below — and the binding given back |
| a call held and resumed with every request written compact (RFC 3261 §7.3.3), to the echo test | Rust harness | pass: 12 of 12 requests compact, the challenged INVITE and the ACK of its 401 among them; held, resumed, 105 packets sent and 102 back |
| SRTP best effort with four codecs (Opus, PCMU, PCMA, G.722) from the extension that requires SDES, TCP not allowed, registered first, digits sent as named events, to the echo test | Python layer's datagram caller | pass: the first INVITE went in full at 1100 bytes; the answer to the challenge, 1389 bytes in full (the 1100 and a 289-byte `Authorization`), went over UDP compact and without its `Allow` at 1239 bytes, and no stream was asked for; the PBX took `AES_CM_128_HMAC_SHA1_80`, the second of the two lines offered; PCMU; the `1` started the echo and the `2` came back from it; held, resumed and hung up, 753 packets sent and 749 received |
| an SDES call through the PBX from the extension that requires SDES to one with no SRTP, a Python stack at each end: held and resumed by the far extension, then by this end, three seconds after each | Python layer | pass: on the SDES leg the PBX took the second line, `AES_CM_128_HMAC_SHA1_80`, and answered this end's own hold and resume on it; 150 frames went each way in each three seconds, talking, held by the far end, resumed by it, held here and resumed here; the BYE was on the wire 40 ms after the hangup was asked |
| a call hung up while its devices open (fakes taking a second for each half of one duplex unit), to the echo test | Rust harness | pass: attach 0 ms, detach 20 ms, the BYE on the wire 20 ms after the hangup was asked and the call ended 25 ms after it; the open finished two seconds later and its unit was let go of |

Read the fourth row with the PBX's configuration in mind: `moh_passthrough`
is off on every extension, so a hold from the far extension stays at the
PBX, which plays its own music to the SDES leg and sends that end nothing
to answer. A far end that re-offers an SDES call itself, on the line it took
second, is the container lab's `farhold` flow against FreeSWITCH.

Later on 2 October 2026 the tree at ABI 0.36 — the realms a password
answers taken from every REGISTER challenge or named, a declined challenge
said, and what a held party is sent — ran against the same PBX, the same
way and with its configuration untouched: the library and the C harness
built on the second lab machine from this tree, the Python layer from it
too, each run in a container on the PBX host's network, from two of the
extensions the earlier runs used, neither with SRTP, every call to the echo
test. Nothing was left registered afterwards.

| Flow | Driven by | Result |
|---|---|---|
| register, the realm learned from the REGISTER challenge, and the binding given back; each of the two calls below registered the same way first, on a stack of its own | C harness | pass: five challenges on the wire in the three, the REGISTERs and the two INVITEs, every one for the realm `asterisk` and every one answered |
| a call held and resumed from this end, the stack told nothing about held audio (silence, as a device-mode stack sends), what leaves through the hold read off the wire | C harness | pass: every G.711 frame sent through the hold silent; 119 sent, 119 back |
| the same with `SIPRAL_HELD_AUDIO_APPLICATION`: the application's tone sent on through the hold | C harness | pass: the tone's frames left through the hold as the application wrote them; 120 sent, 124 back |
| registered, Opus, PCMU and PCMA offered, `1` and `2` sent as named events 3 s in, held 10 s in from this end, resumed and hung up | Python layer's datagram caller | pass: PCMU, unencrypted; the `1` started the echo and the `2` came back from it as a named event; held, resumed, 1055 packets sent and 1050 received; the binding taken back |

On 16 October 2026 the lab's own flows ran on the same FreePBX, the way they
run on the ViciBox below: `interop/live/freepbx/install.sh` puts the lab's
accounts (`labuser`, and the SDES, DTLS-SRTP, SIP INFO, mailbox and G.729
ones) and its numbers there, in a context of their own, included from
`pjsip_custom_post.conf` and `extensions_custom.conf`, the files FreePBX
keeps for that and never writes, with mailbox 9007 in `voicemail.conf`'s
`[default]`; `scripts/lab.sh freepbx-live` then runs the harness against it,
from a container on the PBX host's own network. Register, call, hold and
resume, blind and attended transfer, the digit by RFC 4733 and by SIP INFO,
SDES, MESSAGE echoed, message waiting on a message `VoiceMail()` records,
G.729 echoed and every request compact passed. DTLS-SRTP did not: this
FreePBX 16 runs on a system whose OpenSSL is 1.0.2, which predates RFC 7627,
so its handshake carries no extended master secret, and the stack does not
export SRTP keys from a session without one (`sipral-dtls`, as RFC 7627 §5.4
requires). Asterisk logs it as the stack's `handshake_failure` alert.

Known peer behaviours worth writing down rather than rediscovering:

- FreeSWITCH ships with 100rel disabled. PRACK is implemented for carriers, not
  for the lab.
- Asterisk `res_pjsip` defaults `max_contacts=0`, which refuses every
  registration. Server misconfiguration, always blamed on the client.
- baresip's `menu` application module, not its core, reads an account's
  `answermode` and answers a call on its own; naming `account.so` without
  `menu.so` in `interop/baresip/config/config` gets a registered peer that
  never picks up.
- The official OpenSIPS 4.0 image leaves digest authentication out: `auth.so`
  is in the `opensips-auth-modules` package, and it will not load without
  `signaling.so`. `proto_udp` is built into the binary and still has to be
  named with `loadmodule`, or the proxy has no transport and exits.
- Asterisk renegotiates DTLS on every re-INVITE and drops its RTP until the
  new handshake is done. With a hold and a resume a few milliseconds apart,
  its ClientHello carrying the cookie comes a full retransmission timer later,
  about a second of audio that never reaches the wire.
- FreeSWITCH, at the start of a DTLS-SRTP call, sends two packets, pauses, and
  resumes with a timestamp that has not moved, against RFC 3550 §5.1.
- `MinivmMWI()` publishes a mailbox count rather than adding to one.
- FreePBX sets the global `TRANSFER_CONTEXT` to its own `from-internal-xfer`,
  so a blind REFER from an endpoint in any other context is looked up there
  and answered 404; `set_var=TRANSFER_CONTEXT=...` on the endpoint puts it
  back. Its `voicemail.conf` has `minsecs=1`, which drops a message shorter
  than a second, and two seconds after a greeting and a beep are not enough.
- FreeSWITCH running FusionPBX's configuration logs `Failed to set
  SCHED_FIFO scheduler` and `Could not set nice level` in a container without
  `CAP_SYS_NICE`; both are harmless to a lab call.

### FusionPBX, and the PBX that is not here

`scripts/lab.sh fusionpbx` brings up FusionPBX (`interop/fusionpbx`) beside
the lab and removes it after. Nobody publishes an image of it, and its own
installer takes over a Debian machine under systemd and compiles FreeSWITCH,
so the lab builds it in two halves: a Debian container with PostgreSQL, PHP
and FusionPBX's release, whose `setup.sh` follows the installer's own steps
-- the schema, a domain named `fusionpbx`, the application defaults, which
also copy FusionPBX's Lua scripts out -- and adds what is the lab's own, the
extension `labuser` and the lab's numbers as one row of FusionPBX's dialplan
table (`lab_dialplan.xml`: 9000, 9001, 9002, 9003 and 9005, as on the plain
FreeSWITCH); and the lab's pinned FreeSWITCH image, started on FusionPBX's
configuration tree, which reads every directory entry, SIP profile and
dialplan from that database through those scripts. Against it the harness
runs straight, with no proxy in front: register, call, hold and resume, both
transfers, DTMF RFC 4733, DTLS-SRTP held and resumed, and the compact form;
then one call to FusionPBX's own echo, `*9196`, with the audio required back.
On 7 October 2026 every one of them passed.

VitalPBX is not in the lab. It is closed source, and nobody publishes an
image of it; its installer (`pbx_installer.sh` for Debian 12, read on 7
October 2026) adds its own package repository, turns a whole minimal machine
into the PBX under systemd -- enabling firewalld and fail2ban and disabling
iptables -- and reboots it. In a container that needs a privileged systemd
whose firewall acts on the lab machine's own packet filter, which is shared
with every other run on it; and an extension is then made through its web
interface, or an API key created there. A machine of its own is what it
would take.

It is reached live instead, by hand only: `scripts/lab.sh vitalpbx-live` is
never part of a run that names nothing, because the server it calls is a live
VitalPBX 4.5 (Asterisk 20) carrying other people's calls. Two extensions of a
test tenant (UDP, PCMA only, RFC 4733, `direct_media`, `rewrite_contact`,
`rtp_symmetric`, `force_rport`, ICE allowed) are registered by two Python
`Stack`s in one container on the lab machine's own network, behind its NAT
(`interop/live/vitalpbx.py`). Two calls of a few seconds: 101 calls 102, each
end sending a tone of its own and listening for the other's frame by frame,
an RFC 4733 digit, a hold and a resume, the PBX's own direct-media re-INVITE
reported when it sends one, the caller's BYE; then 102 calls 101 and the
callee hangs up; both are unregistered at the end. A refused REGISTER ends
the run with nothing retried. The host and the two accounts come only from
the file `VITALPBX_LIVE_ENV` names, whose keys share one prefix
(`<PREFIX>_HOST`, `<PREFIX>_101_USER`, `<PREFIX>_101_SECRET` and the same for
102, and an optional `<PREFIX>_CODEC`, `PCMA` when left out or `PCMU`);
without it the step says it did not run and exits 2, and everything the
script prints passes through a filter that masks the secrets and the host.
On 8 October 2026 registration, the caller's audio, the two BYEs and the
unregistration passed, and the PBX sent no direct-media re-INVITE: it bridged
the two calls' RTP itself, so the move is proven against the lab's own
Asterisk instead (`scripts/lab.sh identity`, below), and this step notes a
move only when the PBX makes one. The callee heard nothing on four calls of six,
over three runs. What
reached its socket came from two RTP sources -- the PBX's own first packet,
then the caller's stream forwarded under the caller's SSRC -- and the stack,
having taken the first, dropped every packet of the second
(`sipral-rtp`'s `Discard::SecondSource`), so the digit and the callee's half
of the tones failed with it. With a second source followed once it has sent
three packets in a row from the latched address (`docs/05-media.md`), the run
after it passed every scenario: the callee of the second call took 146 of
150 datagrams from the two sources, and heard the tone in 143 frames of 150.

The same step then runs `interop/live/pbx_features.py` on four extensions of
another test tenant of the same VitalPBX (150 to 153; extensions are dialled
by number, so the four share a tenant): a blind transfer and an attended one
(REFER with Replaces), each passing only when the transferred party and the
target hear each other's tone; a digit sent as SIP INFO; a MESSAGE from one
extension to another; and message waiting on a voicemail left. On 16 October
2026 both transfers, the INFO digit (passed on by the PBX as an RFC 4733
event) and the MESSAGE passed. Message waiting did not: this VitalPBX ties
each mailbox to the endpoint, answers a subscription to `message-summary`
404, and sends its NOTIFYs unasked, which the stack answers 481 as RFC 6665
§4.1.3 has it for a NOTIFY outside any subscription. On 28 October the step
ran again with the accounts taking an unasked mailbox state
(`unsolicited_mwi`, `docs/04-ua.md`), and every result passed again but that
one: each extension's unasked NOTIFY at registration (`Messages-Waiting: no`)
was answered 200 and read, a capture on the lab VM shows, but after the busy
extension's caller was answered and left six seconds of tone, the PBX sent no
NOTIFY at all, so the count had nothing to rise from; the tenant's mailbox for
that extension is a setting of the PBX's, not tried here. SDES, DTLS-SRTP and
G.729 are not tried: the tenant's extensions offer PCMA alone and no media
encryption.

`scripts/lab.sh pbx-live` runs the same two scripts against any other live
PBX, from the file `PBX_LIVE_ENV` names, by hand only for the same reason.
Three keys of that file are optional and made for a multi-tenant PBX:
`<PREFIX>_REGISTRAR` when the SIP domain is not a name that resolves,
`<PREFIX>_<N>_NUMBER` when the number dialled is not the label (a user name
such as `tenant.1010` reached by dialling `1010`), and `<PREFIX>_SRTP`,
`offered` or `required`, for a tenant that takes encrypted media only. Both
scripts register and unregister the extensions one at a time, a second
apart: a Kamailio in front of a PBX commonly bans a source address past
sixteen requests in two seconds (its `pike` module's default), and the ban
falls on every phone behind that address.

On 2 November 2026 it ran against a multi-tenant PBX, Kamailio in front of
FreeSWITCH, on four extensions of a demonstration tenant with SDES offered.
Registration, both calls with the tones heard both ways, the RFC 4733 and the
INFO digits, hold and resume, and both transfers passed. The blind transfer
first failed in the script, not the stack: FreeSWITCH reports a REFER's
outcome as 200 as soon as it takes it, before the target rings, and the
script stopped waiting for the target there; it now waits for the target
while the outcome is a success. MESSAGE and message waiting depend on that
tenant's settings, which carried neither.

### FreePBX 17

On 16 October 2026 the FreePBX step also ran against a FreePBX 17 (Asterisk
22.10.1, Debian 12, OpenSSL 3.0) set up for testing, the same way as on the
FreePBX 16 above, with Docker installed for the run and removed after it.
FreePBX 17 has no `[default]` mailbox context until an extension has
voicemail, and `install.sh` adds one. All thirteen flows passed, DTLS-SRTP
among them, which settles that the FreePBX 16 failure was its OpenSSL.

### VICIdial: an agent's phone

A call centre's dialer uses a phone differently from a PBX. The agent logs in
on a web page with a phone and a campaign, and the dialer then calls that
phone and keeps it in a conference of its own for the whole shift: every call
the agent takes is joined to that conference, and the phone answers the
dialer's call without anyone choosing to. `scripts/lab.sh vicidial-live`,
by hand only like the VitalPBX step, runs this against a ViciBox 12 (VICIdial
SVN 3898, Asterisk 18.26 with `chan_sip`, MeetMe conferences, `ulaw` only),
installed by its own express installer on a machine of its own on the lab's
LAN. It runs `interop/live/vitalpbx.py`'s two-extension calls first, on
`PCMU`, then `interop/live/vicidial.py`, with 101 as the agent's phone:

- the agent logs in through the agent page's form, and the dialer's call to
  101 has to arrive and be answered;
- 102 dials the conference the dialer gave the agent, read from VICIdial's
  own `agent_status` API, and each end listens for the other's tone through
  it, both ways, from the moment both are heard -- the conference answers at
  once but plays its announcements first, about three seconds in which the
  agent hears prompts and the caller silence;
- 102 sends an RFC 4733 digit, which the conference passes on to 101;
- 102 hangs up, and 101's session has to stay up;
- the agent is logged out from the administration page (its emergency
  logout), and the dialer has to end 101's call itself.

The account file, named by `VICIDIAL_LIVE_ENV`, carries the keys above and
five more: `<PREFIX>_AGENT_USER` and `<PREFIX>_AGENT_PASS`, the agent;
`<PREFIX>_CAMPAIGN`, a manual-dial campaign that lets an agent log in with no
leads (`no_hopper_leads_logins`); `<PREFIX>_ADMIN_USER` and
`<PREFIX>_ADMIN_PASS`, a user of level 7 or more allowed to view reports and
modify users. Phone 101's login password on the agent page is its SIP
secret. Every request is a form post, so no secret is in a URL, and the agent
is logged out whatever failed before.

On 11 October 2026, from the lab machine on the same LAN, every scenario
passed: the agent's session in four runs of four once the listening window
waited for both ends to be joined (opened a second after the answer, it
caught the announcements and failed on the tones), the two-extension calls
in two of two. The two-extension calls heard the tones in 138 to 144 frames
of 150, the dialer's call to 101 was answered on PCMU, the
caller was joined 3.3 s after the conference answered and each end then
heard the other in 150 frames of 150, the digit reached 101 as an RFC 4733
event, and the logout ended 101's call with a BYE from the dialer.

Before those, the same step runs the lab's own flows against the Asterisk
inside the ViciBox, which is not the lab's: Asterisk 18 with `chan_sip`, where
the lab runs Asterisk 22 with PJSIP. `interop/live/vicibox/install.sh`, run on
the box with the accounts' password from the env file (`<PREFIX>_LAB_SECRET`),
adds the lab's accounts (`labuser`, `labuser-srtp`, `labuser-infodtmf`,
`labuser-dtls`, `labuser-mwi`, `labuser-g729`) and numbers (9000 to 9008) as
`chan_sip` peers and a dialplan context of their own, beside the dialer's
phones and apart from them; a mailbox for 9007 in VICIdial's own
`vicidial_voicemail` table, since VICIdial writes `voicemail.conf` from it;
and MESSAGE outside a call in `chan_sip`'s `[general]`. The harness names the
box `vicibox` and treats it as the lab's Asterisk. On 15 October 2026 every
flow it ran passed: register, call, hold and resume, blind and attended
transfer, the digit by RFC 4733 and by SIP INFO, SDES, DTLS-SRTP held and
resumed (with `rtcp_mux` on the account), MESSAGE echoed, message waiting,
G.729 echoed and every request compact. G.729 here is decoded: the box carries `codec_g729`,
where the lab's Asterisk and FreeSWITCH carry the codec without one.

Message waiting passed too, once the stack matched a request on its `CSeq`
number as well as its branch (`03-core-signalling.md`): this `chan_sip` sends
a subscription's NOTIFYs under one branch, and the second, carrying the new
count, had been answered with the first one's `200 OK`, which `chan_sip`
does not take, so it resent it for as long as the subscription lasted. 9007
records a real message with `VoiceMail()`, no instructions and a second of
silence as the mailbox's greeting, and app_voicemail announces it; the
mailbox is VICIdial's own (`vicidial_voicemail`), since VICIdial writes
`voicemail.conf`.

### Who is calling, where the call was sent, and the second server

Three scenarios the plain flows do not cover, each through the Python layer
straight at Asterisk, the first at FreeSWITCH too:

- `scripts/lab.sh identity` (`interop/identity/scenarios.py`): one stack, two
  accounts that trust Asterisk's address (`labuser-caller` and
  `labuser-callee`, `interop/asterisk/pjsip.conf`). A call to 9040 carries a
  `P-Asserted-Identity` the caller wrote, `"Lab Asserted"
  <sip:5550100@asterisk>`, a number no account has; Asterisk takes it as the
  caller's (`trust_id_inbound`) and asserts it again to the callee
  (`send_pai`), which reads it because it came from a peer it trusts. A call
  to 9041 is marked diverted from 9041 for no answer before Asterisk dials the
  callee, which reads the `Diversion` Asterisk writes. A call to 9042 is
  answered 302 by `Transfer()` on an unanswered channel, naming the tone of
  9002: the call comes up there, audio both ways, only because the stack
  followed the redirect (`docs/04-ua.md`). Until this scenario ran, it did
  not: a call answered 3xx ended with the 3xx. The first two calls also count
  audio at both ends: Asterisk hands their media to the two ends once
  answered (`direct_media`, written on both endpoints so a later edit does not
  lose it), so each end's far end moves by re-INVITE from Asterisk to a
  different sender. The step holds 9040 to it: each end's session change has
  to name the other end's own socket, and the datagrams that reach each end
  afterwards are counted by where they came from, so a call Asterisk keeps
  relaying fails "the media moved straight between the two stacks by the
  PBX's re-INVITE" rather than passing on the audio alone. Until this scenario ran, a
  last packet from Asterisk read after that re-INVITE left the stream on
  Asterisk's SSRC and nothing was heard either way (`docs/05-media.md`,
  symmetric RTP).
  The same three calls then run straight at FreeSWITCH's lab profile, the two
  accounts registered there (`interop/freeswitch/lab_user.xml`) and the three
  numbers in `interop/freeswitch/lab.xml`: 9040 bridges the callee with
  `sip_cid_type=pid`, so the identity mod_sofia read from the caller's
  `P-Asserted-Identity` is asserted again; 9041 puts the `Diversion` on the
  callee's leg; 9042 answers 302 with the `redirect` application, naming 9002
  on the same profile. FreeSWITCH keeps a bridged call's media, so there the
  media is not asked to move.
- `scripts/lab.sh locate`, its third call: the domain's SRV records name a
  port of Asterisk's where nothing listens first and its 5060 second. The
  REGISTER sent to the first goes unanswered, the stack moves to the second by
  itself (RFC 3263 §4.3), registers there and places the call through it.

### DTLS-SRTP against OpenSSL

Every DTLS-SRTP flow above keys a call against a PBX, which says the
handshake completes and the media decrypts; it does not say the keys are the
ones RFC 5764 §4.2 defines, since both ends could agree on something else and
still talk. `scripts/lab.sh dtls-interop` (and a run that names nothing)
takes SIP out of it: the Rust harness's `--dtls` mode
(`interop/harness/src/dtls.rs`) runs one handshake over a UDP socket, as
client or as server, and prints its exporter output in the RFC's order —
client key, server key, client salt, server salt — while `openssl s_server`
or `s_client -dtls1_2 -use_srtp ... -keymatexport EXTRACTOR-dtls_srtp` prints
its own, both in one container (`interop/dtls/run.sh`, Debian 13's OpenSSL
package). Six handshakes have to produce the same octets on both ends:
`SRTP_AES128_CM_HMAC_SHA1_80` each way round, `_32`, `SRTP_AEAD_AES_128_GCM`,
`SRTP_AEAD_AES_256_GCM`, and an OpenSSL client offering two profiles to a
harness server that picks by its own preference. Six have to be refused by
the harness for the reason named, with no keys released, and an OpenSSL
server never finishing its handshake: OpenSSL's certificate not the one the fingerprint names
(`FingerprintMismatch`, either role); no SRTP profile in common
(`NoSrtpProfile`, either role); and DTLS 1.0 — an OpenSSL client speaking
only 1.0 refused with `ProtocolVersion`, and an OpenSSL server speaking only
1.0 finding no suite in the harness's offer and saying so with
`handshake_failure`. BoringSSL is not run: its `bssl` tool has no DTLS mode.

One behaviour the step pins rather than tests. OpenSSL's `s_client` on macOS,
where the socket reports no MTU, falls back to 256-octet datagrams and
fragments its ClientHello. The server puts a fragmented ClientHello together
before its cookie exchange decides anything (since the `browser` step: a
browser's ClientHello comes in two datagrams), but the step pins `s_client`'s
MTU at 1200 so what it measures does not depend on the host; on Linux the
default already fits.

## Interoperability procedure

Each live exit criterion in `10-roadmap.md` is one scripted flow, driven by
`interop/harness` (`sipral-interop`) against the container lab. Since the
harness moved onto the facade, it drives every flow through the `sipral`
facade — `MediaEngine` and
`MediaSession` for RTP, codecs, DTMF and SRTP — the same seam a real
application links, rather than through a second RTP/codec pipeline written
for the lab alone: **a phase whose proof runs on a path no customer uses has
not exited** (`10-roadmap.md`). `crate::audio` in the harness is what a real
application still has to write for itself either way — a socket and a
tone — not a second media join. Pass and fail are defined per flow, not
judged at the time; a flow that did four things out of five is a failure
naming the fifth, printed as `FAIL <flow> — <what did not hold>`.

The same flows run **a second time, through the C ABI**, driven by
`interop/harness-c`. That is not redundancy. The Rust driver reaches
`MediaEngine` and `UserAgent` as Rust types, which is not how anybody outside
this repository will ever reach them, so it is structurally incapable of
noticing a defect that lives in the boundary: a struct whose length the header
and the library disagree about, a handle that goes stale, an entry point that
wants a clock nobody passes it, a sequence that cannot be expressed from C at
all. Those are what an integrator meets on the first afternoon, and this is
what meets them first. It is C99 with warnings fatal and nothing linked but
libc and the library, it learns what happened from `sipral_event_t` and from
nothing else, and it prints and exits exactly as the Rust driver does so that
`scripts/lab.sh` reads both with one parser. `scripts/check.sh` compiles it on
every run without running it — what it needs is four servers — so an ABI
change that would stop an integrator's program building fails at the moment it
is made. **This is the phase-1 exit criterion and the precondition for
freezing the ABI** (`10-roadmap.md`, `08-ffi.md`).

Both drivers seed every flow's stack with a pattern fixed per flow — `seed`/
`media_seed` in `interop/harness/src/main.rs`, `seeds_for` in
`interop/harness-c/main.c`, and the Rust driver's steps outside the flow
table (`fork`, `join`, `own_controls`, `pair`, `drift`, `latency`, `inband`, `volume`, `ice_lite`,
`ice_nat`, `pipewire`, `wasapi`) with constants of their own through
`run_folded` — folded by XOR
with thirty-two bytes of entropy
drawn fresh from the operating system once per run and printed at its start
(`seed: <64 hex digits>`), so two runs of the same flow never mint the same
`Call-ID`, `From` tag or first branch: a server that still held the previous
run's transaction or dialog otherwise read the new one as the same request
arrived twice and answered 482 Request Merged. `SIPRAL_HARNESS_SEED`, the
same 64 hex digits, pins the run seed instead of drawing one, so a run that
hit a failure can be repeated exactly; the per-flow pattern is unaffected,
so flows within a repeated run still differ from each other the way they
always did. The harnesses' own unit tests keep the fixed pattern with no
run seed folded in, through `interop/harness/src/main.rs`'s own
`tests::scripted`, since what they want is the reproducible pattern rather
than a fresh one on every `cargo test`.

It runs the same fifteen flows the Rust driver runs, against the same
servers, the two phone-to-phone ones against baresip among them, and the
G.729 call among those on Asterisk — its codec chosen by the call's own
`sipral_call_config_t::codecs`, with the stack's order left at G.711. The codec
change was the one the C surface could not express until
`sipral_call_change_codecs` existed — and the Rust driver could not either,
through the facade: it wrote that re-offer itself until
`MediaEngine::change_codecs` did. MESSAGE and message waiting indication
run in C too, driven by `sipral_account_message` and
`sipral_account_subscribe`. The local-conference flow (below) runs in C as
well, driven by `sipral_call_join`, `sipral_call_leave` and
`sipral_media_mix` — it needs two calls on one account rather than a second
account, which is the shape `interop/harness-c`'s one-endpoint-at-a-time
design already has, unlike the narrowed-inbound flow at the bottom of the
table, which stays the Rust driver's alone since it needs a second
account registered at once. The relayed call through TURN (below) places its
calling half from C as well, with the Rust driver answering behind the other
NAT: the TURN server and its credential go in through
`sipral_stack_config_t`, and everything the relay does after that is read off
the same ABI.

Run through Kamailio to FreeSWITCH, through OpenSIPS to the same FreeSWITCH,
and straight at Asterisk (`scripts/lab.sh kamailio` / `opensips` / `asterisk`),
unless a column below says one server only. OpenSIPS is started for its own
step alone and torn down right after — see the note in `interop/compose.yaml`
— so its results are read off `scripts/lab.sh`'s own output, not off a
container left running beside the other three. "baresip only" is
`scripts/lab.sh baresip`: the same proxy as the plain kamailio run,
`kamailio`, but the call is placed at baresip's own AOR rather than at
FreeSWITCH, and Kamailio relays the dialog without ever joining it — the one
place in this table where the far end is a second client stack rather than a
server:

| Flow | Pass condition | Servers |
|---|---|---|
| register | bound, one binding round trip observed, then given back | all three |
| call | connected, hung up by this end, ended | all three |
| hold and resume | as call, plus the hold and the resume both agreed | all three |
| blind transfer | connected, the transfer completed (its own status read from the `NOTIFY` sipfrag), the far end ended it | all three |
| attended transfer | as blind, plus the consultation leg itself connected first | all three |
| DTMF, RFC 4733 | connected, a digit sent as a named telephone event named back the same way by the lab's own dialplan (9003 in `interop/asterisk/extensions.conf`, `interop/freeswitch/lab.xml` and `interop/fusionpbx/lab_dialplan.xml`), hung up by this end, ended. FreeSWITCH's `send_dtmf` only queues the digit for its media path, so a dialplan that hangs up straight after it ends the call before a single telephone-event packet leaves (a capture of that showed the BYE about 85 ms after the answer and nothing on the event's payload type before it); both FreeSWITCH dialplans therefore play silence after it until this end hangs up, which it does once the digit is back. Against baresip, which has no dialplan, `interop/baresip/dtmf_echo.py` on its control port sends each digit it hears back (`scripts/lab.sh baresip`, accounts `baresip-dtmf` and `baresip-dtmfinfo` in `interop/baresip/config-dtmf`) | all three, and baresip |
| DTMF, RFC 4733, the answer renumbered | as DTMF, RFC 4733, with the harness standing in for a far end that renumbered a dynamic type in its answer (RFC 3264 §6.1): Asterisk's answer names the events 96, the stack is shown 97, and what it sends as 97 goes on the wire as 96. The digit goes out on the answer's number and comes back on the offer's, so the planner has matched the renumbered type by what it maps to, and the session takes it in on its own number | Asterisk only |
| DTMF, SIP INFO | connected, the same digit sent by `UserAgent::send_dtmf_info` instead, answered with success (`UaEvent::DtmfSent`) and named back the same way by extension 9003 — against the lab's own `labuser-infodtmf` endpoint (`interop/asterisk/pjsip.conf`, `dtmf_mode=info`), so `SendDTMF()`'s own echo goes back over INFO too and this end's receiving half is exercised against a real peer as well as its sending one; on FreeSWITCH, through either proxy, and on FusionPBX the method is the extension's rather than the account's, so the digit goes to 9013 (`interop/freeswitch/lab.xml`, `interop/fusionpbx/lab_dialplan.xml`), whose `dtmf_type=info` sends the echo by INFO as well — hung up, ended. Against baresip, which has no dialplan, `interop/baresip/dtmf_echo.py` on its control port sends each digit it hears back (`scripts/lab.sh baresip`, accounts `baresip-dtmf` and `baresip-dtmfinfo` in `interop/baresip/config-dtmf`) | all three, and baresip |
| SRTP | connected under SDES against the lab's own SDES endpoint (`interop/asterisk/pjsip.conf`'s `labuser-srtp`, extension 9004; on FreeSWITCH and FusionPBX the extension alone, 9004 with `rtp_secure_media=mandatory`) — refused rather than answered plainly if the far end will not key it | all three |
| DTLS-SRTP, held and resumed | connected against the lab's own DTLS endpoint — on Asterisk `interop/asterisk/pjsip.conf`'s `labuser-dtls`, on FreeSWITCH extension 9005 of `interop/freeswitch/lab.xml`, which makes secure media mandatory for that call alone and certifies with the RSA-4096 key FreeSWITCH generates for itself, so the flow is also the proof that a peer's RSA certificate keys a call in either role — keyed by its own handshake — `SIPRAL_EVENT_KIND_MEDIA_SECURED` for that call, not `MEDIA_STARTED`: a DTLS call is still waiting for its keys there — then held and resumed, both agreed, hung up by this end, ended. A handshake that fails is named from `MEDIA_FAILED`'s own reason and ends the flow at once. Audio is required only *after* the resume, not merely after the call connects: the hold and the resume are both re-offers that hand the DTLS roles back with `a=setup:actpass` (RFC 8842 §5.5), so audio heard once they are agreed says the far end answered with the roles already in force (§5.3) and the association that keyed the call still carries it | all three |
| call, phone to phone | `Flow::Call` again, dialled at baresip's own AOR instead of an extension — connected, hung up by this end, ended, audio required both ways exactly as the plain call above | baresip only |
| hold and resume, phone to phone | `Flow::Hold` again, same peer: as the row above, plus the hold and the resume both agreed by baresip's own `menu` module | baresip only |
| SRTP, phone to phone | connected under SDES against baresip's own `baresip-srtp` account (`interop/baresip/config/accounts`, `mediaenc=srtp-mand`) — refused rather than answered plainly if that peer will not key it either | baresip only |
| DTLS-SRTP, phone to phone | connected against baresip's own `baresip-dtls` account, keyed by its own handshake exactly as the DTLS-SRTP row above asks of a server — baresip's `dtls_srtp` module self-signs its own certificate at startup and is checked by fingerprint alone, the same RFC 8122 §5 / RFC 5763 §5 check Asterisk's `dtls_auto_generate_cert=yes` stands in for — a third independent DTLS-SRTP implementation, on the far side of a call this stack placed rather than answered | baresip only |
| call, ended by the far end (`Flow::PeerHangup`, key `peerhangup`) | dialled at a fifth baresip peer of its own, `baresip-hangup` (`interop/baresip/config-hangup`) — connected, then only waited on: no `listen_until` ever schedules this flow's own hangup, unlike every other row in this table but the two transfers. `scripts/lab.sh`'s own `baresip_ctrl_hangup` sends `{"command":"hangup"}` to that peer's `ctrl_tcp` port a couple of seconds in, which is baresip ending the call through its own control interface — nothing in its account or call configuration can end an already-answered one by itself, `call_local_timeout` being cancelled the instant a call is answered (`interop/baresip/config-hangup/config`'s own reasoning). Passes on `CallEndReason::RemoteHangup` alone (`Fact::RemoteEnded`); `Fact::Ours` must stay unset. The C ABI runs the same flow as `FLOW_PEER_HANGUP` (key `peerhangup`), waiting on `end_reason == SIPRAL_CALL_END_REASON_REMOTE_HANGUP` the same way | baresip only |
| hold with a codec change | as hold, but between the hold and the resume the call is moved onto a narrower codec list while it stays held (`MediaEngine::change_codecs`): the far end's answer names a different codec than the one the call held on, the hold survives the change, and the resume keeps the new codec | Asterisk only |
| local conference | two calls placed on one account — one to the lab's own tone extension (9000), one to its echo extension (9008, `Answer(); Echo();`) — joined with `MediaEngine::join` and driven a frame at a time with `MediaEngine::mix`; passes once several frames are audible while the tone extension's own cadence says it should be silent, which only the echo extension playing back what this end had just relayed to it can produce (`interop/harness/src/join.rs`'s own module documentation has the reasoning) | Asterisk only |
| one call of two muted on its own (`callmute`) | two calls placed on one account to the echo (9008), both carried by `sipral-audio`'s engine over its fake devices (the `fake` feature; the containers have no sound card), a tone into the fake microphone (`interop/harness/src/own_controls.rs`). The first call's input is muted with `Engine::set_call_muted` for five seconds, then unmuted for four; each call's meter towards the loudspeaker (`Engine::call_level`, output) is read every 100 ms once the echo has settled. Passes when the muted call's echo read silence in every reading (a peak of 200 at most) while the other's carried the tone in at least four half seconds of five, and the unmuted call's echo then carried it as often. Judged by the half second because the fake loudspeaker queues nothing: the engine pulls each call at twice the frame rate, and every other frame it plays is the jitter buffer's. `SIPRAL_ECHO_EXTENSION` names another PBX's echo and `SIPRAL_ECHO_KEY` the key its prompt waits for | Asterisk only, in a run that names nothing; anywhere when named |
| a hangup while the devices open (`devicehangup`) | one call to the echo (9008), handed to `sipral-audio`'s engine as soon as its media starts, over fake devices that take a second to open each half of one duplex unit, as the voice unit on macOS and iOS is (`interop/harness/src/device_open.rs`); the hangup is asked for at once, in the order a stack does it: the engine lets go of the call, then the BYE is queued and written. Passes when the attach, the detach and the BYE on the wire each came within 250 ms of being asked for — none of them waited for the open — the call ended, and the open that outlived it brought its unit back later and had it let go of, with nothing left open. `SIPRAL_ECHO_EXTENSION` names another PBX's echo | Asterisk only, in a run that names nothing; anywhere when named |
| held and resumed, every request compact (`compact`) | `Flow::Hold`'s call with the user agent told to write every request in RFC 3261 §7.3.3's compact form (`Compaction::Always`), which a request over the datagram limit is written in by default: the REGISTER and its answer to the challenge, the INVITE, the ACK, both re-INVITEs and the BYE. Passes when the call connected, was held and resumed, carried audio after the resume and was hung up, and every request the harness wrote had its Via and Call-ID in their one-letter forms and none of RFC 3261's own fields written long. Through a proxy, FreeSWITCH behind it reads what the proxy passes on | all three |
| SDES on the second line, held, resumed and refreshed by the far end (`farhold`) | a call keyed by SDES to FreeSWITCH's 9010 (`interop/freeswitch/lab.xml`), offering this build's two lines, `AEAD_AES_256_GCM` first: 9010 takes only `AES_CM_128_HMAC_SHA1_80` — on a profile of its own that reads the offer once the dialplan has said so (`interop/freeswitch/lab_late_profile.xml`, where Kamailio sends 9010 alone) — so it answers on the second line, then holds the call two seconds after the answer, resumes it three seconds later and re-offers it unchanged three seconds after that, each with `a=crypto` lines of its own, while it echoes. Passes when the answer took the second line, each of the three re-offers was agreed, every answer this end gave carried that line's suite and the key it offered on it, and the echo came back between the resume and the refresh and again after the refresh | Kamailio, to FreeSWITCH |
| a challenge for another realm, declined (`foreignrealm`) | registered at Kamailio under its realm, a call to `realm-elsewhere`, which `interop/kamailio/kamailio.cfg` challenges with a 407 for another realm every time — a proxy passing on a far end's own challenge. Passes when the stack reported the challenge declined as not the account's realm (`UaEvent::ChallengeDeclined`, `ChallengeRefusal::NotTheAccountsRealm`), the INVITE went once and was never sent again with credentials, and the call ended on the 407 | Kamailio only |
| N-way local conference, three calls through the proxy | four stacks in one harness run (`interop/harness/src/nway.rs`): three register at Kamailio as `conf-a`, `conf-b` and `conf-c` — users `interop/kamailio/kamailio.cfg` looks up for this flow alone — each offering one codec, PCMU at 8 kHz, G.722 at 16 kHz and L16 at 16 kHz, and a fourth calls each of them through the proxy and puts the three calls in one `sipral::LocalConference`, taking no part itself. Each member sends a sine of its own pitch (500, 900 and 1300 Hz); after 1.5 s the three listen for 2 s, and each has to hear the other two pitches (Goertzel amplitude over 1000) and not its own (under 300). Then `conf-c` hangs up: the conference has to report it left as `Departure::Ended`, and 1.5 s later `conf-a` and `conf-b` have to go on hearing each other and nothing of `conf-c`. Run with `scripts/lab.sh nway`, with `kamailio`, or in a run that names nothing. On 29 September 2026, on the Linux x86-64 lab machine, every member heard each of the other two at an amplitude of about 5000, the tone's own, and after `conf-c` left `conf-a` and `conf-b` heard each other at 5002 and 5012 | Kamailio only |
| forked, the second phone answering first | three stacks in one harness run (`interop/harness/src/fork.rs`): a desk and a mobile register as the one user `interop/kamailio/kamailio.cfg` forks — `forked`, looked up and relayed to every binding in parallel, which no other flow dials — the mobile second; a third calls that user. The desk rings at once and never answers, the mobile rings 400 ms later and answers at 1.2 s, so the call placed is the desk's early dialog and the mobile's is the sibling `UaEvent::CallForked` announced, and the first 2xx is the sibling's. Passes when `ForkPolicy::KeepFirst` kept the sibling (`CallConfirmed` on it), the branch placed ended `ForkLost`, the desk saw Kamailio's CANCEL (its call ended `Cancelled`), the mobile's call lasted until the caller hung up three seconds later, and at least ten frames of tone crossed each way on the branch kept. A run where the desk's branch answered instead fails as proving nothing. Run with `scripts/lab.sh kamailio`, or alone with `SIPRAL_FLOWS=fork`. On 25 September 2026, on the Linux x86-64 lab machine, it passed with 118 audible frames at the caller and 119 at the mobile; the same step built with the user agent as it was before the fix failed it, the mobile's branch hung up by the caller the moment it answered | Kamailio only |
| MESSAGE, echoed | an out-of-dialog MESSAGE (`UserAgent::message`) sent to the lab's own echo extension (`interop/asterisk/extensions.conf`'s 9006, `MessageSend()`), answered with success (`UaEvent::MessageSent`), and a MESSAGE of the dialplan's own arriving back (`UaEvent::MessageReceived`) — proving both directions, not only that this end's own send was accepted. FreeSWITCH answers 9006 from its chatplan (`interop/freeswitch/lab_chatplan.xml`, through `mod_sms`, which `scripts/lab.sh` loads since vanilla's module list leaves it out; on FusionPBX, a line `interop/fusionpbx/setup.sh` adds to its chatplan's `public` context), with `auth-messages` off on the lab profile as `auth-calls` is; Kamailio and OpenSIPS send a MESSAGE to a user registered at them to that user's binding and anything else to FreeSWITCH, which is how the echo reaches this end through either proxy | all three, and FusionPBX |
| message waiting indication | a subscription to `message-summary` for this account's own mailbox (`labuser-mwi`, whose AOR in `interop/asterisk/pjsip.conf` has `mailboxes=9007@default` — on the AOR, since that is what a SUBSCRIBE is matched against; on the endpoint it means unsolicited NOTIFYs and every SUBSCRIBE is answered 404), read once before anything is left in it; a call into the lab's own mailbox extension (9007), whose hangup handler raises the mailbox's new-message count by one with `MinivmMWI()`, keeping the count itself since `MinivmMWI()` publishes a count rather than adding to one, so each driver's flow in the same lab run sees its own call raise it — not `VoiceMail()`, which cannot record in this image because it ships no sound files and the greeting fails; and the mailbox's `new` count (`UaEvent::MessagesWaiting`) read higher once Asterisk's own `res_pjsip_mwi` reports it — not that it starts at zero, since an earlier run may have left mail behind. Through Kamailio and OpenSIPS, each proxy sends the SUBSCRIBE on to FreeSWITCH, whose lab profile manages presence and does not challenge it (`manage-presence`, `auth-subscriptions`); `mod_voicemail` answers it with the mailbox's state, and 9007 (`interop/freeswitch/lab.xml`) fires the `MESSAGE_WAITING` event a left message fires when the caller hangs up, from Lua, since the `event` application can only name a custom event. FusionPBX answers message-summary from a Lua service of its own, `mwi_subscribe.lua`, which it ships commented out in `lua.conf.xml` and which, as shipped, stops at its first event: FusionPBX's `resources/functions/config.lua` replaces the global `debug` library with a table of its own flags, so the service's event loop is handed nil for `debug.traceback` ("bad argument #2 to 'xpcall'"). `interop/fusionpbx/setup.sh` switches it on and keeps `traceback` in that table, and since the service takes numeric mailboxes only, the flow subscribes as extension 1001 with a voicemail box of that number; 9007 fires the same `MESSAGE_WAITING` on hangup as on FreeSWITCH | all three, and FusionPBX |
| behind a NAT, through STUN (C ABI only; `scripts/lab.sh nat`) | the C harness on a network of its own (`inside`, `interop/compose.yaml`) whose only way out is `interop/nat`'s masquerading NAT, with `SIPRAL_NAT_STUN` against coturn on the lab network: both sockets' answers have to differ from the addresses they are bound to, in the host and in the port — the NAT moves the harness's two fixed ports to others, so a `Contact` or an `m=` that kept the socket's own port reaches nothing; otherwise the run fails as proving nothing — the harness holds the STUN server's answers on the signalling socket back until the account has registered its private address and Asterisk's 200 lists that binding (the REGISTER a phone sends before a slow STUN server answers), then lets the answer in: the mapping event has to count the one account it moved, and Asterisk's own 200 to the REGISTER that follows has to list the public address among its bindings and no longer the private one, which only the `expires=0` that REGISTER carries for it removes; the tone has to come back (Asterisk sends RTP only where `c=` says, and the private address is on a network it has no route to), and a hold's re-offer, read back from `SIPRAL_EVENT_KIND_SESSION_CHANGED`, has to name the public address in `c=` and `m=` | Asterisk only |
| called behind a NAT, through STUN (C ABI only; `scripts/lab.sh nat`) | the same harness behind the same NAT, called instead of calling: it registers `labuser` with `SIPRAL_NAT_STUN`, waits until Asterisk's own 200 lists the address coturn reported, and prints that binding's URI; `scripts/lab.sh` has Asterisk call exactly that URI (`channel originate PJSIP/labuser/<URI>`, since the account keeps ten bindings) into extension 9010, which echoes for eight seconds and hangs up. The INVITE has to be recognised as this account's; the media socket is named with `sipral_stack_nat_map` as the call rings and the call answered on it with `sipral_call_answer_media`, what the Kotlin and Swift layers do; the 2xx that leaves has to name the public address in its `Contact`, the one address Asterisk's ACK and BYE go to (RFC 3261 §12.1.2, Asterisk as UAC), and both have to arrive — the call confirmed by the ACK, ended by the far end's BYE; the echo has to come back to the `c=` it answered with | Asterisk only |
| moved behind a NAT, at a registrar that rewrites Contacts (C ABI only; `scripts/lab.sh natmove`, and in `nat`) | the same harness behind the same NAT, at `labuser-rewrite` (`interop/asterisk/pjsip.conf`: `rewrite_contact`, `remove_existing`, one contact — what FreePBX does for an extension behind a NAT), registered at the address coturn reported and watching its own mailbox (`message-summary`) and the lamp on 9120 (`dialog`). Then moved the way an application does on the platform's notification: a second socket on a port the NAT shows elsewhere, bound as the main transport, the change reported (`sipral_stack_network_changed`, which has to answer `SIPRAL_RECOVERY_REBUILD`), the account rebound and the old socket closed. Asterisk's own 200 has to list the new public address and not the old one — the defect it keeps fixed is the removal of the old address sent in the same REGISTER as the new one, which Asterisk rewrote to the new binding and removed with it; both subscriptions have to be granted and notified again with none reported lost, then refreshed and notified there; and Asterisk's call to the account as a whole (`channel originate PJSIP/labuser-rewrite`) has to reach the harness, which refuses it with a 486 | Asterisk only |
| behind a NAT that forgets the mapping (C ABI only; `scripts/lab.sh nat-lose`) | the same harness behind the same NAT, registered as `labuser` at the address coturn reported (`interop/harness-c`'s `FLOW_NAT_LOSE`, `SIPRAL_NAT_LOSE=forget`); then the NAT's whole connection-tracking table is flushed (`interop/nat/lose.sh forget`), every mapping and every filter entry with it. The NAT gives the socket the same outside port again when it is next used, so what has to reopen the way in is the harness's own traffic to Asterisk: 35 seconds later the stack has to be registered still, and Asterisk's call to the binding (into 9010's echo) has to arrive, be answered with the public address in the 2xx's `Contact`, and carry the echo, ended by Asterisk's BYE | Asterisk only |
| behind a NAT that moves the mapping (C ABI only; `scripts/lab.sh nat-lose`) | the same, `SIPRAL_NAT_LOSE=remap`, with the NAT now putting the signalling socket (5062) and the media socket (40062) at other outside ports (`lose.sh move 15162 45162`) as it flushes: the STUN refresh has to report the move (`SIPRAL_NAT_MAPPING_MOVED`), the stack has to register at the new address within a minute, and Asterisk's 200 has to list it and no longer the old one; then Asterisk's call to the new binding has to arrive and carry the echo as above | Asterisk only |
| in a call behind a NAT that forgets, then moves, the mapping (C ABI only; `scripts/lab.sh nat-lose`) | the same, `SIPRAL_NAT_LOSE=call`: a call to Asterisk's echo (9008) with the media socket mapped first, 25 frames of the echo heard in ten seconds before anything happens; the NAT flushed, and 25 frames heard in the ten seconds after; then the NAT moving both sockets to other ports. Asterisk, without `rtp_symmetric`, sends the echo to the call's `c=`, which the NAT no longer maps (the step prints what came back before the call moved, which is nothing), so once the refresh has seen the move and the stack has registered there, the stack has to raise `SIPRAL_EVENT_KIND_CALL_ADDRESS_WANTED` for the call; the harness answers as an application does — a new media socket, `sipral_stack_nat_map`, `sipral_call_media_readdress` with its public address — and the re-INVITE has to be accepted, 25 frames heard in the next ten seconds, and Asterisk's own BYE, when its channel is hung up, has to reach the harness at the new `Contact` the re-INVITE carried | Asterisk only |
| woken by a push, through an RFC 8599 gateway (C ABI only; `scripts/lab.sh push`) | `interop/push-gateway` in front of Asterisk as the proxy half of RFC 8599, with the lab's own notification service beside it, and the C harness in `push` mode at `labuser-push` (`interop/asterisk/pjsip.conf`: `rewrite_contact`, one binding, as FreePBX sets one up). The harness takes a token from the service, registers through the gateway with `pn-provider`, `pn-prid` and `pn-param` and has to read `+sip.pns` back (`sipral_account_push_echo`), then sleeps as a suspended and ended application does: `sipral_account_freeze`, the stack destroyed, both sockets closed. Asterisk's INVITE has to be held by the gateway and pushed; woken, the harness starts from cold on new sockets (`sipral_stack_cold_start`, `sipral_account_thaw`), announces the call — by the INVITE's `Call-ID` from the push with a caller the INVITE does not name (`sipral_account_announce_call`), then by the caller alone — and the held INVITE has to arrive only after its refresh is answered, as `SIPRAL_EVENT_KIND_CALL_ANNOUNCED` before `SIPRAL_EVENT_KIND_INCOMING_CALL`, be answered, the tone heard back from extension 9010 and Asterisk's BYE end it. Then a MESSAGE from extension 9043 held and delivered the same way on FCM's terms; a push the service accepts and loses, which has to leave the harness asleep and the INVITE answered 480 by the gateway at its bucket timer; and a push answered after that timer, which has to end in the gateway's 480 and `SIPRAL_EVENT_KIND_ANNOUNCED_CALL_MISSING` with no call | Asterisk only |
| a carrier gateway's calls, SIP-I both ways (C ABI only; `scripts/lab.sh isup`) | `interop/isup/run.sh` in one container: `interop/isup/gateway.py` plays a SIP-I carrier gateway on its loopback, writing the ISUP of each call octet by octet from ITU-T Q.763 itself, and the C harness in `isup` mode is the line it serves, registered at it and trusting it. The gateway's INVITE carries an anonymous `From` and the IAM beside the offer, `handling=required`: the harness has to be told `tel:+15555550100` as the asserted identity, `SIPRAL_PRIVACY_ID` for the withheld number and `tel:+15555550101` diverted on no answer, read the IAM's four numbers off the identity lists and the IAM itself off the INVITE (`sipral_message_isup`, `sipral_isup_read`, `sipral_isup_number`), answer, and report the REL on the gateway's BYE, which has no `Reason`, as Q.850 16. Then an INVITE whose ISUP says ANSI and is required, which the gateway has to see refused 415 with `application/isup` in `Accept`. Then a call from the harness, which has to read an ACM off the 180, a CPG beside the SDP of the 183 as early media and an ANM beside the SDP of the 200, and report the BYE's REL as Q.850 31; and one refused 486 with a REL, reported as Q.850 17. Each side judges what it can see. First run on 22 October 2026 on the lab VM: every expectation held on both sides, "the lab agrees" | the scripted gateway only; no carrier's trunk |
| ICE required, against a lite peer (`scripts/lab.sh ice`) | the harness, as the full agent, places a call under `IcePolicy::Required` straight at `headless-socket-agent --ice-lite` on the lab network, with no server between them (`interop/harness/src/ice_lite.rs`): answered, media started, a path chosen by the checks (`MediaEvent::PathChosen`, with the time from the offer to it printed), and at least ten frames of the tone back through the reference agent's echo; the application's own log has to show the pair it was nominated (`path chosen`) and audio sent on it. A lite end that did nothing leaves the harness with `IceRequired` or no path, never with audio. Then Asterisk's own ICE: an endpoint with `ice_support=yes` (`interop/ice/`, mounted over the empty `pjsip_local.conf` for this step only) calls the same agent registered to it, which has to report a nominated pair, the dialplan's `#`, and audio both ways; and Asterisk's own RTP debug has to show at least ten of its packets sent "(via ICE)" — the application's log alone cannot tell, because Asterisk nominates as it checks and sends its audio to the lite end's candidate, which is also its `c=`, whether or not a check ever succeeded, and with the lite end's answers suppressed it shows none | the harness and Asterisk |
| SIP over a WebSocket the stack opens (`scripts/lab.sh websocket`, and in `asterisk`) | the Rust harness opens a TCP connection to Asterisk's HTTP server on 8088 and binds it as `Ws` with the far end named; the stack does the handshake on `/ws`, frames every message and names a `.invalid` host in `Via` and `Contact`. As `labuser-ws` it has to register, call the echo and hear at least 25 audible frames back, hang up, give the binding back and close the WebSocket with the server answering the close | Asterisk |
| SIP over a secure WebSocket the stack opens (`scripts/lab.sh wss`) | Asterisk restarted with a TLS listener on 8089 (`interop/wss/`, the certificate the run's lab authority signed for `asterisk.lab.sipral.test`); a `socat` beside the harness checks that certificate and name and hands the harness a plain connection on loopback, which it binds as `Wss` to Asterisk's address, the account naming the `Host` and `/ws` (`Account::websocket_target`). As `labuser-wss` the same register, echo call, hang-up, unregister and close have to succeed; the capture is of the loopback leg, frames readable | Asterisk |
| a call each way on a PBX WebRTC line (`scripts/lab.sh webrtc`, and in `asterisk`) | the Rust harness (`interop/harness/src/webrtc.rs`) registers an account the stack is told is a WebRTC line (`AccountSrtp::webrtc`) at Asterisk's `webrtc=yes` endpoints (`interop/asterisk/pjsip.conf`), `labuser-webrtc` over UDP and `labuser-webrtc-ws` over a WebSocket on 8088. Each run calls the echo (9008) and then 9051, where Asterisk calls the account back into the echo and refuses the call that asked. Both calls have to come up on a description Asterisk wrote as `UDP/TLS/RTP/SAVPF` with `a=rtcp-mux` and a fingerprint, be keyed by DTLS-SRTP and send their audio on the pair ICE chose, and hear at least 25 audible frames of their own tone back; then the binding is given back and a WebSocket closed. Over UDP the INVITE that answers the challenge is about 1450 bytes and this Asterisk takes no TCP, so that run lets a request up to 1600 bytes go as one datagram once no stream is coming (`DatagramLimit::without_stream_bytes`). The same account shape registered as `labuser` at Kamailio then calls FreeSWITCH's echo behind it, which its lab profile answers with DTLS-SRTP and ICE and, being one stream, without BUNDLE, once `apply-candidate-acl` lets the lab network's private candidates through (`interop/freeswitch/lab_profile.xml`) | Asterisk, Kamailio → FreeSWITCH |
| a call each way with a browser (`scripts/lab.sh browser`) | three headless browsers in turn, each a section of its own, driven by Playwright in `interop/browser/`'s image (built on the first run): Chrome for Testing and Mozilla's Firefox release build, each pinned by version and SHA-256 in its `Dockerfile`, and the WebKit build of the Playwright release its `package-lock.json` pins (WebKit has no Linux release of its own); `SIPRAL_LAB_BROWSERS` names fewer. Each opens the same page, a phone: JsSIP for SIP over WebSocket and the browser's own `RTCPeerConnection`, its microphone a 1000 Hz sine from the page's own audio graph (the fake capture device is opened too, since a browser shows its host addresses to a page that captures), its earpiece read in that graph by an AudioWorklet (`interop/browser/phone.js`, `meter.js`). The Rust harness's WebRTC line runs beside it (`interop/harness/src/browser.rs`). Through Asterisk, restarted with `interop/wss/`'s TLS listener, the page registers over `wss://` on 8089 as `labuser-browser`, reaching Asterisk by the name on its certificate (Chrome accepts the run's certificate by its key alone, `--ignore-certificate-errors-spki-list`; Firefox installs the run's authority by enterprise policy and WebKit takes it in the system's store), the harness over UDP as `labuser-webrtc`; 9061 rings the page and 9062 the harness, and Asterisk ends ICE and DTLS-SRTP on each leg and carries the audio between them. Through Kamailio, the page registers over `ws://` on 8080 as `webrtc-browser`, the harness as `webrtc-sipral`, and each dials the other's user: the proxy carries the signalling only, and media, DTLS and ICE go between the browser and the stack. There both ends trickle (RFC 8838, RFC 8840): the page holds every candidate back from its descriptions and sends them in INFO requests once the far end has listed `Recv-Info: trickle-ice` and holds the dialog, and the harness trickles in full, its end of candidates in an INFO. The harness calls first, again until the page answers, and hangs up; then the page calls and hangs up. Each end judges its own side of each call: at least 25 frames (here) or 20 ms windows (in the page) of the other end's own tone, not an echo of its own; DTLS connected and SRTP keyed (`getStats()` in the page); under trickle, its description without a candidate and something trickled in. Each browser is told to write its addresses rather than `.local` names, which Asterisk cannot use (a flag for Chrome, a preference for Firefox; WebKit writes them for a page that captures). What differs between the three and the stack takes as it is, and what the page works around in WebKit, is in `docs/05-media.md`, "A browser at the other end", and printed as `note` lines in the run | Asterisk, Kamailio |
| ICE required, against a lite C ABI stack (`scripts/lab.sh icelite`, and in `ice`) | the same call from the same harness, placed at `harness-c listen` answering under `SIPRAL_ICE_LITE` and echoing what it hears, frame for frame: the harness has to choose a path and hear at least ten frames of its tone back, and the listener has to report the pair it was nominated (`path chosen`) and audio sent on it | none; the C harness |
| a REFER from outside any call, referraloff / referral (C ABI only; `scripts/lab.sh referral`, and in `asterisk`) | the Rust harness as a switchboard, writing RFC 3515 §4.1's REFER by hand on a plain socket (`interop/harness/src/referral.rs`), at `harness-c listen`: with the listener's `referrals` off, answered 403 and nothing after it, the listener never hearing of it; with them on, answered 202, a first NOTIFY carrying `SIP/2.0 100 Trying` in `message/sipfrag` with an `active;expires=` subscription, and a last one carrying the placed call's `200 OK` with `terminated;reason=noresource` — while the listener took the referral through `sipral_call_accept_transfer`, placed the call through Asterisk to its echo (9008) and heard at least 25 frames of its own tone back | Asterisk |
| full ICE through two NATs (`scripts/lab.sh ice`) | the Rust harness twice, as caller behind `natbox` on `inside` and as callee behind a second NAT, `natbox2`, on `inside2`, both under `IcePolicy::Required` (`interop/harness/src/ice_nat.rs`): each asks coturn where its media socket appears first, and fails the run if the answer is its own address; the callee's NAT forwards its SIP port and nothing else. Both have to report a chosen path and at least ten frames of the other's tone, and the caller's path has to end at the callee's NAT — its host candidate is on a network the caller has no route to. Both print the time from the offer, and from the answer, to the chosen path | coturn and the two NATs, no server |
| trickle ICE through the proxy and two NATs (`scripts/lab.sh trickle`, and in `ice`) | the Rust harness twice behind the same two NATs (`interop/harness/src/trickle.rs`), the callee registered at Kamailio as `trickle` and the caller dialling it there, so every INFO travels in the dialog through the proxy (`interop/kamailio/kamailio.cfg` aliases the caller's `Contact` with nathelper for that user, or the callee's INFO would go to a private address). Each end asks coturn and a STUN server on the lab network's last address, which never answers, so that gathering cannot end before `gathering_timeout`. Three calls: `Off` at both ends, `Half` calling `Full`, and `Full` at both. Each has to carry the tone both ways (ten frames heard at each end) on a path ending at the other's NAT; an end under `Full` has to have taken at least one fragment from the far end and chosen its path before its own gathering is over. Each end prints when it described the call, was answered, chose the path, finished gathering and learned its mapping, timed from the dial (`docs/06-nat.md`, "Trickle ICE", has the figures). Then half trickle against Asterisk's ICE endpoint (`interop/ice/`, as in the lite step) calling the echo, 9008: the answer has to be regular ICE, nothing trickled either way, the echo heard on the chosen pair, and Asterisk's RTP debug has to show at least ten packets sent "(via ICE)" | Kamailio, coturn, the two NATs, Asterisk |
| full ICE through a TURN relay (`scripts/lab.sh turn`, and in `ice`) | the same two harnesses behind the same two NATs, each NAT now dropping every datagram to or from the other's outside address that is not SIP, and coturn turned into a TURN server with long-term credentials by `interop/turn/compose.override.yaml` (a user and password drawn for the run, so none is written down). First the same call without TURN has to fail with no path chosen, which is what proves the block holds -- and only that way: the step reads the Rust callee's own verdict, so a call that failed for any other reason (never answered, no media, a caller that never started) fails the step, and the `FAIL ... no path was ever chosen` lines a passing run prints under every "without TURN" are that expected verdict, not a defect; then each end allocates a relay for its media socket (`SIPRAL_TURN_*`, `sipral::Relays`, `CallMedia::relay`) and the call has to complete with ten frames of tone each way, the caller failing a path that does not go through coturn; last, coturn's own log has to show both allocations and a Refresh of lifetime zero for each, given back when the call ended. Both print the path, how long the Allocate took and the time to the chosen path. Then the same two calls with the C harness as the caller (`interop/harness-c`'s own `FLOW_ICE_NAT`, the same `icenat` key and the same `SIPRAL_TURN_*` variables) and the Rust one still answering: its stack gets `SIPRAL_NAT_STUN` and the TURN server, user and password through `sipral_stack_config_t`, names its media socket with `sipral_stack_nat_map` and places the call under `SIPRAL_ICE_REQUIRED` only once `SIPRAL_EVENT_KIND_NAT_MAPPING` and `SIPRAL_EVENT_KIND_NAT_RELAY` have both arrived, the relay allocated. Without TURN it has to find no path, as the Rust caller did; with it, `SIPRAL_EVENT_KIND_MEDIA_PATH_CHOSEN` has to arrive, ten frames of the callee's tone have to come back, and the audio the library addresses afterwards has to go to coturn's host (the event carries no addresses; every packet names its own destination). This end hangs up, and a TURN Refresh whose `LIFETIME` is zero, read off the wire format, has to have left for coturn — through `sipral_media_poll_transmit` three seconds after ICE settled on a pair that does not use this end's relay, or through `sipral_stack_poll_farewell` when the call's end released it; coturn's log then has to count four allocations in all and as many given back. With both ends relayed, ICE settles on the callee's relay and the C caller's own goes back unused, so one more call gives TURN to the C caller alone: the block leaves no path but through its own relay, so its audio is addressed to coturn's own port, wrapped for the relay and unwrapped from it by the library behind `sipral_media_poll_transmit` and `sipral_media_receive`, and coturn has to count five allocations, all given back. A C flow that fails between `sipral_stack_nat_map` and placing its call unmaps the socket before its stack goes, so a relay it holds is given back too. Then the caller's NAT drops every datagram to or from coturn as well, and the C caller alone is given TURN over TCP (`SIPRAL_TURN_TRANSPORT=tcp`, `turn_transport` on `sipral_stack_config_t`): its media socket's STUN mapping has to go unanswered, which is what proves the block holds; the relay has to be allocated on the connection `SIPRAL_EVENT_KIND_TURN_STREAM` asks the harness to open (`sipral_stack_turn_connected`, `sipral_stack_turn_receive`), the tone has to come back through it, the audio the library hands out has to be marked for it (`protocol` on `sipral_media_packet_t`) and the Refresh of lifetime zero has to be written on it, and coturn has to count six allocations, all given back. After the Python agent's own pair of calls over UDP (eight), the same agent places the call over TLS to coturn's 5349 (`SIPRAL_TURN_TRANSPORT=tls`), trusting the certificate `scripts/lab.sh` made for the run and checking it against the name it was made for (`SIPRAL_TURN_CA`, `SIPRAL_TURN_NAME`). Kotlin and .NET then make their own pair of calls and the same call over TCP and over TLS, and Swift its pair and the call over TCP alone — its TLS is Network.framework's, which the lab's Linux containers do not have. Last, Kamailio forks a call to two phones behind the second NAT (`interop/harness/src/fork_ice.rs`), every end relayed: both branches have to choose a path through coturn and carry ten frames of tone each way before the mobile answers, the desk has to be cancelled and the caller's branch to it end lost to the fork. coturn's log is the container's whole life, so every step asks for all the relays allocated so far, each given back, whichever steps before it ran | coturn as TURN and the two NATs, no server |
| a relay past its TURN credential's expiry (C ABI only; `scripts/lab.sh turn-expiry`) | the same blocked pair, coturn now taking time-limited credentials (`interop/turn/compose.expiry.yaml`: `use-auth-secret` with a secret drawn for the run, a nonce lasting thirty seconds). The step makes the credential coturn's TURN REST API describes — user `<expiry>:sipral-lab` expiring 120 seconds after the step starts, password the Base64 HMAC-SHA1 of it — and the C harness calls the Rust one through its own relay alone, holding the call 300 seconds (`SIPRAL_ICE_HOLD_MS`). Both ends have to hear ten frames of the other's tone in the hold's last 60 seconds (`SIPRAL_ICE_LATE_MS`), three minutes past the expiry; coturn's log, read past the expiry, has to show the requests the client signed on its allocation with the expired credential taken: the permission installed again at four minutes, signed again under a new nonce after a 438, and the Refresh of lifetime zero that gives the relay back, itself answered with a 438 a minute after that nonce was issued and given back all the same by the Refresh sent again under the next one, from the socket the C harness keeps open until `sipral_stack_nat_held` says the server has answered (RFC 8656 §8.3). The allocation's own renewal falls at nine minutes (coturn's default ten-minute lifetime, the client asking none), outside the call. Then, on the same stack, a relay asked for on a new socket with the same credential has to be refused with 401, the one request coturn refuses for the expiry, and one asked for after `sipral_stack_turn_credentials` has handed in a credential valid for an hour has to be allocated; coturn has to count both allocations given back | coturn as TURN and the two NATs, no server |
| SIP over TLS through the four layers (`scripts/lab.sh tls`) | Asterisk is given three TLS listeners for the step alone (`interop/tls/`, mounted over the empty `pjsip_local.conf`), each presenting a certificate the lab's own authority signed for the run: 5061 for `asterisk.lab.sipral.test`, 5062 for another name, 5063 for the right name and expired in 2020. The Python, Kotlin and .NET agents each run first against 5061 trusting the platform's authorities alone, then against 5062 and 5063 trusting the lab's authority alone, and have to print `transport failed` with `tls=untrusted`, `tls=name_mismatch` and `tls=expired` in turn, the reason read off `SIPRAL_EVENT_KIND_TRANSPORT_FAILED`; then each registers over TLS on 5061 (`SIPRAL_SIGNALLING=tls`, `SIPRAL_TLS_CA`, `SIPRAL_TLS_SERVER_NAME`), Asterisk's contact for it has to say `transport=tls`, and the call Asterisk places to it on that connection has to be answered, carry the dialplan's `#` and audio both ways. The Swift agent does the same over TCP, its TLS being Network.framework's. Then the Python layer's datagram caller signals over TLS to 5061 trusting one certificate by its SHA-256 fingerprint and nothing else (`SIPRAL_TLS_PIN`, `TlsTrust.pinned`): pinned to the certificate 5061 presents, the call to the tone has to go up and be hung up, though no authority it trusts signed it; pinned to the fingerprint of the certificate 5062 presents, the connection has to be refused as `UNTRUSTED` and no call go up | Asterisk |
| a challenged INVITE past 1300 bytes (`scripts/lab.sh datagram`, and in a run that names nothing) | Asterisk is given, for the step alone (`interop/datagram/`, mounted over the empty `pjsip_local.conf`), TCP beside UDP on 5060, UDP alone on 5070, and `labuser-big`, an SDES endpoint whose INVITEs it challenges. The Python layer (`interop/datagram/caller.py`) places a call over UDP offering four SDES suites, which answering the challenge takes past RFC 3261 §18.1.1's 1300 bytes: at 5060 the layer has to print the `TRANSPORT_WANTED` it answered, Asterisk's own log has to show the INVITE of more than 1300 bytes arriving over TCP, and the call has to be confirmed, held 45 seconds in — past the first keep-alive ping on the connection, which Asterisk does not answer — resumed and hung up; at 5070 the connection has to be refused, the INVITE go again over UDP with one suite and the call go the same way with nothing over TCP; and with one suite and a 250-character display name, which leaves nothing to trim, the call has to end at once as `UNREACHABLE`, status and cause 513, the text naming the size and the limit; the same call with the stack told a request of up to 1600 bytes may go over UDP when no stream is coming (`SIPRAL_UDP_ANYWAY_BYTES`, the stack's `datagram_without_stream_bytes`) has to go as one datagram past 1300 bytes, nothing over TCP, and be held, resumed and hung up. On 30 September 2026, on the Linux x86-64 lab machine, the answer was 1524 bytes and went over TCP, where the hold 45 seconds in and the resume followed it, the trimmed INVITE was 1241 bytes, and the last call ended at 1495 bytes. On 1 October 2026, with the offer naming named events on every codec's clock, the answer was 1579 bytes over TCP, the INVITE that could not be trimmed 1550 bytes, ended with the limit named when UDP past it was not allowed and carried as one datagram when it was | Asterisk only |
| SRTP best effort (`scripts/lab.sh besteffort`, and in `security` and a run that names nothing) | the Python layer's datagram caller places a call under `SIPRAL_SRTP_BEST_EFFORT` — SDES offered on plain `RTP/AVP` — to the tone (9002), once from `labuser`, an endpoint with no SRTP, and once from `labuser-srtp`, one with `media_encryption=sdes`. The first has to come up plain, not be refused, and the second keyed, as the call's encryption report reads once it is up (`protection SDES encrypted`); both are held, resumed and hung up | Asterisk only |
| a server by name (`scripts/lab.sh locate`, and in a run that names nothing) | Asterisk on the datagram step's listeners. The Python layer's datagram caller names its server by a URI rather than an address (`server_uri`): `sip:asterisk`, which the layer's own resolver — the platform's lookup, addresses only — answers from the A record Docker's DNS has for the container, so the account has to be located at port 5060, register there, call the tone through it and unregister; then `sip:lab.sipral.test`, a domain nothing resolves, with a resolver of the application's own answering its SRV query with port 5070 of `asterisk` (RFC 3263 §4.2, RFC 2782), so the call has to be located at 5070 — UDP alone, the port nothing else would reach — and go up there | Asterisk only |
| G.729, echoed | a call offering G.729 and nothing else (`CodecCatalog::with_codecs(&["G729"])`, so `a=fmtp:18 annexb=yes` in the offer), as the lab's own `labuser-g729` — the one endpoint in `interop/asterisk/pjsip.conf` that allows the codec, and it allows nothing else — to the echo extension (9008); connected on G.729 (a call that settled on anything else fails the flow by name), hung up by this end, ended, and at least half a second of this end's own cadenced tone heard back. The image carries `format_g729` and `res_format_attr_g729` and no G.729 translator, so Asterisk cannot have decoded and re-encoded the frames: what comes back is what this end's encoder wrote, handed back by `Echo()`, decoded by this end's decoder. Asterisk 22.10.1 answers the offer's `annexb=yes` with `annexb=no`, so the call runs with Annex B off — every frame goes out as speech, none as a SID — which is the answer being followed, seen in the flow's capture; were a server to answer yes, the flow's line would add the SID frames sent and taken back. Through the C ABI the stack's order stays `PCMU,PCMA` and the call alone is offered `G729`, through `sipral_call_config_t::codecs`; the codec is read off `SIPRAL_EVENT_KIND_MEDIA_STARTED`, and the same twenty-five audible frames are asked of the echo. FreeSWITCH, through either proxy, and FusionPBX answer 9008 with `echo` and carry G.729 without a codec of their own to decode it (`mod_g729` is a passthrough), so the frames come back as this end wrote them there too; their profiles list `G729` among the codecs they accept (`interop/freeswitch/lab_profile.xml`, and `interop/fusionpbx/setup.sh` for FusionPBX's `global_codec_prefs`), since they negotiate as the INVITE arrives. FreeSWITCH answers `annexb=yes`, so there the call runs with Annex B on and its line counts the SID frames | all three |
| inbound, narrowed (where `SIPRAL_USER_WIDE`/`SIPRAL_PASS_WIDE` name an account; `scripts/lab.sh` names `labuser-wide` against Asterisk) | the one call the lab's harness receives rather than places: `labuser-wide`, whose codec list `interop/asterisk/pjsip.conf` leaves wide (G.722, GSM, G.711, G.726, iLBC), registers, `labuser` dials it by name, and Asterisk rings it with an offer of everything that endpoint allows beside the caller's G.711. The answer, written by `MediaEngine::answer` from a catalogue of G.711 alone, has to keep fewer codecs than were offered, and only G.711, read back through `MediaSession::codec_candidates` rather than the offer's own list (`interop/harness/src/pair.rs`) | Asterisk only |
| a call on PipeWire's devices (opt-in: `scripts/lab.sh pipewire`) | a call to the echo extension (9008) whose microphone and earpiece are `sipral-io-pipewire` streams on a real PipeWire graph, paced by the graph rather than by a timer: the lab's cadenced tone is played into one virtual cable, the call's microphone reads the other end of it, the call's earpiece plays into a second cable, and the tone has to come back out of that second cable — at least half a second of it, at its own pitch — which it can only do by crossing the whole path. `interop/harness/src/pipewire.rs` has the reasoning; `interop/pipewire/run.sh` builds the graph, in `interop/pipewire/Dockerfile`'s image, and runs the crate's own tests against it first | Asterisk only |
| an hour on one call (opt-in: `scripts/lab.sh drift`) | six calls to the echo extension (9008) held for sixty minutes, identical but for the earpiece, which plays on a clock 250 ppm slow, true, or 250 ppm fast, and takes one frame at each device callback on three of them and two at once on the other three, as a 40 ms device period on 20 ms packets does (`interop/harness/src/drift.rs`): the lab's two ends read one host's clock and would otherwise drift by nothing, so the skew is made, of a known size, and the two with none are the controls. Every five minutes each call prints its buffer's depth and target, jitter, frames shrunk, stretched, played as silence because the buffer ran dry (and how many of those cut the tone off), concealed, discarded late or for overflow, frames played and audible, the skew all of that comes to — the ratio of the two clocks, over the frames that arrived — the stack's own count of those frames run dry (`Quality::underruns`), its score and whether it calls the call suffering, and its R factor and MOS-LQ. Fails if a call ends early, the stack reports its audio stalled, a report's audible frames fall under half of what the tone's cadence gives, a call's skew at the end is more than a quarter of the run's skew from the one it was given, the controls included, or the frames the earpiece played as silence and the stack's count of them — under-runs, and packets lost on the way heard as silence (`Quality::silenced`), which only a lossy link gives — differ by more than the run of silence that can be going on when a report falls. Up to 5000 ppm, twice the widest a device's clock may be off (USB 2.0 §7.1.11), it also fails if a buffer ever holds more than 250 ms or runs dry in the middle of the tone, which is a gap the ear hears however well the count balances. Past it the skew is a stream played at the wrong rate, and the call is judged on what the product does with one (`docs/05-media.md`): it fails on a buffer deeper than its own two-second ring, on one deeper than 250 ms that the stack still scores at half or more, and on a call that ran dry on a twentieth of its frames that the stack never called suffering. `SIPRAL_DRIFT_MS`, `SIPRAL_DRIFT_REPORT_MS` and `SIPRAL_DRIFT_PPM` shorten it for review — three minutes at 2000 ppm, since 250 ppm is two frames in three minutes. That run, 24 September 2026, measured −2000.0, 0.0 and +2000.0 ppm and failed on the fast earpiece, whose buffer ran dry 17 times, 11 of them in the tone; on 25 September, once a pause kept a frame in hand (`docs/05-media.md`), the same run passed, the fast earpiece's 17 frames all stretched into pauses and none run dry (`docs/19-numbers.md`). On 27 September, with the two-frame earpieces and the stack's count added, three minutes at 2000 ppm and at 5000 ppm passed with no frame run dry on any of the six, and two minutes at 500 000 ppm passed as a skew no device runs at: the fast earpieces held 80 ms at most, ran dry 1 714 and 1 742 times, each counted by the stack, and were scored 0 and suffering at every report (`docs/19-numbers.md`). Last full run, 24 September 2026, `0.0.1`, the Linux x86-64 lab machine, before the check on the tone was added: passed, the slow earpiece measured at −245.1 ppm (44 frames shrunk from pauses), the fast one at +250.7 ppm (44 frames of silence where its buffer ran dry, none stretched — the gaps the flow now fails on, `docs/05-media.md`), the control at 0.0, every buffer at 0–20 ms against its 20 ms target at every report, R 93 and MOS-LQ 4.4 throughout (`docs/19-numbers.md`) | Asterisk only |
| the same, over a bad link (opt-in: `scripts/lab.sh drift-netem`) | the same six calls, shaped both ways by an `interop/impairment/*.sh` profile (`lossy` unless `PROFILE` says otherwise) the way `netem` shapes the ordinary calls, with `SIPRAL_AUDIO_GATE=1` throughout so each leg's own report also carries `interop/harness/src/quality.rs`'s segmental SNR and splice clicks, and a leg whose gate clicked fails even if every count above balances. `docs/19-numbers.md` has a run at `SIPRAL_DRIFT_MS=180000` | Asterisk only |
| compared with PJSIP (opt-in: `scripts/lab.sh compare`) | the headless agent and `pjsua` from Alpine's package, one after the other, under one account (`labuser-compare`, one contact at a time): registering, a call each way, memory and CPU idle and at 1, 4, 10 and 100 calls Asterisk originates at once, one call over each `interop/impairment/*.sh` profile rated from both ends, a move to another address mid-call, and the INVITE with ICE, every time read off a capture in the client's own namespace by `interop/compare/wire.py`. A measurement before a check, and fails only where the agent falls short: a call Asterisk offered that did not come up, the G.711 call with ICE not set up, a profile netem would not apply, or a moved call not heard again at its new address. `docs/23-compared-with-pjsip.md` reports a run | Asterisk only |
| a marker's round trip, microphone to earpiece (opt-in: `scripts/lab.sh latency`) | one call to the echo extension, a marker frame — full scale, unmistakable for the tone — in place of whatever this end would otherwise have sent, every `SIPRAL_LATENCY_MARK_MS` for `SIPRAL_LATENCY_MS` (`interop/harness/src/latency.rs`); the same call's own playback watches for the echo and halves the round trip into a one-way figure, reading the wait for the next captured frame and the jitter buffer's own target off `sipral` directly and folding everything else — Asterisk's own turnaround, the network, the next playback tick — into what is left. Fails if the call never starts, more than half the markers sent never come back, or the stack reports the stream stalled. `docs/19-numbers.md` has the distribution this measures | Asterisk only |
| what a call carries in its audio (opt-in: `scripts/lab.sh inband`) | three calls on Asterisk's `labuser-inband`, which offers and takes no telephone event (`interop/harness/src/inband.rs`). Digits: four keys dialled with `MediaSession::dial`, which falls back to the audio; extension 9030's `Read()` hears them there and `SendDTMF()` writes them back as tones, and the flow passes when this end's detector reports all four, in order, as `DigitSource::InBand`. A machine: extension 9031 plays ringback on early media, answers, and plays a greeting and a beep the harness itself writes (`--write-greeting`, copied into the container first); the call listens with a North American `ProgressDetection` and has to report the ringback, `AnsweredBy` a machine, and the beep within 30 Hz of its 1 kHz. A recording: one call to the echo, recorded three seconds to stereo WAV at 16 kHz and then three seconds to stereo Ogg Opus (the step builds the harness with its `opus` feature), each read back by the harness — header, channels, rate, length, and every Ogg page's checksum and the end of the stream — and then by `soxi` and `opusinfo` in a container of their own | Asterisk only |
| a hundred calls at once (opt-in: `scripts/lab.sh volume`) | `SIPRAL_VOLUME_CALLS` calls (a hundred unless told otherwise) placed `SIPRAL_VOLUME_STAGGER_MS` apart, held on the tone for `SIPRAL_VOLUME_HOLD_MS` once every one that came up has started its media, then hung up together (`interop/harness/src/volume.rs`); run twice, straight at Asterisk and through Kamailio to FreeSWITCH — this lab's `kamailio.cfg` has no route to Asterisk. Reports how many the far end answered, each answered call's own setup time to its first frame, how many the far end left in early media without ever answering, and why any that truly failed did — a call the far end only promised early media on in a `183` and then sent no RTP for is the server declining to complete it under the offered rate, seen at the edge of FreeSWITCH's own session-rate throttle, not this end's stream stalling, so it is counted apart and does not fail the run; a stall on a call that was answered still does, and so does an answered call that stays as silent as its early media was. A call refused with a `5xx` before it was answered — the `500` FreeSWITCH sends past that throttle — is counted apart the same way; a `4xx` or `6xx` is a request the far end found wrong, not a busy server, and fails the run. `/usr/bin/time -v` around the whole run is this end's own CPU and peak memory, and the real server's own peak channel count is read over its console. `docs/19-numbers.md` has a run of both | Asterisk and (through Kamailio) FreeSWITCH |
| a call on WASAPI's devices (opt-in: `scripts/lab.sh wasapi up`, then `interop/wasapi/run.ps1` on a Windows machine) | a call to the echo extension whose microphone and earpiece are `sipral-io-wasapi` streams on VB-CABLE's two real endpoints, each resampled at the boundary (`sipral-media`'s own resampler) between the call's own rate and whatever rate the endpoint actually delivers at — one cable, not two, so the earpiece and the microphone are a direct physical loop rather than a room's mouth and ear. A tone is written onto the call's own send path for the first second to start that loop, then nothing feeds the call anything but what the microphone actually captures for the rest of it: the loop only keeps carrying the tone — at least half a second of it once the seed has stopped, at its own pitch — if the whole path from the earpiece's endpoint, through the cable, to the microphone's endpoint, is real. The two endpoints are found by matching VB-Audio's cable identity in the endpoint's own name rather than one fixed string, since Windows shows the same cable under more than one naming variant (`interop/harness/src/wasapi.rs`'s `is_vb_cable_endpoint`); a machine where that does not find exactly one endpoint per direction needs `SIPRAL_WASAPI_EARPIECE_ID`/`_MIC_ID` (or `_NAME`) set, and `interop/wasapi/run.ps1 -ListDevices` names what to set them to. `interop/harness/src/wasapi.rs` has the reasoning; `interop/wasapi/compose.override.yaml` is what makes the lab reachable from the Windows machine's LAN, since `interop/compose.yaml` itself publishes no ports, and `scripts/lab.sh wasapi up` reads the lab's own Docker bridge subnet before writing the NAT fields Asterisk needs — a wider guess (`192.168.0.0/16`, say) can overlap the LAN itself and leave the SDP still advertising Asterisk's container-internal address — and moves Asterisk's own SIP socket onto 5062, published one to one, then asks Asterisk which port it is on: a request Asterisk starts, an INVITE to a registered phone, leaves from that socket, and a phone behind a filtering NAT takes it only from the port it registered to | Asterisk only, and only from a Windows machine with VB-CABLE, which the lab's own containers are not |

After the C driver on Asterisk, the lab runs the Python binding's example
agent (`bindings/python/examples/agent.py`) exactly as its docstring says to
run it, against the same shared library, with its own account
(`labuser-agent` in `interop/asterisk/pjsip.conf`). Asterisk originates a call
to it into `[agent-call]` in `interop/asterisk/extensions.conf`: a tone for
three seconds, then `SendDTMF(12#)`. It passes when the agent registered,
answered, received and sent audio (its own `sipral_media_statistics` line), and
heard the `#` it hangs up on. What this proves that the loopback test in
`bindings/python/tests` cannot is that what the agent advertises, its Contact
and its answer's SDP, is somewhere a real server can reach.

The same call then goes to `sipral-headless`'s socket path, with an account of
its own (`labuser-agent-headless`) so neither call can land on the other's
registration. `crates/sipral/examples/headless-socket-agent.rs` registers with
Asterisk, carries the call, and speaks the wire protocol over TCP to
`crates/sipral-headless/examples/agent.rs`, a separate process that echoes what
it hears a frame later and hangs up on `#` — two containers, as an application
and its agent would be. It passes when the application answered, reported the
`#`, and ended the call with packets both received and sent. Like the Python
flow this proves both directions are live against a real server, not what
the audio contains: that the caller's tone comes back through the resampling
and the queues is `crates/sipral/tests/headless_bridge.rs`'s to show, in
process.

The four `baresip only` rows above the fifth are all hung up by this end,
the same shape every other flow in this table but the two transfers takes.
The fifth, `call, ended by the far end`, is the opposite: baresip's own
`call_local_timeout` cannot make it, since `src/call.c`'s own timer for it
is cancelled the instant a call is answered — a ring timeout, not a call
duration limit, whatever its name suggests — so that row's own peer loads
`ctrl_tcp` instead, a module none of the other three's config does, and
`scripts/lab.sh` sends it one command through a container of its own
(`interop/baresip/config-hangup`) so it can never land on whichever of the
other three's own calls happens to be active at the time. Still owed: the
same flow through the C ABI, which has no `FLOW_PEER_HANGUP` of its own.

Every audible flow's result line carries the harness's own tally — sent, come
back, audible, refused, and the session's own `Quality` (loss, jitter, delay
against target, how much the buffer shrank or stretched) — read off what
`MediaSession::capture`, `receive` and `playback` actually did on the wire,
frame by frame, the same as a real application watching its own socket would
read it. The same line also carries the R factor and the two
mean opinion scores `StreamStatistics::voip_metrics` reports — "n/a" for
G.722 and Opus, which G.113 tabulates no `Ie`/`Bpl` for, rather than a
guessed number — so every flow that negotiates PCMU or PCMA reads a MOS.
`SIPRAL_REQUIRE_AUDIO=1` makes the plain call and the SRTP call — and their
own phone-to-phone counterparts against baresip — fail outright if nothing
came back audible, the flows in this table that dwell on the far end's tone;
`scripts/lab.sh` sets it, and every impairment profile's "audio survived it"
rests on it.

A flow passes only if every condition holds; a partial run is a failure with
the failing condition named. The event log and the capture of each passing run
are kept with the run, so the pass is reproducible and later regressions have a
reference; a session worth replaying afterwards is anonymised, reviewed by hand
and committed under `fixtures/replay/`. The peers that misbehave on purpose are
the lab's own (`interop/robust`, `interop/datagram`, the scripted far ends in
the crates' tests); they are not how the live matrix is judged either.

The lessons the harness's own former media join encoded by hand — offer both
G.711 laws, since the first real PBX this stack met allowed A-law only, and
accept a peer that answers with one law and sends the other rather than
refusing its audio as an unnegotiated payload type — are now tests of
`sipral::MediaSession` itself (`crates/sipral/src/tests.rs`), not of the
harness: `a_call_still_connects_against_a_peer_that_keeps_only_a_law` and
`a_peer_that_negotiated_one_g711_law_and_sends_the_other_is_still_heard`.
`interop/harness/src/local.rs` covers what only the harness's own real
sockets can — a call placed and answered, audio measured, and a codec change
carried, all over loopback `UdpSocket`s rather than delivered byte for byte —
since the real lab is not reachable from every machine this runs on.
`interop/harness/src/protocols.rs` does the same for what no lab server
takes part in: real-time text and RTCP feedback on a call between two of the
harness's endpoints, text carried each way on sockets of its own, and a call
recorded to a third endpoint that takes recording sessions, the recording
session on a real TCP connection and both parties' copies counted on the
recorder's two sockets — and again on a call keyed with SDES, whose copies
the recorder takes as SRTP and opens under the keys the recording session
offered, none of them arriving in the clear.

## Tooling

Wireshark for traces, `tc netem` for impairment, and the PBXs and phones of the
lab. All of them are things Sipral is tested with. None of them is linked into it or
shipped with it, and their licences do not reach the product.

## Where the checks run

On our own machines, and nowhere else. There is no hosted CI and no
`.github/workflows/`: a runner that builds, signs or publishes needs
credentials on hardware that is not ours, and for Apple signing there is no way
to give it one at all — a runner has no keychain. So the gate is a script.

`scripts/check.sh` is it: `cargo fmt`, `cargo clippy` with warnings as errors,
the test suite — every `cargo test` run's whole output kept in
`target/check-logs/`, one file per run, so that a test that fails only on a
loaded machine is named on the FAIL line and readable afterwards rather than
lost with the run — `rustdoc` with warnings as errors, a release build, the symbols
in the C library that build produces, `bindings/c/smoke.c` compiled against the
header and run, the C that ships or drives the lab — that test, the Swift
package's translation unit, the JNI shim and its thread helper, and the lab's C
driver — compiled again against glibc's own headers for x86_64 and aarch64
Linux with `zig cc` — glibc hides POSIX under a
strict `-std` and the Apple SDK does not, so the compiler here alone passes a
file that fails on the machine it runs on — `clippy` and `rustdoc` over the Windows half of the audio I/O,
`clippy` over the lab harness's own WASAPI flow, which no other step
compiles, `clippy` over the iOS half of the CoreAudio one, and `rustdoc` with
warnings as errors for `aarch64-apple-ios` over every crate that builds for it
— `sipral-ffi`'s graph, read from `cargo tree` so a crate that joins it is
covered, and `sipral-io-coreaudio` — for two targets this
machine cannot execute, `cargo fmt --check`, `clippy` and `cargo fuzz build`
over all forty-three fuzz targets under their own nightly — which nothing else
here reaches, since `fuzz/` is a workspace of its own and `--workspace` stops
at its edge — `cargo deny` for dependency licences, `gitleaks` over the
history, `osv-scanner` for known vulnerabilities in every dependency the tree
declares, in any language, and the tree checks — SPDX headers, provenance references,
language, whether an internal file or a capture has reached the tree,
whether a name on the private list kept outside it (in the ignored `intern/`,
so that the list does not publish what it guards) appears in a file or in a
commit message not yet pushed, and
whether the seed corpus still matches the targets it belongs to and holds
only what the rest of the tree is allowed to hold, the dotnet and Kotlin/JVM
bindings built and tested, `bindings/jvm`'s loader and Java layer compiled
without Maven and their tests that run off Linux run by the JUnit console
launcher, the Dart binding analysed and tested against the library, the
documentation site built by `scripts/site.sh` with its links, hosts and
addresses checked, the Swift package built and tested, and a
`package --dry-run` over `scripts/package/*.sh`. A tool that
is missing fails the step rather than skipping it: a gate that goes green
without the scanner has not looked. The exceptions are the toolchains a
plain Rust clone will not have: the fuzz nightly and `cargo-fuzz`, a JDK (the
JNI shim), the .NET SDK, a Kotlin compiler and a full Xcode for SwiftPM. Each
of those steps says `skip` and names what to install, and a run with any
skip has not checked that binding. The React Native package
(`bindings/react-native`) does not skip: jest and the type check over its
TypeScript, codegen over its spec, its Android half's logic on the JVM and its
iOS half's Swift under `swift test` over real stacks on loopback, its Android
library built by Gradle offline against a classes-only `sipral.aar`, and its
Objective-C++ module compiled for iOS against React Native's headers. What it
needs and does not find -- `node_modules`, `gradle`, the Android SDK, a
Gradle cache filled by one online build -- fails the step and says how to
get it. It must exit zero before a commit
exists.

### The area gates

The checks are grouped into areas, and `scripts/check.sh --help` lists
them: `hygiene` (the tree checks, the ABI's declarations against `abi.rs`,
the interop matrix, the third-party licences and `gitleaks`, with no build
of the workspace), `rust`, `abi`, `numbers` (the published figures, below),
one area per layer -- `swift`, `dotnet`, `kotlin`, `jvm`, `python`, `dart`,
`rn` -- `pipecat` (the Pipecat integration over the Python layer, in a
virtual environment of its own under `target/check` that holds `pipecat-ai`),
`windows` and `site`.

The `windows` area runs `bindings/python/tests` on a real Windows x64
machine. It copies the files the build and the tests read, as the tree has
them (committed or not, about 4.6 MB compressed), over ssh into a directory of
its own under `C:\sipral-gate`, builds `sipral_ffi.dll` there with
`cargo build --release -p sipral-ffi` and Rust's MSVC toolchain -- the
win-x64 path `nuget.sh collect` and `wheels.sh` take, never a DLL kept from an
earlier release -- and runs `python -m unittest discover` in a virtual
environment under `C:\sipral-gate\venv` that holds `cffi`. The cargo target
directory is shared between runs, the run's directory is removed afterwards,
and nothing is written outside `C:\sipral-gate`. The machine is named by
`SIPRAL_WINDOWS_SSH` (ssh's own arguments) or by a file outside the tree that
`scripts/check.sh` names, beside the private names; it needs rustup with the pinned toolchain,
Visual Studio's C++ build tools and Python 3 at `SIPRAL_WINDOWS_PYTHON`
(default `C:\Python312\python.exe`). The same area builds
`bindings/dotnet/samples/Sipral.Sample.Wpf`, whose `net10.0-windows` only
Windows builds, there with `dotnet build -warnaserror` and the .NET 10 SDK,
against the layer as the tree has it; the window is not opened. A machine
that is not named or does not answer fails the step. `SIPRAL_WINDOWS=off` leaves it out on purpose, for
working offline, and prints a `skip`: such a run has not checked Windows. An area is a list of
the gate's own step functions, so `scripts/check.sh --only kotlin,jvm` runs
exactly what the complete gate runs for those two and nothing else, and
`--hygiene-only` is `--only hygiene`. `--only rust --crates
sipral-core,sipral-ua` narrows fmt, clippy, the tests, rustdoc and the
release build to those packages, and says in a `note` line what of the rust
area it left out. A layer's area builds the C library it loads when the
`abi` area is not in the same run.

`scripts/check.sh --changed [BASE]` picks the areas from what differs from
BASE -- by default the merge base with `origin/main` -- committed or not,
and from the untracked files, prints each area with the first path that
brought it in, and runs them; `--list` prints the choice and runs nothing.
The mapping errs towards running more:

| A change under | runs |
|---|---|
| `scripts/check.sh`, or a path nothing below names | every area |
| `Cargo.toml`, `Cargo.lock`, `rust-toolchain.toml` | rust, abi and every layer |
| `crates/sipral-ffi`, `bindings/c/include`, `tools/abi-gen` | rust, abi and every layer |
| `crates/sipral`, the facade | rust, abi and every layer: their tests drive its behaviour |
| a crate below the facade that the C library links | rust, abi and every layer: what it does on the wire or on a device reaches their tests through the library |
| any other crate, `tools/`, `fixtures/`, `fuzz/`, `interop/harness`, `deny.toml` | rust |
| `bindings/fixtures` | rust and every layer |
| `bindings/c`, `interop/harness-c` | abi (and swift, for `bindings/c/sipral.c`) |
| `bindings/swift`, `bindings/Package.swift`, the root `Package.swift` | swift and rn |
| `bindings/kotlin` | kotlin, jvm and rn |
| `bindings/react-native`'s Android core and its JVM check | rn and kotlin |
| `bindings/python` | python, pipecat and windows |
| `integrations/pipecat` | pipecat |
| any other layer's directory | that layer |
| `scripts/package/` | the layers whose packages the script makes |
| `docs/`, `site/`, `scripts/site.sh`, any Markdown | site |
| `scripts/`, `interop/`, `assets/`, licence and Git files | hygiene |
| `docs/numbers.toml`, `scripts/numbers.py`, the workspace's manifests, any crate the C library links | numbers, besides the areas above |

`hygiene` runs on every change. Whether a crate is linked into the C library
is read from `cargo tree -p sipral-ffi`, not kept in a list.

The complete gate, with no argument, runs every area, as many at once as
the machine has CPUs; `SIPRAL_CHECK_JOBS` caps that, and `1` runs them one
after another. `hygiene`, `abi` and `site` start at once and the rest wait
for `abi`, because every layer loads the library `abi` builds and checks
and the rust area's builds write beside it. `swift`, `kotlin`, `python`
and `agents` run alone, one after another, once every other area is done:
their tests wait on real time -- a call's media, a timer, a deadline -- and
with every CPU busy beside them all four failed in the complete gate of 9
October 2026 and passed alone. What several areas need -- the
library, the Kotlin layer's classes, the JNI shims, `sipral.aar` -- is made
once, by whichever area asks first, while the others wait for it, and the
three packaging scripts that build into the one Apple target directory take
turns. Each area's output is kept in `target/check/AREA.log` and printed in
the order above once every area is done, with a line per area of what it
counted and how long it took, the total of `ok` lines, and still `all
checks passed` or `checks failed` last. An area gate is for the work in
between; a commit is ready when the complete gate exits zero with no FAIL
and no skip.

On the 8-core Mac the gate is developed on, with the build caches warm and
other work on the machine, the complete gate took 616 seconds one area
after another (load average 5 to 10 at the start) and 247 seconds in
parallel (5 at the start, 30 by the end); the rust area, at about four
minutes, is the whole of the difference that is left. A machine that busy
makes a test that waits on a timer more likely to miss it, which is why the
four areas above run alone; a step elsewhere that fails in the parallel gate
and passes alone under `--only` is that, until it is not:
`SIPRAL_CHECK_JOBS=1` runs the areas one at a time to tell the two apart.

### The published figures

The README, `docs/19-numbers.md`, `docs/23-compared-with-pjsip.md` and the
website publish figures, and a change that makes one of them untrue fails
the `numbers` area rather than waiting for somebody to measure it again by
hand. `docs/numbers.toml` is the one list of them: for each, the value as
published, the margin a measurement may read over it, and every place it is
published. `scripts/check.sh --only numbers` measures each, and
`scripts/numbers.py` holds the measurements to that list. A failure names
the figure, the published value, what it now measures and the budget, and
lists every place that publishes it:

```
  FAIL  the authenticated INVITE, every default codec, ICE: published as 1235 B, now 1288 B, over the budget of 1236 B
        published in docs/23-compared-with-pjsip.md, Results, 22 December 2026, The INVITE: 1087 / 1235 B, 1 candidate
        published in the website (sipral.org), its INVITE bar chart and comparison table: 1235 B
```

Each figure is measured the way that does not move with the machine, so
that the area holds on a loaded one:

| Figure | Published | Measured as | Budget |
|---|---|---|---|
| The shared library | 5.20 MB, "a 5 MB shared library" | `libsipral_ffi.dylib` as the `abi` area's release build leaves it, in bytes | 5 % over |
| The INVITE, first and authenticated, every default codec, without ICE and with it | 922 and 1221 B, 1087 and 1235 B | `crates/sipral/src/numbers_tests.rs`: the lab's call rebuilt -- its user, target, addresses and Asterisk's challenge, the same lengths -- and the bytes the stack writes, counted with the `o=` line's random session id at its longest | one byte over: the published run's session id drew 19 digits, the gate counts 20; RFC 3261 §18.1.1's 1300 B is a ceiling no budget may pass, and the test asserts it too |
| The same, G.711 alone, ICE | 953 and 1252 B | the same | two bytes over: that run's session id drew 18 digits |
| A live call's memory at one end: signalling, media, and the two together | 16.3–18.6 KB, 48.4–48.5 KB; about 72 KB of resident memory | `crates/sipral-ffi/tests/signalling_load.rs`, its own counting allocator, a hundred calls settled | 10 % over the signalling's top, 5 % over the media's; the two together no more than the 72 KB |
| An idle stack | 4.6 MB resident (5.4 MB on the website) | the same allocator: a stack's user agent with its transport and account, and its media engine, with no call | a tenth of the published figure, which is what the library's own few kilobytes may grow to before that figure stops being what a reader gets |
| A frame of the in-band digit detector: silence, speech, loud noise | 0.17, 1.35, 2.71 µs | `published_cost_of_a_frame` in `crates/sipral-media/src/inband/tests.rs`, release build: 41 rounds of the yardstick, the detector and the yardstick again over the same ten seconds, the median ratio, times the yardstick's own time on the Apple M2 the figures were published from (`[yardstick]` in the list) | twice the published figure |

A frame's time is read against a yardstick, a fixed resonator loop the test
carries, rather than by the clock alone. Confined to the efficiency cores
(`taskpolicy -b`), the same build read 0.39–0.47 µs for silence and
5.3–6.6 µs for noise against 0.17 and 2.7–2.8 µs on a performance core, past
twice the published figure on a machine that changed nothing; its ratios
moved from 0.45 to 0.52 and from 7.1 to 7.3. The 6.0–7.2 µs the detector
cost at 1.0.0 is 15 to 18 yardsticks, where the budget allows 0.9 for
silence, 6.9 for speech and 13.9 for noise. The
speech figure reads about 1.5 µs here: the published 1.35 came from a draw
of the crate's speech generator the measurement did not keep, and this test
keeps its own.

The area waits for `abi`, whose library it measures, and then runs beside
the layers. On the 8-core Mac it took 25 seconds with the caches warm and
the library already built, 46 seconds building the library itself, and
120 seconds beside a rust area compiling from nothing, its frame figures
within a hundredth of a microsecond of a quiet run's.

Not held: a frame of the whole media path with two hundred calls on four
threads (the README's "under 1 µs"), setting a call up, and resident memory
per call or at idle. Each wants a release build of the whole stack or a
machine with nothing else on it, minutes either way, and a wall-clock time
taken across four threads on a shared machine reads the machine;
`scripts/bench.sh` and the lab measure them, and the detector, nine tenths
of that frame's cost at 1.0.0, is the part of it the area holds.

When a figure changes on purpose -- a feature that costs more, a run on new
hardware, a smaller INVITE -- the change carries the new figure everywhere at
once: the document that records the measurement (`docs/19-numbers.md` or
`docs/23-compared-with-pjsip.md`, dated), the README where it is quoted,
`published` in `docs/numbers.toml` with `where` saying what each place now
says, and the website's facts in its own repository, in a commit of the same
day. A margin is changed only with a reason written beside it. A figure taken
on another machine than the yardstick's takes the yardstick's best time on
that machine into `[yardstick]` with it: run the test above with
`--nocapture` on that machine and read `cpu.yardstick.us`.

The linux-arm64 native cross-compiles in an unprivileged Docker container
(`scripts/package/aarch64-cross.sh`) on an x86_64 Docker host; on an arm64
one (Apple silicon with a Linux VM such as colima, an arm64 server) the wheel
is built natively in `quay.io/pypa/manylinux_2_28_aarch64` instead, and its
tests can run on that same hardware with no qemu. What the gate proves of it
depends on the machine. On a host with Docker, `package --dry-run` runs
`scripts/package/wheels.sh --linux-arm64 --dry-run` and
`scripts/package/nuget.sh collect --rid linux-arm64` for real. On a host
without it — or with a Docker client whose daemon is not running — the step
neither skips nor pretends: it lints `sipral-ffi` for
`aarch64-unknown-linux-gnu` with the default package's features, and checks
that every file the cross path names is there and every script on it
parses. The container build, its manylinux_2_28 glibc check and the run
under qemu are then the Linux lab machine's step, run there before a
release or after a change to anything under `scripts/package/`:
`scripts/package/wheels.sh --out DIR --linux-arm64` (the wheel, then
`scripts/package/qemu-verify.sh` running `bindings/c/smoke.c` and
`bindings/python/tests` against it) and `scripts/package/nuget.sh collect
--out DIR --rid linux-arm64` (the native `nuget.sh pack` then places under
`runtimes/linux-arm64/native/`). The JVM jar is the same lab step:
`scripts/package/jvm.sh --out DIR` builds linux-x64 in manylinux_2_28 and
linux-arm64 in the cross image, holds all four libraries to glibc 2.28, runs
`mvn verify` (the loader's seven tests and the Kotlin and Java loopback calls
against the packaged jar, under `-Xcheck:jni`) and the same nine tests again
on an arm64 JVM under qemu; it needs Maven and a JDK on the Linux host.

The Swift suite also runs on the iOS Simulator, outside the gate: against
the XCFramework's simulator slice, from the distribution package
`scripts/package/xcframework.sh` prints, with `xcodebuild test` on a
simulator device made for the run. `docs/15-mobile.md`, "The Swift package on
iOS", has the commands and what the runs showed: the whole suite, 245 tests,
passed with no failure on iOS 26.5 on 15 November 2026, and the two that need a peer outside the process run on their own —
a call from the simulator to `SipralLabAgent` on the Mac, and, through the
lab's Asterisk published by `scripts/lab.sh wasapi up`, a registration and
a call both ways, with REGISTER, INVITE, ACK, BYE and RTP seen at the
simulator and at Asterisk. Those two are opt-in, through `SIPRAL_PEER` and
`SIPRAL_REGISTRAR`, and `swift test` in the gate reports them skipped,
saying why. The Android sample was run the same way, on an emulator
registered with the same Asterisk, placing a call and answering one
(`docs/15-mobile.md`, "Android, run on an emulator"). The CallKit tests
compile and run only on iOS; the simulator refuses a real `CXProvider`, so
the system's own delivery of CallKit actions and VoIP pushes is a device's to
show.

`scripts/lab.sh` runs the container lab: the four servers, the flows against
each, and the same call again over a link made bad with `tc netem`. It needs
Docker and nothing else, so it runs on any machine of ours that has a Linux
kernel under it.

`scripts/lab.sh wasapi up` and `scripts/lab.sh wasapi down` take
`/var/lock/sipral-lab.lock` themselves, so two runs on the same host never
race each other's `docker compose`. A caller that already holds that lock,
to keep the stack in one state across several of these calls, sets
`SIPRAL_LAB_LOCK_HELD=1` first: `flock` is not re-entrant, so wrapping these
two in an outer `flock` on the same file without also setting that variable
deadlocks the caller against its own hold. With the variable set, the two
skip taking the lock again and trust the caller's.

Every agent and harness a step runs in a container of its own runs under a
wall-clock of its own (`lab_run` in `scripts/lab.sh`), derived from what it
does: the calls it places, `LAB_CALL_S` (45 s) each at most, plus what
starting it takes — a package installed first, the Kotlin agent's JNI shim
compiled, the .NET sample built by `dotnet run`. One that runs past it is
stuck, not slow: its own container, found by the name it was started under,
is removed, the step fails naming it, and a step that expects its call to
find no path does not read the hang as that. Without it a hung agent held
the lab lock until something outside the run gave up, and every run queued
behind it with it.

`scripts/fuzz.sh` runs every fuzz target for as long as it is given, five
minutes each by default. Before a release, and overnight.

Two things that a three-runner matrix gave and a single machine does not: the
suite on an operating system this one is not, and the lab where there is no
Docker. Both are answered by running the same two scripts on a second machine
rather than by handing the keys to somebody else's.

## Releasing

A release is the version written, the gate, the packages built, and the
packages published. Every one of them ships under one version, `version` in
the root `Cargo.toml`'s `[workspace.package]`. `scripts/version.sh X.Y.Z`
writes it into every file that carries a copy -- the crates' dependencies on
each other and the three lockfiles, `Sipral.csproj` and `SipralInfo.cs`,
`pyproject.toml` (with the Development Status its major calls for) and
`__version__`, the Pipecat and voice-agent projects, `pubspec.yaml`, the
React Native and Node.js `package.json` files and their lockfiles, and the
JVM POM's `revision` -- and `scripts/version.sh --check`
holds every copy to it. Each packaging script runs that check first and
stops on a tree that disagrees with itself. The version is three numbers and
nothing after them, since a pre-release suffix is spelled one way on
crates.io, NuGet and npm and another on PyPI. The C header's version macros
are the ABI's (`docs/08-ffi.md`, "Versioning") and move only with it: the
1.0.0 release is at ABI 1.0.

**What a release publishes** is the C library, the language packages over
it, and from 1.2.0 the Rust crates: the table below. `sipral` is the crate
an application names and the one whose API is promised between releases
(`08-ffi.md`, "The Rust crates"); the workspace crates it depends on go with
it, each at the release's exact version, since crates.io takes a crate only
when every crate it names is there. `crate.sh` reads that set from
`cargo metadata` and checks each crate's metadata before anything is
packaged. crates.io takes a handful of new crate names at once and then one
every few minutes, so the first publication of the set is spread over the
better part of an hour; a later one, of names it already has, is not.

Each script under `scripts/package/` takes `--dry-run`, which runs on the
Mac this gate is developed on and says, in a `note` line, what it left to
another machine; without it, the script writes the artefact; with
`--publish`, it prints the command that uploads what it wrote. No script
uploads anything.

| Artefact | Registry | Built by | On |
|---|---|---|---|
| `sipral` and the workspace crates it depends on | crates.io | `crate.sh` | any host |
| `Sipral`, `Sipral.Opus` | NuGet | `nuget.sh collect` per RID, then `nuget.sh pack` | the Mac (osx-arm64, osx-x64), Windows under Git Bash (win-x64, win-arm64), a Docker host (linux-x64, linux-arm64); the pack anywhere with the .NET SDK |
| `Sipral.Maui` | NuGet | `maui.sh` | a Mac with Xcode, the Android NDK and the .NET MAUI workloads |
| `CSipral.xcframework.zip`, `CSipral-opus.xcframework.zip`, and the root `Package.swift` pointed at both | assets of this repository's release `vX.Y.Z`; the Swift package is this repository | `xcframework.sh --release`, without and with `--with-opus` | a Mac with Xcode |
| `sipral`, `sipral-opus` wheels | PyPI | `wheels.sh` | the Mac (`macosx_12_0_arm64`), an Intel Mac (`macosx_12_0_x86_64`), Windows under Git Bash (`win_amd64`, and `win_arm64` with `--windows-arm64`, whose import and tests run on a Windows on Arm machine), a Docker host (`--manylinux`, `--linux-arm64`) |
| `sipral.aar`, `sipral-opus.aar`, `sipral-telecom.aar`, their POMs and sources jars | Maven | `android.sh`, whose image runs `aar.sh` | a Docker host |
| `sipral-jvm`, `sipral-jvm-opus`, their POM and sources jar | Maven | `jvm.sh` | a Linux host with Docker, Maven and a JDK |
| `sipral` (Dart and Flutter) | pub.dev | `pub.sh` | any host with the Dart SDK |
| `sipral-react-native` | npm | `npm.sh` | any host with npm |
| `sipral` (Node.js) | npm | `node.sh` | any host with npm and `bindings/node/node_modules` |

Sipral Phone, the free phone in `apps/phone` (its README), is not a
registry artefact and goes to the stores on its own schedule.
`ios-app.sh --app phone [--test UDID] [--archive]` builds and tests the
iPhone app over the XCFramework and icon steps it shares with the sample;
`android.sh` builds `sipral-phone[-opus].apk` beside the sample, runs its
unit tests and audits its dependencies, and with `--release` (and
`--phone-version-code N`) writes `sipral-phone[-opus]-release-unsigned.apk`
and `.aab`, which `android-sign.sh --app phone` signs.

The Maven artefacts take one group id, `org.sipral`: the property
`sipral.groupId` in `bindings/jvm/pom.xml`, which `aar.sh` reads for the
AAR's POM as well (`SIPRAL_GROUP_ID` names another for one run). The React
Native package's Android half and the telecom helper depend on the AAR as
`org.sipral:sipral`, and the local Maven repository `android.sh` builds them
against says the same.

**The Swift package is this repository.** SwiftPM reads a package from the
root of a git repository, so the root `Package.swift` is the one an
application adds, by this repository's URL and the release's version: the
`Sipral` module from `bindings/swift/Sources/Sipral` over a `binaryTarget`
named by two constants, `csipralURL` and `csipralChecksum`. Between
releases they are empty and the target is the XCFramework
`xcframework.sh --out target/xcframework` leaves in the checkout.
`xcframework.sh --release` builds the zip, has `swift package
compute-checksum` read it, and writes both: the URL is the zip's place among
the release's assets, `REPOSITORY/releases/download/vX.Y.Z/CSipral.xcframework.zip`.
Every run of the script, `--dry-run` included, checks that the manifest
still reads, that it names the platforms `apple.sh` builds every archive
for, and that the constants are where `--release` writes them; a dry run
writes them into a copy, from a zip it makes and keeps in its stage
directory. The package carries both variants: the default one under the
trait `Standard`, and the one with libopus, `CSipral-opus.xcframework.zip`
holding `CSipralOpus.xcframework`, under the trait `Opus`, named by
`csipralOpusURL` and `csipralOpusChecksum`, which `xcframework.sh --release
--with-opus` writes. The trait and its target exist only while that
checksum is set. The React Native
podspec asks for the same package, from this repository at exactly its own
version, unless `SIPRAL_SWIFT_PACKAGE` names another place.

What has to be true before anything is built for a release:

1. `./scripts/check.sh` exits zero with no FAIL and no skip, on the release
   commit of step 3.
2. `./scripts/lab.sh` on the Linux lab machine, and the live-PBX procedure
   above, recorded in the matrix; `scripts/fuzz.sh` overnight.
3. `scripts/version.sh X.Y.Z`, then `scripts/version.sh --check`;
   `CHANGELOG.md`'s `[Unreleased]` becomes `[X.Y.Z]` with the date; the
   package READMEs say nothing that was only true before the release; one
   commit, the release commit.
4. On the Mac, from the release commit, `xcframework.sh --out DIR
   --release` and `xcframework.sh --out DIR-opus --release --with-opus`, then
   one commit of the root `Package.swift` they wrote and nothing else. That commit changes nothing a library is built from, and it
   is the one tagged `vX.Y.Z`: SwiftPM reads the manifest at the tag, so the
   tag has to carry the checksum. `./scripts/check.sh --only swift` on it.
5. Every other script above run without `--dry-run`, for both variants
   where it has `--with-opus`, from that tag, on the machines the table
   names, and each one's output gathered on the machine that packs or
   uploads it.

Then the order of publication, each step only once the one before it is
live, so that no package is ever published naming one that is not there yet:

1. The packages that carry the native library and depend on no other
   Sipral package: NuGet (`dotnet nuget push`), PyPI (`twine upload` of
   every wheel), the tag pushed with the release `vX.Y.Z` made on it and
   `CSipral.xcframework.zip` attached to it (and the `--with-opus` zip
   beside it), and the Maven artefacts, signed.
2. What resolves those by name: `sipral-react-native` on npm, whose Android
   half asks Maven for the AAR and whose iOS half asks for the Swift
   package; and the Dart package on pub.dev and `sipral` for Node.js on npm,
   which carry no native and can go at any point in this step.

What a registry will not take back -- a version, once uploaded, can be
yanked or unlisted but never replaced -- is why the gate, the lab and every
script's own checks come first and the uploads last.

Maven Central asks for a signature on every file and a javadoc jar beside
each sources jar; both are made when the bundle for it is assembled.
