<!--
SPDX-License-Identifier: AGPL-3.0-only OR LicenseRef-Sipral-Commercial
Copyright (c) 2026 Sipral
-->

# 18 — Deterministic replay

A call that failed at one customer, behind one NAT, comes back to you as a small
text file, and you run it: the same messages, the same timers, the same
decisions, to the nanosecond, on your own machine. The fix is proved against the
session that broke, and the file stays in the tree as a test that it never
breaks again.

It is built in: `start_recording` and `stop_recording` on the user agent, two
entry points in C. It is the companion of the diagnostic record
(`docs/14-diagnostics.md`): the record says what the stack decided, and a
recording is the session it decided it about. The code is in
`crates/sipral-core/src/replay/`; `docs/13-client-requirements.md` calls it D2.

## The problem it replaces

The failures that cost the most happen on one PBX, on one carrier, behind one
NAT, and do not happen in a laboratory. They are diagnosed by reasoning about
a packet capture, shipping a guess, and waiting a week to hear whether the
guess was right. The loop is long because the evidence is inert: a capture can
be read, and it cannot be run.

A recording can be run, so the loop closes on one desk. A fix
here has to be shown to bite by failing without it, and a recording extends
that standard to the failures only the field can produce.

## Why Sipral can do this

It is the sans-I/O design paying a dividend. Most of what enters the stack enters through `Endpoint::receive` and
`Endpoint::handle_timeout`, and the time they work from is the caller's rather
than the clock's, which `scripts/check.sh` enforces as a build gate. So a
session **is** the sequence of those calls (and, where a resolver answered
one, `Endpoint::resolved`) and the offsets they were made at. A recording is
that sequence written down, and a replay is making the calls again. There is
nothing to simulate, no network to fake and no clock to freeze, because none
of the three was ever there.

The same shape is why a recording is not tied to a layer.
`sipral_core::replay::Driven` is those calls as a trait, `Endpoint` and
`UserAgent` both implement it, and a session taken from a phone is therefore
replayed into whichever layer the bug is thought to be in. The same replay is
how a recording becomes a capture of both directions:
`sipral_diag::export_replayed` places every message the replayed layer writes
beside what arrived, in one pcapng (`docs/14-diagnostics.md`).

## What a recording holds

**The seed.** Thirty-two bytes, and every branch, tag, `Call-ID` and `cnonce`
the stack writes is derived from it — **and nothing else is.** Without it a
replay writes different requests, and the recorded answers — which echo `Via`,
`From`, `To`, `Call-ID` and `CSeq` — no longer belong to anything the replay
sent. With it, the replay is the same call.

It is not the seed the stack was built with. Anyone holding that one could
work out every `Call-ID`, tag, branch and SSRC the stack will ever draw, and
address in-dialog requests or RTP to calls they never saw; a recording is a
file that gets handed to people. So `UserAgent::start_recording` moves the
endpoint onto a fresh seed (`Endpoint::reseed`), drawn from a stream derived
one way from the stack's own, and the recording carries that one;
`stop_recording` moves the endpoint onto another. A replay built with the
recording's seed draws exactly what the stack drew while it recorded, and
nothing drawn before or after it can be predicted from the file.

The media keys are not in that list, and the format has no field for them.
They come from a second seed the application supplies to `MediaEngine::new`,
which is never written here. The two are separate for exactly this reason: a
recording is meant to reproduce a session, not to decrypt one. Replaying a
secured session therefore produces a *different* `a=crypto` from the one
recorded: the key that made the original is not in the file and cannot be
derived from what is.

**The frames**, each with how far into the session it was, from the first
frame rather than from a wall clock:

- **an arrival** — a datagram, a stream read, a stream that closed, a
  transport that came up, a transport that failed. The five shapes of
  `Input`, which is the whole of what arrives.
- **a wake** — a deadline the application came back at. Recorded because the
  deadlines are part of the session: whether a retransmission went before the
  answer arrived is a fact about the run, not a detail of the loop.
- **a resolved answer** — `Endpoint::resolved`: the dialog it named, the
  transport the lookup named (`-` for none), and the addresses it was given.
  Unlike a cue this is data rather than a name, so a replay repeats it exactly
  instead of asking the caller to.
- **a cue** — the application acting on its own, under a name the application
  chose. Placing a call, answering one, registering an account: none of those
  arrive from anywhere, so no recording can feed them back. What it does
  instead is say when they happened and what they were called, and hand the
  name back at the same offset so that the replay does the same thing in the
  same order.

**A note**, one line of prose, because a recording arrives from somebody who
cannot be asked a follow-up question.

## No audio in the file, by construction

**A recording never contains audio**, so what was said on the call stays out of
it. The format guarantees it:

- Media never reaches this layer. RTP arrives at `sipral-rtp` on another
  socket and is never an `Input`, and the format defines no media frame.
- The transcript is text. A payload is written as `|` lines, one line of the
  message to a line of the file, with four escapes and no others — `\\`,
  `\r`, `\n` and `\t`. There is no `\x`, no `\u`, no base64 and no
  length-prefixed blob anywhere in the grammar, so a byte outside text has no
  spelling.
- That rule is a type rather than a habit. `replay::Payload` is the only way
  to put bytes in a frame, its only constructor refuses anything that is not
  text, and both the recorder and the reader go through it. A frame of G.711
  cannot be written into a recording and cannot be read out of one.
- And there are only two doors. A `Recording` is obtained from
  `Recorder::finish` or from `Recording::parse`, never assembled from frames
  by a caller, so there is no third path that could reach the writer with
  something neither of them would have accepted.

**A recording is whole or it is refused.** It holds every byte the stack was
fed, and SIP and SDP are text, so it holds them exactly. A message with a
binary body has no spelling in the format: a recorder handed one refuses the
recording, and `Recorder::finish` says so.

Put the configuration the stack ran with in the `note` when it differs from the
defaults (below).

## The version rule

The first line is `sipral-recording 3`.

A reader that meets a higher number **refuses the file and says so** —
`ReadError::Version { found, supported }` — rather than reading the lines it
recognises and ignoring the rest, so a result from a replay is always the
session's own. Every other line is read the same way. A line the reader does not
understand stops the read; it is never skipped. A version 1 file is still read
without complaint, because it has no `resolved` lines. A version 2 file reads
the same way unless it has a `resolved` line. That line is refused as
`ReadError::Syntax`, not `ReadError::Version`, because version 3 added a token
to it. Re-record such a session, or insert `-` after the dialog id on each
`resolved` line and change the banner to 3.

The version rises when what an existing line means changes, or when a frame is
added that a version 1 reader would have to understand to replay the session
correctly. Version 2 is the second case: `resolved` lines
(`Endpoint::resolved`, above) carry an address a version 1 replay would send
nothing to, so a version 1 reader is made to refuse the file rather than
replay the session at the wrong destination.

Version 3 is the second case again: `Endpoint::resolved` learned the transport
an RFC 3263 lookup names, so a `resolved` line carries a protocol token (`-`
for none) between the dialog and the addresses, and a version 2 reader would
take that token for an address.

## The file

This is `fixtures/replay/registration-challenged.sipralrec`. A phone
registering, a registrar that challenges, the retry with credentials, the
binding granted for an hour, and the refresh fifty-one minutes later.

```
sipral-recording 3
seed 0b0b0b0b0b0b0b0b0b0b0b0b0b0b0b0b0b0b0b0b0b0b0b0b0b0b0b0b0b0b0b0b
note a registrar that challenges, a binding granted for an hour, one refresh
+0.000000000 bound 1 UDP 192.0.2.1:5060 -
+0.000000000 cue register
+0.040000000 datagram 1 192.0.2.9:5060 192.0.2.1:5060
| SIP/2.0 401 Unauthorized\r\n
| Via: SIP/2.0/UDP 192.0.2.1:5060;branch=z9hG4bK8ee39ff3ad4bdce497364379bef2d1fe;rport\r\n
| From: <sip:alice@example.com>;tag=f3f87c38c7910810adc9525948eab095\r\n
| To: <sip:alice@example.com>\r\n
| Call-ID: e49c8d74a73c5bdf49b1186b53e0e547\r\n
| CSeq: 1 REGISTER\r\n
| WWW-Authenticate: Digest realm="example.com", nonce="abc123", qop="auth"\r\n
| Content-Length: 0\r\n
| \r\n
+0.095000000 datagram 1 192.0.2.9:5060 192.0.2.1:5060
| SIP/2.0 200 OK\r\n
…
+5.040000000 wake
+5.095000000 wake
+3060.095000000 wake
```

An offset is `+seconds.nanoseconds`, always nine digits, which is what an
`Instant` holds and therefore what the session was driven at. Frames are in
order and a reader refuses one stamped before the frame above it. A `-` in a
`bound` line is a datagram socket, which has no single far end.

The whole thing is readable without a tool: it travels by mail and through
ticket systems, and it is quoted in bug reports. A carriage
return that a mail gateway added at the end of a line is dropped on the way
in; a carriage return inside a message is spelled `\r` and is never the last
character of a line of the file.

## What replay reproduces

**Exactly**, with tests that compare two runs byte for byte, event for event,
and record for record:

- every byte the stack writes, and in what order;
- every event the application is handed;
- the diagnostic record of `docs/14-diagnostics.md`, entry for entry,
  including the microsecond offsets — which is the stack's own answer to
  whether it made the same decisions;
- the timing, to the nanosecond, relative to whatever instant the replay is
  started at.

**What to bring to a replay**, so that it is the same run:

- **The same requests.** The far end's answers in a recording echo the
  recorded build's branch, tags and `Call-ID`. A change to what this end
  writes — a new header, a different tag — can leave a recorded answer matching
  nothing, and it is then discarded, which the replay shows at once. Prove a
  fix with the messages kept as they were.
- **The application's own actions.** A cue names what the application did and
  when; the replay hands the name back at the same offset, and your loop does
  the same thing there. Answer every cue, or the stack has nothing to send.
- **The same configuration.** `EndpointConfig` is the application's: build the
  agent with the timers and the parse mode the recorded one had. A recording
  made under the defaults needs nothing said about it; one made under anything
  else says so in its `note`.
- **A frame for every way in, in a layer of your own.** `receive`,
  `handle_timeout` and `resolved` are the whole of what a sans-I/O core lets
  in, and each has its frame. A layer that adds another records it too.

The time of day is not among them: offsets are from the first frame, and
nothing in these crates reads the wall clock.

## Replaying one

```rust
let recording = Recording::parse(&text)?;
let mut agent = UserAgent::new(config, recording.seed())?;
let mut replay = Replay::new(&recording, origin);
while replay.next_at().is_some() {
    match replay.step(&mut agent)? {
        Some(Played::Cue(label)) => { /* repeat the application's action named by label */ }
        Some(Played::Fed) => {}
        None => break,
    }
    while let Some(tx) = agent.poll_transmit() { /* compare or discard */ }
    while let Some(ev) = agent.poll_event() { /* assert */ }
}
```

## How a support engineer produces one

The simplest way is built in. `UserAgent::start_recording(Some("note"))`
starts one, and `UserAgent::stop_recording()` hands back the `Recording` (or
the `RecordError`), or `None` when nothing was being recorded. From C, `sipral_stack_recording_start` and
`sipral_stack_recording_stop` do the same and copy out the text. Both use a
seed drawn for the recording, as above. They record arrivals and wakes; the replay
repeats the application's own actions, and any `resolved` answers, itself.

The recorder can also be driven by hand, which is what a layer with cues or
`resolved` answers of its own needs. It is passive: it is told about the
calls the driver is already making, and it never reads a clock of its own.
Its seed must be the 32 bytes the endpoint is drawing from when it starts:
the ones passed to `Endpoint::new` or `UserAgent::new` for a recording from
the first frame, or, better, what `Endpoint::reseed` returns at that moment,
followed by another `reseed` when the recording ends, so the file carries no
seed that outlives it.

```rust
let mut recorder = Recorder::new(seed).about("Asterisk 20.5, one-way audio after hold");

recorder.arrived(&input, now);          // beside every UserAgent::receive
agent.receive(input, now)?;

recorder.woke(now);                     // beside every UserAgent::handle_timeout
agent.handle_timeout(now);

recorder.resolved(dialog, &addresses, protocol, now); // beside every Endpoint::resolved

recorder.cue("answer", now);            // beside anything the application does
agent.answer(call, sdp, now)?;

let text = recorder.finish()?.to_text(); // and this is the file
```

`finish` is the only call that can refuse, and a refusal means the recording
was never whole. A long-running driver reads `Recorder::spoiled()` and stops
early.

**Who may see the file.** It carries no key of this end's and permits deriving
none. Beyond the seed it carries what was on the wire, as a capture would:
**a recording holds messages, so it holds whatever the messages held.** A `To` and
a `From` name the parties, an SDP names the addresses, an `Authorization`
holds the digest response, and a recorded *inbound* SDP for a secured call
holds the far end's `inline:` key exactly as it arrived. Say so when you ask a
user to send one. `diag-export --redact` turns a recording into a pcapng with
the people and the keys taken out, and the diagnostic record is safe to send
unread (`docs/14-diagnostics.md`).

## The recording in the tree

`fixtures/replay/registration-challenged.sipralrec` is a capture rather than a
document: it is what `record()` in `crates/sipral-ua/src/replay_tests.rs`
writes when the session is run, and a test says so, printing the new text when
it drifts. Four tests use it. It replays into the registration the recording
says it is; it replays twice into two agents that share nothing and gives the
same run both times; it replays into a bare `Endpoint`, which has no policy
for a registration and therefore sends nothing; and it is the text a live run
produces.

A recording that comes in from the field joins it in the same directory, with
the bug it belongs to in its `note`, and it is a test from that day on.
