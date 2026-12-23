<!--
SPDX-License-Identifier: AGPL-3.0-only OR LicenseRef-Sipral-Commercial
Copyright (c) 2026 Sipral
-->

# 13 — What a production softphone asks of this stack

If you ship a softphone, this is the list you would bring to an engine, and how
Sipral answers each line of it. The requirements come from operating a
softphone in production: busy lamps, devices that come and go, laptops that
sleep, phones woken by a push, an INVITE too large for the path, and support
cases that have to be solved from a file.

What you gain:

- **The everyday features are in the engine**: busy lamp fields, device choice,
  recording, statistics, DTMF, screening, network recovery (A).
- **The failures that cost support days are designed out**: an oversized
  request, a setting that does nothing, a crash on wake-up, a call gone silent
  (B).
- **Mobile is part of the design**: a call announced by a push is matched to its
  INVITE, and a registration freezes and thaws with the process (C).
- **Every call can explain itself**: a structured record of its decisions, a
  replay of the session on your desk, and counters for the fleet (D).

Each item opens with the answer. "How each requirement is reached from C", at
the end, names the functions and events; the language packages carry the same
ones under their own names.

## How to read the priorities

| | Meaning |
|---|---|
| **P0** | A desktop client needs it from its first day. |
| **P1** | A mobile client needs it to ship. |
| **P2** | What goes further: it changes how the product is built and supported. |

---

## A — Parity: what a desktop client needs on day one

### A1 · Subscriptions and busy-lamp-field · P0

**A lamp is one call and one number.** A subscription dialog with
refresh, expiry and re-subscription after failure (RFC 6665) carries
`application/dialog-info+xml` (RFC 4235), parsed into state an application can
render. Per-subscription state is an event, including termination *and its
reason*.

- **A subscription whose initial request fails — dead transport, name
  resolution gone, an interface that changed underneath — reports an event**,
  and the stack stays up (B3).
- **A panel goes up at once.** Thirty extensions are thirty requests queued in
  one pass, with no round trip between them, and a target that cannot be sent
  to is an event of its own (`docs/04-ua.md`, "Bulk").

### A2 · Audio devices on desktop · P0

**The built-in audio engine owns the devices, so your headset screen is a list
and three choices**: microphone, speaker and ringer (`sipral-audio`;
`docs/08-ffi.md`, "The built-in audio engine"). It runs on macOS, Windows, iOS
and Android from API level 28.

- Enumeration with an identity that **survives unplug and replug**. A name
  is not an identity; two identical headsets are a real configuration.
- An event when the device set changes, and when the device in use disappears
  mid-call, with a defined fallback rather than silence.
- A selection the application made stays put when the operating system moves
  its default. Docking stations and some headset firmware change the default
  device behind the application's back.
- Gain and mute carry across every device change.

For a device of its own per call, or on Linux, run the application mode: the
application hands the engine frames and opens whichever device it wants for
each call (D6), with `sipral-io-pipewire` for the devices on Linux.

### A3 · Volume, mute, level metering · P0

**For the devices and for each call on its own**: input and output gain, mute,
and a peak level cheap enough to poll at the frame rate of a user interface.

### A4 · Codec enumeration and priority · P0

**The application lists what this build contains, sets the order per stack or
per call, and reads what a live call negotiated.** The order is configuration,
because it differs per site. Why each codec won or lost is D5.

### A5 · Call recording · P0

**The mixed conversation to a file**, started and stopped mid-call, both
directions in one file, in a format that plays without conversion. It is a tap
on the media path with a file writer behind it, so it works the same with the
built-in audio engine and with the application's own audio.

### A6 · Stream statistics · P0

**Loss, jitter, round-trip time and a quality score**, sampled during the call
for a live indicator, and delivered complete as an event when it ends.

### A7 · Network change and recovery · P0

**One call says "the network changed", and a documented recovery ladder does the
rest**: Wi-Fi to cable, a VPN coming up, a VPN going down, sleep and wake. The
general form is D4.

### A8 · Refusing an unwanted INVITE before it is visible · P0

**A scanner never rings the phone.** Scanners dial common extension numbers at
every hour. A policy hook runs before any user-visible effect — before ringing,
before an event is emitted — and may refuse with a chosen status code. Rate
limiting and counters for what was refused are D7.

### A9 · DTMF over INFO · P0

**RTP events and SIP INFO, chosen per send**, because some peers accept only
the second.

### A10 · Product identity and a signalling trace · P0

**Your product's name in `User-Agent`, and a trace of SIP messages** that can be
switched on and **attached to a bug report by somebody who does not read SIP**.
The call record of D1 goes further: it holds the decisions, already named.

---

## B — Requirements that exist because of failures

Each of these is a class of failure seen in production, and the property of
Sipral that rules it out.

### B1 · Never emit a request that cannot arrive · P0

**The stack holds the size limit of the path** (RFC 3261 §18.1.1):

- A request that would exceed it is promoted to a stream transport or refused
  with a specific reason. It is never emitted silently.
- The choice is an event carrying both sizes.
- **The on-wire byte size of every request is readable by the application
  without a packet capture.** A log line reading "request 1785 bytes, path
  limit 1500" turns two days into an afternoon.
- A mechanism that inflates a request, ICE above all, is off until the
  application asks for it, and `docs/06-nat.md` gives its cost in bytes.

**Why it matters.** An authenticated request of 1785 bytes fragments on a
1500-byte path, and a NAT that cannot translate the second fragment drops it:
six retransmissions, a 32-second timeout, no error anywhere. The
unauthenticated attempt was 308 bytes smaller and was answered, so the symptom
reads as "authentication is broken".

### B2 · A silently ignored setting is worse than an unsupported one · P0

**No control in your settings screen is dead without your knowing it.** Every
configuration entry point answers with exactly one of three things, and says
which:

- **applied**, and the effective value reads back;
- **rejected**, with a reason;
- **not supported in this build**, as a distinct machine-readable answer.

Where a value is only meaningful in combination with another, the invalid
combination is an error where it is set: a stall threshold with the stall
watchdog off is refused, and the last error says why.

### B3 · A failure during suspend or resume is an event, not an abort · P0

**A failed network operation never takes the process down.** Not on a
background timer, not on a dead transport, not during suspend, not when name
resolution has gone. Each is an event with a reason code, and the stack stays
answerable.

Three things hold it: the stack is memory-safe Rust, with `unsafe` denied
outside the FFI and device crates; panics, unwrapping and unchecked indexing
fail the gate; and the tests suspend and resume the stack on a fake clock
(`docs/16-lifecycle.md`).

**Why it matters.** The wake-from-sleep crash is the classic one of a
softphone: a background timer refreshes subscriptions over a transport that is
no longer alive, while a cached registration still reads as valid. On a desktop
that is a crash report; on a phone it is an application the operating system
stops trusting.

### B4 · The threading contract is a guarantee, not a convention · P0

**A call from the wrong thread is an error code, never a fault.** Sipral is
polled, so the application decides which thread it runs on:

- which functions may be called from any thread is documented and tested
  (`docs/08-ffi.md`);
- a violation returns `SIPRAL_STATUS_BUSY`;
- events arrive from inside `sipral_stack_poll`, on the thread that polled.

### B5 · Media that has stopped is detected by the engine · P0

**The engine watches its own media and reports a stall as an event**, with a
configurable threshold (`media_stall_ms`), and reports the recovery when audio
comes back. The application learns that a call has gone silent while the
signalling still says it is up, before anybody complains.

### B6 · Defaults chosen for the equipment actually deployed against · P1

**The defaults fit the common case out of the box**: an Asterisk-family PBX
reached from behind consumer NAT, which learns the real address from the media
it receives. `rport` and symmetric RTP are what every call gets; ICE, STUN and
TURN are there to be turned on where the far end speaks them, and
`docs/06-nat.md` gives the byte cost of each.

**Why it matters.** A NAT mechanism the peer does not speak inflates requests
past the fragmentation threshold (B1), and can publish an address a symmetric
NAT has already changed.

### B7 · Adding a function cannot leave a platform behind · P0

**One source of truth for the ABI.** The C header and the Swift, .NET, Kotlin,
Python, Dart and Node.js declarations are printed by `tools/abi-gen` from
`crates/sipral-ffi`. A function added on the Rust side and missing from a
binding **fails `scripts/check.sh`**, on every platform, so it never reaches
the field.

---

## C — What a client on a device that sleeps needs

A phone in a pocket is asleep when the call comes. Sipral treats that as the
normal case.

### C1 · A stack that knows the device sleeps · P1

**The application presents a ringing call before the network session exists**,
and the stack catches up behind it (C2). The platform rules ask for exactly
that: a VoIP wake-up must raise the system call screen in the same run loop,
with no delay and no exceptions, and an application that fails stops receiving
wake-ups and is terminated.

### C2 · Accepting a call announced out of band · P1

**The call screen a push raised and the INVITE that follows are one call.** A push notification says who is calling and on which account *before* there is
a transport and possibly before registration. The application tells the engine:

> A call is expected on this account, from this caller, announced at this
> instant. Get ready.

and the engine:

- pre-warms the transport and refreshes the registration on the fastest path
  available;
- **matches the INVITE that subsequently arrives to that announcement**, so the
  application can attach the call screen it has already raised to the real call
  instead of treating it as a second one;
- reports, as its own event, that **an announced call never arrived**, which is
  the diagnosis a team needs while it tunes a wake-up chain.

Three races are handled: the call cancelled before the application woke, two
calls in quick succession, and the INVITE arriving before the push.

### C3 · Registration that freezes and thaws · P1

- **A registration is written down and read back**, so a cold start picks up the
  binding it had.
- **Time-to-ready from cold, measured and exposed by the stack.** That number
  decides how long a queue rings each agent before skipping a sleeping phone.
- Push parameters on registration per RFC 8599 (`pn-provider`, `pn-prid`,
  `pn-param`), and the network's answer to them read back, so the application
  knows the wake-up will come before it lets itself be suspended.

### C4 · Audio that survives the platform's own interruptions · P1

**The call outlives every loss of the device.** The device is taken away and
given back during a live call — by the network's own call, by a Bluetooth
device connecting mid-sentence, by a car taking over routing, by the operating
system reclaiming the session. The RTP stream keeps its clock through the gap,
and every transition is reported (`docs/15-mobile.md`, "C4").

### C5 · Cheap when idle · P1

**Every poll says when the next one is due**, so an application backgrounded
with no call sleeps until then, or stops when nothing is pending. What runs,
how often, and what may be stopped without losing correctness are documented
and measurable (`docs/16-lifecycle.md`).

---

## D — What goes further

### D1 · A call's story as a structured object · P2, and the highest value here

**"The call failed" is answered by a file your user attaches, not by an
afternoon with a text log.** Every call carries a diagnostic record: an ordered
list of the decisions the stack made, each entry carrying

- a **stable machine-readable reason code** — not a string, not a number that
  moves between versions;
- the wire event that caused it, where there was one;
- a monotonic timestamp;
- the sizes and addresses involved.

It is readable at any point during the call, returned on failure, bounded in
memory, serialised to JSON, and attached to a bug report unchanged
(`docs/14-diagnostics.md`).

The rule it was built under: **if one thing in this document gets built, it is
this one.**

### D2 · Deterministic replay · P2

**A failure at one customer's PBX runs again on your desk.** A recorded session
holds the inbound wire messages, their timing and the clock, and the replay
feeds them back deterministically (`docs/18-replay.md`). A failure captured in
the field becomes a permanent test, and a fix is proven against the exact
conditions that produced the bug.

The sans-I/O core is what makes it possible. The format is a public, versioned
artefact that support engineers can send, and it **never contains audio** —
enforced by its structure, not by discipline.

### D3 · Health counters, sampled rather than grepped · P2

**"Is this deployment healthy?" is one call and a set of numbers.** Counters and
gauges readable at any moment and shippable as telemetry: registrations
attempted, succeeded and failed **by reason**; calls by disposition;
retransmissions; media gaps; jitter-buffer events; transport promotions.

### D4 · A lifecycle model for a machine that suspends · P0 desktop, P1 mobile

**Sleep, wake and a network change are first-class states**, documented and
tested (`docs/16-lifecycle.md`). The general form of A7, B3 and C4:

- **`suspending`** — entered from an operating-system notification, on a hard
  deadline: the process is suspended shortly after and nothing waits for us.
  Everything reachable from here is synchronous and bounded.
- **`resumed`** — arbitrary time has passed and every transport may be dead.
- **`network_changed(from, to)`** — with enough detail to choose between
  re-registering and rebuilding.
- **`interface_lost`** and **`name_resolution_lost`** — distinct states,
  because they need different recovery.

Each has a documented recovery ladder and **tests that suspend and resume the
stack under adverse conditions**.

### D5 · The engine explains its negotiations · P2

**Per call, the codec chosen and why each other candidate was not**; the
transport chosen and why; the NAT path chosen and on what evidence. A wrong
setting is visible without a capture.

### D6 · Per call, not per process · P2

**Codec order, encryption, transport and media address belong to the call**, and
so do its gain, mute and meter. Two calls up, which is what an attended
transfer is, share no mutable state to race over. In application mode each
call's audio goes to whichever device the application opens for it (A2).

### D7 · Abuse resistance below the application · P1

**Rate limiting per source, A8's policy hook, and counters for what was
refused**, in every stack. A REFER from outside any call is the same attack
with a bill attached — a stranger making the phone dial — so it is refused unless the
application turns it on, and meets the same hook, limit and counters when it
does (`docs/04-ua.md`, "A REFER from outside any call").

### D8 · Honest capability reporting · P0

**One machine-readable answer to "what does this build support?"** — codecs
compiled in, transports available, features present — so that an application
shows exactly the controls that work. This is B2 seen from the outside.

### D9 · Time is injectable · P2

**The caller supplies the time.** The core reads no clock, so timers are driven
deterministically by tests and a retransmission schedule is verified rather
than waited for. `scripts/check.sh` fails a build that breaks it, and D2 stands
on it.

### D10 · Impairment as a first-class test target · P2

**The lab runs calls over the networks people have.** The `tc netem` profiles in
`interop/impairment/` are the shapes seen in the field: a mobile leg losing two
per cent in bursts (`mobile.sh`), a satellite-latency carrier (`satellite.sh`),
and a link that disappears for eight seconds and comes back (`blackout.sh`),
which is the shape of every report that says the call froze.

---

## How each requirement is reached from C

The functions and events of `sipral.h` behind each requirement. The language
packages carry the same ones under their own names. C1 is met through C2, and
D10 by the lab.

| Requirement | What reaches it |
|---|---|
| **A2**, **A3** — audio devices, volume, mute, metering | `sipral_stack_config_t::audio` turns the built-in engine on, with the microphone, the speaker and the ringer chosen per stack (`docs/08-ffi.md`, "The built-in audio engine"); gain, mute and the meter per direction are kept across a device change, and `sipral_audio_call_set_gain`, `_set_muted` and `_level` do the same for each call on its own. |
| **A4** — codec enumeration and priority | `sipral_stack_config_t::codecs` sets the order at creation, `sipral_stack_codec_order` reads it back, `sipral_codec_count`/`sipral_codec_at` enumerate what this build contains at all, and `SIPRAL_EVENT_KIND_MEDIA_STARTED` reports what a live call actually negotiated. |
| **A5** — call recording | `sipral_media_record_start`/`_stop`/`_state`, and `SIPRAL_EVENT_KIND_RECORDING_STOPPED` when one stops on its own. |
| **A6** — stream statistics | `sipral_call_media` mints a handle once media starts; `sipral_media_info` and `sipral_media_statistics` read it live, and `SIPRAL_EVENT_KIND_MEDIA_STATISTICS` delivers the completed record once the call has ended. |
| **A9** — DTMF over INFO | `sipral_call_send_dtmf`'s `via` argument picks RTP or INFO per send; `SIPRAL_EVENT_KIND_DTMF_SENT` reports the far end's answer, a 415 included, and `SIPRAL_EVENT_KIND_DIGIT_RECEIVED`'s `source` says which of the two a keypress arrived by. |
| **A10** — product identity and a signalling trace | `sipral_stack_config_t::user_agent`; at `SIPRAL_LOG_LEVEL_TRACE` the log carries the messages pseudonymised, and whole, credentials and keys always left out, once `sipral_stack_diagnostic_trace` says so; `sipral_stack_message_hook` hands the application every SIP message in and out, and D1's record is below. |
| **B1** — never emit a request that cannot arrive | RFC 3261 §18.1.1 runs on every call this stack signals, with nothing to turn it on, and every byte `sipral_stack_poll_transmit` hands over is already the size the application is about to put on the wire, without a capture. `SIPRAL_EVENT_KIND_TRANSPORT_WANTED` carries the choice itself: a request too large for a datagram even in the compact form does not go out, unless the deployment set the limit aside (`datagram_without_stream_bytes`), the event names where it was going and over which protocol, and `sipral_stack_transport_bind` lets the application answer it. |
| **B2** — a silently ignored setting is worse than an unsupported one | `SIPRAL_STATUS_NOT_SUPPORTED`, a status distinct from `SIPRAL_STATUS_INVALID_ARGUMENT`, exists for exactly this. |
| **B3** — a failure during suspend or resume is an event, not an abort | True of every way in: a background timer through `sipral_stack_poll`, a dead transport through `sipral_stack_transport_failed`, and suspend, resume and lost name resolution through the D4 entry points below. None of them aborts; each raises an event and leaves the stack answerable. |
| **B4** — the threading contract is a guarantee, not a convention | Documented and tested in `docs/08-ffi.md`; a call that lands on the wrong thread gets `SIPRAL_STATUS_BUSY`, not a fault. |
| **B5** — media that has stopped is detected by the engine | `SIPRAL_EVENT_KIND_MEDIA_STALLED` and `_MEDIA_RESUMED`, both carrying `silent_for_ms`. |
| **B6** — defaults chosen for the equipment actually deployed against | `rport` and symmetric RTP with latching are what every call gets (`docs/06-nat.md`); full ICE is reachable per call and defaults to `SIPRAL_ICE_OFF`, so a request carries its bytes when the application asks for it. |
| **B7** — adding a function cannot leave a platform behind | `scripts/check.sh` prints the header and the Swift, .NET, Kotlin, Python, Dart and Node.js bindings again and fails on any difference from what is committed (`docs/08-ffi.md`), then builds every binding and the React Native package against the library it just built and runs their tests on it; `BindingCheck.kt` creates a real stack and hears a real event on a thread the JVM did not make. |
| **C5** — cheap when idle | `sipral_stack_poll`'s `has_deadline`/`next_poll_in_ms` answers the same question `UserAgent::idle().is_quiet()` answers in Rust, where `Idle::registrations`, `::subscriptions` and the rest itemise it. |
| **A1** — subscriptions and busy-lamp-field | `sipral_account_subscribe` mints a subscription of its own, `sipral_subscription_end` gives it up, and `SIPRAL_EVENT_KIND_SUBSCRIPTION_CHANGED` and `SIPRAL_EVENT_KIND_NOTIFIED` report what becomes of it — the second with the NOTIFY whole, so any event package reaches the application. For `dialog`, `sipral_subscription_lamp` is the busy lamp field in one call and one number, and `sipral_subscription_dialog_count`/`_at`/`_text` are who is on the call. `sipral_capabilities` sets `SIPRAL_FEATURE_SUBSCRIPTIONS`. |
| **A7** — network change and recovery | `sipral_stack_network_changed` and the rest of the D4 ladder start the recovery, and `SIPRAL_EVENT_KIND_RECOVERY` reports each rung, its outcome and why a failed one failed. |
| **A8** — refusing an unwanted INVITE before it is visible | `sipral_stack_screen` installs a policy that is asked about every INVITE before it has any effect: before ringing, before `SIPRAL_EVENT_KIND_INCOMING_CALL`, before a call handle exists. It answers with a SIP status, and `SIPRAL_SCREEN_ACCEPT` — 200 — is the one answer that lets a call through, so a listener that failed to answer refuses rather than admits. |
| **C2** — accepting a call announced out of band | `sipral_account_announce` takes whoever the push said is calling and writes back either the announcement, when nothing has arrived yet, or the call, when the INVITE beat the notification. `SIPRAL_EVENT_KIND_CALL_ANNOUNCED` names the announcement the INVITE answers and is queued immediately before the incoming-call event for it, so the screen is named before the call is; `SIPRAL_EVENT_KIND_ANNOUNCED_CALL_MISSING` says one never came, and `sipral_announcement_forget` takes the screen down early. |
| **C3** — registration that freezes and thaws | The RFC 8599 half: `sipral_account_config_t` carries `push_provider`, `push_prid`, `push_param` and `push_wakes_itself`, which go on the REGISTER's `Contact` and on no other request; `sipral_account_refresh_binding` is §5.5's periodic wake-up; and `sipral_account_push_echo` reads §8.2's `Feature-Caps` answer, which is how an application learns the network really will send the notifications it is about to suspend itself on. The snapshot half: `sipral_account_freeze` writes a binding down into a buffer the caller sizes by asking, `sipral_account_thaw` reads it back into an account that comes up `SIPRAL_REGISTRATION_STATE_RESTORED` rather than registered, and its three refusals are three statuses. `sipral_stack_cold_start` and `sipral_account_time_to_ready` are, together, the product number a queue needs. |
| **C4** — audio that survives the platform's own interruptions | The signals arrive in the platform's own language, so the language packages handle them: the Kotlin `ConnectionService` helper (`SipralCallAudio` over `CallAudio`: the telecom framework's hold, the call focus, routes, mute, the audio server dying) and the Swift package (`CallAudio`, `AudioSessionObserver`, `VoiceProcessingAudioDevice`, `CallKitBridge`: interruptions, routes, media services lost and reset, CallKit's hold, mute and audio session), each over the call's `Media`, whose frame clock keeps the RTP stream up through any gap in the device (`docs/15-mobile.md`, "C4"). On the desktops the device crates detect it: device state in `sipral-io-wasapi`, a stream taken down with its PipeWire node in `sipral-io-pipewire`, the unit the system stopped in `sipral-io-coreaudio`, on iOS as well. |
| **D5** — the engine explains its negotiations | The codec half: `sipral_media_codec_candidate_count` and `..._at` walk the call's own order and name, for each entry, whether it won, was never named by the far end, or was outranked and by what. The transport and NAT half, for a call running ICE, which is where a call chooses its path: `sipral_media_path_candidate_count` and `..._at` walk every candidate pair the agent formed and every relay it held, with both addresses, the kinds of candidate, the priority and what became of each — selected, outranked, nominated elsewhere, unanswered, refused by the far end with its STUN code, answered from another address, refused by the relay with the TURN server's code, never checked, and for a relay held, released or lost. Both read from what was recorded as it happened, never recomputed. Which transport a request left on is D1's record (`docs/14-diagnostics.md`). |
| **D6** — per call, not per process | `sipral_call_config_t::codecs` overrides `sipral_stack_config_t::codecs` for one call, the same way `::srtp` overrides the stack's policy, so two accounts on two codec policies share one stack. The call gets a catalogue of its own — nothing shared is mutated and everything the call said nothing about is the stack's — and `::media_address`, `::srtp` and `::transport` are per call too. |
| **D1** — a call's story as a structured object | `sipral_call_record_json` and `sipral_stack_diagnostics_json` hand the record over as JSON text rather than as a struct, which is the form that leaves a process anyway (`docs/14-diagnostics.md`). |
| **D2** — deterministic replay | `sipral_stack_recording_start`/`_stop` record a session from C, with the seed the stack was made with. The replay runs in Rust, on the support engineer's side (`crates/sipral-core/src/replay`). |
| **D3** — health counters, sampled rather than grepped | `sipral_stack_counters`, one call, field for field against `sipral::Counters`. The four `screened_*` counters say how many INVITEs were refused and by which of the three floors. |
| **D4** — a lifecycle model for a machine that suspends | `sipral_stack_suspending`, `_resumed`, `_network_changed`, `_interface_lost`, `_name_resolution_lost` and `sipral_account_rebind` are the whole ladder (`docs/16-lifecycle.md`), each answering with what it decided rather than only doing it. |
| **D7** — abuse resistance below the application | `sipral_stack_invite_limit` sets the token bucket a source must pass before the A8 policy is asked at all; what it refuses never reaches the policy and is counted apart from what the policy refused. |
| **B6**'s other half — name resolution stays the application's | `SIPRAL_EVENT_KIND_RESOLVE_NEEDED` says a dialog's next hop is a name and `sipral_stack_resolved` answers it with addresses in priority order, the first reachable one taken and the rest kept for failover. `sipral_account_retarget` is the same question one layer up, for a registrar with more than one target: the binding keeps its `Call-ID`, its sequence and its credentials, so the next REGISTER reads as the same device continuing. Neither opens a transport — a protocol is found, never invented — and ignoring the event is legitimate, which is why nothing times out. |
| **D8** — honest capability reporting | `sipral_capabilities`, answerable before any stack exists. |
| **D9** — time is injectable | Every entry point that can act on time takes `now_ms` explicitly; nothing behind this header reads a clock of its own. |
