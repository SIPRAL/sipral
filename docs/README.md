<!--
SPDX-License-Identifier: AGPL-3.0-only OR LicenseRef-Sipral-Commercial
Copyright (c) 2026 Sipral
-->

# Sipral design documents

How every part of Sipral works and why it is built that way: what to read
before you integrate it, ship it or review it.

- **Writing a softphone or a mobile app:** the guide of your language
  ([`bindings/README.md`](https://github.com/SIPRAL/sipral/blob/main/bindings/README.md)), then
  [15-mobile.md](15-mobile.md) and [22-tls.md](22-tls.md).
- **Connecting a voice agent:** [24-voice-agents.md](24-voice-agents.md) and
  [07-headless.md](07-headless.md).
- **Coming from PJSIP:** [21-migrating-from-pjsip.md](21-migrating-from-pjsip.md)
  and the measurements in [23-compared-with-pjsip.md](23-compared-with-pjsip.md).
- **Reviewing it before you buy:** [20-security-model.md](20-security-model.md),
  [02-clean-room.md](02-clean-room.md), [11-testing.md](11-testing.md) and
  [19-numbers.md](19-numbers.md).

The documents are written before the code and updated in the same commit as
the code they describe. Their dated history is also the record that Sipral's
state machines were derived from the specifications
([CLEANROOM_AUDIT.md](../CLEANROOM_AUDIT.md)).

| Document | Covers |
|---|---|
| [01-architecture.md](01-architecture.md) | layering, the sans-I/O boundary, what lives in which crate |
| [02-clean-room.md](02-clean-room.md) | provenance rules, what may not be read, what to do when unsure |
| [03-core-signalling.md](03-core-signalling.md) | parser, transactions, dialogs, SDP, authentication |
| [04-ua.md](04-ua.md) | registration, calls, hold, transfer, subscriptions, locating a server by RFC 3263, an account on a transport of its own |
| [05-media.md](05-media.md) | RTP, jitter buffer, loss concealment, DTMF, SRTP, codecs |
| [06-nat.md](06-nat.md) | STUN, TURN, ICE in the lite and full roles, and what carriers actually need |
| [07-headless.md](07-headless.md) | the PCM socket endpoint for AI voice agents |
| [08-ffi.md](08-ffi.md) | C ABI rules, versioning and the freeze, the Rust crates' promise, and the Swift, .NET and .NET MAUI, Kotlin (Android and a server JVM), Python, Dart, React Native and Node.js bindings |
| [09-rfc-index.md](09-rfc-index.md) | every specification implemented, and by which crate |
| [10-roadmap.md](10-roadmap.md) | every release and what it brings, and the engineering phases underneath |
| [11-testing.md](11-testing.md) | test corpus, fixtures, the interoperability matrix |
| [12-core-api.md](12-core-api.md) | the public surface of `sipral-core`, signatures only, with walkthroughs and the reasons behind it |
| [13-client-requirements.md](13-client-requirements.md) | what a production softphone asks of this stack, and in what order |
| [14-diagnostics.md](14-diagnostics.md) | the diagnostic record: reason codes, the memory bound, the JSON a bug report carries; exporting a call as pcapng and redacting it for GDPR |
| [15-mobile.md](15-mobile.md) | a push that wakes a sleeping phone, the system's call screen on iOS and Android, and a registration that freezes and thaws |
| [16-lifecycle.md](16-lifecycle.md) | suspend, resume, a call that follows the device to another network, and what the stack costs when idle |
| [17-observability.md](17-observability.md) | health counters, capability reporting, the log and the state snapshot |
| [18-replay.md](18-replay.md) | a field failure recorded and run again: the recorded-session format and what a replay reproduces |
| [19-numbers.md](19-numbers.md) | measured size, per-frame cost, call set-up time and memory, and how `scripts/bench.sh` produces each |
| [20-security-model.md](20-security-model.md) | the threat model: what a hostile peer can do, what refuses it, and where the keys come from |
| [21-migrating-from-pjsip.md](21-migrating-from-pjsip.md) | moving a pjsua or pjsua2 application onto Sipral: each concept's equivalent, in C and in Python |
| [22-tls.md](22-tls.md) | TLS per platform: who checks the certificate, what RFC 5922 adds, the default trust anchors, a private CA, pinning one authority or a PBX's own certificate, and the failures an application sees |
| [23-compared-with-pjsip.md](23-compared-with-pjsip.md) | Sipral, pjsua, baresip and linphonec measured against one Asterisk: memory, processor time, the INVITE with ICE, a moved address, and what each ships |
| [24-voice-agents.md](24-voice-agents.md) | connecting Sipral to AI voice-agent services: the SIP bridge, Pipecat and headless PCM paths, and for each service its address, transports, codecs, admission and audio format |
| [25-network-test.md](25-network-test.md) | the network test before a call: STUN, TURN, the account's server and an echo call, rated, and the thresholds of its verdict |
| [26-network.md](26-network.md) | the optional networking component: the sockets, TLS and NAPTR and SRV lookups run by the library for a C, C++ or Rust program, its trust choices, its failures and post-quantum key exchange |
| [27-cpp.md](27-cpp.md) | Sipral from C++: the header-only classes over the C ABI, their lifetimes, errors and handlers, and how they are held |
| [28-video.md](28-video.md) | Video in a call: what the library does and what the application does, the calls in each language, the limits, and what is proven |

## Conventions

Present tense describes what the code does. Future tense describes what a phase
of `10-roadmap.md` delivers, and names the phase.

Every judgement call is written down with its reason, so that whoever changes
it later knows what it was for.
