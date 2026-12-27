<!--
SPDX-License-Identifier: AGPL-3.0-only OR LicenseRef-Sipral-Commercial
Copyright (c) 2026 Sipral
-->

# Roadmap

Sipral shipped twelve releases in its first twelve weeks, from 1.0.0 on
2 October 2026 to 1.4.2 on 23 December, and an application built on 1.0 runs
with every one of them, unchanged. This page lists what each release brought,
what the next ones bring, and the test each part of the work had to pass.

The current release is **1.4.2** (23 December 2026), at C ABI 1.17. Next is
1.5, early in 2027: every situation a phone meets, measured on real phones.
2.0, in mid 2027, brings video and ZRTP.

## What a version promises

- **A 1.x library takes every application built on an earlier 1.x.** The C
  surface is frozen: names, numbers, struct layouts and ownership stand, and a
  later minor only adds to them (`08-ffi.md`, "The freeze" and "ABI 1.0"). The
  gate checks it on every change.
- **The library and the C ABI carry a number each**, moved by its own rule
  (`08-ffi.md`, "Versioning").
- **The Rust API carries the same promise since 1.2.0.** A program that builds
  against `sipral` 1.k from 1.2 on builds against every later 1.x
  (`08-ffi.md`, "The Rust crates").

## Every release so far

| Release | Date | C ABI | What it brought |
|---|---|---|---|
| 1.4.2 | 23 December 2026 | 1.17 | Node.js and Dart packages with the native library in them, ready to run once installed; a .NET application that starts with nothing to set |
| 1.4.1 | 23 December 2026 | 1.17 | Two security fixes for calls that run ICE; a call with ICE that follows its phone to another network; calls that outlive the connection they were set up over; post-quantum key exchange in the networking component |
| 1.4.0 | 17 December 2026 | 1.17 | One push that wakes a phone with several accounts; voice agents that call the application's functions and report on every call; Sipral Phone; calls that keep their audio through a NAT that forgets or moves them; MOS for G.722 |
| 1.3.2 | 16 November 2026 | 1.13 | On iOS, a stack replaced while the application runs, carried safely into the background |
| 1.3.1 | 12 November 2026 | 1.13 | A call screen that iOS refuses, under a Focus for instance, reported with CallKit's reason; the .NET package on .NET 10 |
| 1.3.0 | 4 November 2026 | 1.13 | Sleeping phones woken by a push; PBX WebRTC lines, browsers and SIP-I trunks; client certificates held by the platform; networking for C and Rust; a C++ API; a hook on every SIP message |
| 1.2.3 | 21 October 2026 | 1.2 | An account that stays registered through a move behind a NAT, at an Asterisk that rewrites the `Contact` |
| 1.2.2 | 20 October 2026 | 1.2 | The far end's first words heard in full in device mode, the devices opening as the call is placed |
| 1.2.1 | 19 October 2026 | 1.2 | Message waiting and every other subscription kept up to date on Asterisk's `chan_sip`; the lab's flows run against FreePBX, VitalPBX and a ViciBox |
| 1.2.0 | 15 October 2026 | 1.2 | The voice-agent bridge and its connectors; OAuth2 sign-in to the PBX; Node.js and .NET MAUI; SIP over WebSocket; the Rust API on crates.io; a week of calls with no error |
| 1.1.0 | 4 October 2026 | 1.0 | Audio on a steady 20 ms clock; lost Opus frames rebuilt from the next packet; a lighter in-band DTMF detector; every published figure held to a budget by the gate |
| 1.0.0 | 2 October 2026 | 1.0 | Signalling, media, encryption and NAT traversal behind one C ABI, with the language packages over it |

[`CHANGELOG.md`](https://github.com/SIPRAL/sipral/blob/main/CHANGELOG.md) has every change of every release.

## Releases

What each release brings, the same list as <https://sipral.org/roadmap/>. The site's own check holds the two to each other, word for word.

<!-- releases: begin -->
### 1.0 — Complete, at C ABI 1.0

October 2026, released.

- SIP signalling, media, SRTP and DTLS-SRTP, ICE, STUN and TURN, STIR/SHAKEN behind one C ABI *(done)*
- Swift, Kotlin and Java, .NET, Python, Dart and React Native bindings *(done)*
- Device mode with the platform echo cancellation, or application mode for voice agents *(done)*
- Ten thousand concurrent calls in one process *(done)*

### 1.1 — Sharper at scale, released ahead of schedule

October 2026, released.

- Call set-up in the voice agent with no idle wait between reads *(done)*
- In-band DTMF detection at a fraction of its cost per frame *(done)*
- A call forked to two lines of one stack rings on both *(done)*
- Outgoing audio sent on a steady 20 ms clock *(done)*
- Opus rebuilds a lost frame from the copy the next packet carries, sized by the loss the far end reports *(done)*

### 1.2 — Voice agents, the enterprise and more platforms

October 2026, released.

- A SIP bridge from a PBX line to any voice agent that answers SIP, the outcome handed back to the PBX *(done)*
- Call audio handed to the application at the rate a speech service asks for *(done)*
- A Pipecat transport, reaching every speech service Pipecat supports *(done)*
- How to connect more than forty voice-agent services, one by one *(done)*
- Direct connectors to the realtime speech APIs of five voice-agent services *(done)*
- A ready-to-run bridge from a configuration file, each account to its own agent *(done)*
- OAuth2 sign-in to the PBX (RFC 8898) *(done)*
- A call as a participant in a LiveKit room, as an example *(done)*
- A phone voice agent that runs in five minutes, speech to speech, from one command *(done)*
- Time from the INVITE to the first audio the agent hears, and from its reply to the first packet, measured and published *(done)*
- Calls held for a day and for a week with no growth in memory or processor time, measured and published *(done)*
- Node.js and TypeScript package *(done)*
- .NET MAUI package for iOS and Android *(done)*
- A network test before the call *(done)*
- Answering-machine detection on calls the agent places *(done)*
- SIP over WebSocket with the connection made by the stack (RFC 7118) *(done)*
- LiveCommunicationKit on iOS *(done)*
- The Rust API promised between releases and published on crates.io, checked on every change *(done)*

### 1.3 — Real phones, browsers, carrier trunks and embedding, ahead of schedule

November 2026, released.

- An incoming call that wakes a sleeping phone, end to end through a push gateway (RFC 8599) *(done)*
- A registered phone with no call: battery and background behaviour measured on both platforms *(done)*
- A cold start after a push in Swift and Kotlin, as in .NET MAUI: the woken app resumes its account rather than registering from scratch *(done)*
- Android transactional Telecom API (API 34 and later) beside the self-managed ConnectionService *(done)*
- Calls on a PBX WebRTC line: BUNDLE (RFC 8843) and the UDP/TLS/RTP/SAVPF profile, proven against Asterisk and FreeSWITCH *(done)*
- Trickle ICE (RFC 8838, RFC 8840): candidates sent as they are found, so a call is set up sooner *(done)*
- An audio call to and from a browser over WebRTC, through a SIP over WebSocket server, proven in the lab *(done)*
- SIP-T and SIP-I: the ISUP a carrier gateway carries inside SIP (RFC 3204, RFC 3372) read and written *(done)*
- Calling number, redirection and release cause taken from the ISUP when a gateway sends them *(done)*
- SIP-T and SIP-I calls proven against a carrier-style gateway in the lab *(done)*
- A client certificate on SIP over TLS, signed by the platform: Secure Enclave on iOS, Android Keystore, the Keychain on macOS, CNG on Windows *(done)*
- The same certificate in the C ABI and in the Swift, Kotlin, .NET, Python, Dart and Node bindings *(done)*
- Proven against an Asterisk that requires a client certificate, at TLS 1.3 and 1.2, in the lab *(done)*
- Networking ready to use from Rust and C: sockets, TLS, NAPTR/SRV lookups, and the STUN and TURN of every call over UDP, TCP or TLS in one optional component, so a C, C++ or Rust application calls with no networking code of its own *(done)*
- A C++ API over the C ABI: accounts, calls and events as classes, their lifetimes handled for the caller *(done)*
- A hook that reads and rewrites any SIP message just before it is sent and just after it arrives, from Rust, C and every binding *(done)*

### 1.4 — Several accounts on one phone, voice agents that act, and a free phone

December 2026, released.

- A push that wakes a phone with several accounts: one screen, the call shown under the account it came to, on iOS and Android *(done)*
- Voice agents that call the application’s functions, end the call, press keys and transfer to named destinations, on all five realtime services *(done)*
- Voice agents run for real: limits per call, a person when the agent fails, a signed record of each call, metrics, supervision and a clean stop *(done)*
- Each agent turn timed where the caller is, and each call’s verdict in words *(done)*
- Sipral Phone, a free SIP phone for iPhone and Android built on the library *(done)*
- A call that keeps its audio when a NAT forgets its mappings or moves it to another port *(done)*
- A call with ICE that follows its phone to another network, its TURN relay among the new candidates (1.4.1) *(done)*
- Post-quantum key exchange for SIP over TLS, X25519MLKEM768, in the networking component (1.4.1) *(done)*
- Node.js and Dart packages with the native library in them, ready to run once installed (1.4.2) *(done)*
- A TURN credential that expires, replaced without recreating the stack *(done)*
- A call that shows another number of its line, or withholds or shows the number, by itself *(done)*
- MOS and R factor for G.722 calls, by the wideband E-model *(done)*
- Calls with Firefox and WebKit proven in the lab, beside Chrome *(done)*
- Test builds accepted through TestFlight and Google Play internal testing *(done)*

### 1.5 — Real phones in every situation

Early 2027, planned.

- The system call screen, a cellular call interrupting, earpiece, speaker, wired and Bluetooth headsets and the car, each measured on real iPhones and Android phones
- Wi-Fi to mobile data on a phone, the time until audio returns measured and published
- One push that wakes a phone with several accounts, run on real iPhones and Android phones

### 2.0 — Beyond audio

Mid 2027, planned.

- Video with VP8, VP9 and AV1, with RTCP feedback for pictures
- ZRTP end-to-end key agreement

### Ongoing — Proven, and kept proven

Every release.

- Every published figure measured again by the gate on each change *(in progress)*
- Our own adversarial review of the DTLS-SRTP code, with interop and failure tests against other implementations *(done)*
- More PBXs proven in the lab, and caller identity, diversion, redirection and failover between servers shown working *(in progress)*
- Interop with carriers and a commercial SBC
<!-- releases: end -->

## The phases underneath

The work behind the releases is grouped in phases. Each has an exit criterion,
which is a run in the test suite or against real equipment. `09-rfc-index.md`
names the phase that delivered each RFC, and the tags in brackets (A1, B7) are
the requirements of a production softphone in `13-client-requirements.md`.

## Phase 0 — design

A design document per crate, the RFC index, the clean-room rules and the
licensing set, all before the first line of the stack.

**Exit criterion:** every state machine in `03-core-signalling.md` is explained
from its RFC alone, and no other SIP stack's source was opened to write it
(`02-clean-room.md`).

## Phase 1 — signalling

Registration, calls, hold, blind and attended transfer, session timers and
reliable provisional responses over UDP, TCP and TLS, with digest
authentication up to SHA-256: `sipral-core` and `sipral-ua`.

**Exit criteria:**

- registration and two-way calls with hold and resume, through Kamailio to
  FreeSWITCH and straight at Asterisk on its defaults, each judged against
  conditions written before the run (`11-testing.md`);
- blind and attended transfer completed against FreeSWITCH and Asterisk;
- every flow run twice, through the Rust API an application links and through
  `sipral.h` from a C program, so that the path a customer ships is the path
  the lab proves;
- every message of the RFC 4475 torture corpus asserted;
- 24 CPU-hours of fuzzing on each of thirty targets, about 61 billion
  executions and no crash; the tree holds 44 targets today;
- every request larger than a datagram carries promoted to a stream or refused
  by name, inside a dialog as outside one (RFC 3261 §18.1.1).

## Phase 2 — media, encryption and NAT

What a call sounds like, who can listen to it, and how it gets through a NAT:
`sipral-rtp`, `sipral-media`, `sipral-nat` and `sipral-dtls`.

- **Audio** (`05-media.md`): an adaptive jitter buffer with loss concealment;
  Opus, G.722, G.711, L16, and G.729 with Annex A and B, bit-exact against
  every ITU stream for both annexes; DTMF as RFC 4733 events, SIP INFO and
  tones; early media; local conferences.
- **Encryption** (`20-security-model.md`): SRTP keyed by SDES, and DTLS-SRTP
  written in the tree over permissively licensed primitives, proven against
  OpenSSL, Asterisk and FreeSWITCH.
- **NAT** (`06-nat.md`): STUN, TURN over UDP, TCP and TLS, and ICE-lite for a
  public server.
- **Quality** (`05-media.md`, `17-observability.md`): a call's R factor and MOS
  by ITU-T's E-model, RTCP-XR and RFC 6035 reports, a stalled stream detected
  and reported (A6, B5, D3).
- **Subscriptions** (`04-ua.md`): busy lamps, message waiting, presence and
  SIP MESSAGE (A1).
- **Diagnosis** (`14-diagnostics.md`, `18-replay.md`): each decision of a call
  recorded with its reason, and a field session replayed as a test, because the
  core reads no clock (D1, D2, D9).

**Exit criteria:** SRTP by SDES and by DTLS-SRTP against FreeSWITCH and
Asterisk, keyed again on re-negotiation; an hour on a call between two
clocks that drift apart, the buffer never run dry and no gap in the tone
(`19-numbers.md`); the impairment profiles committed with the tests, a link
that disappears for eight seconds among them; a session recorded in the lab
replayed as a test.

## Phase 3 — desktop replacement

Everything a desktop softphone needs from its engine, so that Sipral is the one
SIP stack in the binary: `sipral-ffi`, `sipral-audio`, the language packages
and what ships beside them.

- **One declaration, every language** (`08-ffi.md`): the C header and the
  Swift, Kotlin, .NET, Python, Dart and Node.js layers are printed from one
  source, compiled and tested on every gate run (B7). Idiomatic classes, events
  and samples sit on top, with React Native and a JVM jar beside them.
- **The platform's audio, run by the library** (`05-media.md`): microphones,
  loudspeakers and ringers by an identity that survives a replug, gain, mute
  and a level meter for each call, and the platform's own echo canceller, on
  macOS, iOS, Windows and Android (A2, A3). On Linux, `sipral-io-pipewire`
  gives an application the same over PipeWire.
- **Choices made for each call** (D6): codecs, transport, encryption and
  header fields, for one call or for a whole account.
- **An engine that explains itself** (`14-diagnostics.md`): why each codec lost
  and what became of every ICE pair and relay, readable from C and from every
  binding (A4, D5).
- **Calls kept, calls refused:** recording started and stopped mid-call (A5);
  an unwanted INVITE refused before the phone rings, with rate limits and
  counters (A8, D7).
- **A bill of materials** for the XCFramework, the AAR, the JVM jar, the NuGet
  package and the wheels: a CycloneDX SBOM read from the dependency graph each
  was built with.

**Exit criteria:** the lab's flows run through `sipral.h` from a C program, and
the ABI frozen once the whole list was reachable from C. That surface is the
one every 1.x release keeps.

## Phase 4 — mobile

A phone that sleeps, moves between networks and shares its audio with everything
else on it, and still takes its calls (`15-mobile.md`, `16-lifecycle.md`).

- **Woken by a push** (C2, C3): RFC 8599 parameters on the REGISTER, the
  registration carried across a process the system ended, and the call matched
  to its announcement by `Call-ID`, by caller or by account. One push token
  serves several accounts.
- **The system's own call screen:** CallKit, PushKit and LiveCommunicationKit
  on iOS, `ConnectionService` and Core-Telecom on Android, with an attended
  transfer shown as two calls.
- **Calls that move** (C1, D4): from one network to another, with ICE or
  without, and back to audio after a cellular call or a restart of the system's
  audio (C4).
- **An idle cost close to nothing** (C5): one wake an hour for each account,
  none while suspended.
- **ICE in the full role** (`06-nat.md`): two phones behind two NATs find each
  other, or meet at a TURN relay over UDP, TCP or TLS, with restarts from
  either end and trickled candidates.

**Exit criteria:** applications accepted by TestFlight and Google Play internal
testing, and an incoming call that wakes the application from the background:
on an iPhone it rang 0.22 s after the launch, on an Android phone 0.9 s after
the process started (`15-mobile.md`, "Device day"). 1.5 measures the headsets,
the car and the move to mobile data on real phones.

## Phase 5 — headless and SDK

One stack answers calls for a voice agent as well as for a phone, with no
media server in between (`07-headless.md`, `24-voice-agents.md`).

- **PCM in, PCM out:** each call's audio handed to the application at the rate
  its speech service asks for, with voice activity and keys as events.
- **Python, the language voice agents are written in:** `pip install sipral`
  gives a Python program a phone line, its calls and events on asyncio.
- **Ten thousand concurrent calls held in one process**, about 72 KB each, set
  up at 499 a second, and five thousand with every audio packet on time
  (`19-numbers.md`).
- **Figures anybody can measure again:** size, memory, processor time and
  latency, each with the script that produced it (`19-numbers.md`,
  `scripts/bench.sh`).
- **What is proven, in one table:** every flow against every PBX of the lab,
  written by the run itself (`11-testing.md`), and the threat model beside it
  (`20-security-model.md`).

**Exit criteria:** a first call from the README alone, and a Python agent
installed from PyPI that answers a call.

## Phase 6 — video, in 2.0

Video with VP8, VP9 and AV1, with RTCP feedback for pictures.

**Exit criterion:** a video call in both directions, against FreeSWITCH and
between two Sipral stacks, held over the lab's impaired links.

## Phase 7 — WebRTC peers and the telephone network, 1.3

- **A PBX WebRTC line** (`05-media.md`, "A WebRTC line"): one setting on the
  account, and Sipral calls on the lines Asterisk's `webrtc=yes`, FreeSWITCH
  and WebRTC gateways hand out.
- **A browser at the other end** (`05-media.md`, "A browser at the other
  end"): audio calls with Chrome, Firefox and WebKit through Asterisk's and
  Kamailio's secure WebSocket, with candidates trickled both ways through
  Kamailio.
- **SIP-T and SIP-I** (`04-ua.md`, "SIP-T and SIP-I"): the calling number, the
  redirection and the release cause read from the ISUP a carrier gateway sends
  inside SIP, written from ITU-T Q.763.

**Exit criteria:** calls on Asterisk's and FreeSWITCH's WebRTC lines and with
each browser in the lab; a scripted carrier gateway's calls read, answered,
placed and refused with their ISUP (`11-testing.md`).

## Phase 8 — embedding without a binding, 1.3

A C, C++ or Rust program calls with no networking code of its own.

- **Networking ready to use** (`26-network.md`): one optional component runs
  the sockets, TLS, NAPTR and SRV lookups, and the STUN and TURN of every call,
  with the platform's trust store, a private authority or a pinned certificate.
- **A C++ API** (`27-cpp.md`): C++17 classes over the C ABI, header only,
  lifetimes tied to scope.
- **A message hook** (`03-core-signalling.md`, "A message hook"): every SIP
  message seen, changed or dropped just before it is sent and just after it
  arrives, from Rust, C, C++ and every language package. React Native sets
  rules that the native side applies.

**Exit criteria:** a C program and a C++ program that register over TLS at a
name found by SRV, and hold and resume a call, in the lab; the hook adding,
changing and removing a header on the wire at Asterisk.
