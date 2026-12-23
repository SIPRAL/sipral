<!--
SPDX-License-Identifier: AGPL-3.0-only OR LicenseRef-Sipral-Commercial
Copyright (c) 2026 Sipral
-->

<picture>
  <source media="(prefers-color-scheme: dark)" srcset="assets/sipral-lockup-dark.png">
  <img src="assets/sipral-lockup.png" alt="Sipral" width="314">
</picture>

**S**ession **I**nitiation **P**rotocol **R**ust **A**udio **L**ayer.

**Sipral is a SIP client stack in Rust — signalling, media, encryption and NAT
traversal behind one C ABI — that replaces PJSIP without the GPL, and puts a
phone line inside a voice agent without a media server in between.**

Build a softphone for iPhone, Android, Windows, macOS or Linux, or a voice
agent that answers an extension on your PBX, from the same library, in the
language your application is already written in.

[sipral.org](https://sipral.org) · [Voice agents](https://sipral.org/voice-agents/) · [Interoperability](https://sipral.org/#lab-title) · [Roadmap](https://sipral.org/roadmap/) · [Blog](https://sipral.org/blog/) · [Licensing](https://sipral.org/licensing/)

## What sets it apart

- **One stack for a phone and for a voice agent.** The library runs the microphone and the speaker itself, with the platform's echo cancellation; or hands you each call's audio as PCM; or carries it over a socket to a separate agent process. You choose per stack.
- **The lightest of the four clients measured.** On one Asterisk, 22 December 2026: 6.0 MB of memory registered and idle, against 11.6 for baresip 4.13.0, 12.7 for pjsua 2.17 and 56.9 for linphonec 5.3.105; the least processor time per call, from one call to a hundred; and one 6.4 MB file to ship on Linux, against 11 to 209 MB ([method and results](docs/23-compared-with-pjsip.md)).
- **No third-party GPL or LGPL code.** Written clean-room from the RFCs and ITU Recommendations, with a provenance record per component. The commercial licence is one price per company, with no royalties and no per-seat or per-channel counting, and covers closed-source apps and app stores ([`LICENSING.md`](LICENSING.md)).
- **An application built on 1.0 runs with every later 1.x library, unchanged.** The C ABI only grows, and the release gate holds every struct length and member offset to it.
- **Your language, over one C ABI.** Swift, Kotlin and Java, .NET and .NET MAUI, Python, Dart and Flutter, Node.js, React Native, C++ and Rust. Of the seven open-source Rust SIP stacks [compared on 15 December 2026](https://sipral.org/compare/rust-sip-stacks/), Sipral is the only one that documents a C ABI and language bindings.
- **Memory-safe, and tested against hostile input.** `unsafe` is confined to the C boundary and the device crates; `unwrap`, `panic` and unchecked indexing fail the gate. 44 `cargo-fuzz` targets, thirty of them run for 24 CPU-hours each: about 61 billion executions, no crash. Every message of the RFC 4475 torture suite is asserted.
- **Voice agents with what production asks for, on the PBX you have.** Direct connectors to five realtime speech services, every service Pipecat supports through its transport, and any agent that answers SIP through a bridge. Functions, transfers, keypad, limits, signed call records, metrics, supervision, and a person when the service fails ([`integrations/agents`](integrations/agents/README.md)). On the headless endpoint, the first audio frame reaches the agent 31.5 ms after the INVITE ([median of 300 calls](docs/19-numbers.md)).
- **Phones that sleep and still ring.** A push wakes the phone on iOS and Android, several accounts share one push token, and the call shows on the system's own screen: CallKit, LiveCommunicationKit, `ConnectionService` or Core-Telecom ([`docs/15-mobile.md`](docs/15-mobile.md)).
- **Calls that follow the phone to another network.** One `networkChanged` registers from the new address and moves the live call there, ICE included; the headless agent does it unasked, its audio back within 0.4 s of the new address ([measured on 22 December 2026](docs/23-compared-with-pjsip.md)). STUN with failover, TURN over UDP, TCP and TLS, full and lite ICE, trickle ICE and consent freshness carry calls through NAT.
- **Encryption for every PBX and carrier.** SRTP by SDES up to AES-256-GCM, DTLS-SRTP written in-tree, best-effort SRTP, TLS with the platform's trust, a private CA or one pinned certificate, client certificates whose key stays in the Secure Enclave or the Android Keystore, STIR/SHAKEN signing and verification, and post-quantum X25519MLKEM768 for TLS when the networking component is built with AWS-LC.
- **INVITEs that arrive whole.** With ICE and each client's default codecs, Sipral's authenticated INVITE, 1235 bytes, is the only one of [the four measured](docs/23-compared-with-pjsip.md) that crosses UDP without IP fragments. A request that outgrows a datagram goes compact, then over TCP.
- **A field failure becomes a test.** The sans-I/O core opens no socket, starts no thread and reads no clock, so every timer and race is an ordinary unit test and a recorded session replays exactly ([`docs/18-replay.md`](docs/18-replay.md)). Each call keeps its decisions as JSON with reason codes, and exports as pcapng with GDPR redaction.

### Also in the library

- **Audio:** Opus with in-band FEC, G.722, G.711, L16, and G.729 Annexes A and B bit-exact against the ITU conformance streams; an adaptive jitter buffer with concealment and drift correction; DTMF three ways; conferences of any number of calls, each on its own codec; MOS by RTCP-XR.
- **Signalling:** NAPTR and SRV location with failover, UDP, TCP, TLS and WebSocket accounts side by side, blind and attended transfer, PRACK, UPDATE, session timers, forking, GRUU, OAuth2 sign-in to the PBX (RFC 8898), SIP-T and SIP-I, and a hook that reads or rewrites any SIP message.
- **Around the call:** SIPREC as recorder and as recorded, presence, messages, message waiting, busy lamp field, real-time text, answering-machine detection, and a network test before the call.
- **Networking:** the language bindings use the platform's own sockets and TLS; Rust, C and C++ programs can turn on a component that brings sockets, TLS and DNS ([`docs/26-network.md`](docs/26-network.md)).

### Proven against what is deployed

A container lab runs registration, calls, hold, transfers, DTMF, SRTP,
DTLS-SRTP, NAT, ICE and TURN against Asterisk 22, FreeSWITCH 1.10, FusionPBX
5.6, Kamailio 6.1, OpenSIPS 4.0 and baresip, over clean and impaired links,
through the Rust API and again from C; and audio calls to and from Chrome,
Firefox and WebKit. Sipral has also run against FreePBX 16 and 17, VitalPBX
4.5 and a VICIdial dialer
([the interoperability matrix](docs/11-testing.md#interoperability-matrix)).

### Measured

| | |
|---|---|
| Concurrent calls | ten thousand held in one process, about 72 KB each, set up at 499 a second; five thousand with every audio packet on time |
| Processor time | under 1 µs per audio frame with two hundred calls on four threads, the in-band digit detector included while the far end is quiet; about 1.4 µs more while the library listens for digits in a far end that is talking |
| A week of calls | 3,337 calls and 6,795 registrations against Asterisk, no error, resident memory flat at 6.07 MB |
| Size | a 5 MB shared library on macOS with Opus, SRTP, DTLS, ICE, STIR and the device engine in it |

Every figure has its date, its machine and the command that repeats it in
[`docs/19-numbers.md`](docs/19-numbers.md). A stack accepts 128 calls at once
until you raise `max_dialogs` (`maxDialogs` in the language layers,
`--max-calls` on the headless agent); the next caller is answered 503 with
`Retry-After: 2`.

## Install

```sh
pip install sipral                # or sipral-opus, with Opus
dotnet add package Sipral         # Sipral.Opus; Sipral.Maui for iOS and Android
npm install sipral                # Node.js; sipral-react-native for React Native
cargo add sipral
dart pub add sipral
```

The npm and Dart packages load the native library that `SIPRAL_LIBRARY` names.
The Python wheel carries it ready built, for macOS, Windows and Linux:

```sh
python3 -m pip install --no-deps --target native sipral
export SIPRAL_LIBRARY="$PWD/native/sipral"
```

`cargo add sipral` builds libopus too, and needs CMake for it. A .NET project
sets `<UseCurrentRuntimeIdentifier>true</UseCurrentRuntimeIdentifier>`
([`bindings/dotnet`](bindings/dotnet/README.md)).
A Flutter application takes the library from the AAR on Android and
from the release's XCFramework on iOS ([`bindings/dart`](bindings/dart/README.md)).

Android and the JVM: `org.sipral:sipral` and `org.sipral:sipral-jvm` on Maven
Central (`-opus` for the variants with Opus). Swift: add this repository's URL
as a Swift package.

## A call, in Python

```python
import asyncio
from sipral import Stack
from sipral.enums import RegistrationState

async def main():
    with Stack(loop=asyncio.get_running_loop()) as stack:  # device mode: the library opens mic and speaker
        account = stack.add_account(
            "sip:alice@example.com", registrar="sip:example.com",
            server_uri="sip:example.com",  # RFC 3263: A/AAAA here, SRV with Stack(resolver=...)
            auth_user="alice", auth_password="secret")
        account.register()
        while account.registration_state != RegistrationState.REGISTERED:
            await stack.events.get()
        call = stack.place_call(account, "sip:bob@example.com")
        while not call.ended:
            print((await call.events.get()).kind_name)

asyncio.run(main())
```

No bind address, no media address: the stack listens on every interface and
advertises the route toward the server it found. With
`Stack(..., audio=AudioMode.APPLICATION)` — the default where there is no
audio backend — the same call hands over its audio instead:
`await call.media.frames.get()` is the far end's next frame as 16-bit PCM,
and `call.media.send_audio(pcm)` is what the far end hears: all a voice agent
needs. The Swift, Kotlin, .NET, Dart, Node.js and React Native layers have the
same objects: a stack, its accounts, their calls and events
([`bindings/README.md`](bindings/README.md)).

Hear a call without a server of your own: `cargo run --example call` dials a
public test IVR, presses a digit and plays back what it reads (install CMake
first, for libopus).

## A voice agent on a phone line

- `sipral-agents` joins each call to OpenAI Realtime, Gemini Live, ElevenLabs Agents, Vapi or Deepgram Voice Agent over their WebSocket APIs, with no framework in between, or to an agent that runs wholly on your own machine with no key ([`integrations/agents`](integrations/agents/README.md)).
- `sipral-pipecat` makes each call a [Pipecat](https://github.com/pipecat-ai/pipecat) transport, one pipeline per call ([`integrations/pipecat`](integrations/pipecat/README.md)).

## Sipral Phone

A free SIP phone for iPhone and Android built on the library, its source in
[`apps/phone`](apps/phone/README.md): the system's call screen, the phone's
contacts, transfer, voicemail with a message count, and calls that move
between Wi-Fi and cellular.

## Platforms

| Platform | Languages | Device mode | Artefact (`scripts/package/`) |
|---|---|---|---|
| macOS | Rust, C, C++, Swift, Kotlin/Java, .NET, Python, Dart, Node.js | CoreAudio voice processing | XCFramework, NuGet, wheel |
| iOS | Rust, C, C++, Swift, .NET MAUI, React Native, Flutter | CoreAudio voice processing; CallKit, LiveCommunicationKit and PushKit helpers | XCFramework, NuGet (MAUI) |
| Android | Rust, C, C++, Kotlin, .NET MAUI, React Native, Flutter | AAudio (API 28+); `ConnectionService` and Core-Telecom helpers | AAR for arm64-v8a, armeabi-v7a, x86_64; NuGet (MAUI) |
| Windows | Rust, C, C++, .NET, Python, Dart, Node.js | WASAPI communications streams | NuGet, wheels (x64, arm64) |
| Linux | Rust, C, C++, Kotlin/Java, .NET, Python, Dart, Node.js | application mode; `sipral-io-pipewire` for a desktop | NuGet, manylinux wheels, JVM jar (x64, arm64) |

C++ is `bindings/cpp/include/sipral.hpp`, header only, C++17, over the same
library as C ([`docs/27-cpp.md`](docs/27-cpp.md)).

Application mode, PCM in the application's hands, is available on every
platform. React Native runs device mode over the Swift and Kotlin layers; Dart
runs application mode, signalling over UDP with an account's own TCP or TLS
connection beside it; C, C++, Swift, Kotlin, .NET, Python and Node.js run
both.

## Status

**1.4.1, released on 23 December 2026, at C ABI 1.17.** On Maven Central and
for React Native the newest is 1.4.0, with 1.4.1 following in early January
2027.

What every 1.x release promises:

- **Your application keeps running.** Built against any 1.x, it loads every later 1.x library: names, numbers, struct layouts and ownership rules stay, and a new minor only adds ([`docs/08-ffi.md`, "ABI 1.0"](docs/08-ffi.md#abi-10)). Each binding checks the library as it loads, and a library older than the binding is refused with both versions named.
- **Your Rust code keeps building.** The `sipral` crate carries the same promise from 1.2.0 ([`docs/08-ffi.md`, "The Rust crates"](docs/08-ffi.md#the-rust-crates)).
- **Security fixes** reach the current minor release and the one before it ([`SECURITY.md`](SECURITY.md)).

The release and the C ABI are two numbers, each moved by its own rule
([`docs/08-ffi.md`, "Versioning"](docs/08-ffi.md#versioning)).

## Roadmap

- **1.4.1, December 2026, released:** a call under ICE that follows its phone to another network, post-quantum key exchange in the networking component, and security fixes.
- **1.4, December 2026, released:** a push that wakes a phone with several accounts; voice agents that call functions, transfer to a person, keep signed call records and report metrics; Sipral Phone; calls that keep their audio when a NAT forgets or moves them; MOS for G.722; Firefox and WebKit proven in the lab.
- **1.3, November 2026, released:** calls with browsers and on a PBX WebRTC line, trickle ICE, SIP-T and SIP-I, client certificates held by the platform, networking for Rust and C, the C++ API and the message hook.
- **1.2, October 2026, released:** the voice-agent bridge and connectors, Node.js, .NET MAUI, OAuth2 sign-in, SIP over WebSocket, the Rust API on crates.io, and a week of calls with no error.
- **1.5, early 2027:** iOS and Android proven on real phones in every situation: the system call screen, a cellular call arriving, headsets, the car, Wi-Fi to mobile data.
- **2.0, mid 2027:** video (VP8, VP9, AV1) and ZRTP.

Every release, item by item: [`docs/10-roadmap.md`](docs/10-roadmap.md), the
same list as [sipral.org/roadmap](https://sipral.org/roadmap/).

## Documentation

| | |
|---|---|
| [`bindings/README.md`](bindings/README.md) | what each language package runs, where, and its own guide |
| [`docs/21-migrating-from-pjsip.md`](docs/21-migrating-from-pjsip.md) | each pjsua concept and its equivalent here |
| [`docs/24-voice-agents.md`](docs/24-voice-agents.md) | reaching AI voice-agent services: by a SIP call, through Pipecat, or with the call's PCM |
| [`docs/15-mobile.md`](docs/15-mobile.md) | push, the system call screen and the background, on iOS and Android |
| [`docs/20-security-model.md`](docs/20-security-model.md) | the threat model: what a hostile peer can try, and what refuses it |
| [`docs/23-compared-with-pjsip.md`](docs/23-compared-with-pjsip.md) | Sipral, pjsua, baresip and linphonec measured side by side |
| [`docs/09-rfc-index.md`](docs/09-rfc-index.md) | every specification implemented, and by which crate |
| [`docs/01-architecture.md`](docs/01-architecture.md) | the crates, the sans-I/O boundary, who owns sockets, resolver and TLS |
| [`docs/08-ffi.md`](docs/08-ffi.md) | the C ABI, its rules and versioning, and every binding |
| [`docs/11-testing.md`](docs/11-testing.md) | fuzzing, the audio quality gate, the interoperability matrix |
| [`docs/README.md`](docs/README.md) | all design documents, also built as a site by `scripts/site.sh` |

## Build

```bash
cargo build --workspace && cargo test --workspace
./scripts/check.sh        # the full release gate
```

Rust 1.99 (pinned in `rust-toolchain.toml`; the crates build from 1.95) and
CMake for libopus are enough to build and test. `./scripts/check.sh` also builds and tests every binding,
with their toolchains installed
([`docs/11-testing.md`, "Where the checks run"](docs/11-testing.md#where-the-checks-run)),
and names any tool it needs and cannot find. `--hygiene-only` runs the tree
checks without a build, `--only AREA` one part of the gate, and `--changed`
the parts a change reaches (`./scripts/check.sh --help`).

## Licence

Dual: **AGPL-3.0-only**, or a **commercial licence** for closed-source products
and app store distribution. [`LICENSING.md`](LICENSING.md) says in one page
which one you need, and [sipral.org/contact](https://sipral.org/contact/) is
the private way to ask for the commercial one. How every component was written
from its specification is recorded in
[`CLEANROOM_AUDIT.md`](CLEANROOM_AUDIT.md). The name is a trademark, see [`TRADEMARK.md`](TRADEMARK.md).

## Contributing

Issues, interoperability reports and anonymised captures are welcome: the
trace of your PBX or carrier is the most useful thing you can send. For code,
open an issue first, and read [`CONTRIBUTING.md`](CONTRIBUTING.md) on the
contributor licence agreement.
