# sipral

**A complete SIP client in one crate: signalling, media, encryption and NAT traversal in memory-safe Rust, for a softphone or for a voice agent on a phone line.**

Sipral is the Session Initiation Protocol Rust Audio Layer. Give `sipral` an account and a target: it registers, writes the offer from the codecs you built in, reads the answer, and hands you an answered call with its RTP session, codec, loss concealment, recording and statistics.

```sh
cargo add sipral
```

The build compiles libopus, which needs CMake and a C compiler. To build without Opus: `cargo add sipral --no-default-features --features dtls,ice,stun,stir,redaction`. A first call is in [the crate's documentation](https://docs.rs/sipral).

- **Calls that work with real PBXs:** registration, hold, blind and attended transfer, DTMF three ways, conferences, presence and messages. A container lab runs calls against Asterisk, FreeSWITCH, Kamailio and OpenSIPS ([matrix](https://github.com/SIPRAL/sipral/blob/main/docs/11-testing.md#interoperability-matrix)).
- **Encrypted:** SRTP by SDES up to AES-256-GCM, DTLS-SRTP, STIR/SHAKEN signing and verification.
- **Through NAT:** STUN, TURN, full and lite ICE, trickle ICE, and a call that moves with its device to another network.
- **Audio:** Opus, G.722, G.711, L16 and G.729 A and B, bit-exact against the ITU conformance streams.
- **Any runtime.** The crate is sans-I/O: your program owns the sockets, the clock and the audio device, so the same stack runs under Tokio, an event loop or a test that runs an hour of timers without waiting for one. [`sipral-net`](https://crates.io/crates/sipral-net) brings the sockets, TLS and DNS when you want them done for you.
- **At scale:** ten thousand concurrent calls held in one process, about 72 KB each, and five thousand with every audio packet on time ([numbers](https://github.com/SIPRAL/sipral/blob/main/docs/19-numbers.md)).

Your code keeps building: a program that builds against `sipral` 1.k, from 1.2.0 on, builds against every later 1.x. The whole user agent is `sipral::ua`, the session descriptions `sipral::sdp`, and STIR/SHAKEN `sipral::stir`; the other `sipral-*` crates are its parts, reached through this one.

The same stack comes to Swift, Kotlin and Java, .NET, Python, Dart, Node.js, React Native and C++ over one C ABI: [github.com/SIPRAL/sipral](https://github.com/SIPRAL/sipral).

No third-party GPL or LGPL code. Dual-licensed: AGPL-3.0, or a commercial licence for closed-source products, one price per company with no royalties ([sipral.org/licensing](https://sipral.org/licensing/)).
