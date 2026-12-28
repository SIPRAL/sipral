<!--
SPDX-License-Identifier: AGPL-3.0-only OR LicenseRef-Sipral-Commercial
Copyright (c) 2026 Sipral
-->

# Architecture

One stack serves a softphone, a mobile app and a voice agent: signalling,
media, encryption and NAT traversal in memory-safe Rust, behind one Rust crate
and one C ABI, with the audio on the platform's devices, in the application's
hands as PCM, or on a socket to an agent. No media server stands in between.
The core performs no I/O, so every timer and every race is a unit test, and a
recorded field session replays ([18-replay.md](18-replay.md)).

What this structure has been measured to give: 10 000 concurrent calls held in
one process at about 72 KB each, 5 000 calls with every audio packet on time
([19-numbers.md](19-numbers.md)), and the least memory and the least processor
time per call of the four SIP clients measured side by side
([23-compared-with-pjsip.md](23-compared-with-pjsip.md)).

## The one decision everything follows from

**The protocol core performs no I/O and owns no time.**

It exposes, in essence:

```rust
fn receive(&mut self, input: Input<'_>, now: Instant) -> Result<(), ReceiveError>;
fn handle_timeout(&mut self, now: Instant);
fn poll_transmit(&mut self) -> Option<Transmit>;
fn poll_event(&mut self) -> Option<Event>;
fn poll_timeout(&self) -> Option<Instant>;
```

`Input` is bytes that arrived on a transport the caller owns. `Transmit` is
bytes to send. `Event` is what the application should know. `poll_timeout`
says when the caller must call `handle_timeout` even if nothing arrives; a
timer firing is not an arrival, so it gets its own call. The full surface is
in [12-core-api.md](12-core-api.md).

Consequences, in the order they matter:

1. **Every state machine is testable without a network.** Transaction timers,
   retransmission, forking, race conditions between a `CANCEL` and a `200 OK`:
   all reproducible by feeding bytes and advancing a fake clock. This is the
   difference between finding an interoperability bug in a unit test and finding
   it on a customer's carrier.
2. **The core embeds in any runtime.** Swift structured concurrency, a .NET
   `Task`, a Kotlin coroutine, Tokio, a bare `epoll` loop. None of them has to
   agree with any other, because the core does not bring one.
3. **Blocking is impossible by construction.** There is no socket to block on.
4. **Platform code is isolated.** Audio devices and TLS live at the edges, and
   the headless build simply does not link them.

The event loop comes ready made at every level. Each language package runs it:
a handwritten idiomatic layer over the printed C ABI (Swift classes and async
events, a C# layer over P/Invoke, Kotlin coroutines, Python, Dart, Node.js). A
C, C++ or Rust program takes it from the networking component
([26-network.md](26-network.md)), and `sipral-ua` ships a reference loop, off
by default and described below. An application with a runtime of its own drives
the five calls itself. `bindings/react-native`
is a React Native TurboModule over the Swift and Kotlin layers rather than
over the ABI — `bindings/README.md` lists
which files are generated and which are written by hand, and
[08-ffi.md](08-ffi.md) covers each one.

## Layers

```
                    sipral-ffi          C ABI, Swift / .NET / Kotlin / Python / Dart / Node.js
                        │  └──── sipral-audio   the built-in engine: devices
                        │                       opened and pumped (device mode)
                     sipral             the facade, and the one crate an
                        │               application depends on
        ┌───────────────┼───────────────┐
        │               │               │
   sipral-ua      sipral-media     sipral-rtp        sipral-nat
   registration,  pipeline,        RTP/RTCP,         STUN, TURN,
   calls, hold    codecs, AEC      jitter, SRTP      ICE
        │                                                 │
        └────────────────────────┬────────────────────────┘
                                 │
                            sipral-core     parser, transactions,
                                            dialogs, SDP, auth

   sipral-dtls       DTLS 1.2 for DTLS-SRTP, keyed beside sipral-nat (`dtls`)
   sipral-stir       STIR/SHAKEN, sans-I/O — sipral-ua and sipral (`stir`)
   sipral-diag       pcapng export and redaction — sipral (`redaction`)
   sipral-headless   PCM on a socket, no audio device — sipral ⇠ ⎯ ⎯ (`headless`)
   sipral-net        sockets, TLS, NAPTR and SRV, optional — sipral-ffi (`network`)
   sipral-io-*       CoreAudio, WASAPI, AAudio, PipeWire, the device itself
        │
   sipral-io-common  the ring, the gate, volume — no device at all
```

Dependencies point down only, and most of these crates have none. `sipral-core`
depends on nothing outside the standard library; `sipral-media`,
`sipral-dtls`, `sipral-stir` and `sipral-headless` name no Sipral crate at
all, `sipral-rtp` and `sipral-diag` name only `sipral-core` (`sipral-rtp` for
the SDP model its RFC 4585 attributes are read and written through), and the four
`sipral-io-*` name exactly one, `sipral-io-common`, which names none. The device crates
stand outside the picture because nothing in it depends on them: an
application links at most one of `sipral-io-coreaudio`, `sipral-io-wasapi`,
`sipral-io-aaudio` or `sipral-io-pipewire`, and never more than one.
`sipral-audio` is the one crate above them: the engine `sipral-ffi` runs in
device mode, which names `sipral`, `sipral-media`, `sipral-io-common` and the device crate of the
platform it is built for, and which nothing below `sipral-ffi` names.

`sipral-headless` stands outside the picture the same way, and names no
Sipral crate itself — it stays the leaf the picture above draws it as, sans-I/O
and free of every other layer's state. The dashed edge is the one exception to
"nothing in the picture depends on them": `sipral`'s own optional `headless`
feature (off by default, unlike `dtls`, `ice`, `stun` and `stir`, which are on) depends
on it,
to carry PCM between this protocol's queues and a live `MediaSession` — the
[facade's own section](#the-facade) below and
[07-headless.md](07-headless.md#real-media) say what that join does. It is
one edge pointing down and not a cycle:
`sipral-headless` depends on nothing above it in return, so an application
that links only `sipral-headless` — the agent build described above — still
names no Sipral crate but this one, exactly as before.

One edge the picture allows and the design forbids: **`sipral-ua` does not
depend on `sipral-media`, `sipral-rtp` or `sipral-nat`, and none of those
depends on `sipral-ua`.** Signalling and media never call each other. What
passes between them is a description — `MediaPlan` out of the negotiation and
`MediaCapabilities` back into it, both in `sipral-core::sdp` and both written
out in [05-media.md](05-media.md) — and something carries it across.

The crate that carries it is [`sipral`](#the-facade), below, and the join
lives there and only there: `sipral-media` names no Sipral crate in its
manifest, `sipral-rtp` only `sipral-core`, and `sipral-ua` reaches into
neither.

The consequence one layer up is the same shape: `sipral-ffi` names `sipral`
first in its manifest, with `sipral-core` and `sipral-ua` beside it for
binding a transport, a timer, an in-dialog INFO, and `sipral-audio` for device
mode. So **the C ABI carries media as well as signalling**: a client on the
other side of it hands a datagram in and gets PCM back, with the SDP and the
RTP done for it. That half of the boundary is
`crates/sipral-ffi/src/media.rs`, and it is written out in
[08-ffi.md](08-ffi.md).

What the rule buys is a small build: signalling links with no media pipeline at
all, and media with no signalling.

### Who owns the sockets, the resolver and TLS

Nothing in the core opens one. The core says where a message should go and
what has to be resolved (`Event::ResolveNeeded`, `Event::TransportWanted`); the
caller answers. The caller can be the application, a binding with the
platform's APIs, or `sipral-net`, the optional networking component
([26-network.md](26-network.md)): sockets, rustls and a resolver that asks
NAPTR and SRV, for a program that drives the core directly, in Rust or through
`sipral_network_*` in the C ABI. It names `sipral-core` and nothing else of
this tree, nothing but `sipral-ffi`'s off-by-default `network` feature names
it, and so an application that brings its own networking links none of it.

An account can name its registrar or its outbound proxy by a URI rather than
an address (`Account::located`). RFC 3263 is then this tree's and the lookups
are the caller's: `sipral_core::endpoint::Locator` decides what to ask — NAPTR
when asked for, SRV for the account's transport, then A or AAAA for its
address family — and ranks what comes back, and the user agent hands each
query out as `UaEvent::LookupWanted` and takes the answer with
`UserAgent::looked_up`. Every address found is kept for §4.3's failover, and
the name is looked up again when they have all failed or the answer's
time-to-live runs out, so a PBX that changes address is followed without a
restart.

A deployment has two ready choices for this work:

- **`sipral-net`** for NAPTR, SRV and TLS with no networking code in the
  application.
- **The platform's own TLS and resolver.** The core links no TLS
  implementation, so an embedder keeps the one its platform trusts.
  `TransportProtocol::Tls` describes a transport the caller has already
  secured, and the caller supplies the connection; the Swift, Kotlin, .NET,
  Python, Dart and Node.js bindings do that with the platform's TLS. A client
  certificate a server asks for is presented by that same TLS, its key held
  where the platform keeps keys, and the stack hears why a connection failed
  (`22-tls.md`, "A client certificate").

`sipral-ua` also ships a reference loop to read and to start from, off by
default behind the `reference-loop` feature: `std::net`, blocking sockets, one
thread each, over UDP and TCP, with addresses from A lookups. Use `sipral-net`
where the server is reached over TLS or found by NAPTR and SRV.

### sipral-core

Message representation, parser and serializer, the transaction layer, the dialog
layer, SDP, and digest authentication. It knows about bytes and about time as a
number. It does not know what a call is.

Detail in [03-core-signalling.md](03-core-signalling.md).

### sipral-ua

What a user agent does with those primitives: register and keep the registration
alive, place and answer calls, hold, transfer, subscribe. Still sans-I/O, still
deterministic. Detail in [04-ua.md](04-ua.md).

### sipral-rtp, sipral-nat, sipral-media

Media. `sipral-rtp` is where call quality is decided, because the adaptive
jitter buffer and the loss concealment live there. `sipral-media` owns the
pipeline and the seam for an external echo canceller. `sipral-nat` is the escape
hatch for the minority of paths that symmetric RTP does not solve.

Detail in [05-media.md](05-media.md) and [06-nat.md](06-nat.md).

### sipral-dtls

DTLS 1.2, for the SRTP keys of a DTLS-SRTP handshake (RFC 5764): the client
and server handshake, sans-I/O like the core, over the record layer, the
handshake framing and messages, the key derivation and the exporter, and the
self-signed certificate a peer checks against `a=fingerprint`. Like
`sipral-media` it names no Sipral crate.

The facade depends on it, and on `sipral-nat` beside it, behind the `dtls`
feature: the handshake runs on the call's own media socket, and telling its
records from the RTP there is the first-octet rule of RFC 7983, which lives in
`sipral-nat` because ICE needs it in the same place. The `ice` feature is the
second edge into that crate and reaches the full agent, and `stun` the third,
reaching the Binding client; all three are optional, and with all three off a
build that will only ever place SDES calls leaves four cryptographic crates
and the agent out of its binary.

Detail in [05-media.md](05-media.md).

### sipral-io-*, sipral-headless

Two ways to get audio in and out, and they are mutually exclusive by design. A
device build links `sipral-io-coreaudio`, `sipral-io-wasapi`,
`sipral-io-pipewire` or `sipral-io-aaudio`. An agent build links `sipral-headless` and touches no audio API at
all.

That second build is why the audio device layer stays out of the core: a voice
agent on a server links signalling and media with no audio API.

Neither device backend depends on `sipral` either — the same rule that keeps
`sipral-media` and `sipral-rtp` from naming `sipral-ua` keeps a device backend
from naming the facade, and an application wires a device's ring buffer to a
live `MediaSession` itself, the way `crates/sipral/examples/` does — or
leaves that to `sipral-audio`, which does it for every call of a stack in
device mode, ringer, device changes and the platform's echo cancellation
included ([05-media.md](05-media.md), "The built-in engine"). `sipral`'s
own optional `headless` feature is the one exception to that pattern, and it
is one only because the facade is the seam already, not because
`sipral-headless` moved: see the note on the diagram above and
[07-headless.md](07-headless.md#real-media).

Three things in a device backend are not about the device, and they are the
three that are hard to get right: the lock-free ring where the thread the
system will not wait for meets an ordinary one, the gate that says when that
thread is out of our memory before the memory is freed, and volume, mute and
the meter. They are written once, in `sipral-io-common` — one file each,
compiled and tested on every platform the workspace builds on — and shared by
all four backends.

Each backend keeps what is its own, its counters among it. CoreAudio, WASAPI
and PipeWire keep the same four numbers — samples captured, dropped, played and
invented — and add their platform's: CoreAudio counts the times
`AudioUnitRender` refused, WASAPI buffer gaps, refused `GetBuffer` calls and a
buffer-ready event that did not arrive, and PipeWire the cycles
`pw_stream_dequeue_buffer` had no buffer for.

### sipral-audio

The built-in audio engine, and the piece every softphone otherwise writes for
itself between a call's frames and a device: it lists the devices with an
identity that survives a replug, opens the microphone, the loudspeaker and
the ringer on the platform's own crate (`sipral-io-coreaudio`,
`sipral-io-wasapi`, `sipral-io-aaudio`), pumps every call of a stack through
them, and follows a device that arrives or leaves. `sipral-ffi` runs it for a
stack created in device mode; nothing below `sipral-ffi` names it, so a
headless build or an application that brings its own audio never links it.
Detail in [05-media.md](05-media.md), "The built-in engine: device mode".

### sipral-stir, sipral-diag

`sipral-stir` is STIR/SHAKEN, sans-I/O like the core: the PASSporT, the
`Identity` header, TNAuthList certificates, signing and verification. It
names no Sipral crate; `sipral-ua` uses it behind the `stir` feature to sign
what an account places and verify who calls it
([04-ua.md](04-ua.md), "STIR/SHAKEN"). `sipral-diag` turns a replay recording
into pcapng and redacts personal data out of a SIP message before it leaves
the organisation, behind the facade's `redaction` feature
([14-diagnostics.md](14-diagnostics.md)).

### sipral-net

The networking component, optional: UDP and TCP sockets, TLS with rustls
against the platform's trust store, a private authority or one pinned
certificate, and NAPTR, SRV, A and AAAA lookups with hickory's resolver, each
answer handed back for the core's `Locator` to rank. The one crate in the
tree that opens sockets and links TLS; it names only `sipral-core`, and only
`sipral-ffi` names it, behind `network`. Detail in [26-network.md](26-network.md).

### sipral-ffi

One narrow C ABI. Handles are opaque, ownership is explicit, and events arrive
on a callback. The expressive API is written once per language, on top.

### sipral

<a id="the-facade"></a>The facade, and the only place the two halves of the
picture are allowed to meet. An application that just wants a softphone stack
depends on this one crate and gets `sipral-ua` plus a media pipeline
re-exported under one name.

It is the crate an application names on crates.io, and from 1.2.0 its Rust
API carries the same promise between 1.x releases as the C ABI (`08-ffi.md`,
"The Rust crates"); the workspace crates it depends on are published beside it
at the release's exact version, as its parts (`11-testing.md`, "Releasing").
It also carries the join:

- **`CodecCatalog` and `Codec`** — what this build actually contains, in the
  order it is offered, and what one live call settled on. A name the build has
  no encoder for is refused where the order is set, with the name in the
  error, rather than dropped where it would have been used.
- **`MediaSession`** — one call's audio. It takes a `MediaPlan`, opens the
  `sipral-rtp` session, drives the `sipral-media` codec and its concealment,
  records both directions to a WAVE file when asked, and reports a stream that
  has stopped. Sans-I/O throughout: `now` arrives from the caller, no socket
  and no device are opened, and the datagrams it produces are handed back to
  the application to send.
- **`MediaEngine`** — the join proper. It writes the offer, reads the answer,
  attaches a session to a call the user agent has answered, follows it through
  hold, resume and a re-negotiated codec, and lets it go when the call ends,
  with what it cost.

The rule above holds: `sipral-ua` names no media crate in its manifest and no
media crate names `sipral-ua`. This one names both, which makes it the seam.
`MediaEngine` takes a `&mut UserAgent` on the three operations that need both
halves — placing a call, answering one, and draining the events — and leaves
the whole of the user agent's own API directly in the application's hands.

The same pattern joins a third thing, behind its own `headless` feature:
`sipral::HeadlessSession` pairs one call's `MediaSession` with one session of
`sipral-headless`'s own sans-I/O socket protocol — PCM resampled against
whatever the negotiation actually settled on, voice activity, DTMF and call
state carried across, described in full in
[07-headless.md](07-headless.md#real-media). `sipral-headless` still names no
Sipral crate of its own, the same way `sipral-ua` and the media crates still
do not name each other; only the facade's manifest grows an edge.

All of `sipral-nat` is joined here: the RFC 7983 demultiplexing rule, the full
agent, the lite one behind `IcePolicy::Lite`, the STUN Binding client and the
TURN client — the STUN client through `sipral::Mappings`, which asks where
each socket appears from and hands the answer to `UserAgent::readdress` for the
`Contact` and to `CallMedia::public_address` for `c=`, `m=` and the reflexive
candidate, and the TURN client through `sipral::Relays`, which allocates a
relay from a media socket before its call and hands it to `CallMedia::relay`,
where the full agent takes it over as the relayed candidate. The mapping
crosses `sipral-ua` as a `SocketAddr`; `sipral-ua` still names no NAT crate.

## What the structure guarantees

- **Independent stacks in one process.** No global state, no singletons, no
  ambient logger. At the C boundary `sipral-ffi` keeps a process-wide table of
  live stacks and the 256 tags that make a handle name only the stack that
  minted it; nothing below the ABI reads either.
- **Memory safety by default.** The workspace denies `unsafe` everywhere but in
  `sipral-ffi` and the platform I/O crates, which re-enable it explicitly in
  their own manifests, where C and the devices are.
- **Browsers over SIP.** A PBX WebRTC line, and a browser at the other end
  through a SIP over WebSocket server, since 1.3 (`10-roadmap.md`, "Phase 7").
- **Video beside the audio.** A call's picture has a session and a socket of its
  own, and nothing that becomes of it touches the voice
  ([`28-video.md`](28-video.md)).

## Errors and panics

The library never panics on input. Malformed packets are the normal case on a
public SIP port, not an exception. `unwrap`, `expect` and `panic` are lints at
warn level and unchecked indexing is denied, across the workspace;
`scripts/check.sh` runs clippy with `-D warnings`, so none of them passes the
gate, and a suppression of any of them carries a comment saying why it cannot
fire.

Errors are typed per layer and do not leak the layer below.

## Allocation

The parse path borrows from the input buffer and does not copy header values
unless the caller keeps them. Buffers are reused across packets. That is what a
mobile app on battery, and a process with hundreds of concurrent agent sessions,
gain most from: under 1 µs per G.711 frame with two hundred calls on four
threads ([19-numbers.md](19-numbers.md)).
