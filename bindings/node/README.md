<!--
SPDX-License-Identifier: AGPL-3.0-only OR LicenseRef-Sipral-Commercial
Copyright (c) 2026 Sipral
-->

# Sipral for Node.js

Sipral -- Session Initiation Protocol Rust Audio Layer -- puts a phone line in
a Node.js application, in TypeScript: a voice agent or a bridge that takes each
call's audio as 16-bit PCM, or a softphone whose microphone and loudspeaker the
library runs itself.

```bash
npm install sipral
```

With Node.js 20 or later it is ready to run: npm brings the native library for
your machine with it, for macOS and Linux on x64 and arm64 and for Windows on
x64, and nothing is compiled. Windows on arm64 takes it from the Python wheel
([The library](#the-library)).

- **Calls as promises and events.** Register, place, answer, hold, transfer,
  DTMF, conferences, recording, presence and messages, typed throughout.
- **Audio at your service's rate.** `setAppRate` converts both ways, whatever
  the far end negotiated.
- **UDP, TCP or TLS.** SRTP, DTLS-SRTP, STIR/SHAKEN, client certificates; STUN,
  TURN and ICE.
- **One API for the 1.x line.** An application built on 1.0 runs with every
  later 1.x library
  ([`docs/08-ffi.md`](https://github.com/SIPRAL/sipral/blob/main/docs/08-ffi.md)).
- **A licence for closed applications.** AGPL-3.0, or a commercial licence at
  one price per company, with no royalties
  ([`LICENSING.md`](https://github.com/SIPRAL/sipral/blob/main/LICENSING.md)).

## A call

Save it as `call.mjs` and run `node call.mjs`:

```ts
import { Stack, SipralEventKind } from 'sipral';

const stack = await Stack.open();
const line = stack.addAccount('sip:1001@pbx.example', {
  registrarAddress: '192.0.2.10:5060',
  registrar: 'sip:pbx.example',
  authUser: '1001',
  authPassword: process.env.SIP_PASSWORD,
});
await line.registered();

const call = await stack.placeCall(line, 'sip:1002@pbx.example');
await call.confirmed();
const media = await call.mediaStarted();
media.on('frame', (pcm) => {
  // the far end's audio, one frame at media.sampleRate
});
media.sendAudio(new Int16Array(media.frameSamples * 50)); // one second of silence at 20 ms frames
call.on('digit', (digit) => console.log('pressed', digit));
call.on('ended', () => stack.close());
```

A datagram on a call's port is read when it arrives, and the answer to an ICE
check or a DTLS flight leaves at once rather than with the next frame
(`docs/05-media.md`, "Where a call's delay comes from").

An incoming call is an event; `answerCall`, `ringCall` (a 180, or with
`media: true` a 183 with early media), `rejectCall` and `redirectCall` decide
what becomes of it:

```ts
for await (const event of stack.events()) {
  if (event.kind === SipralEventKind.IncomingCall) {
    const call = await stack.answerCall(event);
  }
}
```

`stack.next(predicate)` and `call.next(predicate)` wait for one event, with a
timeout. Every event carries its whole payload as `event.fields`, under the
header's member names in `camelCase` (`event.fields.authzServer`,
`event.fields.causeSip`); `docs/08-ffi.md` says what each means.

## The library

The native library comes in a package of its own for each platform,
`sipral-darwin-arm64`, `sipral-darwin-x64`, `sipral-linux-arm64`,
`sipral-linux-x64` and `sipral-win32-x64`, and npm installs the one your
machine needs. On Linux it runs with glibc 2.28 or later, on macOS from
version 12.

`SIPRAL_LIBRARY` names another one, as the file or its directory. The build
with Opus is in the Python wheel `sipral-opus`, and the one for Windows on
arm64 in the wheel `sipral`:

```bash
python3 -m pip install --no-deps --target native sipral-opus
export SIPRAL_LIBRARY="$PWD/native/sipral"                # PowerShell: $env:SIPRAL_LIBRARY = "$PWD\native\sipral"
```

Or build it from a checkout of
[the repository](https://github.com/SIPRAL/sipral), with the Rust toolchain and
CMake (for libopus):

```bash
cargo build --release -p sipral-ffi
```

The package looks for `libsipral_ffi` (`.dylib`, `.so` or `sipral_ffi.dll`)
in this order: `SIPRAL_LIBRARY`, beside the package, the platform's package,
then a checkout's `target/release` and `target/debug`. It loads it
through [koffi](https://koffi.dev/) (MIT), whose module is prebuilt, so
`npm install` compiles nothing. The raw layer, `src/sipral_abi.ts`
(`sipral/abi`), is printed from the ABI's declarations by `tools/abi-gen`, and
the classes here are written over it.

## Signalling over TCP or TLS

```ts
const stack = await Stack.open({
  signalling: SipralTransport.Tls,
  signallingServer: 'pbx.example.com:5061',
  tlsTrust: TlsTrust.privateAuthority(readFileSync('company-ca.pem')),
});
```

`TlsTrust.platform()` (the default), `privateAuthority(pem)`,
`onlyAuthority(pem)` and `pinned(fingerprint)` -- in any form `openssl x509
-fingerprint -sha256` prints -- are what a connection trusts; nothing turns
the check off. Once the chain holds, `tlsDomainRules` reads the name:
`SipralDomainRules.Platform` (the default) is Node's HTTPS check with a
`sip:` URI in `subjectAltName` naming the domain accepted besides (RFC 5922
§7.1), and `Rfc5922` reads RFC 5922 alone and refuses a wildcard
(`docs/22-tls.md`). An account's own connection is held to `tlsServerName`,
else to the domain of its `serverUri` (§7.3), else to the address. A connection refused or lost is a `TransportFailed` naming why
(`fields.tls`: untrusted, another name, expired, a handshake refused), and is
made again, one second later and twice as long after each failure, up to
thirty; the accounts register again on it. On a UDP stack an account may have
a TCP or TLS connection of its own (`streamProtocol`): the stack names the
domain and the pin with each ask (`fields.serverName`, `fields.tlsPinSha256`),
and this package opens one connection for each pair and says which before
binding it (`sipral_stack_stream_opening`, ABI 1.11), so two tenants of one
PBX at one address are each checked against their own domain, and accounts of
the same domain and pin share one connection. From ABI 1.12 the ask names the
client certificate as well (`fields.tlsClientTag`): two accounts with
`clientCertificate`s of their own each present their own on a connection of
their own, told apart by the SHA-256 of `cert` or `pfx`. A request too
large for a datagram goes on a TCP connection the stack opens, to
`streamServer` when the server takes TCP on another port.

### A client certificate

A server that requires one (mutual TLS) is given the certificate in
`clientCertificate`, read from files by the application: `{ cert, key }` in
PEM, the leaf first in `cert` and then any intermediates, or `{ pfx }`, a
PKCS#12 holding both, with `passphrase` for an encrypted key or the PKCS#12.

```ts
const stack = await Stack.open({
  signalling: SipralTransport.Tls,
  signallingServer: 'pbx.example.com:5061',
  clientCertificate: { cert: readFileSync('phone.pem'), key: readFileSync('phone.key') },
});
```

It is presented on the signalling connection and on every TLS or WSS
connection of an account's own; an account's own `clientCertificate` takes
its place there, and `turnClientCertificate` is the TURN server's. Node's TLS
signs with the key in this process: a key that stays in a hardware module or
the operating system's keystore needs the Swift, Kotlin or .NET layer. Each
refusal is a `TransportFailed` with its own `fields.tls`:

| What happened | `fields.tls` | `fields.error` |
|---|---|---|
| no certificate given, and the server required one (`certificate_required`, or any alert about the client's certificate) | `ClientCertificateRequired` | `ConnectionReset` |
| the server refused the one presented (`bad_certificate`, `unknown_ca`, `certificate_unknown`, `unsupported_certificate`, `certificate_revoked`, `access_denied`) | `ClientCertificateRefused` | `ConnectionReset` |
| the server said it has expired (`certificate_expired`) | `ClientCertificateExpired` | `ConnectionReset` |
| the leaf is out of its dates, found before connecting | `ClientCertificateExpired` | `Other` |
| the key does not load, does not belong to the leaf, or its password is wrong, found before connecting | `ClientKeyUnavailable` | `Other` |

The last two are found before anything is sent, and the connection is tried
again on the usual back-off. A server under TLS 1.3 says what it made of the
certificate a round trip after this end's handshake has finished, and a
REGISTER written in that time would make a server that refused reset the
connection and lose the alert; so a TLS 1.3 connection is handed to the
stack once twice the handshake's time has passed quietly (250 ms at
least, 3 s at most), with or without a certificate, and an alert in that time
is named as above. A bare `handshake_failure` is `HandshakeRefused`; a TLS 1.2
server refusing a missing certificate sends just that.

## Device mode

```ts
const stack = await Stack.open({ audio: SipralAudio.Device });
stack.audio.select(SipralAudioRole.Speaker, stack.audio.devices()[0]);
stack.audio.volume = 0.8;
```

The library opens the platform's microphone and loudspeaker (macOS, Windows;
`features() & SIPRAL_FEATURE_AUDIO_DEVICE` says where) and runs every call
through them; the application writes no audio code. Application mode is the
default, so ask for device mode as above. The engine hands its packets over on a
worker thread of this package's own, so the engine never waits on the
application's thread.

## The rest

- **Accounts:** `subscribe`, `watchPresence`, `publishPresence`,
  `sendMessage`, `setAccessToken` (the answer to `TokenRequired`, RFC 8898),
  `checkCertificate`, `rebind`, `retarget`, `freeze` and `thaw`, `announce`.
  An account added with `serverUri` is located through RFC 3263 with the
  stack's `resolver` -- the platform's lookup and DNS SRV/NAPTR by default.
  `instanceId` puts RFC 5626's `+sip.instance` on the `Contact` of every
  REGISTER, which a push proxy (RFC 8599) refuses to do without, and
  `headers` go on every REGISTER: the first, the answer to a challenge, the
  refresh and the de-registration. `unsolicitedMwi: true` takes a
  `message-summary` NOTIFY no subscription asked for, from the account's
  registrar address, as `MessagesWaiting` with the account and no
  subscription, for a PBX that notifies voicemail unasked; off by default,
  when it is refused 481 as RFC 6665 §4.1.3 asks.
  `subscriptionRetryMaxSeconds: 120` caps how long a failed subscription of
  the account waits before trying again (from 30 seconds; zero keeps RFC
  5626's 1800), for busy lamps back within minutes.
  `registrationRetryMaxSeconds` is the same for its registration, for a phone
  reachable again soon after a long outage of its registrar.
- **Calls:** `hold`, `resume`, `transfer`, `transferTo`, `join` (a three-way
  call mixed here), `hangupFor` (a `Reason`), `setHeaders`, `sendText` (RFC
  4103), `setFocus`, `conferenceUri`, `subscribeConference`, `recordTo` (RFC
  7866), `readdress`, `restartIce`, `detectProgress`, `setDtmfDetection`,
  `setConsentTone`, `identity`. `followRedirects` sends a call on to the
  target a 3xx names.
- **Media:** `record`, `encryption`, `pathCandidates`, `codecCandidates`,
  `statistics`, `setAppRate`, `attachProcessor`. `statistics().farEnd` is how
  this end's audio arrives at the far end, as its last RTCP report has it
  (`lossRate`, `packetsLost`, `jitterUs`, `ageMs`), null until there is one.
  It needs RTCP on the audio's port (`a=rtcp-mux`), as
  WebRTC, ICE and DTLS-SRTP calls have it (`docs/05-media.md`).
- **Stack:** `createConference` (a local conference), `networkTest`,
  `moveTo`, `setStunServers` (with `nat: SipralNat.Stun`, every media socket
  is mapped before its call is described; a TURN server over UDP, TCP or TLS
  rides on it), `setScreen`, `setLog`, `settings`, `counters`, `state`,
  `diagnosticsJson`, `stir`, `suspending` and `resumed`.
- **The library:** `abiVersion`, `capabilities`, `codecs`, `statusName`,
  `eventKindName`, `messageHeaders`, `advertisedAddress`.

`stack.close()` hangs up what is still up and releases everything.

## A message hook

`stack.setMessageHook((outgoing, message, remote) => ...)` sees every SIP
message just before it is sent and just after it arrives, whole as a
`Buffer`, with the far end as `host:port`, and answers `MessageVerdict.keep`,
`MessageVerdict.replace(bytes)` (`Content-Length` must match the body) or
`MessageVerdict.drop`: not sent, or not read. It runs synchronously on the
main thread, inside the call into the stack that moved the message, with the
stack locked: it must not call into this stack and should return quickly.
One that throws keeps the message as it is; `setMessageHook(null)` removes
it. `src/test/message-hook.test.ts` proves each against a loopback PBX.

## Tests

```bash
npm ci
npm test
```

They run against the library, on loopback: calls between stacks, with audio,
digits, text, redirects, transfers, recording and three-way mixing; TLS and
TCP against this test's own registrar, with certificates made by the
`openssl` command, and a client certificate presented to it, required by it
and refused by OpenSSL's own `s_server` at TLS 1.3 and 1.2, and again
through a slow relay where a REGISTER would otherwise overtake the verdict;
presence, dialogs, a conference's picture, MESSAGE, an
OAuth 2.0 token, the network test, lookups, STUN and TURN; a local
conference; and device mode where the build has an audio backend, opening no
device. `scripts/check.sh --only node` runs them as part of the gate.

## Licence

AGPL-3.0-only, or the Sipral commercial licence for closed-source products
([`LICENSING.md`](https://github.com/SIPRAL/sipral/blob/main/LICENSING.md)).
