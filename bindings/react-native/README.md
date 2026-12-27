<!--
SPDX-License-Identifier: AGPL-3.0-only OR LicenseRef-Sipral-Commercial
Copyright (c) 2026 Sipral
-->

# Sipral for React Native

A SIP phone for iOS and Android from one React Native application: accounts,
calls, hold, transfer, DTMF, voicemail and encryption in TypeScript, with every
event typed. The library runs the phone's microphone and speaker itself, with
the platform's echo cancellation, so no audio crosses JavaScript.

```sh
npm install sipral-react-native
```

A first call:

```ts
import Sipral from 'sipral-react-native';

const client = await Sipral.open({});
const account = await client.addAccount({
  aor: 'sip:alice@example.com',
  registrarAddress: '203.0.113.5:5060',
  registrar: 'sip:example.com',
  authUser: 'alice',
  authPassword: 'secret',
});
await account.registerAndWait();
const call = await client.placeCall(account, 'sip:bob@example.com');
```

What comes with it:

- **The native layers underneath.** A TurboModule for the New Architecture over
  Sipral's own Swift and Kotlin packages.
- **Ready for the system's call screen.** Manual audio activation opens the
  devices when CallKit's audio session or Android's audio focus says so.
- **WebRTC lines too.** `webrtc: true` registers on a PBX's WebRTC line, with
  DTLS-SRTP and ICE.
- **Several PBXs at once.** Accounts on UDP, TCP and TLS side by side in one
  client.
- **A licence for closed applications.** AGPL-3.0, or a commercial licence at
  one price per company, with no royalties, app stores included
  ([`LICENSING.md`](https://github.com/SIPRAL/sipral/blob/main/LICENSING.md)).

npm has 1.4.0 until early January 2027, when 1.4.2 follows with the Android
library it resolves on Maven Central. The package is written against React
Native 0.87.1 and needs the New Architecture, iOS 16, and Android 9 (API level
28) for calls.

## In an application

**Android.** The module depends on `org.sipral:sipral` at the package's own
version, the archive `scripts/package/aar.sh` builds. To build against one
made locally, add the local repository
`scripts/package/android.sh` writes to the application's `settings.gradle`:

```kotlin
dependencyResolutionManagement {
    repositories {
        maven { url = uri("/path/to/target/android/maven") }
    }
}
```

The library runs a phone's audio from Android 9 (API level 28); opening the
client on anything older rejects with `notSupported`. The module's manifest
asks for `INTERNET`, `RECORD_AUDIO`, `MODIFY_AUDIO_SETTINGS` and
`BLUETOOTH_CONNECT`; the application still asks the user for the microphone
at run time before the first call.

**iOS.** The pod takes the Sipral Swift package from Sipral's own
repository, at exactly the package's version: the root `Package.swift`,
whose binary target is the XCFramework the release carries as an asset.
`SIPRAL_SWIFT_PACKAGE` names another place for it, a directory or a git URL,
such as the package `scripts/package/xcframework.sh` writes:

```sh
SIPRAL_SWIFT_PACKAGE=/path/to/xcframework-out/spm bundle exec pod install
```

The application's `Info.plist` carries `NSMicrophoneUsageDescription`, and
the `audio` and `voip` background modes when calls should survive the app
leaving the screen.

## Using it

```ts
import Sipral from 'sipral-react-native';

const client = await Sipral.open({bindHost: '192.0.2.10'});
const account = await client.addAccount({
  aor: 'sip:alice@example.com',
  registrarAddress: '203.0.113.5:5060',
  registrar: 'sip:example.com',
  authUser: 'alice',
  authPassword: secret,
});
await account.registerAndWait();

client.on('incomingCall', async ({call, from}) => {
  await call.answer();
});

const call = await client.placeCall(account, 'sip:bob@example.com');
call.on('confirmed', async () => {
  await call.sendDtmf('123#');
  await call.hold();
  await call.resume();
  await call.transfer('sip:carol@example.com');
});
call.on('ended', ({reason, statusCode}) => console.log(reason, statusCode));
```

A server that signs its users in with OAuth 2.0 (RFC 8898) challenges with
`Bearer`; the account and the client emit `tokenRequired`, with the
`authzServer` and the `scope`. Check the server against the ones the
application trusts, fetch the token, and hand it over with
`await account.setAccessToken(token)`; `register()` again registers at once,
and a token the server called `'invalidToken'` emits the event again
(`docs/08-ffi.md`, "What ABI 1.2 added").

Before a call, `await client.networkTest({account, echoCall})` asks the
account's server and, given a call placed to an echo service, rates the
audio that comes back; the client's `networkTest` event carries every part
and the verdict (`docs/25-network-test.md`).

`bindHost` holds the stack to one of the phone's addresses, for signalling and
for every call's audio. Left out, the stack listens on every interface and
advertises the route toward each server, which is what a phone that changes
networks wants.

### The client

`Sipral.open(options)` resolves with a `SipralClient`. There is one per
application: the native module holds it, and a second `open` while one is
open rejects with `wrongState`. `close()` ends it, and everything of it with
it.

| Option | |
|---|---|
| `bindHost` | one of this phone's addresses; left out, every interface |
| `bindPort` | zero or left out for any free port |
| `userAgent`, `codecs` | the `User-Agent`, and codec names in order of preference |
| `signalling` | `"udp"` (the default), `"tcp"` or `"tls"` |
| `signallingServer` | `host:port`, required for TCP and TLS |
| `stunServer` | `host:port` of a STUN server |
| `audioActivation` | `"automatic"` (the default) or `"manual"` |
| `systemEchoCancellation` | `false` opens the devices past the platform's echo cancellation |

With `"manual"`, the devices open only between `client.audio.activate()`
and `client.audio.deactivate()`, which is what CallKit's audio session
callbacks and Android's audio focus are for. `client.audio.setMuted(true)`
sends silence in place of the microphone, on every call.
`systemEchoCancellation: false` bypasses the voice-processing unit's
processing on iOS and opens the microphone with the voice-recognition preset
on Android, for a headset, which has no echo to cancel, or an application
that cancels it on each call itself; `client.audio.setSystemEchoCancellation(on)`
switches it on the running client, reopening open devices at once where they
were, a call keeping its media through the short gap. `client.settings()` reads back what the
stack runs with: the transport, the codecs' count and frame, the SRTP suites
the calls offer in order by name, whether a pseudonym salt was given,
whether the diagnostic trace is whole now, and the echo switch.

### Where the phone is reached, and where its server is

`bindHost` left out of `Sipral.open` has the stack listen on every interface
and advertise the address of the route toward the server of its first
account -- the address a PBX on the network reaches the phone at -- and
each call's audio go from the route toward the far end. The library refuses
to advertise a loopback address to a server elsewhere (`unreachableAddress`,
and a registration failing `unreachableContact`).

An account names its server by `registrarAddress` or by `serverUri`, a URI
whose host RFC 3263 locates: the native halves ask the platform's resolver
(iOS: the system's DNS service, SRV included; Android: the host's own
addresses), and the
client and the account raise `located` with every address found, the one in
use first, or `locateFailed` with why. `keepaliveMs` keeps the account's flow
open. `tlsPin` with `signalling: 'tls'` trusts the one certificate with that
SHA-256 fingerprint, whoever signed it. `srtp: 'bestEffort'` offers SDES on
plain RTP/AVP; `srtpSuites`, `pathMtu`, `datagramWithoutStreamBytes` (a
request over UDP anyway once no stream to a UDP-only server can be had),
`pseudonymSalt` (hexadecimal) and `diagnosticTrace`
(`client.setDiagnosticTrace`) reach the library as given, and so do
`maxDialogs` (the most calls held at once, 128 when left out: past it a call
that arrives is answered 503 with `Retry-After: 2` and `placeCall` rejects
with `limitReached`) and `maxServerTransactions` (256). The native halves run
each account's TLS and check its certificate.

### Accounts

`client.addAccount(options)` resolves with a `SipralAccount`: `register()`,
`unregister()`, `registerAndWait()`, `remove()`, and `registrationState`,
which follows the events. Without `registrar` the account never registers,
and `registrarAddress` is only where requests go.

`streamProtocol: 'tcp'` or `'tls'` puts an account on a connection of its
own to its server, beside accounts on the client's UDP socket to other
servers: one client holds an account on UDP with one PBX and another on TCP
or TLS with a second. The native half opens the connection when the stack
asks for it, the REGISTER and every call of the account go over it, and one
that closes is opened again. `tlsPin` beside `'tls'` trusts the one
certificate with that fingerprint, read in TypeScript as `pinDigest` reads
it; without one, the platform's authorities. Only on a client signalling
over `"udp"`.

`instanceId` puts RFC 5626's `+sip.instance` on the `Contact` of every
REGISTER, which a push proxy (RFC 8599) refuses to do without, and
`headers` (`{name, value}` pairs) go on every REGISTER of the account: the
first, the answer to a challenge, the refresh and the de-registration. A
field that would break a line is refused before it crosses; the library
checks the rest as it does a call's.

`webrtc: true` puts the account on a PBX WebRTC line (Asterisk's
`webrtc=yes`): its calls offer and require DTLS-SRTP on `UDP/TLS/RTP/SAVPF`,
with ICE, rtcp-mux and BUNDLE, whatever the client's `srtp` says; the native
halves pass it to the Swift and Kotlin layers' account security.

`account.subscribeMailbox({target, expiresSeconds, destination})` subscribes
to a mailbox's `message-summary` (RFC 3842), the account's own `aor` unless
`target` names another, and resolves with a `SipralSubscription` the stack
refreshes until its `end()`. Each NOTIFY arrives as `messagesWaiting` on the
account and on the client: `waiting`, `newMessages`, `oldMessages`,
`urgentNewMessages`, `urgentOldMessages`, `messageAccount` ('' when the
server sent none) and the `subscription`. `unsolicitedMwi: true` takes the
mailbox state a PBX that ties it to the extension sends unasked (VitalPBX),
from the account's `registrarAddress`: answered 200 and raised as
`messagesWaiting` with `subscription` null. It is off by default, when such a
NOTIFY is answered 481 as RFC 6665 §4.1.3 asks.
`subscriptionRetryMaxSeconds: 120` on the account caps how long a failed
subscription waits before trying again (from 30 seconds; zero keeps RFC
5626's 1800), for busy lamps back within minutes.
`registrationRetryMaxSeconds` is the same for the account's registration, for
a phone reachable again soon after a long outage of its registrar.

### A message hook

The application sets rules, and the native half applies them to every SIP
message inside the stack, with no trip through JavaScript:

```ts
await client.setMessageRules([
  {direction: 'outgoing', method: 'REGISTER', set: [{name: 'Max-Forwards', value: '42'}]},
  {add: [{name: 'X-Tenant', value: 'acme'}], remove: ['User-Agent']},
]);
```

Each rule whose `direction` ("outgoing", "incoming", or both when left out)
and `method` (a request's, or a response's by its `CSeq`; every message when
left out) fit a message applies to it, in order: `set` gives a field's first
instance its value and takes out the rest, or adds it, `add` adds one beside
any there, `remove` takes out every instance. A field is matched in any case
and in its compact form (`v` for `Via`); `Content-Length` and the body are
the library's. `setMessageRules([])` takes them away.

`client.watchMessages(true)` hands every message over as a `message` event,
`{outgoing, message, remote}`, after the rules, to read: by then the
message has gone out or been taken in.

### Calls

`client.placeCall(account, target, options)` resolves with a `SipralCall`;
one that arrives is handed over by `incomingCall`. `options.codecs` on
`placeCall` and on `answer({codecs})` gives one call its own codecs,
`'PCMA,PCMU'`, in place of the client's; an answer keeps the offer's order
(RFC 3264 §6.1), so answering it chooses which codecs rather than which comes
first. A call has `state`,
`direction`, `remote`, `heldHere`, `heldThere`, `ended` and `endReason`, and
these:

| Method | When |
|---|---|
| `ring()` | a call that arrived and is shown to the user, not yet answered: 180 Ringing, so the caller hears ringback |
| `answer(options)`, `reject(code = 486)` | a call that arrived, once |
| `hangup()` | until it has ended, in any state |
| `hold()`, `resume()` | confirmed |
| `sendDtmf(digits)` | confirmed; `0`-`9`, `A`-`D`, `*` and `#` |
| `transfer(target)` | confirmed: a blind transfer; this end stays in the call until `transferDone` |
| `acceptTransfer()`, `rejectTransfer(code = 603)` | after `transferRequested`, the far end asking this end to call somebody else |

A method called in another state rejects at once with `wrongState`, before
anything crosses to native code.

`call.audio` is the call's own audio on top of the client's:
`setGain(direction, gain)` (1 is unity), `setMuted(direction, muted)` and
`read(direction)` (its gain, mute and meter), `direction` being `'input'`,
what the microphone sends this call alone, or `'output'`, how loud it is in
the speaker beside the other calls. They hold from the moment the call's
audio starts to its end, and the native half answers `wrongState` outside
that. `setAppRate(hz)` chooses the rate the call's frames cross the native
layer at (8000, 16000, 24000 or 48000; 0 is the codec's) and resolves with
the rate and the frame's length; it is for a call whose frames the
application carries, and on the phone's own devices the native half refuses
it as `wrongState` (`docs/08-ffi.md`, "What ABI 1.1 added").

### Events

The client's emitter carries each of these, and each call's own emitter the
ones about it (`progress`, `confirmed`, `holdChanged`, `ended`,
`transferRequested`, `transferProgress`, `transferDone`, `digit`).
`on(name, listener)` returns a subscription whose `remove()` stops it; a
listener that throws does not stop the others.

| Event | Carries |
|---|---|
| `registrationChanged` | `account`, `state`, `statusCode`, `retryInMs` |
| `incomingCall` | `call`, `from`, `fromDisplay`, `to` |
| `callProgress`, `callConfirmed` | `call`, `state`, `statusCode` |
| `holdChanged` | `call`, `heldHere`, `heldThere` |
| `callEnded` | `call`, `reason`, `statusCode` |
| `transferRequested` | `call`, `target`, `attended` |
| `transferProgress`, `transferDone` | `call`, `statusCode` |
| `digitReceived` | `call`, `digit` |
| `messagesWaiting` | `account`, `subscription`, `waiting`, the four counts, `messageAccount` |
| `event` | every event, as the native half handed it over |

State and reason names are the library's own enumerations in lower camel
case: `SIPRAL_CALL_STATE_EARLY_MEDIA` is `"earlyMedia"`.

### Errors

Every promise rejects with a `SipralError` whose `code` is the library's
status in lower camel case (`wrongState`, `invalidArgument`, `staleHandle`,
...), `closed` for a client that was closed, or `platform` for what the
platform refused, a socket that would not bind among them.

## Layout

The two native halves wrap Sipral's idiomatic layers, Kotlin
(`bindings/kotlin`, `org.sipral.idiomatic`) on Android and Swift
(`bindings/swift`) on iOS. The package's version is the release's, and
`scripts/version.sh --check` holds the two together.

| | |
|---|---|
| `src/NativeSipral.ts` | the codegen spec: what crosses, in the types codegen reads |
| `src/client.ts`, `src/types.ts`, `src/errors.ts`, `src/emitter.ts` | the typed API above it |
| `android/src/main/java/org/sipral/reactnative/core/` | the Android half's logic over the Kotlin layer, with nothing of React Native in it |
| `android/src/main/java/org/sipral/reactnative/*.kt` | the TurboModule and its package |
| `android/jvm-check/` | that logic's check, run on a JVM by `scripts/check.sh` |
| `ios/Bridge/` | the iOS half's logic over the Swift layer, and its Objective-C face |
| `ios/SipralModule.mm` | the TurboModule |
| `sipral-react-native.podspec` | the pod |

## What is tested, and where

`scripts/check.sh` runs all of it on a Mac:

- `npm test`: the TypeScript layer under jest, against a fake native module
  (`src/__tests__/support/fakeNative.ts`): the call state machine, the
  events on the client and on each call, and how refusals come back.
- `npm run typecheck`: the spec and the layer against React Native's own
  type definitions, and codegen reading the spec into its schema.
- The Android half's logic (`SipralReactCore`) compiled with the Kotlin
  layer and run on a JVM over three real stacks on loopback
  (`android/jvm-check`, outside every Gradle source set): a call placed, answered, held, resumed, sent
  digits, transferred to a third that answers, a second call refused.
- The Android library itself, TurboModule included, built by Gradle
  (`android/gradle/wrapper` pins the version) against the Android SDK and
  an `org.sipral:sipral` archive holding the Kotlin layer's classes.
- The iOS half's Swift (`ios/Package.swift`) built against the Swift layer
  and tested on macOS over the same three stacks.
- `ios/SipralModule.mm` compiled for iOS against React Native's headers,
  the codegen output for the spec, and the Swift half's generated header.
