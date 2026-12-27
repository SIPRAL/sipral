<!--
SPDX-License-Identifier: AGPL-3.0-only OR LicenseRef-Sipral-Commercial
Copyright (c) 2026 Sipral
-->

# Sipral for Swift

A SIP phone for iPhone, iPad and Mac in one Swift package: accounts, calls,
audio, encryption and NAT traversal, with the system's own call screen
through CallKit or LiveCommunicationKit and a sleeping phone woken by a VoIP
push. The library opens the microphone and the loudspeaker itself, with the
platform's echo cancellation. In application mode the same package hands over
each call's PCM, for a voice agent or a recorder.

Add the package by this repository's URL (iOS 15 or macOS 12, and later), in
Xcode or in `Package.swift`, and its product to your target:

```swift
.package(url: "https://github.com/SIPRAL/sipral", from: "1.4.2")
// in the target's dependencies:
.product(name: "Sipral", package: "sipral")
```

A first call, heard on the device, as a command-line program's `main.swift` or
in any `async` function (an iOS application declares
`NSMicrophoneUsageDescription`):

```swift
import Sipral

let stack = try SipralStack()
let account = try stack.addAccount(
    aor: "sip:alice@example.com",
    registrarAddress: "203.0.113.10:5060",
    registrar: "sip:example.com",
    authUser: "alice",
    authPassword: "secret"
)
try account.register()
let call = try stack.placeCall(account: account, target: "sip:bob@example.com")
for await event in call.events() {      // finishes when the call ends
    if let kind = event.kind { print(kind) }
}
```

What comes with it:

- **The system call screen.** `CallKitAdapter` and `LiveCommunicationAdapter`
  carry answer, end, hold, mute and digits between the system and the call.
- **Calls that wake the phone.** `PushKitAdapter` reports each VoIP push as
  iOS requires and matches it to its INVITE; several accounts can share one
  push token.
- **Calls that follow the phone.** `networkChanged(to:)` moves a live call to
  the new network, one under ICE included.
- **Keys that stay in the Secure Enclave.** A client certificate signs the
  TLS handshake with a key the application never reads.
- **More than one call.** Attended transfer, local conferences, recording to
  WAV, Ogg Opus or a SIPREC server, presence, busy lamps and real-time text.
- **One API for the 1.x line.** An application built on 1.0 runs with every
  later 1.x library ([`docs/08-ffi.md`](../../docs/08-ffi.md)).
- **A licence for closed applications.** AGPL-3.0, or a commercial licence at
  one price per company, with no royalties
  ([`LICENSING.md`](../../LICENSING.md)).

`samples/SipralPhone` is a complete iPhone application over this package, and
[Sipral Phone](../../apps/phone/README.md), a free SIP phone for iPhone and
Android, is built on it.

## How the package is built

Two layers, as in every Sipral language package:

- `Sources/Sipral/SipralAbi.swift` — printed by `tools/abi-gen`'s Swift back
  end from `sipral_ffi::abi::SURFACE`, the same declarations the header and
  the .NET, Kotlin, Python and Dart bindings are printed from, over the `CSipral`
  C target (`c/include/sipral.h`, this package's own copy of the header).
  A status is a thrown `SipralError` carrying the last message, the number
  (`code`) and its name (`status`, nil for one a newer library returned
  that this binding does not know); a pointer
  and a length are a `String` or an array held alive across the call; a
  struct the library fills in whole is what the call returns. Regenerated
  by `cargo run -p sipral-abi-gen`, never edited by hand.
- `Sources/Sipral/SipralStack.swift`, `Account.swift`, `Call.swift`,
  `Media.swift`, `SipralEvent.swift`, `AudioDevices.swift`,
  `CallerIdentity.swift`, `UDPSocket.swift`, `CStrings.swift`,
  `CallKitBridge.swift`, `CallKitAdapter.swift`, `PushKitBridge.swift`,
  `PushKitAdapter.swift` and the rest beside them — written by hand against the printed layer
  directly, the way `bindings/python/sipral/stack.py` is written against
  `ffi`/`lib`. `SipralStack`, `Account`, `Call` and `Media` are what an
  application reaches for; `stack.audio` is the library's own audio engine.

## The idiomatic layer

`SipralStack` owns one `sipral_stack_create` handle, the UDP socket
signalling travels on, and a background thread that drains
`sipral_stack_poll` and the transport queues around it. Its C event callback
is decoded synchronously, on that poll thread, into a `Sendable`
`SipralEvent` before anything crosses — `sipral_event_t`'s pointers are only
valid for the length of the callback that carries them (`docs/08-ffi.md`,
"Signalling across the boundary") — and handed to every stream a caller has
asked for. Streams are asked for, not stored: `stack.events()`,
`call.events()` (one call's own events), `call.dtmf()` (an
`AsyncStream<Character>` of just the digits from
`SipralEventKind.digitReceived`) and `media.frames()` each return a new
`AsyncStream`, and every one gets every item from then on, in order — so
`CallKitBridge`, a UI and a recorder can all read the same call. Nothing
raised before a stream is taken reaches it: take it first, then act. A
reader that falls behind drops its own oldest items (past
`Call.eventBuffer`, 4096 events or digits; past `Media.frameBuffer`, 50
frames, unless `frames(bufferingNewest:)` asks for another number), and a
call's streams finish right after its `callEnded`.

`Account` (`stack.addAccount`) registers and carries `sipral_account_announce`/
`refreshBinding` for `docs/15-mobile.md`'s C2 push sequence. `Call`
(`stack.placeCall`, `stack.answerCall`) answers, rejects, redirects, holds,
resumes, sends DTMF, moves to a new network and hangs up, with a reason or
without; `Call.media` mints a `Media` once `SipralEventKind.mediaStarted`
says the session is up. `Media` runs on a thread of its own, paced at the
call's own frame rate (`docs/08-ffi.md`, "A call's media has a handle of its
own"), and carries the call's packets: it waits on the port between two frames,
so a packet is read as it comes and an ICE check or a DTLS flight answered at
once (`docs/05-media.md`, "Where a call's delay comes from"). Who carries its audio is the stack's
`AudioMode`: the library, opening the devices itself (`.device`, the default
wherever the library has an engine for the platform), or the application
(`.application`), for which `sendAudio([Int16])` queues 16-bit mono PCM out
and `media.frames()` is an `AsyncStream<[Int16]>` of what came back.
`media.statistics()` is `sipral_stream_stats_t` either way, and its `farEnd`
is how this end's audio arrives at the far end, as its last RTCP report has it
(`lossRate`, `packetsLost`, `jitterUs`, `ageMs`), `nil` until there is one.
It needs RTCP on the audio's port (`a=rtcp-mux`), as
WebRTC, ICE and DTLS-SRTP calls have it (`docs/05-media.md`).

`CallKitBridge` and `PushKitBridge` run `docs/15-mobile.md`'s "C2" sequence —
push, report to CallKit, announce, refresh the binding, match the INVITE,
answer — behind `CallKitProviding`, a protocol small enough to fake in a
test with no device and no `CallKit` framework at all. `CallKitAdapter.swift`
and `PushKitAdapter.swift` are the real `CXProvider`/`PKPushRegistry` behind
it, compiled in only where those frameworks actually work
(`canImport(CallKit) && os(iOS)` — the module is importable on plain macOS
too, but every type in it is `API_UNAVAILABLE(macos)`, so `canImport` alone
is not enough to keep this package building there).

`PushKitAdapter` reports to CallKit every VoIP push the system says must
be, as iOS requires: one whose payload names a caller runs the
sequence on the account its closure returns, one that names nobody runs it
on that account alone (`sipral_account_announce_any`: shown as `Unknown`,
the call's `Call-ID` first, else the oldest INVITE on the account no push
naming its caller takes, and the screen then given the INVITE's `From` URI
and name through `CallKitProviding.reportCaller`), and one the decoder could
not read, or that meets no account, is shown and ended at once
(`PushKitBridge.reportUnusable`). Accounts that share one token are
`PushKitAdapter(bridge:stack:)`, or `PushKitBridge.handle(push:stack:)` and
`receive(_:mustReport:stack:)`: the push is announced on every account of
the stack, or on the one whose address of record is the push's `target`
(`to` in the clear payload, the held INVITE's `To`), through
`SipralStack.announce(caller:callId:target:)`, and the INVITE on any of them
takes the one screen, `PendingCall.account` then naming the account it came
to. CallKit shows the application, not an account: put the account in the
caller's name (`CallKitBridge.nameCaller`) to show it there.
What it reads from a payload is its `decoder`'s to say: by default the
clear `caller`, `call-id` and `name` (`VoipPushFields(clear:)`); an
application whose push carries only a sealed box opens the box there and
returns the same fields. A seal that does not open on a call push is
answered with empty fields (`VoipPushFields()`), so the call is still
expected on the account; a decoder that throws makes the push unusable. iOS 26.4 adds a delivery with `PKVoIPPushMetadata`
(`pushRegistry(_:didReceiveIncomingVoIPPushWith:metadata:withCompletionHandler:)`),
which the adapter implements beside the older one, under
`@available(iOS 26.4, *)`: a push whose `mustReport` is false — the
application in the foreground or already in a call, or a push delivered
late — is not shown; the binding is refreshed, `notShown` is told what it
named, and its INVITE, if one comes, is an ordinary incoming call. A push
whose screen the system refuses (a Focus, a blocked caller) has its binding
refreshed too, and `refused` is told what it named and CallKit's error
(`CXErrorCodeIncomingCallError`), so its INVITE can be refused as the
application decides, such as busy (486) under a Focus:

```swift
push.refused = { _, error in
    if (error as NSError).code == CXErrorCodeIncomingCallError.filteredByDoNotDisturb.rawValue {
        refuseNextInviteAsBusy()  // the application's own: Call.reject(code: 486) on its INVITE
    }
}
```

```swift
let push = PushKitAdapter(bridge: pushBridge, decoder: { payload in
    let opened = try Sealed.open(payload["box"] as? String)  // the application's own
    return VoipPushFields(callerId: opened.caller, callId: opened.callId, displayName: opened.name)
}) { accountBox.account }
```

An application that keeps its own `PKPushRegistryDelegate` and calls
`PushKitBridge.handle(push:account:outcome:)` from it is a supported use:
the bridge needs nothing from PushKit, which is why the adapter is a thin
layer over it. That delegate then owns what the adapter does: calling
`handle` (or `receive(_:mustReport:account:outcome:)`, which also takes the
system's `mustReport`) in the push handler itself, not from a `Task` it
starts, and calling the handler's completion from `outcome`; showing and
ending a push it cannot use with `reportUnusable(callerId:done:)`; and
handing every stack event to `matchIncomingCall`. These report to CallKit
before they return. iOS checks for that report the moment the delegate
method returns and, finding none, ends the application and stops waking
it for VoIP pushes until it is reinstalled, so the `async` forms of the
same calls cannot serve a delegate: its method has returned before any
task it starts has run. The delegate takes the adapter's place rather than
running beside one, or each push would be reported twice.

A push's `name`, or for a call that came without one `CallEventData.callerName`
(the asserted identity's display name from a trusted peer, else the
`From`'s), is the name the call screen shows: `CallKitAdapter` puts it in
`CXCallUpdate.localizedCallerName` beside the caller's URI as a generic
handle, and a pushed screen whose push carried none is given the INVITE's
name once matched (`CallKitProviding.reportCallerName`).
`CallKitBridge.endShown(uuid:reason:)` takes a shown call off the screen as
`.unanswered` by default, for a push the application will not ring: a kept
Answer fails, and the INVITE, if it comes, is declined with 603. With
`.answeredElsewhere`, for a call the push server says another phone took
before its INVITE came here, the system shows it taken elsewhere
(`CXCallEndedReason.answeredElsewhere`, `Conversation.EndedReason.joinedElsewhere`)
and an INVITE that comes all the same is refused with 480, not declined.

Its `tokenChanged` hands over the token, which `SipralPush.apnsVoip(token:teamId:bundleId:)`
turns into RFC 8599's `pn-provider`, `pn-prid` and `pn-param` for
`SipralStack.addAccount(push:)`; `Account.pushEcho()` reads what the
registrar said back, and `event.header(_:)` any other field of the 2xx on
the `.registrationChanged` that reports the account registered. A push proxy that needs RFC 5626's `+sip.instance` on
the binding gets it from `addAccount(instanceId:)`, and fields of its own on
every REGISTER from `addAccount(headers:)` (below). `PushKitBridge.matchIncomingCall` takes every stack
event: it returns the push shown for an `incomingCall`, to be resolved with
the `Call` `takeIncomingCall` gives, and ends the screen of an
`announcedCallMissing` as unanswered. `CallKitAdapter.startOutgoingCall(callee:dial:)`
places a call through `CXStartCallAction`, so the system shows it and a
cellular call holds it, and `request(_:)` sends the application's own mute,
hold, digits and end through the system. `CallKitAdapter.updateRingtone(_:)`
rings the next incoming call with a sound file the user has just picked
(`nil` for the phone's own), and `update(configuration:)` replaces the whole
`CXProviderConfiguration`, read back as a copy from `configuration`, with the
adapter and both bridges kept as they are.

An attended transfer goes through the same objects.
`CallKitAdapter.startConsultation(holding:callee:dial:)` holds the call on
screen and starts a second one in one transaction, dials it (normally
`Call.consult(target:)` on the held call) and binds it with
`CallKitBridge.bindConsultation(uuid:to:holding:)`; the application's own
transfer button calls `CallKitBridge.handleTransfer(uuid:)` with either
call, which sends the REFER with `Replaces` from the held one. Both calls
then end as the transfer completes and are reported so. Ending the
consultation instead, or a transfer that fails after the consultation
ended, asks the system to take the held call off hold
(`CallKitProviding.requestUnhold(uuid:)`). CallKit has no transfer action
of its own; the two calls show as any held call and second call do.

```swift
let (consultation, toCarol) = try await adapter.startConsultation(holding: uuid, callee: "sip:carol@example.com") {
    try call.consult(target: "sip:carol@example.com")
}
// once Carol agrees:
try bridge.handleTransfer(uuid: consultation)
```

The lifecycle calls are on the same objects: `SipralStack.suspending()`,
`resumed()`, `coldStart()`, `interfaceLost()` and `nameResolutionLost()`,
and `Account.freeze()`, `thaw(_:asleepMs:)` and `timeToReadyMs()`
(`docs/16-lifecycle.md`). `SipralAppLifecycle` puts them in the order a
phone needs, over a `SipralSnapshotStore` (`KeychainSnapshotStore` on Apple
platforms): a kept account's registration written down each time its
registrar grants it, and removed when it fails or is given up; into the
background with no call up, every kept account's registration written down
once more, then the stack told it is suspending; back,
resumed; and in a process a push started, the snapshot read back into the
new account, which comes up `.restored` and is confirmed by the push's own
refresh (`docs/15-mobile.md`, "C3 in the Swift package"). The store is
written on a queue of the lifecycle's own, so a busy Keychain never holds
up the main thread; `awaitWritten(timeout:)` waits for it.

`LiveCommunicationBridge` is the same for LiveCommunicationKit, Apple's
newer system call service (iOS 17.4 and later), which an application may
choose instead of CallKit: the bridge reports incoming calls and asks the
system for outgoing ones (`startOutgoingCall(callee:dial:)` dials only once
the system has agreed), mirrors the call's progress and end, and routes the
system's join, end, mute, pause and tone actions, its audio session and its
reset to the bound `Call`, by `CallKitBridge`'s own rules, behind
`LiveCommunicationProviding`. `LiveCommunicationAdapter.swift` is the real
`ConversationManager` behind it (`canImport(LiveCommunicationKit) &&
os(iOS)`, `@available(iOS 17.4, *)`):

```swift
let adapter = LiveCommunicationAdapter(configuration: LiveCommunicationAdapter.audioConfiguration())
let bridge = LiveCommunicationBridge(provider: adapter)
adapter.bridge = bridge
try bridge.drive(stack.audio!)                       // device mode follows the system's session
let (uuid, call) = try await bridge.startOutgoingCall(callee: "sip:bob@example.com") {
    try stack.placeCall(account: account, target: "sip:bob@example.com")
}
```

`CallAudio` is a call's device kept through interruptions, route changes,
media services resets and CallKit's hold, mute and audio session, over a
`CallAudioDevice`; `VoiceProcessingAudioDevice` (wherever `AVFoundation`
is) and `AudioSessionObserver` (iOS only, as `AVAudioSession` is) are the
real device and the real notifications behind it.

## Build and test

```sh
cargo build --release -p sipral-ffi   # once, from the repository root
cd bindings
xcrun --toolchain default swift build
xcrun --toolchain default swift test
```

`Package.swift` sits at the root of `bindings/` so the Swift target and the
C target (`CSipral`) share one header with `bindings/c`. `SipralTests` and
`SipralLabAgent` link against the library `cargo build -p sipral-ffi
--release` produces — `target/release/libsipral_ffi.{dylib,so}`, found from
an absolute path this manifest computes from its own location — rather than
merely compiling against the header the way `swift build` alone does, so
`swift test` is what actually drives two real stacks through this layer:
place a call, answer it, exchange audio, hold and resume, send DTMF, hang
up and release every handle without a use-after-free while events are still
pending (`Tests/SipralTests/CallLoopbackTests.swift`), plus
`CallKitBridge`/`PushKitBridge`'s own "C2" sequence against a recording
`CallKitProviding`, with no device involved
(`Tests/SipralTests/CallKitPushKitBridgeTests.swift`).

`Tests/SipralTests/AudioDeviceModeTests.swift` runs the library's engine on
this machine's real devices. Listing, choosing, gain and mute ask the
platform without opening anything and always run; what opens the devices —
activation, the ring, a call in device mode — runs the voice-processing
unit, which on macOS needs the microphone granted to the process running the
tests. Those run when asked, from a Terminal that has been granted the
microphone:

```sh
SIPRAL_AUDIO_DEVICES=1 xcrun --toolchain default swift test --filter AudioDeviceModeTests
```

On a Mac with the virtual loopback device `BlackHole 2ch`, those tests put
every role on it, so nothing sounds through the machine's loudspeaker;
without it they run on the system's route.

`scripts/check.sh` runs both steps from `bindings/` — `swift build` then,
only if the release library is there to link against, `swift test` — and
skips both with a stated reason where SwiftPM cannot read the manifest at
all (the Command Line Tools alone ship no `PackageDescription` module; a
full Xcode does).

`bindings/Package.swift` is the macOS and Linux package: it links
`target/release`. For iOS, `scripts/package/xcframework.sh --out DIR`
builds `DIR/CSipral.xcframework` (macOS, iOS device, iOS Simulator) and
prints `DIR/spm/Package.swift` over it, carrying this whole module and its
test suite on a `binaryTarget`. An application adds the Swift package by
this repository's URL and a release's version: the root `Package.swift`,
the same module over the XCFramework that release carries as an asset
(`docs/11-testing.md`, "Releasing"). `DIR/spm` is the same package built
here, and the suite runs on a simulator from there:

```sh
UDID=$(xcrun simctl create sipral-test "iPhone 17" com.apple.CoreSimulator.SimRuntime.iOS-26-5)
cd DIR/spm && xcodebuild test -scheme Sipral -destination "platform=iOS Simulator,id=$UDID"
xcrun simctl delete "$UDID"
```

`Tests/SipralTests/HostPeerCallTests.swift` makes a call out of the process
— to a peer, or through a registrar — and is skipped, with the reason, unless
`SIPRAL_PEER` names one as `host:port`; `SIPRAL_REGISTRAR`, `SIPRAL_AOR`,
`SIPRAL_AUTH_USER`, `SIPRAL_AUTH_PASSWORD`, `SIPRAL_TARGET` and
`SIPRAL_WAIT_INCOMING_SECONDS` say the rest (the file's own comment says
how). `xcodebuild` hands the test process every `TEST_RUNNER_<NAME>` it is
given as `<NAME>`. `docs/15-mobile.md`, "The Swift package on iOS", has what
ran on the iOS simulator, against a peer on the same Mac and through
the lab's Asterisk.

Opus is a package trait, for releases from 1.3 on:
`.package(url: "https://github.com/SIPRAL/sipral", exact: "1.4.2",
traits: ["Opus"])` links the variant that carries it,
`CSipral-opus.xcframework.zip`, and needs Swift 6.1 (Xcode 16.3) or later.
The default variant is the smaller one, without Opus. `docs/15-mobile.md`,
"Consuming the packages", has the manifests and what is published where.

## Use

```swift
import Sipral

let stack = try SipralStack(bindHost: "192.0.2.10")
let account = try stack.addAccount(
    aor: "sip:alice@example.invalid",
    registrarAddress: "203.0.113.10:5060",
    registrar: "sip:example.invalid",
    authUser: "alice",
    authPassword: secret
)
try account.register()

// Without `registrar` the account never registers: registering throws, and
// the registrar address is only the outbound proxy. Left out, `bindHost` and
// `mediaHost` are the address of the route toward the registrar.

let call = try stack.placeCall(account: account, target: "sip:bob@example.invalid", mediaHost: "192.0.2.10")
let events = call.events()                 // take it at once: nothing earlier is replayed
for await event in events {
    if event.kind == .mediaStarted { break }
}
// the microphone and the loudspeaker are the library's from here on: the
// stack is in device mode, and the call is heard without a line of audio code

try call.hold()
try call.resume()
try call.sendDtmf("123#")
try call.transfer(to: "sip:carol@example.invalid")   // blind: .transferDone's transferData says how it went
let toCarol = try call.consult(target: "sip:carol@example.invalid")   // attended: a second call, same line
try call.transfer(to: toCarol)             // REFER with Replaces naming it (RFC 3891), reported the same way
try call.hangup(reason: .normalClearing)   // or hangup(), with no Reason
call.close()
```

A server that signs its users in with OAuth 2.0 (RFC 8898) challenges with
`Bearer`; the stack raises `SipralEventKind.tokenRequired`, whose
`SipralEvent.tokenData` names the `authzServer` and the `scope`. Check the
server against the ones the application trusts, fetch the token, and hand it
over with `try account.setAccessToken(token)`; `register()` again registers at
once, and a token the server called `.invalidToken` raises the event again
(`docs/08-ffi.md`, "What ABI 1.2 added").

Before a call, `stack.networkTest(account:echoCall:)` asks the account's
server and, given a call placed to an echo service, rates the audio that
comes back; `SipralEventKind.networkTest` (`SipralEvent.networkTestData`)
carries every part and the verdict (`docs/25-network-test.md`).

An application that runs its own audio -- a voice agent, a recorder -- makes
the stack in application mode, and pumps each call's frames:

```swift
let stack = try SipralStack(audio: .application, bindHost: "192.0.2.10")
// ... placed as above ...
let media = call.media!
let frames = media.frames()                // before sending, so the first reply is not missed
media.sendAudio(pcmSamples)                // 16-bit mono, one call at a time
for await frame in frames {
    // the far end's own audio, one frame per item
}
```

The frames are at the codec's rate unless the application asks for its own:
`try media.setAppRate(24_000)` (8000, 16000, 24000 or 48000; 0 is the
codec's) has the library convert both ways, and `media.sampleRate` and
`media.frameSamples` say the rate and the frame's length from then on — a
speech service fed at its own rate whatever the far end negotiated
(`docs/08-ffi.md`, "What ABI 1.1 added").

### The library runs the audio

`SipralStack(audio:)` takes an `AudioMode`. `.device(activation: .automatic)`
-- `AudioMode.platformDefault` wherever this build of the library has an
engine for the platform, macOS and iOS among them -- has the library open the
voice-processing unit with the first call's media or the first ring and close
it with the last: every call is resampled to the device's rate and mixed into
the loudspeaker, the microphone goes into every call, and the platform's own
echo cancellation sits behind it. Each packet the engine encodes is handed
back to this layer, which sends it from the call's own socket (or on its
connection to a TURN server); received packets go in as before. Where there
is no engine -- Linux -- `.platformDefault` is `.application`.

`stack.audio` is the engine: `refresh()` and `devices()` list the devices
(`SipralAudioDevice`; `AudioDevice`, and `Subscription` for
`SipralSubscription`, are deprecated aliases) with their channel counts under ids that survive a refresh and an unplug,
`select(_:for:)` puts the `.microphone`, the `.speaker` or the `.ringer` on
one (or back on the system's route with `nil`), refused by status before
anything opens (`.noSuchDevice`, `.deviceUnusable`, and `.notSupported`
where the platform cannot: on iOS, whose route is the audio session's, the
microphone and the ringer; on macOS the microphone is chosen apart from the
speaker without moving the system's default input, and a ringer on another
device plays through an output of its own), `selection(for:)` says what was asked and
what runs while a chosen device is unplugged, `setGain(_:for:)` (1 is unity,
the input direction is the microphone's gain) and `setMuted(_:for:)` belong
to the direction and survive a change of device, `level(for:)` is the meter,
0 to 1, `ring(_:sampleRate:looped:)` and `stopRinging()` play a tone on the
ringer, and `status()` says whether the devices are open, the render delay
and whether the system cancels the echo. `SipralEventKind.audioDevicesChanged`
carries `event.audioData`: what changed, and whether the `.system` or the
`.engine` changed it -- an application re-applies nothing on the second.
On iOS the route belongs to the application, through its `AVAudioSession`,
so `refresh()` and `devices()` list nothing and no device is selected; gain,
mute and the meter still hold.

Each call has a gain, a mute and a meter of its own on top of the
direction's: `setGain(_:for:of:)`, `setMuted(_:for:of:)`, `gain(for:of:)`,
`isMuted(_:of:)` and `level(for:of:)` take the `Call`. The input direction is
what the microphone sends that call alone and the output how loud it is in
the loudspeaker beside the others -- mute the call being spoken about in a
consultation, turn one conference member down. They hold from the moment the
call's media starts to its end, through a hold or a local conference and
back, and throw `.wrongState` outside that.

`systemEchoCancellation: false` opens the devices past the platform's echo
cancellation, gain control and noise suppression -- on macOS and iOS the
voice-processing unit with its processing bypassed -- for a headset, which
has no echo to cancel, or an application that cancels it on each call
itself; `status().systemEchoCancellation` says what the platform did.
`audio.setSystemEchoCancellation(_:)` switches it on the running stack
(ABI 1.1): open devices are reopened at once, where they were and with their
gain and mute, and a call keeps its media through the short gap.

**Ending a call never needs the main thread.** The engine opens the devices
on a thread of its own when a call's media starts — the call is carried, on
silence, until they answer — and lets them go on its own thread when the
last call's media ends, after the poll that ended it has returned; so
`call.hangup()` and `account.unregister()` called on the main thread, which
then waits there while the application shuts down, still have their BYE
and un-REGISTER sent within a poll. `audio.deactivate()` waits for the
voice unit's teardown at most the probe wait. `account.registrationState` reads
`.unregistered` from the moment `unregister()` returns, before the registrar
has answered; the answer is the `.registrationChanged` event that follows,
and an application that waits for the binding to be gone waits for that
event rather than polling the state. `AudioDeviceModeTests` hangs up with
the main thread held, on the real devices (`SIPRAL_AUDIO_DEVICES=1`).

`.device(activation: .manual)` opens the devices only between
`audio.activate()` and `audio.deactivate()`, which is CallKit's rule:
`CallKitBridge.drive(stack.audio!)` opens them at `didActivate`, closes them
at `didDeactivate` and at a provider reset -- the calls stay attached and are
heard again at the next activation -- and mutes the microphone on
`CXSetMutedCallAction`.

### Who is calling, why a call ended, and where it goes

```swift
for await event in stack.events() where event.kind == .incomingCall {
    let identity = try stack.callerIdentity(of: event)   // before answering
    let name = identity.asserted?.displayName ?? event.callData?.fromDisplay
    if identity.privacy.contains(.id) { /* number withheld */ }
    let answering = try stack.answering(of: event)
    if let after = answering.answerAfterMs { /* the caller asked to be answered without the person */ }
    try stack.redirectCall(event, to: ["sip:desk@example.invalid"], reason: "no-answer")  // a 302
}
```

`CallerIdentity` is what the network asserted -- `P-Asserted-Identity`, a
calling `Remote-Party-ID`, `verstat` -- read only from a peer the account
trusts (`trustedPeers`, RFC 3325 §8; `trusted` says whether it was), the
caller's `Privacy`, every `Diversion` (RFC 5806) and `History-Info` entry
(RFC 7044). From a carrier gateway (SIP-T, SIP-I) the ISUP IAM beside the
offer fills in what the headers did not say -- the calling number as
`asserted`, a withheld one as `.id`, the diversions -- and `isup`
(`IsupCaller`) holds its numbers as text, for those no URI could carry
(ABI 1.4). `Answering` is `Answer-Mode`/`Priv-Answer-Mode` (RFC 5373),
`answer-after` and every `Alert-Info` with the ring source it names.
`Call.identity()` and `Call.answering()` read the same for a call taken.
`Call.hangup(reason:)` writes a `Reason` (RFC 3326) on the BYE or the CANCEL
-- `.completedElsewhere` is the one a phone that lost a fork race is told --
and `callEnded`'s `callData.endCause` is the far end's. `Call.redirect(to:)`
answers a ringing call with a 3xx.

### The account's options

```swift
let account = try stack.addAccount(
    aor: "sip:alice@example.invalid",
    registrarAddress: "203.0.113.10:5060",
    instanceId: "urn:uuid:3c1b7d2e-58f4-4b39-9a61-0d2c7e4f8a15",  // kept across launches
    headers: [SipralHeader(name: "X-Tenant", value: "north-7")],   // on every REGISTER
    sessionTimer: .interval(seconds: 600),  // or .off; thirty minutes by default
    privacy: [.id],                         // withhold my number
    trustedPeers: ["203.0.113.10"]          // whose asserted identity is believed
)
```

`instanceId` is the `+sip.instance` of RFC 5626 §4.1, written on the
`Contact` of every REGISTER the account sends, de-registration included; a
registrar replaces the device's binding by it rather than adding one per
address, and a push proxy that requires it refuses a REGISTER without it.
Store it once (a `urn:uuid:`) and give the same one at every launch.
`headers` go on every REGISTER as well — the first, the one answering a
challenge, each refresh, the de-registration — checked as a call's are:
`Expires` is the stack's (`expiresSeconds`), a `Supported` is merged with
the `gruu` an instance brings, and an account without a `registrar`, which
sends no REGISTER, refuses them.

`addAccount(unsolicitedMwi: true)` takes a `message-summary` NOTIFY no
subscription asked for, sent to the account from its `registrarAddress`, for
a PBX that ties the mailbox to the extension, refuses a subscription to it
and notifies unasked: it is answered 200 and raised as `.messagesWaiting`
with the event's `account` set and no subscription. It is off by default:
RFC 6665 §4.1.3 has such a NOTIFY answered 481.
`addAccount(subscriptionRetryMaxSeconds: 120)` caps how long a failed
subscription of the account waits before trying again (from 30 seconds;
zero keeps RFC 5626's 1800), for busy lamps back within minutes.
`registrationRetryMaxSeconds:` is the same for its registration, for a phone
reachable again soon after a long outage of its registrar.

### STIR/SHAKEN, SRTP per account and the encryption report

`addAccount(..., security: AccountSecurity(stirKey: key,
stirCertificateUrl: url))` signs every call the account places (RFC 8224,
with RFC 8588's `attest` and `origid`); the key is the bare 32 bytes or SEC1
or PKCS #8 in DER or PEM, and the stack needs the time first:
`stack.stir(anchors: nil)` on one that only signs. A signed INVITE is some
five hundred octets longer, and past RFC 3261's 1300 over UDP it needs a
stream transport. `stack.stir(anchors:)` verifies the callers of every
account that reports (the default) or is `.strict`:
`SipralEventKind.callerVerification` with `verificationData.stage ==
.certificateWanted` asks for the chain at `certificateUrl`, which
`stack.stirCertificate(call: event.call, chain:)` hands over (`nil` for one
that could not be had); the verdict follows as the same kind, just before the
call, and `callData.verification` carries it on every call event.
A certificate covers the numbers its TNAuthList names (RFC 8226 §9); one that
names a service provider code instead, as a SHAKEN certificate does, covers
no caller until `stack.stir(anchors:acceptServiceProviderCodes: true)` says
the deployment trusts its certified providers that far.
`Tests/SipralTests/SecurityTests.swift` proves both verdicts with the chain in
`bindings/fixtures/stir-provider-709J`.
`AccountSecurity(srtp: .required, srtpSuites: ["AES_CM_128_HMAC_SHA1_80"])`
holds every call of one account to its own SRTP policy and suites; a call may
ask for more and never less. `call.media?.encryption()` is the encryption
report (`StreamProtection`: how the keys were exchanged, encrypted, the
suite, and whether the exchange authenticated the far end), and
`mediaData` carries the same on media started, changed and secured.

### A call on the move

`stack.networkChanged(to: SipralStack.Network(link: .wifi, address: "10.0.0.7", interface: "en0"))`
tells the stack the platform moved it. When the address or the interface
changed (`SipralRecovery.rebuild`) the signalling socket is bound again there,
every account is pointed at it, and every call up raises
`SipralEventKind.callAddressWanted`: `call.moveMedia()` binds a socket on the
new network and offers the call there with a re-INVITE that moves only `c=`
and the port (RFC 3264 §8.3.1). For a call under ICE that offer is an ICE
restart from the new socket, and audio goes on once a path from there is
found. A stack created with no `bindHost` keeps its socket on every
interface, and its port, and goes on choosing its own address: it advertises
the route toward its first account's server again, and each account the route
toward its own, rather than taking the new address as fixed.

An incoming call has no `Call` until the application decides what to do
with it: read `SipralEventKind.incomingCall` off `stack.events()` and call
`stack.answerCall(event)` or `stack.rejectCall(event)`. To see everything
the call does from its answer on, take it with
`stack.takeIncomingCall(event)`, which hands over the `Call` still ringing,
then its `events()`, then `answer()`. A call the application shows on its
own screen is rung with `call.ring()` (or `stack.ringCall(event)` before it
is taken): 180 Ringing, so the caller hears ringback (RFC 3261 §13.3.1.1).
Under CallKit, bind the ringing `Call` into `CallKitBridge` instead: the
bridge rings it once CallKit has put its screen up, and CallKit's
`CXAnswerCallAction` is what answers it.

### The call's audio

For an application in application mode, `CallAudio` keeps one call's
microphone and speaker through what iOS does to them mid-call -- C4 of
`docs/13-client-requirements.md` -- over a
`CallAudioDevice`; `VoiceProcessingAudioDevice` is one over `AVAudioEngine`
with the system's voice processing, a new engine on every open:

```swift
let audio = CallAudio(media: call.media!, device: VoiceProcessingAudioDevice(managesSession: false))
let observer = AudioSessionObserver(audio: audio)   // interruptions, routes, media services
bridge.attach(audio, to: uuid)                      // CallKit's hold, mute and audio session
audio.follow(call)                                  // closed when the call ends
audio.start()
for await transition in audio.transitions() {
    // .started, .paused(reasons), .resumed, .interruptionEnded(shouldResume:),
    // .routeChanged, .muteChanged, .mediaServicesLost, .mediaServicesReset,
    // .deviceFailed, .deviceRestored, .stopped
}
```

Under CallKit the device starts only once the system has activated the
session (`CallKitAdapter` forwards `didActivate` and `didDeactivate`, and sets
the session's category when it answers); without CallKit,
`VoiceProcessingAudioDevice(managesSession: true)` configures and activates
the session itself. A device that is let go -- held, interrupted, the
session deactivated -- is closed, and a new one opened when the last reason
lifts; one that fails, or whose media services were reset, is built again
until it opens. The far end hears silence meanwhile, never a stopped stream:
`Media` keeps its own frame clock. `docs/15-mobile.md` ("C4") has the whole
table and what the simulator showed.

### Behind a NAT

```swift
let stack = try SipralStack(
    bindHost: "10.0.2.16",
    ice: .offered,                          // every call; placeCall(ice:) overrides one
    stunServer: "198.51.100.1:3478",        // an address, not a name
    turn: TurnServer(address: "198.51.100.1:3478", username: "alice", password: secret)
)
```

Every option left `nil` is the build's own default, so a stack made without
them behaves as it always did: no STUN, no ICE, no relay. With `stunServer`
the signalling socket asks the server where it appears from, and every
account's `Contact` moves to that public address — `SipralEventKind.natMapping`
says so, with `event.natData` naming the socket, the mapping and how many
accounts moved. `placeCall` and `takeIncomingCall` then ask the same about
the call's media socket before the call is described, so the SDP names an
address the far end can send to; they return once the server has answered, or
five and a half seconds on without an answer (longer with a TURN server,
whose `SipralEventKind.natRelay` and `event.relayData` say whether a relay was
allocated). Until the call has media the stack's poll thread reads that
socket, sends what `sipral_stack_poll_stun` names it as the source of, and
hands everything arriving there — the servers' answers, the far end's first
ICE checks — to `sipral_stack_receive_stun`. The relay is offered only as an
ICE candidate, so it is used only with `ice`. `TurnServer`'s password stays
out of its `description` and of `dump()`. `g729AnnexB: false` turns off
G.729's silence compression. `ice: .lite` is the server's value, never the
phone's: an ICE-lite endpoint (RFC 8445 §2.5) for a host reachable at the
address it advertises, answering full ICE peers. `Tests/SipralTests/NatTests.swift`
proves each on the wire against a STUN and TURN server inside the test, and
carries a call between two stacks that require ICE and one between a lite
stack and a full one.

`stunFallbacks: ["198.51.100.2:3478"]` names the STUN servers to turn to, in
order, when `stunServer` stops answering; every socket moves on by itself,
and a `.stunServer` event (`stunServerData`: the state, the server, the one
before it) says when the server in use changed or every one failed
(`docs/06-nat.md`, "More than one server"). `stack.setStunServers([...])`
replaces the list on a running stack, and turns STUN on for one created
without it; an empty list turns it off again.
`stack.setTurnCredentials(username:password:)` hands in the next TURN
credential, for every relay allocated after it: a time-limited one from a
TURN REST service is refused for a new relay once it has expired, while
relays already made keep theirs (`docs/06-nat.md`, "Credentials that
expire").

Behind a NAT, every account `stunServer` showed to be behind one keeps its
registrar's flow open: a double CRLF, alone in a datagram, every 20 to 25
seconds, so that a NAT filtering by address and port keeps letting the
registrar's INVITE in long after the REGISTER (`docs/06-nat.md`).
`registrarKeepalive: false` turns it off and `registrarKeepaliveMs` sets the
interval, 1 000 to 120 000; nothing goes while the stack is suspended.
`NatTests.swift` proves both on the wire.

A stack holds 128 calls at once unless `maxDialogs` says otherwise: past
it an incoming call is answered 503 with `Retry-After: 2` and `placeCall` throws
`.limitReached`. `maxServerTransactions` (256), `diagnosticDecisions` (64)
and `diagnosticRecords` (32) are the other ceilings, zero for the default
each (`docs/08-ffi.md`, "Limits, and what went out twice").

### Where a stack is reached, and where its server is

`SipralStack()` with no `bindHost` listens on every interface and advertises
the address of the operating system's route toward the server of its first
account (`SipralStack.advertisedAddress(bound:peer:)`,
`sipral_advertised_address`): the address a PBX on the network reaches the
device at, and `127.0.0.1` for a server on this machine. Each account is
reached at the route toward its own server, and a call's media socket,
without `mediaHost`, at the route toward the far end or the account's
server. The library refuses to advertise a loopback address to a peer
elsewhere: `.unreachableAddress`, and
`SipralRegistrationFailure.unreachableContact` for a REGISTER it sends on
its own.

`addAccount(aor:serverUri:)` names the server by a URI whose host RFC 3263
locates, in place of `registrarAddress`. The stack's `resolver` answers each
`.lookupWanted`: `SipralDns.platform` by default, which asks the system's DNS
service (`DNSServiceQueryRecord`, VPN and per-interface resolvers included)
for SRV and NAPTR and `getaddrinfo` for addresses; on Linux SRV and NAPTR
are answered `.nothing` and the procedure goes on to the host's own
addresses. `.located` says where the server was found (`account.registrarAddress`
follows it) and `.locateFailed` why not.

`keepaliveMs` keeps an account's flow to its server open whatever STUN found.
`TLSTrust.pinned("SHA256=AB:CD:...")` trusts the one certificate with that
fingerprint on a TLS signalling connection, whoever signed it and whatever
name it carries; an account's `tlsPin` and `Account.checkCertificate(_:)` are
the same verdict for an application that runs the account's TLS itself.

`srtp: .bestEffort` offers SDES on plain RTP/AVP, for a PBX that answers an
RTP/SAVP offer with 488; `srtpSuites` names the suites every call offers.
`pathMtu` tells RFC 3261 §18.1.1 the path's MTU, and
`datagramWithoutStreamBytes` sends a request over UDP anyway once no stream
to a UDP-only server can be had, and writes it to `diagnosticsJson()` as
`transport.kept.datagram`. `pseudonymSalt` keys the
log's pseudonyms so that two runs compare, and `diagnosticTrace` (or
`setDiagnosticTrace(true)`) writes whole SIP messages at the trace level,
credentials and keys taken out.

### The log, the state and the counters

```swift
try stack.logTo(subsystem: "com.example.phone", level: .info)
print(try stack.counters().requestsRetransmitted)
let report = try stack.state()   // redacted, from any thread
```

`logTo(subsystem:level:)` sends the stack's log to the unified logging
system: one `os.Logger` per part of the stack that wrote a line, as its
category (`call`, `registration`, `sip`, `api`, ...), `.error` as
`OSLogType.error`, `.warn` as `.default`, `.info` as `.info`, and `.debug`
and `.trace` as `.debug` (`SipralLogLevel.osLogType`). Every line is
redacted before it leaves the library — no user part, number, IP address or
credential (`docs/17-observability.md`) — so it is logged as public, and
Console shows its text rather than `<private>`. The system keeps warnings
and errors; info and debug lines are seen live, with `log stream --level
debug`. `setLog(level:handler:)`
takes a closure instead, and is what Linux, which has no unified logging,
uses. `counters()` is a `SipralCounters`: registrations, how calls ended,
what screening refused and, since ABI 0.30, `requestsRetransmitted`,
`responsesRetransmitted`, `transactionsTimedOut` and
`requestsRefusedAtLimit`. `state()` is the redacted text snapshot of what the
stack holds. `SipralStack(rtpPortMin: ..., rtpPortMax: ...)` keeps every
media socket this package opens inside a firewall's range.
`Tests/SipralTests/LoggingTests.swift` proves each.

`TurnServer(..., transport: .tcp)` reaches the TURN server over TCP, for the
network that lets no UDP out, and `.tls` over TLS (RFC 8656 §3.1) — 5349 is
the port for it. The stack opens a Network.framework `NWConnection` per media
socket when `sipral_stack_nat_map` asks for one, carries everything for the
relay on it and closes it when told; the relay is then used exactly as over
UDP. Over TLS the server's certificate is checked against `serverName` — the
host part of `address` when it is `nil` — with the system's trust, or, when
`trustedCertificates` holds any DER certificates, with those roots and
nothing else, which is how a private CA or a self-signed server is trusted.
Apple's TLS refuses a server certificate without `serverAuth` among its
extended key usages. TLS here is on Apple platforms; on Linux the TURN
server is reached over UDP or TCP.
`Tests/SipralTests/TurnStreamTests.swift` proves both against a TURN server
on a TCP port inside the test, over TLS with a certificate trusted and not.

### A message hook

`stack.setMessageHook { outgoing, message, remote in ... }` sees every SIP
message whole, as `[UInt8]`, just before it is sent and just after it
arrives, with the far end as `host:port`, and answers a `SipralHookVerdict`:
`.keep`, `.replace(bytes)` (`Content-Length` must match the body) or
`.drop`; `setMessageHook(nil)` removes it. An error the hook throws keeps
the message. It runs inside the stack's lock: it must not call back into
that stack, and should return quickly (`docs/03-core-signalling.md`, "A
message hook"). `Tests/SipralTests/MessageHookTests.swift` proves a header
added to an INVITE reaching a loopback PBX, a dropped answer never read and
a throwing hook keeping the message.

### A REFER from outside any call

`SipralStack(referrals: true)` hands a REFER that names no dialog —
click-to-dial from a switchboard, RFC 3515 §4.1 — to the application as
`SipralEventKind.referral`, `event.referralData` saying who to call, whether
it is attended and who the sender says is asking. `stack.acceptReferral(event)`
answers 202, reports on the call to whoever asked and places it from the line
it arrived for, returning that `Call`; `stack.rejectReferral(event, code: 603)`
refuses it. **Off by default, and then every one is refused 403**: a peer that
can make a phone dial is a toll-fraud vector, so each one is the
application's decision. `Tests/SipralTests/ReferralTests.swift` proves both
halves on the wire.

### What a call carries in its audio, and recording it

A digit the far end leaves in the audio arrives as
`SipralEventKind.inBandDigit` and on `call.dtmf()` like any other: by default
on a call that negotiated no telephone event, and on every call or none with
`SipralStack(dtmfDetection: .always)` / `.off` or
`call.setDtmfDetection(_:)`. `call.sendDtmf(digits)` writes the tones into the
audio where the far end took no telephone event, and `via: .inBand` does so
on any call. `call.detectProgress(ProgressOptions())`, straight after
`placeCall`, reports the network's tones, who answered and the machine's beep
as `SipralEventKind.progressDetected` with `event.progressData` set.
`call.setConsentTone(...)` beeps while the call is recorded.
`media.record(to:format:layout:sampleRate:bitrate:checkpointMs:)` writes WAV
or Ogg Opus, mixed or stereo with this end on the left, and `stopRecording()`
/ `recording` stop it and say how far it got. This end is silence in the file
while the microphone is muted (`audio.setMuted(true, for: .input)`, or the
call's own mute) and while the call is on hold, either way, each such frame
in its place on the call's timeline (`docs/05-media.md`, "Recording a
call").
`Tests/SipralTests/InBandTests.swift` proves each over two stacks on
loopback.

### SIP over TCP or TLS

```swift
let stack = try SipralStack(
    bindHost: "192.0.2.20",
    signalling: .tls,
    signallingServer: "198.51.100.10:5061",
    tlsServerName: "pbx.example.com",
    tlsTrust: .onlyAuthority(pbxAuthorityDER)
)
let account = try stack.addAccount(
    aor: "sip:alice@example.com", registrarAddress: "198.51.100.10:5061", registrar: "sip:example.com"
)
try account.register()
for await event in stack.events() {
    if let failed = event.transportFailedData {
        print(failed.tls.map { "\($0)" } ?? "", failed.detail ?? "")
    }
}
```

`signalling` is `.udp` (the default), `.tcp` or `.tls`. Over either of the
last two the stack keeps one connection to `signallingServer`, the registrar
or the outbound proxy, and every account and call rides on it; a `Contact`
this layer writes names the transport. TLS is Network.framework's, on Apple
platforms only: the certificate is evaluated by `SecTrust` with the SSL
policy for `tlsServerName` (the server's host when `nil`), under `tlsTrust`
— `.platform` (the default), `.privateAuthority(der)` beside it, or
`.onlyAuthority(der)` alone; an authority that is not DER (a PEM text, say)
is refused as `.untrusted`, never left out. Once the chain holds, the name is read by
`tlsDomainRules`: `.platform` (the default) keeps `SecTrust`'s verdict and
accepts a `sip:` URI in `subjectAltName` naming the domain besides, which
`SecTrust` never reads (RFC 5922 §7.1); `.rfc5922` reads RFC 5922 alone and
refuses a wildcard (`docs/22-tls.md`). On Linux `.tls` throws `.notSupported` and
`.tcp` works on a plain socket. The first connection is made in the
initializer. One that fails, or breaks later, arrives as
`SipralEventKind.transportFailed` with `transportFailedData`: `tls`
`.untrusted`, `.nameMismatch`, `.expired` or `.handshakeRefused`, the
`error`, and Security's own `detail`. The stack connects again, one second
later and up to thirty seconds apart, registering every account again once
it is back; `stack.connected` says whether it is up, and `account.register()`
asked meanwhile is kept for then. `docs/22-tls.md` has the whole mapping.

An account can have a connection of its own on a stack that signals over
UDP, so that one stack and one audio engine hold an account on UDP with one
PBX and another on TCP or TLS with a second:

```swift
let stack = try SipralStack()
let office = try stack.addAccount(aor: "sip:alice@office.example", registrarAddress: "192.0.2.10:5060")
let carrier = try stack.addAccount(
    aor: "sip:+15550100@carrier.example", registrarAddress: "198.51.100.20:5061",
    tlsPin: "sha256 Fingerprint=AB:CD:...", streamProtocol: .tls
)
```

The stack asks for the connection with `SipralEventKind.transportWanted`,
nothing outgrown, and this layer opens it to the account's server whatever
`streamFallback` says: a TLS one held to the account's `tlsPin` when it has
one, to `tlsTrust` otherwise, for the name `tlsServerName` gives, else the
host of the account's `serverUri` (RFC 5922 §7.3: the SIP domain
configured, not the address SRV and the lookup led to), else the address
connected to. The stack names that domain and the pin with each ask
(`TransportWantedEventData.serverName`, `.tlsPinSha256`), and this layer
opens one connection for each pair and says which before binding it
(`sipral_stack_stream_opening`, ABI 1.11): two tenants of one PBX at one
address are each checked against their own domain, and accounts of the
same domain and pin share one connection. From ABI 1.12 the ask names the
client certificate as well (`.tlsClientTag`): two accounts with
`tlsClientIdentity`s of their own each present their own on a connection of
their own, told apart by the SHA-256 of the leaf, or of the Keychain label.
Once located, the account's `Contact` moves to the route
toward its server while the connection is being opened; the REGISTER goes
the moment the connection is up, and the connection is asked for once. The account's REGISTER
and every request of its calls go over it, its `Contact` names the protocol,
and a connection that closes is opened again and the account registered
again. Until it is open, a call the account places throws `.transportDown`.

### A client certificate

A server that admits only clients with a certificate its own authority
issued (Asterisk's `verify_client` and `require_client_cert`, an SBC's
mutual TLS) is given a `ClientIdentity`. Its private key stays with the
platform and signs inside it; the layer hands Network.framework the
identity and never reads the key:

```swift
// once, when the phone is enrolled: a P-256 key made in the Secure Enclave,
// and a certification request for the authority that issues the certificate
let key = try ClientIdentity.secureEnclaveKey(tag: Array("org.example.sip".utf8))
let request = try ClientIdentity.certificateRequest(commonName: "alice@example.com", privateKey: key)
// ... the authority signs `request`; keep its answer, DER, in the Keychain:
let certificate = SecCertificateCreateWithData(nil, Data(issuedDER) as CFData)!
let identity = try ClientIdentity(certificate: certificate, privateKey: key)

let stack = try SipralStack(
    signalling: .tls, signallingServer: "198.51.100.10:5061", tlsServerName: "pbx.example.com",
    tlsTrust: .onlyAuthority(pbxAuthorityDER), tlsClientIdentity: identity
)
```

`ClientIdentity(identity:intermediates:)` takes a `SecIdentity` the
application already holds, `ClientIdentity(certificate:privateKey:)` joins
a certificate and a `SecKey` (`SecIdentityCreate`), and
`ClientIdentity.keychain(label:)` looks the identity up in the data
protection Keychain by its certificate's label before every connection, so
that a phone woken while locked finds it or says why it cannot. Intermediates
are sent after the leaf. The stack's identity is presented on its own
connection and on every account's own TLS or WSS connection, unless
`addAccount(tlsClientIdentity:)` names another for that account;
`TurnServer(clientIdentity:)` presents one to a TURN server over TLS.

`secureEnclaveKey` makes the key so that it signs after the first unlock,
which a push that wakes a locked phone needs; an access control that asks
for the user's presence makes every connection wait for them. With `tag`
the key is kept in the Keychain, which takes the application's keychain
entitlement; without, it lasts as long as the reference. The simulator has
no Secure Enclave: there, use a software key the same way.

What can go wrong arrives as `transportFailed`, each as its own `tls`:

| `tls` | When |
|---|---|
| `.clientKeyUnavailable` | before connecting: no such identity in the Keychain, no key, a key that cannot sign; or during the handshake, a key that would not sign (`errSSLHandshakeFail` after the server asked, or a Keychain status) |
| `.clientCertificateExpired` | before connecting, the certificate is out of its dates, so nothing is sent; or the server's `certificate_expired` alert |
| `.clientCertificateRequired` | the server asked and there was no identity to present: `certificate_required`, any other certificate alert, or `handshake_failure` once the server's request was seen |
| `.clientCertificateRefused` | the server refused the one presented: `bad_certificate`, `unknown_ca`, `certificate_unknown`, `access_denied` and the like |

A TLS 1.3 server says no after this end's handshake is over, so the refusal
can arrive as the connection's first read rather than as the handshake's
failure; it is told the same way. A TURN server that refuses the
certificate is a relay that is not made, as any refused connection is.

`stack.settings()` reads back what the stack runs with, every default filled
in: the timers, the codecs' count, the SRTP suites its calls offer in order,
whether a pseudonym salt was given, whether the diagnostic trace is whole
now, and whether the platform's echo cancellation is asked for.

`inviteLimit` is how fast one address may ring the stack: every stack
starts at `InviteLimit.standard`, ten INVITEs at once and one every two
seconds, past which a call is answered 480. A voice agent behind a trunk
takes `.voiceAgent`, a hundred and twenty-eight at once and twenty a second.

### Real-time text, RTCP feedback and linear audio

```swift
let call = try stack.placeCall(account: account, target: "sip:bob@example.com", text: true, feedback: true)
// on the far end: stack.takeIncomingCall(event, text: true), then call.answer(feedback: true)
for await typed in call.text() {
    print(typed.text)
}
try call.media?.sendText("hello")
```

`text: true` binds a second socket beside the audio one and offers
real-time text on it (RFC 4103, T.140 with redundancy); a call taken with
`takeIncomingCall(event, text: true)` takes the text an offer carries. Once
both ends agree, `media.sendText(_:)` types (a new line and BACKSPACE
included), `call.text()` reads what the far end typed, each piece a
`TextEventData` with how many blocks were lost past recovery, and
`media.hasText` says whether it was agreed -- `.notNegotiated` from
`sendText` otherwise. Text travels in the clear, so it is offered on plain
RTP calls and left out of one keyed by SRTP or gathering ICE.

`feedback: true` offers RTP/AVPF with Generic NACKs and reduced-size RTCP
(RFC 4585, RFC 5506); a far end that knows only RTP/AVP refuses the
profile, so it is off by default. An offer that asks is answered on the
profile whatever this end says, and `answer(feedback: true)` adds the NACKs
and reduced size. `media.rtcpFeedback()` says what was agreed, and
`statistics()` counts the NACKs, the early and reduced-size packets.

`codecs:` on `placeCall` and `answer` orders one call's codecs:
`"L16/16000"` or `"L16/8000"` offers linear audio, which no default offer
carries, and `"PCMA,PCMU"` settles on PCMA wherever the far end takes it. An
answer keeps the offer's order (RFC 3264 §6.1), so answering, the list
chooses which codecs rather than which comes first.

### Conferences and presence

```swift
_ = try account.watchPresence(of: "sip:bob@example.com")
try account.publishPresence(Presence(basic: .open, activity: .onThePhone, note: "In a call"))
let watched = try call.subscribeConference()   // a call whose far end is a focus
for await event in stack.events() {
    if let told = event.presenceData, told.kind == .watched {
        print(told.entity ?? "", told.basic.map { "\($0)" } ?? "", told.note ?? "")
    }
    if let changed = event.conferenceData, let room = try watched.conference() {
        print(changed.version, room.subject, room.users.map(\.entity))
    }
}
```

`account.subscribe(to:package:)` is any RFC 6665 subscription, kept and
refreshed by the stack until `SipralSubscription.end()`. One to `dialog`
(RFC 4235) is a busy lamp: on each `.notified` naming it,
`SipralSubscription.dialogs()` reads every dialog on the watched line --
`phase` (`.early` while it rings, `.confirmed` once answered), `direction`
(`.locally` for `initiator`, `.remotely` for `recipient`) and the other
end's `remoteIdentity` and `remoteDisplay` -- and is `nil`, unknown, while
the subscription is not live, never an idle line. `watchPresence(of:)`
is one to `presence`, told as `SipralEventKind.presenceChanged` with
`presenceData.kind == .watched`. `publishPresence(_:)` publishes the
account's own (RFC 3903): the first call publishes, every later one
modifies, the stack refreshes it, and `.presenceChanged` with `.publication`
says what the compositor granted or why it refused; `unpublishPresence()`
takes it away. A call whose far end is a conference's focus (`isfocus`,
RFC 4579) names it with `call.conferenceUri()`, and
`call.subscribeConference()` watches it: each notification is a
`.conferenceChanged`, and `SipralSubscription.conference()` reads the whole
picture -- subject, counts, and every user with its endpoint and status.
This end says it is a focus with `placeCall(focus: true)`,
`answer(focus: true)` or `call.setFocus(true)`.

### Recording to a recording server

```swift
let session = try call.record(toServer: "sip:srs@recorder.example.com", destination: "198.51.100.20:5060")
// ...
try session.stop()
```

`record(toServer:destination:host:)` records a call whose media has started
to a SIPREC recording server (RFC 7866): an INVITE with `Require: siprec`,
the metadata (RFC 7865) and a stream per party, over a TCP connection to
`destination` this stack opens for it, or, with none, where the account
sends -- a stack signalling over TCP or TLS, since the INVITE is too large
for UDP. Both parties' audio is copied from two sockets of its own; the
session follows the call's holds and transfers and ends with it, and
`stop()` hangs it up. The copies of an encrypted call are offered as SRTP
with SDES keys of their own (RFC 7866 §12.2), and a stream the server will
not take that way gets nothing; `AccountSecurity(recordingInClear: true)`
lets that account's encrypted calls be recorded as plain RTP instead.
`Tests/SipralTests/RecordingServerTests.swift` and
`ProtocolsTests.swift` prove each of these.

## A local conference

`LocalConference(stack:)` mixes any number of this stack's calls, each on
its own codec and rate, so that every member hears everybody but itself --
this end too, unless it is made with `local: false`. `add(_:)` and
`remove(_:)` take calls in and out (a full conference, a call already in
one, or a codec it cannot mix throw with `.conferenceRefused`); `setMuted`
and `setGain` act on one way of a member, `nil` naming this end;
`memberList()` and `talkers()` say who is in it and who is talking, loudest
first; `record(to:)` records the whole mix. In device mode the library's
engine carries it; in application mode its own thread does, with
`sendAudio` as this end's microphone and `frames()` what it hears.
`SipralEventKind.localConferenceChanged`, with `localConferenceData`, says
who joined or left and why and who is talking. `LocalConferenceTests.swift`
bridges two calls between three stacks on loopback.

## Samples

`Sources/SipralLabAgent` — a headless voice agent (answers, echoes, hangs up
on `"#"`), the Swift-layer equivalent of `bindings/python/examples/agent.py`.
It is both a runnable example of the layer above and the agent
`scripts/lab.sh` runs in the lab, headless, as `labuser-agent-swift`.

`Sources/SipralSampleMac` — a SwiftUI macOS application to start from:
registration, a call, hold/resume, DTMF, an incoming call shown with who the
network says it is and rung on the library's ringer, a speaker picker,
volume, microphone gain, mute and meters, and a call moved when the Mac
changes network. The stack is in device mode, so the application needs no
audio code. It binds where the Mac reaches the registrar from, and every field can
come from the environment for a run from a Terminal (`AppModel.swift` names
them; `SIPRAL_SAMPLE_CALL=1` places the call as it opens):

```sh
SIPRAL_SAMPLE_REGISTRAR_ADDRESS=192.0.2.20:5060 SIPRAL_SAMPLE_AOR=sip:labuser@192.0.2.20 \
SIPRAL_SAMPLE_AUTH_USER=labuser SIPRAL_SAMPLE_AUTH_PASSWORD=... \
SIPRAL_SAMPLE_TARGET=sip:9002@192.0.2.20:5060 SIPRAL_SAMPLE_CALL=1 \
    xcrun --toolchain default swift run SipralSampleMac
```

The first call asks the system for the microphone on behalf of whatever
launched the sample, and a firewall that asks about new programs asks about
this one. `swift build` compiles it; `scripts/check.sh` covers the layer it
sits on through `swift test`.

`samples/SipralPhone` — the iPhone application, an Xcode project over the
XCFramework this tree builds: CallKit for every call, PushKit with RFC
8599's parameters, `AudioSessionObserver`, `NWPathMonitor` into
`networkChanged(to:)`, `SipralAppLifecycle` over the Keychain, and a
Diagnostics screen whose "Share log" hands over one timed file.
`scripts/package/ios-app.sh` builds it, runs its tests on a simulator and
exports it for TestFlight; `docs/15-mobile.md`, "The iPhone sample", says
what ran and lists the steps on a real phone.

## Testing your application

`CallKitBridge`, `PushKitBridge` and `LiveCommunicationBridge` run against a
protocol, so an application's incoming-call logic is tested with no phone:
this package's own tests do it with a recording `CallKitProviding` and
`LiveCommunicationProviding` on every platform, and
`Tests/SipralTests/CallKitAdapterTests.swift` drives the adapter with
CallKit's own action classes on iOS. `AudioSessionObserverTests` posts each
interruption, route change and media services reset as the system does.

Use a device for the system's call screen, a VoIP push, a Bluetooth headset,
CarPlay and a cellular call: the iOS simulator refuses every third-party
`CXProvider`, and a VoIP push needs the `aps-environment` entitlement.

A dialog stays on the path its INVITE took. An application that wants to
look the next hop up again answers `SipralEventKind.resolveNeeded` through
`Sipral.stackResolved`.
