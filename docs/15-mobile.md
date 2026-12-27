<!--
SPDX-License-Identifier: AGPL-3.0-only OR LicenseRef-Sipral-Commercial
Copyright (c) 2026 Sipral
-->

# 15 — A stack for a device that sleeps

A phone built on Sipral rings when a push wakes it, shows the call on the
system's own screen, keeps it when the phone changes network or a cellular call
takes the microphone, and carries its registration on after the system has
ended the process. Where the PBX asks for a client certificate, its key stays
in the Secure Enclave or the Android Keystore. The work is in the packages:
CallKit, LiveCommunicationKit and PushKit in Swift, `ConnectionService` and
Core-Telecom in Kotlin, and the same lifecycle in .NET MAUI.

What it gives, and where each figure was measured:

- **A push starts the application and the call is on the screen in a fraction
  of a second.** With the process ended: 0.22 s from launch to CallKit's
  screen on an iPhone, 0.9 s from process start to ringing on an Android phone
  (1 November 2026, "Device day" below).
- **A process that was ended is registered again 141 ms after its stack
  starts**, by continuing the binding it wrote down, in the iOS simulator ("The
  iPhone sample").
- **A call moves from Wi-Fi to mobile data with audio back in about a second**,
  on the Android emulator ("Measured on the emulator").
- **Thirty minutes registered and idle cost about 1.3 mAh** on an Android phone
  with its screen off; on an iPhone, 0.2% of one core ("On a real iPhone").
- **Several accounts share one push token**, and one push raises one screen,
  whichever account the call comes to ("The matching rule").

The design follows from one sentence, the platform's rule:

> **The application must present a ringing call before the network session
> exists.**

A VoIP wake-up gives the process one run loop to raise the system call screen.
An application that misses the deadline stops
receiving wake-ups and is terminated. So the user is looking at a ringing call
before there is a transport, possibly before the registration has been
refreshed, and always before an INVITE has arrived. That is `C1` in
`docs/13-client-requirements.md`, and `C2` and `C3` are what an engine owes an
application that lives under it.

Both are signalling: they are in `sipral-ua`, the same on every platform, and
they run on the same injected
`Instant`s as everything else — a wake-up chain that takes twenty seconds in
the field takes microseconds in a test.

## C2 — a call announced out of band

The application tells the user agent what the push told it:

```rust
match agent.announce(account, caller, now)? {
    Announced::Waiting(id) => /* the INVITE is still coming */,
    Announced::Arrived(call) => /* it beat the push; this is the call */,
}
```

and three things happen.

**The binding is refreshed at once.** RFC 8599 §4.1.3 makes it a MUST for a
woken UA, and §5.6.2 says why it is urgent: the proxy is holding the INVITE in
a bucket and will only forward it after this device's REGISTER has been
answered. The scheduled refresh is not waited for, and the back-off an earlier
outage earned is dropped — a push is proof that the path to the proxy works,
whatever happened an hour ago. A registration that has failed in a way trying
again cannot fix is left alone: repeating a refused password is how an account
gets locked out, and a wake-up does not change that.

There is a second half to the pre-warm, and it exists because of the sentence
at the top. When `announce` is called there is usually no transport yet: the
application is still opening a socket. The refresh is then owed, and it goes in
the same call in which the application hands over a transport, the instant one
appears.

`UserAgent::refresh_binding` is the same thing without a call attached, for the
periodic wake-up a proxy sends to keep a suspended device's binding alive
(§5.5).

**The INVITE is matched to the announcement.** When it arrives, the application
is told which screen it belongs to before it is told there is a call at all:

```
UaEvent::CallAnnounced { call, announcement }   <- queued first
UaEvent::IncomingCall  { call, account, request }
```

The pair is always queued together and in that order, so an application walking
the queue never sees a call it has to guess about. `CallAnnounced` is a
separate event rather than a field on `IncomingCall` because a variant that
grows a field breaks every pattern that names its fields — here, and in the C
ABI and the bindings generated from it, where `B7` makes "adding a function
cannot leave a platform behind" a requirement rather than a preference.

**An announced call that never arrives is reported.** `AnnouncedCallMissing`,
with the announcement and how long it was waited for. It is not an error. A
wake-up chain has a notification service, a proxy, a bucket timer and a radio
in it, and this is the only place that says which end gave up: the push was
delivered, this device woke, it refreshed its binding, and no INVITE followed.
RFC 8599 §5.6.2 lists several ways for that to be the proxy's doing — the
caller hung up, the push request failed, the bucket timer ran out — and none of
them reaches this device as a SIP message. This one event on the phone is
enough to tune a wake-up chain by.

### The matching rule

**The `Call-ID`, when the push carries one. Otherwise, and always as the
fallback, the same account and the same user and host in the `From` URI; for
a push that named nobody, the account alone. Time is only a tie-break.**

RFC 8599 §13 says the mechanism "does not require a proxy to insert any
payload", and §5.6.2 has the proxy hold the request rather than describe it,
so a push need not carry any SIP identifier, and from many senders it does
not. What a push from most senders does carry is who is calling and which
account, so that is the rule that always applies when it is there.

A push may name nobody: one that follows §13 to the letter, or one sealed for
the application whose seal does not open on the device. iOS still makes the
application show it as a call, so `announce_any`
(`sipral_account_announce_any`, ABI 1.7) expects the call on the account
alone: the INVITE with the push's `Call-ID` when it carried one, else the
oldest INVITE on the account that no announcement naming its caller takes.
An announcement that names the caller always goes first, so the account rule
only takes what the caller rule leaves. Two such calls ringing together on
one account are taken oldest first; put the `Call-ID` in the push to tell them
apart exactly. The screen raised for it shows `Unknown` until the INVITE is
matched, and then the INVITE's `From` URI and name (Swift's
`CallKitProviding.reportCaller`, Kotlin's `TelecomConnection.setCaller`; a
Core-Telecom call keeps the address it was added with).

A phone may hold several accounts, at one PBX or at several, behind one push
token: the same `pn-prid` and `pn-param` on every account's `Contact`. A push
to that token cannot say which account the call is for, or says it only by
the address of record the proxy saw in the held INVITE's `To`.
`announce_among` (`sipral_stack_announce` through `sipral.h`, ABI 1.14)
expects the call on every account of the stack, or, when the push named an
address of record that one of them has (user and host, as a caller is
compared), on that account alone, and refreshes the binding of each account
it is expected on. The INVITE on any of them fulfils the one announcement:
one screen, one `CALL_ANNOUNCED` before its `INCOMING_CALL`, which names the
account the call came to, and at most one `ANNOUNCED_CALL_MISSING`. One
announcement per account would leave every account the call did not come to
reporting a missed call twenty seconds later, and take down the screen of a
call that did come. The caller, `Call-ID` and account-alone rules above
apply across the accounts as they do on one.

A proxy that holds the INVITE while it pushes has the INVITE in hand, and
nothing stops it putting the `Call-ID` in the push; `interop/push-gateway`
does (below). `announce_call` (`sipral_account_announce_call` through
`sipral.h`, ABI 1.3) takes it: the INVITE with that `Call-ID` on the same
account is the announced call, whoever its `From` names, which tells two
calls from one caller apart where the caller rule can only take the oldest.
The `Call-ID` is compared as written, case and all (RFC 3261 §20.8). When no
INVITE carries it, the caller rule decides, over every announcement: an
intermediary that changed the `Call-ID` after the push was sent costs the
exact match, not a second call screen. `announce` is `announce_call` with no
`Call-ID`.

The match survives what proxies do to a URI. RFC 3261 §19.1.4 equivalence
insists that a parameter present in one URI be present in the other, which a
proxy breaks on the way through by adding `;user=phone` or a transport, so the
rule compares the user and the host and leaves the parameters out: the call the
user is looking at never gets a second screen. The user part
is compared unescaped and case-sensitively, the host without regard to case,
exactly as §19.1.4 requires of those two fields. A URI of any other scheme —
`tel:` — falls back to whole-URI equivalence, because there is no user and host
to take apart.

**When two announcements are indistinguishable**, which means the same caller
on the same account, the oldest is taken first. Not because it is more likely
to be right: when nothing distinguishes them there is no wrong answer about who
is calling, and the pushes and the INVITEs are both in the order the proxy made
them. Time is *only* the tie-break — two announcements naming different callers
are told apart by who is calling, whichever was announced first, so two calls
that overlap each show the right name.

An announcement is used once and then gone, and it lives for twenty seconds by
default (`UserAgent::expect_within` changes it in Rust; through `sipral.h`
and the bindings it is fixed at twenty seconds). Twenty is made of two
numbers: the far
end's own INVITE transaction gives up after 64·T1, thirty-two seconds, so a
longer window would be waiting for a caller who has already hung up; and a cold
start that has to resolve a name, build a connection, answer a challenge and
retransmit a REGISTER on a radio that was idle fits inside twenty comfortably.

### The three races

They are part of the requirement rather than exceptions to it, and each has a
test.

**The caller hung up before the device woke.** The announcement is fulfilled by
nothing. At the end of the window it becomes `AnnouncedCallMissing`, and a
later INVITE from the same caller is a new call that inherits nothing — the
dead screen is not handed to it. The window is checked where the match is made
as well as where the sweep runs, because a datagram can arrive before the
timeout the stack asked for.

**Two calls in quick succession.** Two announcements outstanding, and each
INVITE takes the one that names its caller rather than the one that came first:
Carol's INVITE takes Carol's announcement even when Bob's is older.

**The INVITE arrived before the push.** `announce` answers
`Announced::Arrived(call)` with the call that is already ringing, and records
nothing. The screen the application has just raised belongs to that handle; no
second call is invented. When the `IncomingCall` event has not been read yet, a
`CallAnnounced` is slipped in front of it so the ordered stream is complete
too. A push naming somebody *other* than the caller who is already ringing does
not take that call: it becomes an ordinary announcement and expires
harmlessly.

`forget_announcement` drops one that the user dismissed before the INVITE came.

### Through `sipral.h`

`sipral_account_announce` is `announce`: it fills `out_call` when the INVITE
came first and `out_announcement` otherwise; `sipral_account_announce_call`
is `announce_call`, the same with the push's `Call-ID`, and
`sipral_account_announce_any` is `announce_any`, for a push that named
nobody, and `sipral_stack_announce` is `announce_among` on every account,
with the address of record the push named, if any. In the layers that is
Swift's `PushKitBridge.handle(push:stack:)` and
`receive(_:mustReport:stack:)`, with `VoipPush.target` (`to` in the clear
payload) and `PushKitAdapter(bridge:stack:)`, the matched call's account in
`PendingCall.account`; Kotlin's `TelecomBridge.pushArrivedOnEveryAccount`
and `wakeForPush(client, accounts, ...)`, the account in
`TelecomCall.account` once the INVITE names it; and
`SipralStack.announce(caller:callId:target:)`, `SipralClient.announce` and
Node's `Stack.announce` underneath. `sipral_account_refresh_binding`
is `refresh_binding`, and `sipral_announcement_forget` is
`forget_announcement`. The events are `SIPRAL_EVENT_KIND_CALL_ANNOUNCED` (31),
then `SIPRAL_EVENT_KIND_INCOMING_CALL`; a miss is
`SIPRAL_EVENT_KIND_ANNOUNCED_CALL_MISSING` (20). The push parameters are
`push_provider`, `push_prid`, `push_param` and `push_wakes_itself` on
`sipral_account_config_t`, and `sipral_account_push_echo` reads the
registrar's answer. On iOS, `CallKitBridge` and `PushKitBridge` run this
sequence (or `LiveCommunicationBridge`, below, in CallKit's place); on Android, `org.sipral.telecom.TelecomBridge` does.

In the Swift package the push parameters are `SipralStack.addAccount(push:)`
with a `SipralPush` (`SipralPush.apnsVoip(token:teamId:bundleId:)` writes
the token in hex and the topic as `TEAMID.bundle.voip`, RFC 8599 §10), and
`Account.pushEcho()` reads the answer; `addAccount(instanceId:)` puts RFC
5626's `+sip.instance` on every REGISTER's `Contact`, which a push proxy may
require of a binding, and `addAccount(headers:)` adds the application's own
fields to every REGISTER. A field the push proxy adds to its 2xx in return is
read off the `.registrationChanged` that reports the account registered, whose
`message` is that whole 2xx: `event.header(_:)` and `event.headers(_:)` in
Swift, `SipralEvent.header(name)` and `headers(name)` in Kotlin. `PushKitAdapter` reports a call to
CallKit for every VoIP push the system says must be, which iOS requires of an application that wants
to keep receiving them: one whose payload names no caller is expected on the
account alone ("The matching rule"), and one the decoder could not read, or
that arrives before there is an account, is shown and ended at once. A shown
call that no INVITE fills is
ended too, as failed when the announcement was refused and as unanswered
when `ANNOUNCED_CALL_MISSING` arrives, rather than left ringing; so is the
screen of a push whose INVITE came first and was handed to the application
by `matchIncomingCall`, whose own screen is that call's. Only the stack's
pairing gives an INVITE a push's screen: one matched to no announcement is
the application's to show, however alike its caller looks. The push's
payload carries the caller under `caller`, its name under `name` and the
held INVITE's `Call-ID` under `call-id`; that, and what sends the push, is
the push gateway's side (below). A push whose payload is sealed is opened by
the decoder the application gives `PushKitAdapter`, which returns the same
three fields. From iOS 26.4 PushKit says with each push whether a call must
be reported for it (`PKVoIPPushMetadata.mustReport`); the adapter takes that
delivery too, and a push that need not be reported is not shown: the binding
is refreshed, and its INVITE is shown as any other incoming call. A screen
the system refuses (a Focus, `filteredByDoNotDisturb`; a blocked caller) is
told apart from an unusable push: the outcome is `refused`, with CallKit's
error, and the adapter's `refused` is called. The binding is refreshed all
the same (RFC 8599 §4.1.3), so the INVITE still arrives, as an ordinary
incoming call the application can refuse, busy (486) for a Focus, instead of
leaving the PBX to wait out its timer with no answer at all. The name
reaches the call screen as `CXCallUpdate.localizedCallerName`, from the push
or, when it carried none, from the INVITE once matched; and
`CallKitBridge.endShown(uuid:reason:)` takes down a screen the application
will not ring, as unanswered, its INVITE declined if it comes, or one the
push server says another phone answered, as `.answeredElsewhere`, its
INVITE refused 480 if it comes (Android: `TelecomBridge.endAnnounced`). An
application with its own `PKPushRegistryDelegate` calls
`PushKitBridge.handle(push:account:outcome:)`, or
`receive(_:mustReport:account:outcome:)`, from it instead
(`bindings/swift/README.md`). The deadline is the delegate method's return,
not its completion handler: iOS checks for a reported call as the method
returns, and an application that reported from a task the method started
is ended there (`-[PKPushRegistry
_terminateAppIfThereAreUnhandledVoIPPushes]`) and no longer woken by VoIP
pushes. So the adapter and these two calls report to CallKit before they
return, and announce, refresh and call the completion handler once CallKit
has answered; the bridge's `async` calls are for code outside a delegate.
`PushReportedInTheDelegateTests` pins that order.

**The user answers before the INVITE.** On a phone this is the usual order:
the push raises the call screen at once, and the INVITE follows the refresh
REGISTER a second or more later. `CallKitBridge` keeps what the user does to
a screen that has no call yet. An Answer (`CXAnswerCallAction`, through
`handleAnswer(uuid:completion:)`) is held, not fulfilled: when the INVITE is
matched and the call bound to the screen (`PendingCall.resolve(with:)`), the
call is answered on the spot and only then is the action fulfilled, so the
system shows the call connecting until it is. If the announcement is refused
or goes missing the action fails, with `CallKitBridgeError.callNeverArrived`,
and the screen ends as unanswered; if CallKit gives up waiting on the action
(`timedOutPerforming`), the screen ends and the INVITE, if it still comes, is
declined. An End or Decline tapped before the INVITE is fulfilled at once and
remembered: the INVITE is answered 603 when it arrives. Activating the audio
session stays CallKit's (`didActivate`), as for any answered call. An
application binds its own reader to the call before resolving it, since the
answer can go out inside `resolve(with:)`. `PushTests` runs the three cases
between two stacks on loopback: answered when the INVITE comes, failed when
the announcement goes missing, declined with 603 after an End. They pass on
macOS and on the iOS simulator, over the XCFramework, with
`CallKitAdapterTests` beside them.

**The caller hears it ring.** A UAS that alerts the user should say so with
180 Ringing (RFC 3261 §13.3.1.1), and a call on the system's screen is being
alerted. So the bridges send it once the screen is up and the INVITE is
here, whichever comes last, and once only: `CallKitBridge` (and
`LiveCommunicationBridge`, which runs it) when CallKit has shown a call
reported through `reportIncomingCall` and the `Call` is bound to it, whether
the INVITE came first or the push did; `TelecomBridge` when the framework has
created the call's connection and the INVITE is matched to it. A call the
user answered before its INVITE arrived gets its 200 OK and no 180 before
it, and one declined or refused by the system gets neither. An application
that shows a call on its own screen sends it itself: `Call.ring()` or
`SipralStack.ringCall(_:)` in Swift, `ringCall` in Kotlin and Dart, `ring()`
in Python, Node, React Native and C++, `RingCall` in .NET. The caller then
hears ringback whether the PBX plays its own or passes the callee's progress
on. `CallKitBridgeTests` holds the order between two stacks on
loopback, with CallKit's answer to the report held back: no 180 before the
screen is up, one when it is, one for a call bound to a screen already up,
none for a call answered before its INVITE. `TelecomCheck` holds the same
for `TelecomBridge` against fakes, and over loopback the caller reads the
180 of a pushed call.

## C3 — a registration that freezes and thaws

### The snapshot

`freeze_registration` writes an account's registration down;
`thaw_registration` reads it back into an account that has been added and has
not registered. A binding the registrar granted and that has not lapsed is
written down also while a REGISTER for it is on its way, unanswered, with the
sequence number that one used: a phone looked at for a second and put away
again does not leave its next process a number its registrar has already
seen. One layout, version 1, every number big-endian:

| bytes | what |
|---|---|
| 4 | `SPRG` |
| 2 | version |
| 4 | the sequence number the next REGISTER continues from |
| 4 | seconds the REGISTER asked for, kept for the layout and not read back |
| 4 | seconds the binding still had when this was written |
| 2 + n | the `Call-ID`, and its length |
| 2 + m | the address of record, and its length |

The next REGISTER asks for the `expires` of the account as it was added in
this process, not the one in the snapshot, so an interval changed between two
launches holds from the first refresh.

It is parsed and written by hand, with no dependency and no schema language,
because the compatibility rule is the whole reason there is a version and it
has to be enforceable in twenty lines somebody can read in one sitting.

**The version rule: a reader takes every layout it was built to understand and
refuses every other one.** A snapshot from a newer build is an error —
`SnapshotError::FromTheFuture` — and never a misreading. Fields that moved
would still parse, into the wrong meanings, and a sequence number read out of a
length field produces REGISTERs a registrar answers 400 to for as long as the
file exists. Adding a field means version 2, never a longer version 1. Trailing
bytes are refused for the same reason: a document that is longer than it says
it is, is not the document it says it is. A snapshot whose address of record is
not this account's is refused too, and the account is left exactly as it was.
So is one offered to an account that never registers
(`SnapshotError::NotRegistering`): there is no binding for it to continue, and
restoring one would book a refresh that can never be sent.

**How long the snapshot sat unused is the application's to say.** This crate
never reads a clock, and a monotonic `Instant` does not survive the process
that minted it — so `thaw_registration` takes an `asleep: Duration`. The
application has the wall clock and knows whether this is a wake from suspend or
a launch a week later.

### What a restored binding may and may not be trusted for

**May:** that the next REGISTER can continue the same `Call-ID` and sequence
number, so a registrar reads it as a refresh of the binding it is already
holding rather than as a second registration for the same device. That is the
whole saving, and it is on the wire, not in the state. And a schedule: the
refresh is booked for where it would have fallen, or for now when the binding
has already lapsed.

A registrar can still refuse that REGISTER for its sequence number alone: 500
where RFC 3261 §10.3 has it, 400 from Asterisk. It happens when an earlier
process registered after the record was written, and the binding on paper is
then behind the one the registrar holds. The first REGISTER of a restored
registration answered 400 or 500 is therefore sent once more as a new
registration, with a `Call-ID` of its own, and the account registers in one
round trip more instead of staying `Failed`. A second refusal is reported as
any other is, and a registration that was not restored is never asked for
twice.

**May not:** anything about reachability. Not that the registrar still holds
the binding, not that the address in the `Contact` is still this device's, not
that the registrar's name still resolves. The account comes back as
`RegistrationState::Restored` and never `Registered`, and it reaches
`Registered` only when a registrar has answered. So a phone that lost name
resolution while asleep never shows a green dot from memory: the state says
there is a binding on paper that nothing has confirmed yet (`B3`).

`binding_expires_in` reports what is believed to be left of it.

### Through `sipral.h`

`sipral_account_freeze(stack, account, buffer, capacity, out_len, now_ms)` and
`sipral_account_thaw(stack, account, snapshot, snapshot_len, asleep_ms, now_ms)`
are the same two calls from C. Freeze writes `out_len` whether or not there was
room, so a null buffer with a capacity of zero asks how much to bring and gets
`SIPRAL_STATUS_BUFFER_TOO_SMALL` with the answer — a question, not a failure —
and nothing is written to a buffer too short. An account with nothing worth
keeping is `SIPRAL_STATUS_WRONG_STATE` rather than zero bytes, which a caller
could not tell from the question. The clock is read and not moved: a snapshot
taken on the way into suspend writes nothing and sends nothing, so it cannot be
what makes a later `now_ms` unacceptable.

**The bytes are opaque across this boundary, and the table above is not part of
the C ABI.** It is published here because this document is the specification of
the format for whoever maintains it, not so that an application can parse one:
the version rule only stays enforceable while the library is the only reader.

The three ways thaw refuses map onto three statuses, which is what lets a
caller tell them apart without reading the sentence:
`SIPRAL_STATUS_UNSUPPORTED_VERSION` for bytes a newer build wrote — the same
answer a struct that is too short gets, and for the same reason —
`SIPRAL_STATUS_NOT_SUPPORTED` for an account that does not register at all, and
`SIPRAL_STATUS_INVALID_ARGUMENT` for bytes that are not a snapshot, are damaged,
or are another account's. The account is left exactly as it was in every one of
them.

### Time-to-ready from cold

`cold_start(now)` says when the process was launched or woken;
`time_to_ready(account)` answers with how long that account took to become
reachable. Measured from the same injected instants as everything else,
`None` until an account has registered, and `None` always for one that never
registers.

The application has to declare the cold start, and the reason is the same one
that makes this stack testable: the launch happened before any of this existed,
and reading a clock to find out when is the one thing the protocol crates may
not do. A refresh an hour later does not overwrite the number — an hourly
refresh is not a cold start.

From C the two are `sipral_stack_cold_start(stack, now_ms)` and
`sipral_account_time_to_ready(stack, account, out_has_value, out_ms)`. They
ship together because either alone is useless: without a declared cold start
there is nothing to measure from, so the reader could only ever answer
"nothing". `out_has_value` is how a caller tells "no answer yet" from an answer
of zero milliseconds, which is a real and different thing.

It is a product number rather than a curiosity. How long a queue rings each
agent before skipping to the next has to be longer than this, or a phone that
was asleep is skipped every time and its owner is told the queue was quiet.

### C3 in the Swift package

The calls are on the objects they act on: `SipralStack.suspending()`,
`resumed()`, `coldStart()`, `interfaceLost()` and `nameResolutionLost()`;
`Account.freeze()`, `thaw(_:asleepMs:)` and `timeToReadyMs()`, `nil`
until there is an answer. `SipralAppLifecycle` is the order an iPhone
application needs them in, over a `SipralSnapshotStore` —
`KeychainSnapshotStore`, readable after the first unlock so that a push to a
locked phone can read it, never carried by a backup to another phone:

```swift
let lifecycle = SipralAppLifecycle(store: KeychainSnapshotStore())
// at launch, a push's included, before didFinishLaunching returns
let stack = try SipralStack(...)
try lifecycle.launched(stack)                 // the cold start, zero of time-to-ready
let account = try stack.addAccount(..., push: push)
if !lifecycle.restore(account, key: "main") { // .restored, or nothing usable
    try account.register()
}
let lamp = try account.subscribe(to: "sip:2001@pbx.example.com", package: "dialog")
lifecycle.endInBackground(lamp)               // a watch ended before the suspension
// scene to background / back
lifecycle.enteredBackground()                 // freeze into the Keychain, end the watches, then suspending
lifecycle.enteredForeground()                 // resumed; subscribe again to what is watched
```

A subscription handed to `endInBackground(_:)` — a busy lamp, a colleague's
presence — is ended (`Expires: 0`) on the way into the background, after the
records are written and before the stack is told it is suspending, and the
poll thread is given a round to send it. Left open, the notifier keeps it for
all it granted and keeps notifying a phone that is not running, and every
NOTIFY to it fails; when the application comes back it subscribes again. An
attempt the notifier accepted and never notified yet is closed there too,
from its 200 (`04-ua.md`, "Subscriptions").

A kept account is written down each time its registrar grants it, and what
was written is removed when the registrar refuses it or the application
gives it up, in Swift, Kotlin and .NET MAUI alike. A process a push started
is ended with no move to the background, and what it leaves has to be the
sequence number its registrar last saw: the process after it would otherwise
continue from one an earlier process wrote, send a number the registrar
already holds, and be refused (RFC 3261 §10.3). So an account is kept, or
restored, before it registers.

On the way into the background each kept account is written down once more,
**before** the stack is told it is suspending, as `SipralAppLifecycle` does
for .NET MAUI and for the same reason: once told, a binding no longer counts
as bound and there is nothing to write. With a call up nothing is done: iOS
keeps a process with a call running, and a suspended stack would stop
refreshing the registration under it. The record kept is eight bytes of
Unix milliseconds and the opaque snapshot; how long it slept is the wall
clock's difference, since a monotonic clock does not survive the process. A
snapshot the stack refuses — another account's, a newer build's — is removed
so it is not tried again, and `restore` answers `false`.

The store itself is never reached from the thread that called, in Swift,
Kotlin or .NET MAUI alike, so a busy Keychain or Android Keystore never holds
the application's main thread. The registration is frozen where
it is asked for, which keeps the record true to the binding as it stood,
and handed to a writer of the lifecycle's own. Records for one key that
arrive while the writer is busy are merged into the last of them; a write
the store refuses is told (`storageFailed`, `failed`, `StorageFailed`) and
tried again after 1, 2, 4, 8, 16 and 32 seconds, then with the next record
handed over; `restore` reads a record still waiting rather than an older one
from the store; and `awaitWritten` waits for the writer, off the main
thread. On iOS the process is held awake a few seconds at most while the
writer finishes. `LifecycleTests` and `LifecycleCheck.kt` run it against a
store held busy and one that refuses twice: five records and the move to the
background handed over at once, one merged write once the store is free,
and the refused record written on the second retry.

In a process a push started, the account comes back `.restored` and its
next REGISTER continues the same `Call-ID` and sequence: the push's own
refresh (`PushKitBridge.handle`, RFC 8599 §4.1.3) is that REGISTER, and the
registrar reads it as the binding it is already holding rather than a
second registration of the same phone. `LifecycleTests` runs the whole of
it on macOS against a registrar on loopback: written down on the way into
the background, the first stack closed without unregistering, a new stack
whose account comes up `.restored` 90 seconds of wall clock later, and the
refresh confirming it with the first process's `Call-ID`, with a
time-to-ready; then three processes in a row, the second ended with no move
to the background, and a registrar that sees three sequence numbers, each
past the last; and a registration given up, then one refused, each leaving
nothing written. `KeychainSnapshotStore` itself ran in the iPhone sample on
the simulator, across a process that was ended (below).

### RFC 8599 push parameters

`Account::push(Push::new(provider, prid).param(…))` puts `pn-provider`,
`pn-param` and `pn-prid` on the `Contact` **URI** of every REGISTER — inside
the angle brackets, before any URI headers, which is where §19.1.1 puts URI
parameters and where §4.1.1 asks for these. `+sip.instance` stays outside the
brackets, where a header parameter belongs. Values that are not `pvalue` are
percent-escaped, as §8.7 requires: a base64 identifier carries `=`, and an
RFC 8030 identifier is a whole URL.

Two rules about where they must *not* go, and both are enforced rather than
documented:

- **Never on anything but a REGISTER.** §4.1: a UA "MUST NOT insert the SIP URI
  parameters ... in non-REGISTER requests in order to prevent the PNS
  information associated with the UA from reaching the remote peer". A
  `pn-prid` that leaks into an INVITE or a 200 hands the far end a token that
  wakes this device whenever it likes. The `Contact` a dialog uses and the
  `Contact` a REGISTER uses are two different renderings for exactly this
  reason.
- **Not on a de-registration.** §4.1.2: a REGISTER that removes the binding
  "MUST NOT insert the 'pn-prid' SIP URI parameter", and its absence is how the
  network is told to stop sending notifications for it. The provider and the
  parameter still go, so the network knows which subscription is being ended.

`+sip.pnsreg` (§4.1.4) is sent when the application says the device can wake
itself to refresh: `Push::wakes_itself`. Say so only for a process whose timers
run in the background: a suspended one has no timer, and a registrar told
otherwise stops sending the wake-ups it relies on.

**What the registrar says back** is `UserAgent::push_echo`, read from
`Feature-Caps` in the 2xx:

- `+sip.pns` naming the same service we asked for means another proxy will
  request notifications. Anything else — a different service, no indicator at
  all — means §4.1.1's "MUST NOT assume", and `accepted()` says `false`. Read
  it before relying on pushes: an application suspended with nobody to wake it
  stops ringing.
- `+sip.pnsreg` with a value is the network demanding to see a refresh at least
  that many seconds before the binding lapses (§4.1.4, a MUST). Our own
  thirty-second margin becomes a floor and the larger of the two wins, so the
  refresh moves earlier to meet it. A lead longer than the binding is a network
  contradicting itself, and the halfway floor answers it.

The refresh timer keeps running beside the pushes, so the binding stays alive
even when a wake-up is late (§4.1.4 has refreshing on a push alone as a SHOULD,
for a UA that advertised `+sip.pnsreg` and got no indicator back).

### Who sends the push

A SIP proxy on the path to the device sends it (RFC 8599 §1, §5.6.2): it keeps the
`pn-*` parameters from the REGISTER, and when an INVITE or a MESSAGE arrives for
that binding it asks the notification service to wake the device, holds the
request in its "SIP Request Push Bucket" (§5.2), and forwards it once the
woken device's refresh REGISTER has been accepted. How it talks to APNs or FCM,
and the credentials it needs to, belong to the notification service and are
outside the RFC (§5.1).

So a deployment that wants a sleeping device to ring needs, on the server side,
one of two things:

- **a proxy or PBX that implements the proxy half of RFC 8599** and holds the
  push credentials for the application — for APNs, a key or certificate tied to
  the team and topic that `pn-param` names; for FCM, the project's server
  credentials; or
- **a push gateway in front of any other PBX**: a proxy that plays that
  role and passes everything else through.

Keep the push credentials on that server, never on the device. `push_echo`
tells the application whether its registrar is one of the two: `+sip.pns`
naming the service asked for is the network saying it will send the pushes.

### The lab's push gateway

The second of the two is in this repository, so a whole wake-up can be run
against your own PBX on the first day: `interop/push-gateway`
(`sipral-push-gateway`, built from source), written from RFC 8599, its proxy
logic in `src/proxy.rs` with no socket or clock of its own and its tests
beside it. In front of one PBX it does what §5.6 asks — `+sip.pns` added to
a REGISTER that asks for pushes and to its 2xx, `+sip.pnsreg="121"` for a
device that wakes itself, a PURR in `+sip.pnspurr` (§6.2.1), 423 for a
binding too short to wake, 555 when told no other proxy could push; an INVITE
or a MESSAGE for such a binding held in the bucket while the device is pushed,
forwarded once the device's refresh is answered 2xx, and answered 480 when
the bucket timer runs out or the push fails, a CANCEL meanwhile answered 487;
a request inside a dialog whose target names a PURR held the same way
(§6.2.3); and a push to refresh a binding 120 seconds before it lapses (§5.5).

It also does what a PBX that knows nothing of push needs from it: the
REGISTER's `Contact` is given the gateway's address, keeping every URI
parameter, so the PBX sends the account's calls to the gateway, `pn-*` and
all, whether it rewrites `Contact`s (FreePBX's default) or not, and with no
`Path` (RFC 3327) support asked of it; the 2xx is given the device's own
`Contact` back. Every other `Contact` a device sends carries its own address
in one parameter, so what the PBX sends inside a dialog reaches the device
behind any NAT, with no dialog state kept. Everything a device sends goes to
the PBX. An `OPTIONS` from the PBX for a binding that asked for pushes is
answered 200 by the gateway itself: FreePBX qualifies every contact each
minute, and the answer keeps a sleeping phone available for the call a push
will wake it for.

What a push carries is `kind` (`call`, `message`, `dialog`, `refresh`),
`caller` (the held request's `From` URI, which `PushKitAdapter` reads),
`name` when the `From` has one, and `call-id` (the held request's, for
`announce_call`). `PushKitAdapter` reads `call-id` and `name` beside `caller`, and the
Swift push bridge announces with it whenever the push has one
(`Account.announce(caller:callId:)`); on Android, `TelecomBridge.pushArrived`
and `wakeForPush` take it as `callId` (`SipralAccount.announce(caller,
callId)`). A push whose payload names no caller — the decoder found none, or
returned empty fields for a seal that would not open — is announced on the
account alone (`caller` nil, or null on Android), not ended at once; one the
decoder could not read at all (it threw) still is.

**On APNs only an INVITE is pushed.** A VoIP push is the only kind that
reaches a VoIP application, and since iOS 13 one that reports no call to
CallKit gets the application terminated and, repeated, its VoIP pushes
stopped. So on APNs a MESSAGE or a request inside a dialog goes straight to
the device's last address, and no refresh push is sent: an iOS binding has to
be refreshed by the application itself while it runs, or registered long. On
FCM, whose high-priority data message carries no such rule, all four kinds
are pushed.

It is built for a trial network: UDP on both sides, one PBX, one device per
account and `pn-param`, its bindings and held requests in memory. In
production, use a proxy that implements RFC 8599 with TLS, or signalling
secured some other way (§13).

**What the lab proves**, with `scripts/lab.sh push`: the gateway in front of
the lab's Asterisk (`labuser-push`, set up as FreePBX sets up an extension),
the lab's own notification service beside it standing in for APNs and FCM,
and the C harness as the phone (`interop/harness-c`'s `run_push`). The
harness registers through the gateway and reads `+sip.pns="apns"` back with
`sipral_account_push_echo`, then sleeps as an application the system suspends
and then ends: the registration frozen (79 bytes), the stack destroyed, both
sockets closed. Asterisk calls the account; the gateway holds the INVITE and
pushes
`{"kind":"call","caller":"sip:anonymous@anonymous.invalid","name":"Anonymous","call-id":"…"}`.
Woken, the harness starts from cold on new sockets, thaws the registration
and announces the call; the refresh goes, the gateway releases the INVITE to
the new socket, and `SIPRAL_EVENT_KIND_CALL_ANNOUNCED` comes before
`SIPRAL_EVENT_KIND_INCOMING_CALL`, 13 ms after the cold start (21 October
2026). The call is answered with audio both ways. The lab runs it matched by
`Call-ID` alone and by the caller alone, a MESSAGE held and delivered after
the refresh, a push that is lost, and one answered past the bucket timer: the
caller gets 480, and the announced call is reported missing after twenty
seconds.

The senders for Apple and Google are in the
gateway (`src/apns.rs`: HTTP/2 to `api.sandbox.push.apple.com` or
`api.push.apple.com`, an ES256 provider token from the `.p8` key, `apns-topic`
the bundle with `.voip`, `apns-push-type: voip`; `src/fcm.rs`: the service
account's RS256 assertion traded for an access token, then a high-priority
data message to the HTTP v1 API), with HTTP/2 and HPACK written from
RFC 9113 and RFC 7541. Their request building and token signing are tested
against the documented formats, and `probe` checks each endpoint on its own.

### Device day: the gateway with real keys

What you create once, and keep outside the repository:

- **APNs** (Apple Developer, Certificates, Identifiers & Profiles): an App ID
  for the application with the Push Notifications capability; under Keys, a
  key with "Apple Push Notifications service (APNs)" enabled — for a build
  installed from Xcode, one for the Sandbox environment — downloaded once as
  `AuthKey_<KEYID>.p8`; its 10-character Key ID; the Team ID (Membership
  details). The application's `pn-param` is `<TEAMID>.<bundle id>.voip` and
  its `pn-prid` the PushKit token in hexadecimal (RFC 8599 §10).
- **FCM** (Firebase console): the Android application added to a project
  (its `google-services.json` goes into the application); under Project
  settings, Service accounts, "Generate new private key", a JSON file. The
  application's `pn-param` is the project ID and its `pn-prid` the FCM
  registration token (§11).

On a machine both the phone and the PBX reach — with `ca-certificates`
installed, since the senders check Apple's and Google's chains against the
system's store — first the keys alone, before any phone:

```sh
sipral-push-gateway probe apns --apns-key /secure/AuthKey_ABC123DEFG.p8 \
    --apns-key-id ABC123DEFG --apns-team DEF123GHIJ --topic org.example.app.voip
sipral-push-gateway probe fcm --fcm-service-account /secure/service-account.json
```

What a working key is answered with: from APNs a
refusal of the device token (`400 BadDeviceToken`, on the sandbox and on
production) rather than of the provider token (`403 InvalidProviderToken`,
what a key it does not know gets, a key made without the APNs service
included); from Google an access token, then a refusal of the registration
token (`400 INVALID_ARGUMENT`) rather than `401 UNAUTHENTICATED`.
`--apns-production` sends to production, for a TestFlight or App Store
build; the sandbox is the default. With the phone's own token as
`--device-token`, the probe pushes a call from `sip:probe@sipral.invalid`
that never comes: the push leg alone, which on the phone should raise the
call screen and then report the announced call missing twenty seconds later.
Then the gateway itself, in front of the PBX:

```sh
sipral-push-gateway run --pbx pbx.example.com:5060 --listen 0.0.0.0:5070 \
    --advertise <address the phone and the PBX reach>:5070 \
    --apns-key /secure/AuthKey_ABC123DEFG.p8 --apns-key-id ABC123DEFG \
    --apns-team DEF123GHIJ \
    --fcm-service-account /secure/service-account.json
```

The same values can come from `SIPRAL_APNS_KEY_FILE`, `SIPRAL_APNS_KEY_ID`,
`SIPRAL_APNS_TEAM` and `SIPRAL_FCM_SERVICE_ACCOUNT`; nothing of a key is
printed. The phone's account keeps the PBX as its registrar and its address
of record and names the gateway as the address its requests go to
(`registrar_address` in `sipral_account_config_t`), with the push parameters
above. The PBX needs no SIP setting changed, but a firewall in front of it
(FreePBX has one) has to let the gateway's address in. The gateway prints one
line per thing it does, the same lines the lab reads.

**Measured on 1 November 2026**, with real keys, the gateway in front of a
FreePBX, and an iPhone and an Android phone each registered through it with
its sample (`SipralPhone`, and the Android sample's push build, "The push
build" below):

- **The push leg alone.** With each sample's process ended, `probe
  --device-token` started the application. On iOS, the stack was registered
  0.15 s and the call on CallKit's screen 0.22 s after the launch; on
  Android, the call rang through the self-managed `ConnectionService` 0.9 s
  after the process started. Both reported the announced call missing
  twenty seconds later, as the probe's call never comes.
- **A call through the PBX.** Another extension called the phone's, its
  sample's process ended (and on Android the phone locked): the gateway
  held the INVITE and pushed, the woken phone's refresh was accepted, and the
  INVITE was released to it and matched to its screen. On iOS the call was
  answered and audio flowed both ways with no packet lost. On Android it rang
  0.9 s after the process started, `call_announced` before `incoming_call`.

## Android, run on an emulator

The Compose sample (`bindings/kotlin/android/sample`) and the telecom helper
under it run on an emulator, so an application's calls, holds, pushes and
network changes can be tried before a phone is at hand. What was seen on an
`android-36` arm64-v8a emulator, from both ends:

| | |
|---|---|
| Native load | `libsipral_jni.so` with `libsipral_ffi.so` as its `NEEDED`, loaded when the stack is first opened: within 40 ms of the tap on Register |
| Call setup | INVITE to 200 OK 26 to 111 ms on the wire; the tap on Call to the framework's `SET_ACTIVE` 240 to 650 ms |
| Media | G.722 both ways, held and resumed; keypad digits as RFC 4733 |
| Telecom | `CONNECTING`, `DIALING`, `ACTIVE`, `ON_HOLD`, `ACTIVE`, then `DISCONNECTED` with cause `LOCAL` for the phone's own hang-up and `REMOTE` for the far end's |
| A simulated push | `RINGING` through the framework before any INVITE, and the incoming-call notification (category `call`, importance high, a full-screen intent); declined, `REJECTED`; left alone, `MISSED` 20 seconds later, when the announcement's window ran out |

From Android 14 the user or the store decides on `USE_FULL_SCREEN_INTENT`.
Where it is refused, the call shows as a heads-up notification; "The store
build" below says how the sample checks it and asks.

To run it, from a checkout, with the APK built on a machine with
Docker (`scripts/package/android.sh --out out --accept-android-sdk-licenses`):

```sh
export ANDROID_HOME=~/Library/Android/sdk JAVA_HOME=/opt/homebrew/opt/openjdk
echo no | "$ANDROID_HOME/cmdline-tools/latest/bin/avdmanager" create avd -n sipral \
    -k "system-images;android-36;google_apis;arm64-v8a"
"$ANDROID_HOME/emulator/emulator" -avd sipral -no-window -no-audio -no-snapshot \
    -no-boot-anim -gpu swiftshader_indirect -tcpdump emulator.pcap &
adb wait-for-device
adb install out/sipral-sample.apk
adb shell pm grant org.sipral.sample android.permission.RECORD_AUDIO
adb shell pm grant org.sipral.sample android.permission.POST_NOTIFICATIONS
adb shell am start -W -n org.sipral.sample/.MainActivity
```

The far end is `bindings/kotlin/examples/Agent.kt` on the Mac's JVM, built
as `bindings/kotlin/README.md` says, with no registrar, and bound to the
Mac's LAN address rather than to loopback: its answer advertises the address
it is bound to, and 127.0.0.1 inside the emulator is the emulator's own.
`SIPRAL_REGISTRAR_ADDRESS` only picks that address:

```sh
SIPRAL_AOR=sip:agent@192.0.2.20 SIPRAL_REGISTRAR_ADDRESS=192.0.2.20:5060 \
    java -Djava.library.path=<shim dir> -cp <classes>:<coroutines jar>:<kotlin-stdlib.jar> \
    org.sipral.examples.AgentKt
```

It prints `listening on 192.0.2.20:<port>`. In the sample, the address of
record is any SIP URI, the registrar address is that `192.0.2.20:<port>`,
the registrar URI stays empty, Register, then call
`sip:agent@192.0.2.20:<port>`. The emulator's NAT carries the call out, and
symmetric RTP on the agent carries the media back. The agent hangs up a call
a minute after answering it, so hang up from the sample before then to see
the phone's own BYE. `adb shell dumpsys telecom` shows the framework's side,
and `emulator.pcap` the wire of `eth0`. An AVD created as above has `wlan0`
as well, whose address the sample binds: capture at the far end to see that
traffic.

**Through the lab's Asterisk.** The same APK registers with the lab's
Asterisk on another machine and calls
through it both ways. `scripts/lab.sh wasapi up` on the lab machine
publishes Asterisk on its LAN address, SIP on 5062 and RTP on 10000 to
10020. In the sample: address of record `sip:labuser-mobile@192.0.2.30`,
registrar address `192.0.2.30:5062`, registrar URI `sip:192.0.2.30:5062`,
auth user `labuser-mobile`, password `labpass`, Register; then call
`sip:9008@192.0.2.30:5062`, the lab's echo. For the other direction, on the
lab machine:

```sh
docker exec sipral-interop-asterisk-1 asterisk -rx \
    'channel originate PJSIP/labuser-mobile extension 9008@lab'
```

and the sample rings; Answer, and Hang up. `labuser-mobile`
(`interop/asterisk/pjsip.conf`) is the account for a phone behind a NAT.
What was seen, with the phone behind two of them, the emulator's and one on
the path to the lab:

| | |
|---|---|
| Register | REGISTER, 401, REGISTER with credentials, 200 OK inside one second; the binding Asterisk keeps is the NAT's public address and port |
| Outgoing, to 9008 | the tap on Call to the framework's `SET_ACTIVE` 700 ms; G.711 µ-law both ways |
| Incoming, from `channel originate` | INVITE to the NAT's public address and port, `SET_RINGING` in the sample and the incoming-call notification; the tap on Answer to `SET_ACTIVE` 200 ms; 1,449 packets each way over 48 seconds |

**Behind a NAT, configure one of two things.** On the PBX, `rewrite_contact`
and `rtp_symmetric` on the phone's endpoint, as `labuser-mobile` has them and
as FreePBX sets them for an extension: nothing on the phone is needed
(`docs/06-nat.md`, "The order that matters"). Or a STUN server on the phone,
which works with an account on Asterisk's defaults: the `Contact` and `c=`
then name the public address, and calls ran both ways with 2,555 packets each
way at 69 seconds and none lost (27 September 2026). The sample's account
screen takes a STUN server (and a TURN server, with ICE offered when one is
given), passed to `SipralClient.open`.

A NAT that filters by address and port lets the registrar in only while the
phone's own traffic to it keeps the way open. The registrar keep-alive does
that while the process runs (`docs/06-nat.md`, "Refresh"); a phone that has to
be reachable while idle is woken by a push (`SipralPush`, RFC 8599).
`NatTests.swift` and `NatCheck.kt` show the `Contact` and `c=` on the wire
under a controlled test.

### The store build

The sample is built for Google Play as well as for a debugger, and what a
store asks of it is in the code rather than in a list:

| | |
|---|---|
| Target API level | 37 (Android 17), the newest stable level in Google's SDK repository on 21 October 2026 (`platforms;android-37.2` is a minor release of it). Play has required 36 for new apps and updates since 31 August 2026 |
| A call in the background | `SipralCallService` in the telecom helper, a foreground service of types `phoneCall` and `microphone` (`FOREGROUND_SERVICE_PHONE_CALL`, `FOREGROUND_SERVICE_MICROPHONE`), from the moment a call rings (a push's announcement included, as `phoneCall` alone), is placed or answered until the last one ends; "Lifecycle on Android" below says when it starts and what Android 14 refuses it. Play asks each type to be declared in the Play Console with a video of the feature (support.google.com/googleplay/android-developer/answer/13392821) |
| Microphone | Asked at first launch (`RECORD_AUDIO`), shown again on the Readiness screen with the reason, and the system settings offered once Android stops asking |
| Notifications | `POST_NOTIFICATIONS` asked at first launch on Android 13 and later |
| A call over the lock screen | `USE_FULL_SCREEN_INTENT`, checked with `NotificationManager.canUseFullScreenIntent` on Android 14 and later; refused, the Readiness screen says what changes (the call is a heads-up notification and a locked screen stays dark) and opens `ACTION_MANAGE_APP_USE_FULL_SCREEN_INTENT`. Play grants it by default only to applications whose core function is calling or alarms, declared in the Play Console (support.google.com/googleplay/android-developer/answer/13392821) |
| Battery optimisation | Shown, never asked to be lifted: the sample does not hold `REQUEST_IGNORE_BATTERY_OPTIMIZATIONS`. Android's own table of acceptable exemptions lists a calling application that can use high-priority FCM messages as **not acceptable** (developer.android.com/training/monitoring-device-state/doze-standby, "Acceptable use cases for exemption"), and Play's Device and Network Abuse policy says "Don't bypass System power management unless eligible" (support.google.com/googleplay/android-developer/answer/9888379). The Readiness screen explains Doze and opens `ACTION_IGNORE_BATTERY_OPTIMIZATION_SETTINGS`, the list where the user decides |
| Background restriction, standby bucket | `ActivityManager.isBackgroundRestricted` and `UsageStatsManager.getAppStandbyBucket`, on the Readiness screen with what each means for a call |
| The password | Sealed with AES-256-GCM under a key the Android Keystore generates and never lets out (`SipralKeystoreBox`); the preferences file holds only ciphertext. Not `EncryptedSharedPreferences`, which AndroidX has deprecated |
| Backups | `allowBackup="false"` and data-extraction rules excluding everything from cloud backup and device transfer: the key that opens the password stays on the device, and so does everything else |

**Data safety, for the Play Console form.** What the sample collects and
where it goes, as built:

- **Stored on the device only:** the account (address of record, server,
  user name, the password sealed by the Keystore), the registration record
  (`SipralLifecycle`, sealed the same way), and the logs below in memory.
- **Sent to the user's own SIP server, and only there:** the account's
  REGISTER (user name, digest answer — never the password itself), calls
  (SIP signalling with the numbers dialled and the caller's, RTP audio from
  the microphone). To the STUN or TURN server the user names, if any: STUN
  Binding requests, and, through TURN, the call's audio.
- **Shared only when the user taps Share log:** the diagnostics bundle below,
  through the system share sheet, to whatever the user picks. It carries IP
  addresses and the address of record; never a password.
- **Nothing to the developer, no analytics, no advertising identifier, no
  crash reporter, no third-party SDK beyond AndroidX and Kotlin.**
- In the form's terms: personal info (user IDs, the SIP address), audio
  (voice, in calls), app activity (call logs, in the bundle only when
  shared); all of it "processed ephemerally" or "stored on device", none of
  it collected by the developer; encrypted in transit when the account uses
  TLS and SRTP, which is the server's choice, not the sample's.

**Diagnostics.** The Diagnostics screen keeps, in memory, the sample's own
event log (5,000 lines) and the stack's log (20,000 lines, `DEBUG`, or
`TRACE` with every SIP message when switched on; pseudonymised by the stack,
or with real addresses and numbers when the diagnostic trace is switched on
for comparing with a PBX's log). **Share log** writes one zip under the
cache and hands it to the share sheet through a `FileProvider` limited to
that directory: `README.txt` (application and variant, device, Android
release, process start, every readiness fact), `events.txt`,
`stack-log.txt`, `diagnostics.json` (the decision record of every call the
stack holds, `docs/14-diagnostics.md`, with real addresses), `state.txt`
(the stack's redacted state snapshot) and `logcat.txt` (this application's
own logcat, which is all Android shows an application). Every line carries
the phone's wall clock with its offset. Before a byte is written, `EvidenceBundle` removes every value of the
account's two passwords (four characters or longer) and the value of every
`Authorization` and `Proxy-Authorization` header, wherever it sits in a
line; the stack never logs credentials in the first place
(`docs/17-observability.md`), so this is the second line, for text from
anywhere else. `EvidenceTest` holds it to that on the JVM.

**Release build.** `scripts/package/android.sh --release` builds the
sample's store artefacts unsigned in the build image, and
`scripts/package/android-sign.sh` signs them on the machine that holds the
key, so the key never enters the image or the machine the image runs on:

```sh
scripts/package/android.sh --out out --accept-android-sdk-licenses --release [--with-opus] [--version-code N]
# on the machine with the key; the four variables come from the environment
export SIPRAL_ANDROID_KEYSTORE=... SIPRAL_ANDROID_KEYSTORE_PASSWORD=... SIPRAL_ANDROID_KEY_ALIAS=... SIPRAL_ANDROID_KEY_PASSWORD=...
scripts/package/android-sign.sh --in out
```

The variant is in every name: `sipral-sample-release.apk` and `.aab` carry
natives without Opus (version name `1.2.3`), `sipral-sample-opus-release.apk`
and `.aab` natives with it (`1.2.3-opus`); the version code is the
workspace version times ten plus one for Opus (`102030`, `102031`), and
`--version-code` overrides it for an upload that needs a higher one.
`android.sh` checks the release APK and the bundle as it checks the debug
APK, and for what a store asks besides: not debuggable, target API level
37, every 64-bit native's LOAD segments aligned to 16 KB and the APK's
uncompressed libraries on 16 KB boundaries (Play has asked 16 KB page
support of apps targeting Android 15 and later since November 2025), and
the bundle unsigned. `android-sign.sh` aligns the APK (`zipalign -P 16`),
signs it with v2 and v3 signatures and verifies it, and signs the bundle
with `jarsigner`, which is how Play expects an upload to be signed.
`--new-test-keystore DIR` makes a throwaway upload key with random
passwords (the directory 0700, the files 0600, refused inside the
repository). A key Play has seen on a first upload stays that listing's
upload key, so give a listing meant to last your own key, not a
test one. The sample built this way is in Google Play's internal testing
since 16 November 2026.

### Lifecycle on Android

The Kotlin layer carries what `docs/16-lifecycle.md` and "C3" above
describe, as the .NET MAUI layer does:

| | |
|---|---|
| `SipralClient.suspending()`, `resumed()`, `interfaceLost()`, `nameResolutionLost()`, `coldStart()` | `sipral_stack_suspending`, `_resumed`, `_interface_lost`, `_name_resolution_lost`, `_cold_start` |
| `SipralAccount.freeze()`, `thaw(snapshot, asleepMs)`, `timeToReadyMs`, `pushEcho` | `sipral_account_freeze`, `_thaw`, `_time_to_ready`, `_push_echo` |
| `SipralLifecycle(store)` | every registration a registrar accepts for a kept account written down with the wall-clock time, so the record never trails the sequence number the registrar last saw; `enteredBackground()` writes each down once more and then calls `suspending()`; `enteredForeground()` calls `resumed()`; `restore(account, key)` thaws with how long the record sat; the store written on the lifecycle's own thread, never the caller's, and `awaitWritten(timeoutMs)` to wait for it |
| `wakeForPush(client, account, bridge, lifecycle, key, caller)` | the cold start after a push, in order: `coldStart()`; the record thawed (`RESTORED`, the same `Call-ID`, nothing sent); `TelecomBridge.pushArrived`, so the call rings before anything crosses the network, whose announce sends the REGISTER that confirms the binding; a registration from the beginning only when there was no record |
| `SipralKeystoreStore` (Android) | the records, each sealed by `SipralKeystoreBox` in the application's private preferences; one that cannot be opened reads as absent |
| `SipralAppLifecycle(application, lifecycle)` (Android) | `enteredBackground()` when the application's last activity stops (not for a configuration change), `enteredForeground()` when one starts again. `suspendInBackground = false` writes the records and tells the stack nothing, for an application with no push service that wants to refresh for as long as Android lets it run |

`FreezeCheck.kt` and `LifecycleCheck.kt` run all of it on a JVM over real
stacks and a loopback registrar (`scripts/check.sh --only kotlin`): a
registration written down on acceptance and on the way into the
background, `suspending` reporting one binding no longer counted as live, a
second client woken by a push ten minutes later (on the injected wall
clock) showing the call before anything else, carrying the binding on with
one REGISTER on the same `Call-ID`, and ready 22 ms after its cold start;
with no record, a new binding.

**The call's foreground service and a push, in order.** `SipralCallForeground.follow`
starts `SipralCallService` as soon as a call rings — a push's announcement
included, before its INVITE — or is placed (the framework's `REQUESTED`),
keeps it while a call rings, dials, is active or held, starts it again as
the shown call moves on (so its notification and its types follow, and a
microphone granted mid-call is added), and stops it with the last call. A
process a push started is otherwise cached, and Android's freezer stops it
about ten seconds after the push (`ActivityManager: freezing <pid>`): the
announcement's twenty seconds, the caller's CANCEL and the user's decline
would then never be acted on, and the call would ring until dismissed. The
order:

1. The application wires the bridge and calls `SipralCallForeground.follow`
   before anything announces a call, in the process the push started too:
   the service has to be started while the push's exemption lasts.
2. A push arrives (high-priority FCM); the process may be cold. The handler
   calls `wakeForPush`: `TelecomBridge.pushArrived` reports the call to the
   framework, which rings it, and announces it, whose REGISTER carries the
   registration on. The call is `RINGING`, and `SipralCallForeground` starts
   the service at once, of type `phoneCall` alone, with the application's
   `OngoingCallUi` notification for a ringing call (the incoming-call one).
   `phoneCall` is the type a ringing call needs and the one Android lets a
   background process start: a high-priority FCM message is an exemption
   from the background-start rule, and `phoneCall` (granted with
   `MANAGE_OWN_CALLS`) is not a while-in-use type. `microphone` is: from the
   background Android 14 refuses such a service outright (`SecurityException`)
   and earlier releases start it without the microphone
   (developer.android.com/develop/background-work/services/fgs/restrictions-bg-start,
   "Restrictions on starting foreground services that need while-in-use
   permissions"). A message Android downgraded to normal priority is no
   exemption: the start is refused with `ForegroundServiceStartNotAllowedException`,
   logged, and the call rings for as long as Android lets the process run;
   read `RemoteMessage.priority` before relying on it.
3. While it rings, the process stays: the INVITE is matched to the
   announced call (and the caller is sent 180 Ringing, the framework
   having shown the call), or the announcement's twenty seconds run out
   (`ANNOUNCED_CALL_MISSING`), or the caller cancels, or the user declines.
   Each of the last three ends the call, and with no other call the service
   stops.
4. The user answers on the full-screen activity or the notification: the
   application is visible, or the start comes from a notification the user
   touched, both exemptions for while-in-use permissions. The answer
   reaches `TelecomBridge.answer`, the call goes `ACTIVE`, and
   `SipralCallForeground` starts the service again, now with `phoneCall`
   and `microphone`, and the ongoing-call notification. The service is
   never let go between ringing and answered.
5. Answered from a headset, a car or a watch with the phone locked, the
   application is not visible: the service goes on as `phoneCall` alone if
   the system refuses `microphone`, and says so in the log; the far end
   then hears silence until the application is opened.
6. The last call ends: the service stops. A call that ends while the
   service is still being started is shown once, ended, before the service
   leaves: Android ends a process whose service, asked for with
   `startForegroundService`, stops before entering the foreground.

A second call that rings beside one already placed or answered leaves the
service on that one, `microphone` kept; its incoming-call notification is
the application's own. `SipralCallForeground.NOTIFICATION_ID` is the
service's notification id. The service's notification is the one that rings;
the application posts its own under that id only when
`SipralCallForeground.awaitShown(id)` answers false, which is when Android
did not let the service start. Posting it as well silences the call: Android
mutes a ringing notification posted again within a second, together with the
ring already playing. `SipralCallForegroundTest` (`:telecom:testDebugUnitTest`) runs the
order above on a JVM: a pushed call held as `phoneCall` from its
announcement until its INVITE never comes, answered with the microphone
added, cancelled, declined, a second call ringing beside an answered one, a
call ended while its service starts, a start Android refuses, and a
follower cancelled while a call rings.

### Two telecom adapters

The telecom helper puts calls in front of Android's telecom framework in
one of two ways, both over the same `TelecomBridge`, so the SIP side, the
push order above and everything an application builds on the bridge behave
the same whichever carries the calls:

| | `ConnectionService` | Core-Telecom |
|---|---|---|
| Classes | `AndroidTelecomPlatform`, `SipralConnectionService`, a `SipralConnection` per call, the account from `SipralTelecom.registerAccount` | `CoreTelecomPlatform` over Jetpack's `androidx.core:core-telecom` 1.0.1: `CallsManager.addCall`, a `SipralCoreCall` per call over its `CallControlScope` |
| What it drives | a self-managed `ConnectionService`, on every release from Android 8 | the platform's transactional call API from Android 14 (`TelecomManager.addCall`); below that, a `ConnectionService` of Jetpack's own |
| A ringing call's screen | `Connection.onShowIncomingCallUi`, then `IncomingCallUi` | as soon as the call is added, `CoreIncomingCallUi`, which posts a `Notification.CallStyle` within five seconds |
| The framework's hold | `onHold`, held at once (two seconds, or the connection is disconnected) | `onSetInactive`, the call's device let go before the callback returns (five seconds for each callback) |
| The application's answer, hold, resume | `setActive`, `setOnHold` | `answer` (an incoming call's first activation), `setActive`, `setInactive`: transactions the framework may refuse. A call never let go active is ended on both sides, a refused resume holds the SIP call again, a refused hold resumes it |
| The far end's hold | `EVENT_CALL_REMOTELY_HELD` and `_UNHELD` | not shown: the API has no counterpart |
| Call focus | `onConnectionServiceFocusLost` and `Gained` | none; the framework holds a call whose audio it takes |
| Routes and mute | `CallEndpoint` (Android 14+) or `CallAudioState`, `onMuteStateChanged` | `availableEndpoints`, `currentCallEndpoint`, `isMuted`; a choice goes through `requestEndpointChange` |
| How a call ends | the eight `TelecomDisconnect` causes | the four a transactional disconnect takes: busy and answered elsewhere are sent as `REMOTE`, cancelled and error as `LOCAL`, each with the bridge's own name as the reason `dumpsys telecom` shows |

Either way `SipralTelecom.callRoutes` holds each live call's routes and mute
(`SipralCallRoutes`, which `SipralCallAudio` follows), `SipralCallForeground`
holds the `phoneCall` foreground service with its call-style notification,
which Core-Telecom asks for as well, and `SipralCallService`'s Hang up
reaches the bridge. The helper's AAR depends on Core-Telecom whichever an
application uses, so its manifest also merges in Core-Telecom's own:
Jetpack's `ConnectionService` (used below Android 14), a receiver for the
microphone's mute, `MODIFY_AUDIO_SETTINGS`, and `BLUETOOTH_CONNECT`, a
runtime permission from Android 12 that, granted, lets Core-Telecom name
every connected headset rather than only the active one; the sample does
not ask for it.

**Which to choose.** `SipralTelecomAdapter.preferred(sdk)`, the sample's
"Automatic", is Core-Telecom from Android 14 (API 34) and the
`ConnectionService` below it. From 14 Core-Telecom drives the transactional
API, the one the platform documents for calling applications: API 37
deprecates `PhoneAccount.CAPABILITY_SELF_MANAGED`, the capability the
`ConnectionService` stands on, with "VoIP applications that want to
integrate with the Telecom framework should transition to the new Telecom
VoIP APIs which are wrapped by the CoreTelecom Jetpack Library". Below 14,
the helper's `ConnectionService` adds call focus and the far end's hold. An
application that wants the other one constructs the
other platform; the sample's account screen offers Automatic,
ConnectionService and Core-Telecom, read at Register (and `telecom` in the
debug build's account file).

**Measured with Core-Telecom on 22 October 2026**, on Android 16 and 17
emulators:

| | What was seen |
|---|---|
| A call | created by `TelecomServiceImpl.addCall` and moved by transactions, each `SUCCESS`; `SET_ACTIVE` 234 ms after the call was created; Hold and Resume from the sample; 4,957 packets sent and 4,956 received by the far end over 134 s |
| A cellular call over it | the framework's `REQUEST_HOLD`, the sample's audio paused 46 ms later and the cellular call answered 12 ms after that: the device is let go before the other call has the audio. Resumed, audio back in 114 ms |
| A simulated push, no INVITE | ringing 15 ms after the push, the call-style notification 148 ms after it; left alone, `MISSED` when the announcement's window ran out; Decline in the notification, `REJECTED` |
| A call from the lab's Asterisk | ringing 15 ms after the INVITE; answered in the notification, held, resumed and hung up from either end, each with its own cause |
| A push, then its INVITE 3.7 s later | one call in the framework, created by the push and matched by `call_announced` |
| The `ConnectionService` on the same build | the same calls, chosen on the account screen |

### An attended transfer on the system's call screen

Both bridges show an attended transfer (RFC 5589 §7) as the system shows
any second call: the first call held, the consultation as one more call
of the same person, each with its own entry on the call screen.

| | iOS (`CallKitBridge`) | Android (`TelecomBridge`) |
|---|---|---|
| Consult | `CallKitAdapter.startConsultation(holding:callee:dial:)`: one transaction of `CXSetHeldCallAction` and `CXStartCallAction`, then `Call.consult(target:)`, bound with `bindConsultation(uuid:to:holding:)` | `consult(id, target)`: the call held, the second call asked for with `placeOutgoingCall`, placed from the first with `SipCalls.consult` once its connection exists |
| Transfer | `handleTransfer(uuid:)`, from the application's own button: CallKit has no transfer action | `transfer(id)`, from the application's own button |
| Success | the stack hangs the first call up once the far end reports the new call up, and the party consulted hangs up the call its `Replaces` took over: both are reported ended | the same; the first call leaves the framework as ended locally |
| Cancel | ending the consultation asks the system to take the first call off hold (`CallKitProviding.requestUnhold(uuid:)`, a `CXSetHeldCallAction`) | ending the consultation sets the first call active and resumes it |
| A failed transfer | both calls as they were; the first is taken off hold only once the consultation has ended too | the same |

The consultation is placed by `sipral_call_consult` from the account the
first call is on, with the library running its audio as for any call; once
up the stack reports it `CONSULTING`, and refuses a second consultation from
the same call or one from the consultation itself. A party consulted accepts
a `Replaces` from its own call's far end by default and answers any other
with 403 (RFC 3891 §3). The loopback tests hold that and the cancel;
`TelecomCheck.kt` runs the success path.

### Measured on the emulator

On 21 October 2026, on an Android 16 emulator, the sample registered with a
live FreePBX 16 through two NATs, over UDP with no STUN server, and called
another Sipral client both ways. A debug build takes its account from a file
written into the application's own storage with `run-as` (`AccountImport`,
debug builds only), so a scripted run never types a password over `adb`.

**Registration and media.** Registered in about 0.35 s; the PBX's OPTIONS and
INVITEs reached the phone through both NATs, and media flowed both ways from
the first second: against a PBX set up the way FreePBX sets up an extension
behind a NAT, nothing on the phone is needed. For a peer that does not latch,
give the phone STUN (`SIPRAL_NAT_STUN`) or TURN with ICE.

**Network changes, mid-call.** The
telecom helper's `SipralNetworkMonitor` follows Android's default network
and calls `networkChanged`; every call the stack then asks to move is
offered on the new address with a re-INVITE (`moveMedia`).

| | What happened | Audio back |
|---|---|---|
| Wi-Fi off, mobile data on | the call moved to the mobile network 1.3 s after the command, REGISTER on the same `Call-ID` with the new `Contact` | after a gap of 0.96 s at the phone and 1.0 s at the far end |
| Wi-Fi on again | the call moved back in one step once Android had validated Wi-Fi | no gap over 400 ms at either end |
| Mobile data off while on Wi-Fi | nothing: not the default network | no gap |
| No network at all, then mobile data on | the registration `unverified` while there is none; the network back, the call moved and the account registered 0.3 s later | 0.3 s after the network came back |
| Airplane mode on, then off | the same, the mobile network first and Wi-Fi after it | 0.3 s after the mobile network came back; the move to Wi-Fi with no measurable gap |

Idle, with no call, each move re-registered within 0.3 s of Android
reporting the network.

**Process death and a push.** The sample
writes its registration down (`SipralLifecycle`, `SipralKeystoreStore`) on
every acceptance and when it goes to the background, and a simulated push
is `adb shell am broadcast -a org.sipral.sample.SIMULATE_PUSH -n
org.sipral.sample/.PushReceiver --es caller sip:170@<pbx>` (the receiver is
protected by `android.permission.DUMP`, which the shell holds and no
installed application can); `--es call-id <Call-ID>` beside it passes the
held INVITE's `Call-ID` as a push gateway's payload does, and the sample
announces with it (`TelecomBridge.pushArrived(..., callId)`).

| | Push to ringing | Ready |
|---|---|---|
| Killed in the background (`am kill`, after `suspending`) | the call ringing 1.1 s after the process started | 679 ms after the cold start; the REGISTER continued the same `Call-ID` and sequence |
| Crashed in the foreground (`am crash`) | ringing 1.66 s after the process started | 386 ms after the cold start, from the record written on the last acceptance |

An application the user has force-stopped receives broadcasts and FCM messages
again once the user opens it; that is Android's rule for every application.

**Being reachable in the background: use a push.** An Android phone is
reachable while the application is on screen or holds a call, and through a
push in the background. Android freezes a cached process within seconds
(`isFrozen=true` in `dumpsys activity processes`), and Doze cuts an idle
application's network, for every application. With a push:

- the frozen process is thawed, and the announce's REGISTER was answered
  0.36 s after the push; in Doze, with the temporary allowlist a high-priority
  FCM message grants, 0.17 s; in the `restricted` standby bucket, 0.36 s;
- the INVITE that follows rings on the screen the push raised. Have the push
  carry the `Call-ID`, or name the caller as the INVITE's `From` will: FreePBX
  writes its own address as the host (`sip:170@<pbx address>`);
- a PBX that qualifies its contacts, as FreePBX does, offers calls to the
  phone again once its next OPTIONS is answered. A gateway that answers OPTIONS
  for the sleeping phone, as `interop/push-gateway` does, keeps the contact
  available throughout; `qualify_frequency` is the PBX's setting for it.

While the process runs, give the account a 25-second keep-alive
(`keepaliveMs`, a double CRLF to the registrar, `docs/06-nat.md` "Refresh"),
as the sample does, for the NATs of mobile networks.

**The microphone permission.** Refused at the start of a call, the foreground
service runs as `phoneCall` alone and RTP goes on both ways, silence from the
phone. Granted mid-call, the microphone opens at the next Hold and Resume, and
the service's types grow to `phoneCall` and `microphone`. Revoked while the
process runs, Android ends the process, and the next launch asks again.

**The full-screen intent.** Allowed, a push with the screen off wakes the
screen; refused, the call is a notification, and the Readiness screen says so.

**The diagnostics bundle** was searched for the account's password and for any
`Authorization` header with a value, with the diagnostic trace on: neither is
in it, in any file.

**With Opus** (`android.sh --release --with-opus`), the sample negotiated Opus
with another Sipral client: 1,458 packets from the phone and 1,483 to it in 35
seconds, none lost.

### On a real Android phone

On an Android phone against a FreePBX (30 October 2026): registration over
UDP, calls with digits both ways through the self-managed `ConnectionService`,
and a refused call reported with its reason; then a push that woke the ended
application ("The push build" below). For 1.3, thirty minutes registered and
idle with the screen off cost about 1.3 mAh by the system's own battery
statistics.

Before you ship, walk your own application through this list on a phone. The
sample answers each step, and its **Diagnostics → Share log** holds the
timings.

1. **Permissions.** The microphone, then notifications (Android 13 and later);
   "Calls over the lock screen" allowed.
2. **Register over UDP, TCP and TLS**, whichever your PBX offers.
3. **Calls both ways, screen on.** Both directions heard; the foreground
   service of types `phoneCall` and `microphone`.
4. **Locked phone, incoming, through a push.** The screen lights and the call
   shows over the lock screen.
5. **A cellular call over yours.** Answer it, end it, resume yours: the far end
   hears hold, then audio both ways.
6. **Routes.** Earpiece, speaker, a wired headset, a Bluetooth headset and
   Android Auto, each connected mid-call; the headset's button.
7. **Another application's audio** started during a call.
8. **Wi-Fi to mobile data mid-call**, and back.
9. **Process death.** `adb shell am kill <application>` in the background,
   then a push: ringing within two seconds, the registration carried on.
10. **Doze.** Overnight, or `adb shell dumpsys deviceidle force-idle`, then a
    push.
11. **Android 8**, if you support it: audio over `AudioRecord` and
    `AudioTrack`.
12. **Both telecom adapters**, if your application offers the choice:
    `adb shell dumpsys telecom` names the one in use.

### The push build

The sample is built with Firebase Cloud Messaging when it is given a
Firebase project's `google-services.json` for `org.sipral.sample`, which
never goes in the repository:

```sh
./gradlew -Psipral.repo=<the Maven directory android.sh wrote> \
    -Psipral.googleServices=/secure/google-services.json :sample:assembleDebug
```

(or the file beside `sample/build.gradle.kts`, which git ignores). The
project's values go into the resources Firebase initialises itself from,
with no Google Services plugin, and `src/fcm` is compiled in: `FcmTokens`
asks for the registration token when the process starts, `FcmService`
takes a new one (`onNewToken`) and the gateway's data messages
(`onMessageReceived`). The token and the project are RFC 8599's `pn-prid`
and `pn-param` on every REGISTER (`SipralPush("fcm", token, project)`),
kept in the application's preferences so a process a push started
registers with them at once; a new token registers the account again, after
the call in progress if there is one. A push of `kind` `call` is
`Phone.pushArrived` with its `caller` and `call-id`, as the simulated one
is; `message`, `dialog` and `refresh` refresh the binding, after which the
gateway releases what it held. The Phone tab shows the token's start and
what the registrar promised. Without the file, nothing of Firebase is
resolved and the build is the one `android.sh` checks; why Firebase stays
out of every published artefact is in `THIRD-PARTY-NOTICES.md`.

**On an Android phone, 1 November 2026**, the push build registered through
the gateway in front of a FreePBX: the REGISTER
carried `pn-provider=fcm`, the gateway added `+sip.pns` and the phone read
"registrar promised pushes". With the sample's process killed
(`am kill`, nothing of it running), `sipral-push-gateway probe fcm
--device-token <the phone's token>` started it: the stack opened 224 ms
later, the call rang through the self-managed `ConnectionService` 0.9 s
after the process started, and the registration was carried on from the last
process's record and ready 1.1 s after it started.

## The Swift package on iOS

`scripts/package/xcframework.sh --out DIR` builds `DIR/CSipral.xcframework`
— macOS (arm64 and x86_64), iOS device (arm64) and iOS Simulator (arm64 and
x86_64) — and prints `DIR/spm/Package.swift` over it: the whole `Sipral`
module from `bindings/swift/Sources/Sipral`, CallKit and PushKit bridges
included, on a `binaryTarget` instead of the source target, with the
package's test suite beside it. Every slice is built for iOS 15.0 and macOS
12.0 and later, the two minimums `scripts/package/apple.sh` sets once and
the printed `platforms:` line repeats, and the script reads every object in
each archive — libopus's too, in the `--with-opus` variant, which cmake would
otherwise build for the Mac's own SDK — and fails on one built for a newer
release. What an application adds is the repository's root
`Package.swift`, the same module over the zip of that XCFramework a release
carries as an asset, by URL and checksum (`scripts/package/xcframework.sh
--release`, `docs/11-testing.md`, "Releasing"). `bindings/Package.swift` itself stays the
macOS and Linux package the gate and the lab build: its tests link the
library `cargo` leaves in `target/release`, which is a macOS or Linux
library and nothing an iOS target can link. So the suite runs on iOS
against the artefact an application would ship with:

```bash
scripts/package/xcframework.sh --out /tmp/sipral-xcf --dry-run
UDID=$(xcrun simctl create sipral-test "iPhone 17" com.apple.CoreSimulator.SimRuntime.iOS-26-5)
cd /tmp/sipral-xcf/spm
xcodebuild test -scheme Sipral -destination "platform=iOS Simulator,id=$UDID"
xcrun simctl delete "$UDID"
```

The same directory answers `swift test` for the macOS slice.

**A call from the simulator to a peer on the Mac.** The simulator shares
the Mac's network stack, so a peer listening on the Mac's loopback is
reachable from it with no registrar in between. `SipralLabAgent` is that
peer: built by `swift build` in `bindings/`, run with no registrar, it
answers, echoes every frame, hangs up on `#`, and prints what it saw.
`HostPeerCallTests` places the call when `SIPRAL_PEER` names the agent, and
is skipped, saying why, when it does not; `xcodebuild` passes a test process
every `TEST_RUNNER_<NAME>` variable as `<NAME>`:

```bash
cd bindings && swift build
SIPRAL_REGISTRAR_ADDRESS=127.0.0.1:5060 .build/debug/SipralLabAgent &   # prints "listening on 127.0.0.1:<port>"
cd /tmp/sipral-xcf/spm
TEST_RUNNER_SIPRAL_PEER=127.0.0.1:<port> xcodebuild test -scheme Sipral \
    -destination "platform=iOS Simulator,id=$UDID"
```

**Through the lab's Asterisk.** The same test registers first when
`SIPRAL_REGISTRAR` names a registrar URI, with `SIPRAL_AOR`,
`SIPRAL_AUTH_USER` and `SIPRAL_AUTH_PASSWORD`, and calls `SIPRAL_TARGET`
instead of the agent, hanging up itself once the echo is heard.
`testCallFromThePeerThroughTheRegistrar` is the other direction: with
`SIPRAL_WAIT_INCOMING_SECONDS` as well, it registers, waits that long for a
call, answers it, and hangs it up once its audio has come back. Both are
skipped, saying which variable is missing, without them. Against the lab
brought up with `scripts/lab.sh wasapi up` at 192.0.2.30, from a Mac whose
address on the way there is 192.0.2.41:

```bash
export TEST_RUNNER_SIPRAL_PEER=192.0.2.30:5062 TEST_RUNNER_SIPRAL_LOCAL_HOST=192.0.2.41 \
    TEST_RUNNER_SIPRAL_REGISTRAR=sip:192.0.2.30:5062 \
    TEST_RUNNER_SIPRAL_AOR=sip:labuser-mobile@192.0.2.30 \
    TEST_RUNNER_SIPRAL_AUTH_USER=labuser-mobile TEST_RUNNER_SIPRAL_AUTH_PASSWORD=labpass \
    TEST_RUNNER_SIPRAL_TARGET=sip:9008@192.0.2.30:5062 TEST_RUNNER_SIPRAL_WAIT_INCOMING_SECONDS=60
xcodebuild test -scheme Sipral -destination "platform=iOS Simulator,id=$UDID" \
    -only-testing:SipralTests/HostPeerCallTests/testCallToThePeerNamedBySipralPeer
xcodebuild test -scheme Sipral -destination "platform=iOS Simulator,id=$UDID" \
    -only-testing:SipralTests/HostPeerCallTests/testCallFromThePeerThroughTheRegistrar &
# once it prints "waiting", on the lab machine:
docker exec sipral-interop-asterisk-1 asterisk -rx \
    'channel originate PJSIP/labuser-mobile extension 9008@lab'
```

What that showed:

| | Outgoing, to 9008 | Incoming, from `channel originate` |
|---|---|---|
| Register, REGISTER to the 200 after the challenge | 142 ms | 139 ms |
| Call set up | confirmed 98 ms after the INVITE, the 401 and the second INVITE included | confirmed 119 ms after the INVITE arrived |
| Media | the simulator's tone heard back from the echo | the same |
| Ended | BYE from the simulator, 200 OK, no channel left | BYE from the simulator, 200 OK, no channel left |

A dialog stays on the path its INVITE took, whatever port the server's
`Contact` names behind a port mapping (`DialogFlowTests`): the BYE reaches the
server that answered.

On 15 November 2026 the whole suite, 245 tests, passed on the iOS
simulator, run from the distribution package `xcframework.sh` prints.

**What to test in the simulator, and what on a phone.** The simulator runs
the calls, the audio, the lifecycle and the bridges. It accepts no
third-party `CXProvider`, so test an application's CallKit actions there as
`CallKitAdapterTests` does, by handing CallKit's own action
classes to the adapter's `CXProviderDelegate` methods: Answer answers
a call left ringing by `SipralStack.takeIncomingCall` and the caller sees the
200 OK, a second Answer fails, Hold and resume reach the caller as
re-offers, a keypad digit arrives as DTMF, and End reaches it as a BYE.
Test the push half of `C2` through `PushKitBridge` and a `VoipPush` value.
The system's call screen and a VoIP push are seen on a phone, with the
`aps-environment` entitlement a provisioning profile gives.

**What an application has to know.** A call shown to a person before it is
answered is taken with `takeIncomingCall`, not `answerCall`, so that
CallKit's Answer is its one answer. Binding a call to `CallKitBridge` takes
nothing away from the application: `Call.events()` hands every caller a
stream of its own, and every stream gets every event, in order, so the
bridge's reader and the application's own loops over the same call each see
all of them. A reader sees what is raised from the moment it takes its
stream, not before, so the application takes it before the action it wants
to see the outcome of — `takeIncomingCall`, then `events()`, then the
answer. The one thing handed to a late reader is the end: every stream
finishes right after the call's `CALL_ENDED`, and one taken after that gets
that event and finishes, which is how a call the caller gave up on before
it was bound is still reported ended to CallKit instead of left ringing.
`Call.dtmf()` and `Media.frames()` work the same way; a reader that falls
behind drops its own oldest items (past 4096 events or digits, and past 50
frames — one second at 20 ms — unless it asks for another number) and
never slows the others.

### A network with IPv6 only

A phone on a network with IPv6 only reaches an IPv4-only operator through
the network's NAT64; Apple reviews applications on such a network. The
library keeps working in IPv4 there, and the Swift package translates at
its sockets:

- The stack's socket, and every media socket with no `bindHost`, binds
  every address of both families. An IPv4 peer is sent to as before; when
  IPv4 has no route from here, the datagram goes to the peer's address
  inside the network's NAT64 prefix, and one received from inside the
  prefix is reported from the IPv4 address it carries (RFC 6052).
- The prefix is asked of the network's DNS64 server, as the answer for
  `ipv4only.arpa` reveals it (RFC 7050), only when IPv4 has no route to a
  server; the answer is kept a minute and forgotten on `networkChanged`.
- There the stack names itself `192.0.0.4` (`Nat64.hostAddress`), from the
  range RFC 7335 keeps for this and the address Android's 464XLAT client
  takes. The operator sees a client behind a NAT, as behind any other: its
  answers follow the source of the requests (`rport`) and, without STUN,
  media follows the source of the packets. With `stunServer`, the address
  STUN reports through the NAT64 is the IPv4 one the operator can reach.
- SIP over TCP or TLS goes through Network.framework, which reaches an
  IPv4 address through the NAT64 itself; a connection made that way is
  named `192.0.0.4` too.

On Android the system does the same below the application: 464XLAT gives
the phone an IPv4 address on such a network, and the Kotlin layer needs
nothing of its own.

## C4 — the device taken away and given back

`C4` is the device taken away and given back mid-call: by an incoming
cellular call, by a Bluetooth headset connecting mid-sentence, by a car taking
over routing, by the operating system reclaiming the session. The call
survives all of it. Each platform delivers
the signal in a layer of its own, and that layer is where it is handled:
`Media` in
every binding keeps its own frame clock and sends silence when nothing is
queued, so a gap in the device is a gap in the sound, never in the RTP
stream, and the far end, its NAT and its RTP timeout see a call that is still
there. A hold the platform asks for is carried to the far end as a re-INVITE,
the same one the application's own hold sends.

### Android

`org.sipral.telecom.CallAudio` (in the JVM library, tested on a plain JVM by
`CallAudioCheck.kt`) keeps one call's microphone and speaker, over an
`AudioDevice`; `SipralCallAudio` (in the `ConnectionService` helper) builds
one for a call with `AndroidAudioDevice`, `AudioRecord` and `AudioTrack` as
voice-communication streams, and follows the call through the bridge and the
framework. What a self-managed `ConnectionService` is left to do, and what
each becomes:

| The platform's signal | What happens |
|---|---|
| `Connection.onHold` — a cellular call or another application's call answered over this one, a hold from a headset, a car or a watch | The connection says held at once (the framework disconnects one that has not within two seconds), the device is let go so that the other call has the microphone, and the far end is held with a re-INVITE. What the framework asked for stands until `onUnhold`, even if the far end refuses the re-INVITE |
| `Connection.onUnhold` | Active at once, a new device opened, the far end resumed |
| `ConnectionService.onConnectionServiceFocusLost` (API 28) | Every call's device is stopped before `connectionServiceFocusReleased()` tells the framework; the far end is not held, since the framework did not hold the call. `onConnectionServiceFocusGained` takes the devices back |
| `onAvailableCallEndpointsChanged`, `onCallEndpointChanged` (API 34), `onCallAudioStateChanged` before it | Reported as a route change. Nothing is reopened: the framework routes a voice-communication stream wherever the call went, and the helper never touches `AudioManager` (the framework's own guide warns against `setCommunicationDevice` and `startBluetoothSco` beside it) |
| `onMuteStateChanged` (API 34), `CallAudioState.isMuted` before it — a headset's or a car's mute | The microphone is still read, silence sent in its place |
| `ERROR_DEAD_OBJECT` from `AudioRecord.read` or `AudioTrack.write` — the audio server gone | Both streams stopped, released once neither thread is inside them, and built again at once, then after 100 ms, 250 ms, 500 ms, one second and every two seconds, for as long as the call lasts. A device that dies again within two seconds of opening is waited on a step longer each time |
| Audio focus | Not requested: the framework holds it for a live self-managed connection, which is one that "want[s] to leverage the call and audio routing capabilities of the Telecom framework" (`PhoneAccount.CAPABILITY_SELF_MANAGED`); what it leaves to the application is the call focus above |

Nothing that pauses or resumes waits on the device: stopping it is what
brings a blocked read back, it is released on a thread of its own, and it is
opened outside every lock. `onHold` and `onConnectionServiceFocusLost` arrive
on the main thread, and an audio server that has stopped answering holds a
read, or an open, for as long as it is gone.

Every change is an `AudioTransition` on `SipralCallAudio.transitions`
(`Started`, `Paused` with every reason still standing, `Resumed`,
`RouteChanged`, `MuteChanged`, `DeviceFailed` with the platform's code,
`DeviceRestored` with the number of tries, `Stopped`), and `state` says
where the audio stands. `SipralCallAudios` builds a `SipralCallAudio` for
every call the bridge shows once its media has started and closes it when
the call is gone, and carries every call's transitions and states: the
library's audio for an Android phone below API level 28. The
sample holds no audio code of its own; it logs each transition and shows
the state on the call's card.

**Proven on the emulator, 27 September 2026**, in a call through the lab's
Asterisk to its echo:

| | |
|---|---|
| A cellular call arrives (`adb emu gsm call`) and is answered | The framework holds ours; the device is let go, the far end held with a re-INVITE, and Asterisk's packet counts keep rising: the silence the media clock sends |
| It ends | Ours stays held, as the framework leaves it, until the user resumes it from the call's screen |
| Resumed | Audio both ways again, no packet lost |
| The audio server killed mid-call | Audio restored within 0.3 s |
| The audio server stopped for 45 seconds (`stop audioserver`) | The call stays up, its media clock running with no packet lost, and the device is built again as soon as the server is back |

### Device mode on Android

From Android 9 (API level 28) the library's own engine runs every call on
Android, as it does on the desktops, over AAudio (`sipral-io-aaudio`):
`SIPRAL_FEATURE_AUDIO_DEVICE` is set, `SipralAudioMode.platformDefault` is
`Device`, and the application writes no audio code. Below API level 28 the
feature bit is clear, the default is `Application`, and `SipralCallAudios`
carries each call over `AudioRecord` and `AudioTrack` as described above.
The bit is the phone's, read when asked: the same `libsipral_ffi.so` loads
on the API level 21 floor, because `libaaudio.so` is looked up with `dlsym`
rather than linked.

| What | How |
|---|---|
| The microphone | An AAudio input stream with `AAUDIO_INPUT_PRESET_VOICE_COMMUNICATION`, the platform's own echo canceller, noise suppressor and gain control where the phone has them, and an audio session (`AAUDIO_SESSION_ID_ALLOCATE`), without which AAudio attaches no effect and a phone may put the microphone on a path where a call hears silence; on the device chosen for the microphone role, or following the call's route when none is |
| The loudspeaker | An AAudio output stream with `AAUDIO_USAGE_VOICE_COMMUNICATION`: the platform puts it on the call's route and it plays at the call volume. Both ask for `AAUDIO_PERFORMANCE_MODE_LOW_LATENCY`, shared, one channel of sixteen-bit samples, and take whatever rate and format AAudio answers with (two channels and floats are converted in the callback) |
| The ring | A stream of its own, `AAUDIO_USAGE_NOTIFICATION_RINGTONE`, which the platform plays where a ring goes, on the ringer's device when one is chosen |
| The device list | `AudioManager.getDevices`, merged so that a headset's two halves are one device: the earpiece, the loudspeaker, the built-in microphones, a wired headset or headphones, a Bluetooth headset (the call profile, not A2DP), USB, hearing aids and Bluetooth LE. Each is named by kind and address (`android:bluetooth-sco:AA:BB:…`), so a headset that reconnects keeps its engine id. The default output is the communication device; the default input is that device's microphone, or the built-in one |
| Routing | `select(SPEAKER, device)` sets the call route: `setCommunicationDevice` from API level 31, and before it `setSpeakerphoneOn` for the loudspeaker and `startBluetoothSco` with `setBluetoothScoOn` for a Bluetooth headset. Handing the role back to the system gives the route back (`clearCommunicationDevice`, both switches off) |
| Changes | The list and the route are read again every half second, and what moved is `SIPRAL_EVENT_KIND_AUDIO_DEVICES_CHANGED` with the same changes and origins as on the desktops. A route the engine set itself is not announced back as the system's for a second and a half, while the platform applies it. A stream AAudio disconnects — the device gone, the audio server restarted — is `LOST`, then `REOPENED` on the route |

The device list and the routes are `AudioManager`'s, a Java API. The Kotlin
binding's shim holds the application's context and a
`JavaVM` and gives the engine a table of C functions over them
(`bindings/kotlin/sipral/src/main/jni/audio_routes.c`, found by `dlsym` in
the library the JVM loaded, and not part of `sipral.h`), once the
application has called `SipralAndroidAudio.attach(context)`;
`SipralCallAudios` calls it itself. Without it — an application that drives
the C ABI from JNI of its own — the list is empty and every call follows the
platform's route, as on iOS.

Under the telecom framework the engine is opened with manual activation,
and `SipralCallAudios` drives it: every call's device is `EngineAudioDevice`,
one for all of them, which activates the engine when the first call's audio
starts and deactivates it when the last one is let go — a call held for a
cellular one lets go, the call answered beside it keeps the devices — and
the framework's mute is the engine's input mute. A self-managed call's
route is still the framework's; the engine reports it.

**Proven on the emulator, 29 September 2026**, in a G.722 call to a Sipral
headless agent:

| | |
|---|---|
| `sipral-io-aaudio`'s own tests, cross-built and run in `adb shell` (`--include-ignored`) | 15 passed: the microphone, a call stream and a ring stream at 48, 16 and 8 kHz, each opened at the rate asked for |
| The call placed | the AAudio player with `USAGE_VOICE_COMMUNICATION` and the recording with source `VOICE_COMMUNICATION`, both at 48 kHz, one channel |
| Held, then resumed | the recording stopped and no player left; both roles `REOPENED` |
| The audio server killed mid-call | `LOST`, then `REOPENED`: a new player and a new recording on the new audio server, the call unbroken |
| Hung up | no player or recording left; no packet lost over the 57 seconds |

The routing paths above (the communication device from API level 31, the two
switches before it, and the notices) are tested against a stand-in
`AudioManager` (`crates/sipral-io-aaudio/src/route.rs`).

### iOS

`CallAudio` (in the Swift package) keeps one call's device over a
`CallAudioDevice`; `VoiceProcessingAudioDevice` is one over `AVAudioEngine`
with the system's voice processing on its input node, and builds a new engine
on every open. Three things feed it:

| The platform's signal | Carried by | What happens |
|---|---|---|
| `AVAudioSession.interruptionNotification`, `.began` | `AudioSessionObserver` | The device let go (`CallAudioPause.interrupted`) |
| `.ended` with `.shouldResume` | `AudioSessionObserver` | A new device opened. Without `.shouldResume` the interruption stays one of the reasons the device is let go, as Apple asks, until the application calls `resume(.interrupted)`; either way `interruptionEnded(shouldResume:)` is reported |
| `routeChangeNotification` | `AudioSessionObserver` | Reported with the output the session is on now and why it moved (`newDeviceAvailable`, `oldDeviceUnavailable`, anything else). An engine that stops because of it (`AVAudioEngineConfigurationChange`) is started again in place, and only one that will not start is the device failing |
| `mediaServicesWereLostNotification`, then `mediaServicesWereResetNotification` | `AudioSessionObserver` | The device let go when the services go, and built again from nothing when they come back: every audio object made before a reset is dead |
| `CXProviderDelegate.provider(_:didActivate:)`, `didDeactivate` | `CallKitAdapter` to `CallKitBridge` | A call's device starts only once the system has activated the session (`CallAudioPause.sessionInactive` until then), and is let go when the system deactivates it. An activation also ends an interruption: after Hold & Accept for a cellular call and that call's end, iOS posted the interruption's start and never its end, and `didActivate` was the only sign the session was the call's again |
| `CXSetHeldCallAction` — Hold & Accept for a cellular call, CarPlay, a headset | `CallKitBridge.handleHold` | The device let go at once, the far end held with a re-INVITE; the reverse on resume |
| `CXSetMutedCallAction` | `CallKitBridge.handleMute` | Silence sent in the microphone's place |
| `providerDidReset` | `CallKitBridge.providerDidReset` | Every call hung up and its device let go: the system's call service no longer knows them |

In device mode the library's engine runs the voice-processing unit, and
**nothing that ends a call waits for the main thread**: the stack's poll
thread never opens or tears down a device — the engine opens them on a
thread of its own and lets them go on its pump's, after the poll that ended
the call has returned — so the BYE and an un-REGISTER queued from the main
thread go out while that thread waits, as an application shutting down
does; the voice unit's teardown finishes once it is free
(`docs/08-ffi.md`, "The built-in audio engine").
`AudioDevices.deactivate()` waits for it at most the probe wait. What an
account reads while its un-REGISTER is unanswered is `.unregistered`
already; the registrar's answer is the `.registrationChanged` event.

`CallKitAdapter` also sets the session's category to `.playAndRecord` in
`.voiceChat` mode when CallKit answers, and leaves activating it to the
system; an application without CallKit builds its device with
`VoiceProcessingAudioDevice(managesSession: true)`, which does both itself.
A device that fails or will not open is opened again on the same schedule
as on Android. Every change is a `CallAudioTransition`, from
`CallAudio.transitions()`, with the last 64 kept in `history`.

**Tested on the iOS simulator.**
`AudioSessionObserverTests` posts each notification as the system posts it —
same name, same object, same `userInfo` — and checks what reaches the call's
audio, against a device that records what was asked of it;
`CallKitAdapterTests` hands the adapter CallKit's own action classes and
`didActivate`/`didDeactivate` with the real session, and reads the category
answering set; `CallAudioTests` and `CallKitBridgeTests` run on macOS and
Linux as well. With `SIPRAL_AUDIO_DEVICE=1`, one test opens
`VoiceProcessingAudioDevice` on the simulator, which shares the Mac's
audio: frames from the microphone within the first second, and again from a
rebuilt engine after a posted media services reset. A device that
dies within two seconds of every open is waited on longer each time.
`sipral-io-coreaudio`, for an application that uses it from Rust, reports
the same thing on iOS as `StreamEvent::DeviceLost` — the unit the system
stopped for an interruption, or one a reset left unable to answer — and
`Stream::recover` builds a new unit, which a test on the simulator checks
by stopping the unit behind the stream's back.

### LiveCommunicationKit

LiveCommunicationKit is Apple's newer system call service: iOS, iPadOS and
Mac Catalyst 17.4 and later (watchOS 10.4, visionOS 1.1). An application on
iOS 17.4 or later may use it in CallKit's place; one that supports iOS 15 or 16
keeps CallKit there. The two are alternatives, one per application.

`LiveCommunicationBridge` runs the same rules as `CallKitBridge` (it holds
one underneath) behind `LiveCommunicationProviding`, and adds outgoing
calls: `startOutgoingCall(callee:dial:)` asks the system first with a
`StartConversationAction`, dials only once it has agreed, reports the call
connecting, and reports a dial that throws as failed. `LiveCommunicationAdapter`
is the real `ConversationManager`:

| The system's signal | Carried to | What happens |
|---|---|---|
| `reportNewIncomingConversation` | from `LiveCommunicationBridge.reportIncomingCall` | The ringing call shown, before the push handler returns |
| `StartConversationAction` | performed by `startOutgoingCall` | The call shown, then dialled; the audio session's category set |
| `JoinConversationAction` | `handleJoin` | The call answered, the session's category set |
| `EndConversationAction` | `handleEnd` | The call hung up |
| `MuteConversationAction` | `handleMute` | Silence sent in the microphone's place; the engine's input muted in device mode |
| `PauseConversationAction` | `handlePause` | The device let go at once, the far end held with a re-INVITE; the reverse on resume |
| `PlayToneAction` | `handleTone` | The digits sent as DTMF |
| `didActivate`, `didDeactivate` | `audioSessionActivated`, `audioSessionDeactivated` | The call's device, or the library's engine (`drive`), opened and let go with the system's session |
| `conversationManagerDidReset` | `managerDidReset` | Every call hung up |
| the call progressing, confirmed, ended | `reportConversationEvent` | `conversationStartedConnecting`, `conversationConnected`, `conversationEnded` with `failed`, `remoteEnded` or `unanswered` |

`capabilities` names pausing and tones. `LiveCommunicationBridgeTests` runs on macOS
and Linux against a recording provider: an incoming report and its refusal,
an outgoing call refused (nothing dialled), one whose dial throws, one
placed, joined, muted, toned and ended between two stacks, and a reset. The
adapter is built for the iOS device, the simulator and Mac Catalyst with
`xcodebuild build -scheme Sipral` from `bindings/`.

## The iPhone sample

`bindings/swift/samples/SipralPhone` is a complete SwiftUI iPhone application
over the Swift package, an Xcode project to start your own from: CallKit,
PushKit, the lifecycle, network changes and a log a user can share.

**What it is.** An account screen (server, port, UDP, TCP or TLS, user,
password, an optional authentication user and domain, SRTP, STUN), a dial pad
with the registration's state, the in-call screen (mute, hold, a keypad for
DTMF, speaker, the system's route picker, `AVRoutePickerView`, and hang up),
an incoming screen where CallKit does not ring, and Diagnostics. The password
is kept in the Keychain, readable after the first unlock and on this phone
only; everything else in `UserDefaults`. One stack, one account, one call at
a time; every call's audio is a `CallAudio` over
`VoiceProcessingAudioDevice`, fed by `AudioSessionObserver` and, with
CallKit, by `CallKitBridge`.

- **CallKit and PushKit**, on a phone: `CallKitAdapter` shows every call,
  incoming and outgoing (`startOutgoingCall`), and the application's own
  mute, hold, digits and hang-up go through the system (`request(_:)`), so
  the lock screen, a headset and CarPlay act on the same call.
  `PushKitAdapter` is created in `didFinishLaunching`, so a launch a push
  caused gets the push; the account is opened before that returns.
  Every push the system says must be reported is reported to CallKit ("Through `sipral.h`", above).
- **Push parameters.** With a VoIP token and a team in the build
  (`SipralTeamIdentifier`, from `DEVELOPMENT_TEAM`), the account's REGISTER
  carries `pn-provider=apns`, the token in hex as `pn-prid` and
  `TEAMID.org.sipral.sample.voip` as `pn-param`; a new token re-registers.
  Diagnostics says whether the registrar promised pushes (`pushEcho`). A
  push's payload names the caller under `caller`. What sends it is a proxy
  or push gateway holding the APNs key for the team ("Who sends the push",
  above).
- **The network.** `NWPathMonitor`; each path that names another link,
  address or interface goes to `SipralStack.networkChanged(to:)`, and a call
  asked to move (`callAddressWanted`) is moved (`Call.moveMedia()`).
- **The lifecycle.** `SipralAppLifecycle` over `KeychainSnapshotStore`
  ("C3 in the Swift package", above): into the background with no call, the
  registration written down and the stack suspending; back, resumed; at a
  launch, the snapshot read back and the binding refreshed at once.
- **Evidence.** Every line the application writes and every line of the
  stack's log at trace level, with whole SIP messages (Diagnostics' "Whole
  SIP messages", on by default; credentials and keys are removed by the
  stack), go to `Library/Application Support/Logs/sipral-phone.log`, each
  physical line starting with its UTC time to the millisecond; at 4 MB it
  becomes `sipral-phone.1.log`, so two files at most. "Share log" writes
  one text file, `sipral-phone-YYYYMMDD-HHMMSSZ.txt`, and hands it to the
  share sheet: what the screen shows (account without password, network,
  push, lifecycle, battery, counters), both log files, the decision record
  (`sipral_stack_diagnostics_json`) and the state dump
  (`sipral_stack_state_text`); the password is taken out of all of it once
  more before it is written (`docs/14-diagnostics.md`, "Handing a call's
  diagnostics over redacted").

The deployment target is iOS 15.0, the package's own minimum: CallKit, PushKit,
`AVRoutePickerView`, `NWPathMonitor` and SwiftUI's iOS 15 API.

**Building it.** `scripts/package/ios-app.sh` builds the XCFramework from
this tree (`xcframework.sh --out target/ios-app/apple --dry-run`; the project
names `target/ios-app/apple/spm` as its package, so the application links
this tree's library, not a release's), draws the icon from
`assets/sipral-mark.svg` into the asset catalog (git ignores the PNG), and
builds for the simulator and for a phone:

```bash
scripts/package/ios-app.sh                                 # simulator, and a phone unsigned
scripts/package/ios-app.sh --reuse-xcframework --test UDID # and its tests on that simulator
DEVELOPMENT_TEAM=ABCDE12345 scripts/package/ios-app.sh --reuse-xcframework --archive
```

With `DEVELOPMENT_TEAM` the phone build is signed for development with
`-allowProvisioningUpdates`, and `--archive` archives it, signs it ad hoc
with its entitlements, and exports an IPA for App Store Connect, signed for
distribution; the upload is not run, and the script prints the commands
that would. `SIPRAL_PHONE_BUNDLE_ID` replaces `org.sipral.sample`. Built from
Xcode instead, the team goes in `bindings/swift/samples/SipralPhone/Local.xcconfig`
(`DEVELOPMENT_TEAM = ...`), which git ignores; choosing it in the Signing tab
would write it into the project.

**Store readiness.** `NSMicrophoneUsageDescription`; `UIBackgroundModes`
`voip` (PushKit's VoIP pushes, and CallKit itself: without it every call
is refused with `CXErrorCodeRequestTransactionError.unentitled`, code 1,
on a device, push or no push) and `audio` (a call keeps its audio while the
screen is off or another application is in front); `aps-environment` in
the entitlements, which the export turns into `production`. The privacy
manifest declares no tracking, no collected data, and the required-reason
APIs the device binary actually references, read with `nm -u`:
`NSUserDefaults` (`CA92.1`) and `fstat` (file timestamps, `C617.1`);
`mach_absolute_time` and `systemUptime` are not referenced. App Store Connect
asks an export compliance question about encryption (TLS, SRTP): answer it for
your own application, or set `ITSAppUsesNonExemptEncryption`. A build of the
sample was accepted into TestFlight's internal testing on 16 November 2026.

**A run without the screen.** The launch environment can hold the account
and a call, which is how the simulator ran it: `xcrun simctl launch` hands
`SIMCTL_CHILD_SIPRAL_PHONE_<NAME>` to the application as
`SIPRAL_PHONE_<NAME>`. `SERVER`, `PORT`, `TRANSPORT`, `USER`, `PASSWORD`,
`AUTH_USER`, `DOMAIN`, `SRTP`, `REGISTER=0` for a peer with no registrar;
`CALL` (dialled once registered), `CALL_AFTER`, `CALL_SECONDS`, `DTMF`;
`ANSWER=1`; `EVIDENCE=1` and `UNREGISTER=1` when the call ends. Nothing given
this way is saved.

**Measured on the iOS simulator, 21 October 2026**, against a live FreePBX
(`docs/11-testing.md`, "A live PBX") and `SipralLabAgent`:

| | |
|---|---|
| A call to `SipralLabAgent` on the Mac (no registrar) | Confirmed 267 ms after it was placed; G.722 at 16 kHz both ways; 1,007 packets sent and 992 received in 20 seconds, none lost; the digits read by the agent |
| A call from the agent | Answered in the application's screen, confirmed 246 ms after it was taken; none lost |
| The live PBX over UDP | Registered; the echo's 200 OK 242 ms after the first INVITE, the challenge included; 20 seconds, none lost |
| The same over TCP | Registered 140 ms from the stack's start; the echo's 200 OK 81 ms after the first INVITE |
| The same over TLS | The server's certificate accepted by the system's trust; registered 138 ms from the stack's start; the echo's 200 OK 201 ms after the first INVITE |
| Into the background and back | The registration written down on the way out; back, `registered` 58 ms after the resume |
| The process ended in the background, started again (`simctl terminate`, then `launch`) | The registration restored from the Keychain: the new process's REGISTER carried the first one's `Call-ID` and the next CSeq, and the account read `registered` 141 ms after the stack started |
| "Share log" | One file, 26 to 35 KB for a registration and a call: every line timed, the password in none of them |

The application's own tests cover the account and dialling rules, the password
kept only in the secret store, the real Keychain, the log and the password
removed from the shared file.

## On a real iPhone

On an iPhone against a FreePBX (30 October 2026): registration over UDP, TCP
and TLS, calls to the echo over UDP and TLS with digits, and calls from the PBX
and from another stack answered on CallKit's screen with 180 sent first; then
a VoIP push end to end, with real keys ("Device day" above). Registered and
idle, the application took 0.2% of one core on average over ten minutes, read
with Instruments' Power Profiler for 1.3.

Before you ship, walk your own application through the list below on a phone.
The sample answers each step, and its Diagnostics, "Share log", holds the
timings, in UTC.

**Before.** On the Mac, with the phone plugged in and Xcode open once (it
registers the phone with the team), then:

```bash
echo 'DEVELOPMENT_TEAM = <team>' > bindings/swift/samples/SipralPhone/Local.xcconfig
DEVELOPMENT_TEAM=<team> scripts/package/ios-app.sh --reuse-xcframework
open bindings/swift/samples/SipralPhone/SipralPhone.xcodeproj   # Run on the phone
```

or the TestFlight build: `--archive`, then the upload, then the invitation
on the phone.

1. **Permissions.** The system asks for the microphone once.
2. **Register over UDP, TCP and TLS**, whichever your PBX offers.
   Diagnostics' "Push" shows the token and what the registrar promised.
3. **Outgoing call** to an echo (`*43` on a FreePBX): the system's call
   screen, your voice back.
4. **Incoming call**, the application in front, then with the screen locked,
   then unlocked with the application in the background: the system's incoming
   screen, the full screen on the lock screen, the banner otherwise.
5. **A cellular call during yours.** "Hold & Accept"; end the cellular call;
   resume yours from the call screen: held, then audio both ways again.
6. **Routes.** Earpiece, speaker, wired headphones, a Bluetooth headset and
   CarPlay: audio follows each.
7. **Mute from the headset**: the far end hears silence, the in-call Mute
   shows on.
8. **Wi-Fi to cellular mid-call**: "network changed to cellular ..." in the
   log, and the echo again.
9. **Killed, then a push**, through a proxy or gateway that sends it. Swipe the
   application away and call it: the call screen; tap Answer at once, and the
   screen says connecting until the INVITE arrives. Once more with Decline: the
   caller hears a decline (603).
10. **Thirty minutes locked, registered**, then a call: the log shows the
    background, the resume and the REGISTER that proved the binding.

## A client certificate whose key never leaves the phone

Some PBXs and SBCs admit a phone only when it presents a certificate their
own authority issued for it, on SIP over TLS (`docs/22-tls.md`, "A client
certificate"). On a phone the private key of that certificate is made by
the platform's key store and never read out of it: the Secure Enclave on
iOS, Android Keystore (the TEE, or StrongBox where the phone has one). The
binding hands the platform an identity and the platform signs the
handshake; nothing in Sipral sees the key.

**Enrolling once.** The key is made on the phone, the authority signs a
certificate for its public half, and the certificate is kept next to the
key:

- iOS: `ClientIdentity.secureEnclaveKey(tag:)` makes a P-256 key in the
  Secure Enclave, kept in the Keychain under the tag (which takes the
  application's keychain entitlement);
  `ClientIdentity.certificateRequest(commonName:privateKey:)` is the PKCS#10
  request for it, signed by the enclave. The certificate the authority
  returns goes into the Keychain with `SecItemAdd`, labelled, and
  `ClientIdentity.keychain(label:)` finds the identity they make together
  before each connection; or `ClientIdentity(certificate:privateKey:)` joins
  them in memory.
- Android: a key made by `KeyPairGenerator` in `"AndroidKeyStore"` under an
  alias, for signing, P-256 with SHA-256; the authority's chain is stored
  over it with `KeyStore.setKeyEntry(alias, key, null, chain)`.
  `SipralClientCertificate.androidKeystore(alias)` presents it, its
  `PrivateKey` the Keystore's handle.

**A phone woken while locked.** The registration a push brings back is made
before the user has touched the phone, so the key has to sign then:

- iOS: `secureEnclaveKey` makes the key usable after the first unlock
  (`kSecAttrAccessibleAfterFirstUnlockThisDeviceOnly`); keep the
  certificate's Keychain item at the same accessibility. A key whose access
  control asks for the user's presence cannot sign in the background.
- Android: a key that requires user authentication cannot sign until the
  user has authenticated within its validity window.

Either way the binding says so rather than failing silently:
`transportFailed` with `clientKeyUnavailable` (Swift) or
`CLIENT_KEY_UNAVAILABLE`, and the connection is tried again on the usual
back-off, so the account registers once the key can sign.

**Renewal.** A certificate out of its dates is never presented: the binding
reads them before connecting and reports `CLIENT_CERTIFICATE_EXPIRED`, with
nothing sent. The application renews it — the same key, a new request — and
the next attempt presents the new one. A server that refuses a valid
certificate, because it was revoked or another authority issued it, is
`CLIENT_CERTIFICATE_REFUSED`; one that wanted a certificate and got none is
`CLIENT_CERTIFICATE_REQUIRED`.

**What proves it.** The Swift tests make the key in the Secure Enclave on an
Apple silicon Mac, sign the request with it, and register with it through a
Network.framework registrar that requires a client certificate, at TLS 1.3
and 1.2; a Secure Enclave key that needs the user's presence, on a context
not allowed to ask, is told as the key unavailable. In the iOS simulator, use
a software key the same way. The Kotlin
layer's tests run the same key manager on a JVM, through a `KeyStore`
`keytool` makes at test
time. `scripts/lab.sh tls` runs the same outcomes against
Asterisk from the Python, Kotlin and .NET agents and through the C ABI
(`docs/22-tls.md`, "A client certificate").

## .NET MAUI

`bindings/dotnet/Sipral.Maui` is the .NET binding compiled for
`net10.0-ios` and `net10.0-android`, packed by `scripts/package/maui.sh`
with the iOS XCFramework above and `libsipral_ffi.so` built for Android API
21 with the Mac's own NDK (`bindings/dotnet/README.md`, ".NET MAUI on iOS
and Android", says what the package carries and how each platform loads
it). On iOS every P/Invoke names `__Internal`, since the library is linked
into the application; on Android it is loaded from the APK by name.

`SipralAppLifecycle` applies `C3` and the suspend and resume calls to a
MAUI application: entering the background (iOS) or the activity stopping
(Android) writes down every kept account with `sipral_account_freeze` into
the platform's secure storage, **then** calls `sipral_stack_suspending` --
in that order, since a registration no longer counts as bound once the
stack is told it is suspending, and there would be nothing to freeze.
Coming back calls `sipral_stack_resumed`; a process the system ended thaws
the stored snapshot on its new account, with the time it sat unused as
`asleep_ms`. On iOS the audio session is the application's, as for the
Swift package: `SipralAudioSession` sets play-and-record in voice-chat mode
for an application without CallKit.

`samples/Sipral.Sample.Maui` is one application for both platforms. The
suspend, freeze and thaw sequence is also tested on the
desktop binding against a simulated registrar
(`bindings/dotnet/Sipral.Tests/LifecycleTests.cs`).

**Run it from the package.** Build the sample
with `-p:SipralMauiVersion=<version>`, which swaps
its project reference for a `PackageReference` to `Sipral.Maui`. The .NET for
iOS workload names one exact Xcode version: under a later one, add
`-p:ValidateXcodeVersion=false`. The sample
takes its fields from `SIPRAL_SAMPLE_*` at launch and presses its own
buttons in the order `SIPRAL_SAMPLE_STEPS` gives, and writes every line it
shows to standard output, so one command runs it
(the comment at the top of `App.cs` says how):

```sh
# iOS simulator
SIMCTL_CHILD_SIPRAL_SAMPLE_AOR=sip:152@pbx.example.com \
SIMCTL_CHILD_SIPRAL_SAMPLE_SERVER=pbx.example.com:5060 \
SIMCTL_CHILD_SIPRAL_SAMPLE_PASSWORD=... SIMCTL_CHILD_SIPRAL_SAMPLE_TARGET='sip:*43@pbx.example.com' \
SIMCTL_CHILD_SIPRAL_SAMPLE_STEPS='register call' \
xcrun simctl launch --console-pty "$UDID" org.sipral.sample.maui | grep sipral-sample
# Android
adb shell am start -n org.sipral.sample.maui/crc643105ea7c209f525f.MainActivity \
    -e SIPRAL_SAMPLE_AOR sip:152@192.0.2.30 -e SIPRAL_SAMPLE_SERVER 192.0.2.30:5060 \
    -e SIPRAL_SAMPLE_PASSWORD ... -e SIPRAL_SAMPLE_TARGET "'sip:*43@192.0.2.30'" \
    -e SIPRAL_SAMPLE_STEPS "'register call unregister'"
adb logcat -s DOTNET | grep sipral-sample
```

What it showed on 21 October 2026, on the iOS simulator and an Android
emulator, with the stack in device mode:

| | iOS simulator | Android emulator |
|---|---|---|
| The microphone prompt | shown at the first Register, with the `Info.plist` text | shown; `SipralMicrophone.RequestAsync` returned granted and the step went on |
| A call to `SipralLabAgent` on the Mac, no registrar | G.722 both ways, no packet lost | G.722, 994 sent and 994 received in 20 s, none lost |
| A live FreePBX | registered (named by host name, located through RFC 3263); its echo test `*43` in G.711 µ-law, no packet lost | registered (named by address), `*43`, no packet lost |
| Into the background | the registration written down, then the stack suspending, in that order | the same |
| Back | `resumed`, the registration proved again: Registering, Registered | the same |
| Background again, the process ended, started again | `registration restored from the last run: Restored`, then Unregister answered: Unregistered | the same |

When an account is named by `serverUri`, the first `RegistrationChanged` can
read `Failed` with `UnreachableContact` while its server is being located,
about 70 ms before `Registering`: show the state that follows.

A .NET for Android Release build packs arm64-v8a
and x86_64; for 32-bit phones, list `android-arm` among the application's
`RuntimeIdentifiers`
(`-p:RuntimeIdentifiers="android-arm64;android-arm;android-x64"`), and the APK
carries `lib/armeabi-v7a/libsipral_ffi.so` from the package beside the
other two.

## Consuming the packages

What is published, read from the registries on 23 December 2026, and the line
an application adds for each:

| Artefact | Where | Versions there |
|---|---|---|
| Swift package, default (no Opus) | this repository, root `Package.swift`, over `CSipral.xcframework.zip` among the release's assets | 1.2.0 on, by tag |
| `CSipral-opus.xcframework.zip` | an asset of the releases v1.2.1, v1.2.3, and v1.3.0 on, where the root `Package.swift`'s trait `Opus` names it | - |
| `org.sipral:sipral`, `org.sipral:sipral-opus` (AAR) | Maven Central | 1.1.0, 1.2.0, 1.3.0, 1.3.1, 1.3.2, 1.4.0 |
| `org.sipral:sipral-jvm`, `org.sipral:sipral-jvm-opus` | Maven Central | 1.1.0, 1.2.0, 1.3.0, 1.3.1, 1.3.2, 1.4.0 |
| `org.sipral:sipral-telecom` (the telecom helper) | Maven Central | 1.3.0, 1.3.1, 1.3.2, 1.4.0 |
| `Sipral.Maui` | NuGet | 1.2.0, 1.3.0, 1.3.1, 1.3.2, 1.4.0, 1.4.1, 1.4.2 |

Opus is a variant of its own (`docs/05-media.md`,
THIRD-PARTY-NOTICES.md): an application that wants it names it.

**SwiftPM, default.** An application adds the repository:

```swift
.package(url: "https://github.com/SIPRAL/sipral", exact: "1.4.2"),
// target: .product(name: "Sipral", package: "sipral")
```

**SwiftPM, with Opus, from 1.3.** The root package has two traits:
`Standard`, the default, over `CSipral.xcframework.zip`, and `Opus`, over
`CSipral-opus.xcframework.zip`. Naming `Opus` turns the default off, so one
library is linked; it needs Swift 6.1 (Xcode 16.3) or later:

```swift
.package(url: "https://github.com/SIPRAL/sipral", exact: "1.4.2", traits: ["Opus"]),
// target: .product(name: "Sipral", package: "sipral")
```

Name `Opus` alone: `traits: [.defaults, "Opus"]` asks for both libraries, and
the build stops with "Multiple commands produce" the same header, module map
and archive.

**Gradle.** From Maven Central:

```kotlin
dependencies {
    implementation("org.sipral:sipral:1.4.0")        // or org.sipral:sipral-opus:1.4.0
}
```

1.4.2 follows on Maven Central in early January 2027.

For a version built from this tree, `scripts/package/android.sh --out DIR`
writes `DIR/maven`, a local Maven repository with `org.sipral:sipral` and
its POM (kotlinx-coroutines as its dependency), named in
`dependencyResolutionManagement` as `maven { url = uri("DIR/maven") }`. The
telecom helper is in the same repository, as `org.sipral:sipral-telecom`,
whose POM names `org.sipral:sipral`, `kotlinx-coroutines-android` and
`androidx.core:core-telecom`; an application on the Opus AAR leaves the
default one out:

```kotlin
implementation("org.sipral:sipral-telecom:1.4.0")
// with Opus instead:
implementation("org.sipral:sipral-opus:1.4.0")
implementation("org.sipral:sipral-telecom:1.4.0") { exclude(group = "org.sipral", module = "sipral") }
```

Its classes are compiled as Kotlin 2.2, like `sipral.aar`'s, so an
application on Android Gradle Plugin 9.4's built-in Kotlin (2.2) compiles
against both; `android.sh` reads the helper's Kotlin metadata to hold it to
that.

Each package was added to an application of its own outside the repository
and launched on 21 October 2026: the Swift package by URL and with Opus, the
AAR with the telecom helper, and `Sipral.Maui` in its sample.

## 32-bit ARM, under emulation

The Android packages carry `armeabi-v7a` for 32-bit phones. The library's own
test suites run on 32-bit ARMv7 with hardware floating point too, built for
`armv7-unknown-linux-gnueabihf`, cross-compiled with Debian's
`gcc-arm-linux-gnueabihf` and run by `qemu-arm` from `qemu-user` 10.0, named
as cargo's `runner` in a `.cargo/config.toml` beside the checkout:

```toml
[target.armv7-unknown-linux-gnueabihf]
linker = "arm-linux-gnueabihf-gcc"
runner = ["qemu-arm", "-L", "/usr/arm-linux-gnueabihf"]

[env]
CC_armv7_unknown_linux_gnueabihf = "arm-linux-gnueabihf-gcc"
AR_armv7_unknown_linux_gnueabihf = "arm-linux-gnueabihf-ar"
# armeabi-v7a, as the NDK builds it, has NEON; Debian's armhf leaves it off
CFLAGS_armv7_unknown_linux_gnueabihf = "-mfpu=neon"
```

then `cargo test --target armv7-unknown-linux-gnueabihf --no-fail-fast`
over `sipral-core`, `sipral-ua`, `sipral-rtp`, `sipral-media`, `sipral`,
`sipral-ffi`, `sipral-dtls`, `sipral-nat`, `sipral-audio`, `sipral-stir`,
`sipral-headless`, `sipral-io-common` and `sipral-diag`, with Opus. On 21
October 2026 that ran more than five thousand tests on 32-bit ARM, `sipral-core`'s
1,030 and its 42 RFC corpus tests among them: no `usize` or `u64` truncation, no
atomic the target lacks, no misaligned read. The timing budgets are written for
native code: leave them out under emulation.
