<!--
SPDX-License-Identifier: AGPL-3.0-only OR LicenseRef-Sipral-Commercial
Copyright (c) 2026 Sipral
-->

# Sipral for Dart and Flutter

SIP calls in a Dart program or a Flutter application: accounts, calls, digits
and SRTP as futures and streams, with each call's audio in your hands as 16-bit
PCM, which is what a voice agent, a bridge or an application with its own audio
wants.

```sh
dart pub add sipral
```

With Dart 3.7 or later a Dart program is ready to run: the package carries the
native library for macOS, Windows and Linux on x64 and arm64. A Flutter
application takes it from the AAR on Android and from the XCFramework on iOS
([The library](#the-library)).

A first call, as `bin/call.dart`, run with `dart run bin/call.dart`:

```dart
import 'package:sipral/sipral.dart';

Future<void> main() async {
  final stack = await SipralStack.open();
  final account = stack.addAccount(
    'sip:alice@example.com',
    registrarAddress: '203.0.113.5:5060',
    registrar: 'sip:example.com',
    authUser: 'alice',
    authPassword: 'secret',
  );
  await account.registered();
  final call = await stack.placeCall(account, 'sip:bob@example.com');
  await call.confirmed();
  call.digits.listen(print);
  call.sendDtmf('123#');
  await call.whenEnded(timeout: const Duration(hours: 1));
  await stack.close();
}
```

What comes with it:

- **Audio at your service's rate.** `setAppRate` converts both ways, whatever
  the far end negotiated.
- **Several PBXs from one stack.** An account on UDP beside accounts on TCP or
  TLS connections of their own, each with its own certificate pin or client
  certificate.
- **Sign-in and checks.** OAuth 2.0 tokens (RFC 8898), voicemail counts, a
  network test before the call, and a hook on every SIP message.
- **The whole C ABI beneath.** `package:sipral/sipral_abi.dart` has every entry
  point, hold and transfer among them, typed for `dart:ffi`.
- **One API for the 1.x line.** An application built on 1.0 runs with every
  later 1.x library
  ([`docs/08-ffi.md`](https://github.com/SIPRAL/sipral/blob/main/docs/08-ffi.md)).
- **A licence for closed applications.** AGPL-3.0, or a commercial licence at
  one price per company, with no royalties
  ([`LICENSING.md`](https://github.com/SIPRAL/sipral/blob/main/LICENSING.md)).

## How the binding is built

- `lib/src/sipral_abi.dart` is printed by `tools/abi-gen` from the same
  declarations as the header and the other bindings, and is never edited:
  `cargo run -p sipral-abi-gen` writes it again, and `--check` fails when
  what is committed is not what came out. It is the raw surface: a `Struct`
  or `Union` class per record, the enumerations as `int` constants, the
  callbacks as function types, and every entry point in `Sipral`, looked up
  in the library `Sipral.open()` opened and checked. Names are Dart's, and a
  reserved word has a `$` after it (`SipralToggle.default$`).
  `package:sipral/sipral_abi.dart` exports it.
- `lib/src/{idiomatic,stack,account,call,media,events,locate}.dart` are written by
  hand against it, and are what `package:sipral/sipral.dart` exports:
  `SipralStack`, `SipralAccount`, `SipralCall`, `SipralMedia` and the
  stack's events as a `Stream<SipralStackEvent>`. `SipralStackEvent` copies
  out a call's state, a registration's and a digit; `SipralStack.onRawEvent`
  is handed every event whole, as the printed `SipralEvent`, inside the
  poll, so any payload arm (a subscription, a message, a recovery) is read
  there before the library takes the struct back.

## Accounts, tokens and the network test

A server that signs its users in with OAuth 2.0 (RFC 8898) challenges with
`Bearer`; the stack raises `SipralEventKind.tokenRequired`, whose
`tokenAuthzServer` and `tokenScope` say where a token comes from. Check the
server against the ones the application trusts, fetch the token, and hand it
over with `account.setAccessToken(token)`; `register()` again registers at
once, and a token the server called `SipralTokenError.invalidToken` raises
the event again (`docs/08-ffi.md`, "What ABI 1.2 added").

Before a call, `stack.networkTest(account: account, echoCall: call)` asks
the account's server and, given a call placed to an echo service, rates the
audio that comes back; `SipralStackEvent.networkTest` carries every part and
the verdict (`docs/25-network-test.md`).

Everything runs on the isolate that opened the stack: the sockets are
`RawDatagramSocket`s, the poll and each call's frame clock are timers, and
the event callback is a `NativeCallable.isolateLocal`, which the library calls
from inside `sipral_stack_poll` on that same thread. The application carries
each call's audio: `SipralMedia.frames` is the far end's PCM,
`SipralMedia.sendAudio` queues this end's, and silence goes out when nothing
is queued. Both are at the codec's rate unless the application asks for its
own: `media.setAppRate(24000)` (8000, 16000, 24000 or 48000; 0 is the
codec's) has the library convert both ways, and `sampleRate` and
`frameSamples` say the rate and the frame's length from then on
(`docs/08-ffi.md`, "What ABI 1.1 added"). `placeCall(..., codecs: 'PCMA,PCMU')`
and `answerCall(event, codecs: 'PCMA,PCMU')` give one call its own codecs in
place of the stack's; an answer keeps the offer's order (RFC 3264 §6.1), so
answering it chooses which codecs rather than which comes first.
`media.statistics().farEnd` is how this end's audio arrives at the far end, as
its last RTCP report has it (`lossRate`, `packetsLost`, `jitterUs`, `ageMs`),
null until there is one; `SipralCall.finalStatistics` has it after the call.
It needs RTCP on the audio's port (`a=rtcp-mux`), as
WebRTC, ICE and DTLS-SRTP calls have it (`docs/05-media.md`).

A datagram on a call's port is read when it arrives, and what it asks for (the
answer to an ICE check, the next flight of a DTLS handshake) leaves at once
rather than with the next frame (`docs/05-media.md`, "Where a call's delay
comes from").
`ringCall(event)` sends 180 Ringing for an incoming call shown to the user
and not yet answered, so the caller hears ringback; `rejectCall(event)`
refuses it.

The stack signals over its UDP socket. An account can have a connection of
its own beside it, to its own server, so that one stack holds an account on
UDP with one PBX and another on TCP or TLS with a second:

```dart
final carrier = stack.addAccount(
  'sip:+15550100@carrier.example',
  registrarAddress: '198.51.100.20:5061',
  registrar: 'sip:carrier.example',
  tlsPin: 'sha256 Fingerprint=AB:CD:...',
  streamProtocol: SipralTransport.tls,
);
```

The stack asks for the connection with `SipralEventKind.transportWanted`,
nothing outgrown, and this layer opens it (`Socket`, or `SecureSocket`
over it) to the account's server and binds it: the account's REGISTER and
every request of its calls go over it, its `Contact` names the protocol,
and a connection that closes is opened again and the account registered
again. A TLS one with a `tlsPin` trusts that certificate alone, by the
library's own verdict (`checkCertificate`); without one, the platform's
authorities under `SipralStack.open(tlsServerName:)`, else the domain of the
account's `serverUri` (RFC 5922 §7.3), else the server's address, by the
HTTPS rules `dart:io` applies: the certificate names the domain as a
`dNSName` (`docs/22-tls.md`), or give the account a `tlsPin`. The stack names the domain and the pin with each ask, and
this layer opens one connection for each pair and says which before binding
it (`sipral_stack_stream_opening`, ABI 1.11): two tenants of one PBX at one
address are each checked against their own domain and pin, and accounts of
the same domain and pin share one connection. From ABI 1.12 the ask names
the client certificate as well: two accounts given different
`SipralClientCertificate` objects each present their own on a connection of
their own. Give accounts that are to
share a connection the same `SipralClientCertificate` object.

A server that requires a client certificate (mutual TLS) is given one as
`clientCertificate`, on the account or, for every account that names none,
on `SipralStack.open`: `SipralClientCertificate.files(chainPath, keyPath)`,
read again for every connection so a certificate renewed on disk is
presented on the next, or `SipralClientCertificate.pem(chain, key)` from
bytes, each with `password:` for an encrypted key. Both are PEM, the leaf
first in the chain. Dart's TLS signs with the key in this process: a key
that stays in a hardware module or the operating system's keystore needs
the Swift, Kotlin or .NET layer. A refusal is
`SipralEventKind.transportFailed`, and `SipralStackEvent.tlsFailure` says
which:

| What happened | `tlsFailure` | `transportError` |
|---|---|---|
| no certificate given, and the server required one (`certificate_required`, or any alert about the client's certificate) | `clientCertificateRequired` | `connectionReset` |
| the server refused the one presented (`bad_certificate`, `unknown_ca`, `certificate_unknown`, `unsupported_certificate`, `certificate_revoked`, `access_denied`) | `clientCertificateRefused` | `connectionReset` |
| the server said it has expired (`certificate_expired`) | `clientCertificateExpired` | `connectionReset` |
| the leaf is out of its dates, found before connecting | `clientCertificateExpired` | `other` |
| a file is missing, or the key does not load or belong to the leaf | `clientKeyUnavailable` | `other` |

The last two are found before anything reaches the server. Under TLS 1.3
the server's verdict comes a round trip after this end's handshake has
finished, and a REGISTER written in that time would make a server that
refused reset the connection and lose the alert; so a TLS connection is
handed to the stack once twice the handshake's time has passed quietly
(250 ms at least, 3 s at most), with or without a certificate, and an alert in
that time is named as above.
A bare `handshake_failure` is not one of these rows; a TLS 1.2
server refusing a missing certificate sends just that. A
server on Dart's own `SecureServerSocket` closes the connection without an
alert.

A request on the UDP socket that outgrows a datagram (most often the answer to
a challenge on a call offering two SRTP suites) needs a setting: put the
account on a TCP or TLS connection of its own, or raise
`datagramWithoutStreamBytes`, which sends it over UDP up to that size.
Otherwise it waits ten seconds for a stream and is then sent trimmed or ended
with a 513 (`docs/08-ffi.md`).

`stack.settings()` reads back what the stack runs with, every default
filled in (`SipralSettings`): the timers, the codecs' count, the SRTP suites
its calls offer in order, whether a pseudonym salt was given, and whether
the diagnostic trace is whole now. The application runs every call's audio
here: it scales or mutes the PCM it hands `SipralMedia.sendAudio`, and
`setSystemEchoCancellation`, which acts on the library's own devices, throws
`wrongState`.

A stack holds 128 calls at once unless `maxDialogs` says otherwise: past
it an incoming call is answered 503 with `Retry-After: 2` and `placeCall`
throws a `SipralException` with `SipralStatus.limitReached`.
`maxServerTransactions` (256) is the ceiling beside it that a server
raising `maxDialogs` raises too, zero for the default each
(`docs/08-ffi.md`, "Limits, and what went out twice").

## A message hook

`stack.setMessageHook((outgoing, message, remote) => ...)` sees every SIP
message just before it is sent and just after it arrives, whole, with the far
end as `host:port`, and answers `SipralMessageVerdict.keep`,
`SipralMessageVerdict.replace(bytes)` (`Content-Length` must match the body)
or `SipralMessageVerdict.drop`: not sent, or not read. It is a
`NativeCallable.isolateLocal`, run synchronously inside the call into the
stack that moved the message, on this isolate's thread, with the stack
locked: it must not call into this stack and should return quickly. One that
throws keeps the message as it is; `setMessageHook(null)` removes it.
`test/message_hook_test.dart` proves each against a loopback PBX.

## Where a stack is reached, and where its server is

`addAccount(..., instanceId: 'urn:uuid:...', headers: [('X-Key', 'v')])`
puts RFC 5626's `+sip.instance` on the `Contact` of every REGISTER, which a
push proxy (RFC 8599) refuses to do without, and the fields on every REGISTER:
the first, the answer to a challenge, the refresh and the de-registration.
`addAccount(..., unsolicitedMwi: true)` takes a `message-summary` NOTIFY no
subscription asked for, from the account's registrar address, as
`SipralEventKind.messagesWaiting` with the account named and no subscription,
for a PBX that notifies voicemail unasked; off by default, when it is refused
481 as RFC 6665 §4.1.3 asks (`test/unsolicited_mwi_test.dart`).
`addAccount(..., subscriptionRetryMaxSeconds: 120)` caps how long a failed
subscription of the account waits before trying again (from 30 seconds; zero
keeps RFC 5626's 1800), for busy lamps back within minutes.
`registrationRetryMaxSeconds` is the same for its registration, for a phone
reachable again soon after a long outage of its registrar.

`SipralStack.open()` with no `bindHost` listens on every interface and
advertises the address of the operating system's route toward the server of
its first account (`advertisedAddress`, `sipral_advertised_address`): the
address a PBX on the network reaches the machine at, and `127.0.0.1` for a
server on this machine. A call's media socket, without `mediaHost`, is bound
at the route toward the far end or the account's server. The library refuses
to advertise a loopback address to a peer elsewhere
(`SipralStatus.unreachableAddress`).

`addAccount(aor, serverUri: 'sip:pbx.example.com')` names the server by a URI
whose host RFC 3263 locates, in place of `registrarAddress`. The stack's
`resolver` answers each `lookupWanted`: `SipralDns.platform` by default.
It finds the server by the host's own
addresses; when the server publishes SRV records, pass a
resolver that reads them. `located` (`event.locatedTargets`) says where the
server was found and `locateFailed` (`event.locateFailure`) why not.

`keepaliveMs` keeps an account's flow to its server open. An account's `tlsPin`
with `SipralAccount.checkCertificate` is the verdict on its own TLS connection
(above), and for an
application that runs the account's TLS itself. `srtp`
(`SipralSrtp.bestEffort` offers SDES on plain RTP/AVP), `srtpSuites`,
`pathMtu`, `datagramWithoutStreamBytes` (UDP anyway up to that size, written to
`diagnosticsJson()` as `transport.kept.datagram`),
`pseudonymSalt` and `diagnosticTrace` (`setDiagnosticTrace`) reach the
library as `sipral_stack_config_t` takes them.

## The library

`Sipral.open()` takes a path to `libsipral_ffi` or the directory holding it;
without one it reads `SIPRAL_LIBRARY`, and without that it opens the library
by name where the platform looks for libraries (the application's own
`jniLibs` on Android), or finds it in the process on iOS, where the
xcframework links it in; then beside the program, and last the one the package
carries for macOS 12 and later, Windows, and Linux with glibc 2.28 or later.

A compiled program has no packages to look in, so give it a copy beside it:

```sh
dart run sipral:library build     # the library for this machine, into build/
dart compile exe bin/call.dart -o build/call
```

A Flutter application for the desktop bundles the same file. The build with
Opus is in the Python wheel `sipral-opus`: `python3 -m pip install --no-deps
--target native sipral-opus`, and `SIPRAL_LIBRARY` set to `native/sipral`. To
build one yourself, run `cargo build --release -p sipral-ffi` in a checkout of
[the repository](https://github.com/SIPRAL/sipral). For Android the AAR on Maven Central
(`org.sipral:sipral`) carries it for arm64-v8a, armeabi-v7a and x86_64, and for
iOS `CSipral.xcframework` is an asset of each release.

## Tests

```sh
cargo build --release -p sipral-ffi
cd bindings/dart
dart pub get
SIPRAL_LIBRARY=../../target/release dart test
```

`test/abi_test.dart` checks the ABI version and holds every struct and union
`dart:ffi` lays out to the length `sipral_abi_struct_size` reports for it.
`test/loopback_test.dart` places a call between two stacks on 127.0.0.1:
answered, confirmed, RTP both ways, audio heard as frames, three digits, a
hang-up ended on both ends; a refused call; a call placed past `maxDialogs`;
and a failing call's error text.
`test/account_stream_test.dart` registers an account over TLS and one over
UDP with two loopback registrars and places a call through each, opens an
account's TCP connection again when its registrar drops it, and reads the
settings back. `test/client_certificate_test.dart` presents a client
certificate to a registrar requiring one and registers, and has OpenSSL's
own `s_server` require one where none is given and refuse one another
authority signed, at TLS 1.3 and 1.2, and again through a slow relay where
the REGISTER would otherwise overtake the verdict; an expired certificate
and a key that cannot be used reach no server. `test/reachability_test.dart` covers the advertised address,
the loopback refusal, RFC 3263 location over an SRV answer and the platform
lookup, the keep-alive and best-effort SRTP; `test/forms_test.dart` reads
every certificate pin form in `bindings/fixtures/pin-forms.txt`.
