<!--
SPDX-License-Identifier: AGPL-3.0-only OR LicenseRef-Sipral-Commercial
Copyright (c) 2026 Sipral
-->

# Sipral for a server JVM

A phone line inside a Java or Kotlin server: a voice agent, a recorder or a
dialler that registers on your PBX and takes each call's audio as PCM, at the
rate your speech service wants, with no media server in between.

```kotlin
implementation("org.sipral:sipral-jvm:1.4.0")   // org.sipral:sipral-jvm-opus with Opus
```

One jar with the native library inside, for a JVM of Java 17 or later on Linux,
x64 or arm64, with glibc 2.28 or later. Maven Central has 1.4.0 until early
January 2027, when 1.4.2 follows. A first call from Java is under
[From Java](#from-java); from Kotlin the API is the one in
[`../kotlin/README.md`](../kotlin/README.md).

- **Many calls in one process.** A stack takes 128 calls until you raise the
  ceiling; one process of the library has held ten thousand, and five thousand
  with every audio packet on time
  ([`docs/19-numbers.md`](../../docs/19-numbers.md)).
- **The whole stack.** DTMF, transfer, conferences, recording, SIPREC, SRTP,
  DTLS-SRTP, STIR/SHAKEN, STUN, TURN and ICE.
- **One API for the 1.x line.** An application built on 1.0 runs with every
  later 1.x library ([`docs/08-ffi.md`](../../docs/08-ffi.md)).
- **A licence for closed applications.** AGPL-3.0, or a commercial licence at
  one price per company, with no royalties and no per-channel counting
  ([`LICENSING.md`](../../LICENSING.md)).

## How the jar is built

`sipral-jvm-<version>.jar` is the Kotlin binding
in `bindings/kotlin` compiled for a plain JVM (Java 17 bytecode, Kotlin 2.2
metadata), with `libsipral_ffi.so` and `libsipral_jni.so` for linux-x64 and
linux-arm64 inside it. Its dependencies are `kotlin-stdlib` and
`kotlinx-coroutines-core-jvm`, which the POM names.

```sh
scripts/package/jvm.sh --out /tmp/sipral-jvm            # both platforms, via Docker
scripts/package/jvm.sh --out /tmp/sipral-jvm --dry-run  # the host's own pair only
```

`scripts/package/jvm.sh` says what each mode builds and checks. The Maven
project here builds nothing native itself: it takes the pairs staged under
`-Dsipral.natives=DIR` as `org/sipral/jvm/native/<platform>/`.

## Where the classes come from

The Maven build copies `bindings/kotlin/sipral/src/main/kotlin` into
`target/generated-sources` unchanged but for one line: each
`System.loadLibrary("sipral_jni")` becomes `org.sipral.jvm.SipralNatives.load()`.
`System.loadLibrary` searches only `java.library.path`, which a jar cannot add
to. The build fails if a `System.loadLibrary(` is left over, or if it found
none to replace.

## Loading

`SipralNatives.load()` runs as the first class with native methods is
initialised, so an application never has to call it. It picks
`linux-x64` or `linux-arm64` from `os.name` and `os.arch`, checks that both
libraries' ELF headers name that machine, writes them to a directory only the
JVM's user can read, loads them by absolute path (the shim finds the ABI
beside itself through its `$ORIGIN` run path) and deletes the files again.
Anywhere else it throws `UnsatisfiedLinkError` naming the platform; on a
glibc older than 2.28 the `UnsatisfiedLinkError` is the dynamic linker's. `-Dsipral.native.dir=DIR` loads
the pair from `DIR` instead, for a library built locally. Calling
`SipralNatives.load()` at start-up makes a server fail at once rather than at
its first call. From Java 24 the JVM warns when a jar on the class path calls
`System.load`, and says a later release will refuse it; start the server with
`--enable-native-access=ALL-UNNAMED` (or the name of the module the jar is
on), as `scripts/check.sh` runs these tests.

## From Java

`org.sipral.idiomatic` is plain classes, and most of it Java calls as it is:
`hangup`, `hold`, `resume`, `close`, `getState`, `getMedia`, `statistics`.
`org.sipral.jvm.SipralJava` covers what Java cannot reach directly: factories
whose optional arguments are Kotlin defaults, `suspend` waits (blocking, or a
`CompletableFuture`), and event flows (a `Consumer` until closed).

```java
import org.sipral.idiomatic.*;
import org.sipral.jvm.SipralJava;

// in a method that throws Exception; the address is this server's own
try (SipralClient client = SipralJava.open("192.0.2.10")) {
    SipralAccount account = SipralJava.addAccount(client, "sip:agent@example.com", "203.0.113.5:5060",
        "sip:example.com", "agent", "secret");
    SipralJava.registerAndWait(account, 10_000);
    SipralCall call = SipralJava.placeCall(client, account, "sip:bob@example.com", "192.0.2.10");
    SipralJava.waitConfirmed(call, 30_000);
    try (AutoCloseable digits = SipralJava.subscribe(call.getDigits(),
            event -> System.out.println(SipralJava.digitOf(event)))) {
        SipralJava.sendDtmf(call, "123#");
        call.hangup();
        SipralJava.waitEnded(call, 30_000);
    }
}
```

A client opened here runs in application mode:
`SipralMedia` carries each call's PCM, at the codec's rate unless
`media.setAppRate(24000)` (8000, 16000, 24000 or 48000; 0 is the codec's)
asks the library to convert both ways for a speech service at its own rate;
`getSampleRate()` and `getFrameSamples()` follow it. `SipralJava.addAccount`
takes a `SipralTransport.TCP` or `TLS` (and a certificate pin) after the
credentials, for an account on a connection of its own beside the client's
UDP socket, and `unsolicitedMwi` takes the mailbox state a PBX sends from the
registrar's address with no subscription, rather than refusing it 481 as RFC
6665 §4.1.3 asks (off by default), and `subscriptionRetryMaxSeconds` caps how
long a failed subscription waits before trying again (zero keeps RFC 5626's
1800), `registrationRetryMaxSeconds` a failed registration;
`SipralJava.farEndOf(media.statistics())` is how this end's audio arrives at
the far end, as its last RTCP report has it, null until there is one and on
a call whose RTCP has a port of its own (`docs/05-media.md`);
`client.settings()` is a plain method. `SipralJava.placeCall`
and `SipralJava.answerCall` take a call's own codecs, `"PCMA,PCMU"`, after
the media host, in place of the client's; an answer keeps the offer's order
(RFC 3264 §6.1), so answering it chooses which codecs rather than which
comes first.
`SipralJava.open(host, port, userAgent, maxDialogs, maxServerTransactions)`
raises the ceilings a server meets first: 128 calls at once, past which a
call that arrives is answered 503 with `Retry-After: 2`, and 256 requests
from other ends worked on at once; a server holding `N` calls gives the
second three a call and 256 more (`docs/08-ffi.md`, "Limits, and what went
out twice").


## Tests

- `SipralNativesTest`: the platform each `os.name` and `os.arch` gets, the
  ELF check, that each staged pair is for its own machine, and that the
  running JVM loads its own pair once.
- `LoopbackCallKotlinIT` and `LoopbackCallJavaIT`: two stacks on loopback in
  one JVM, one calling the other, RTP both ways, three digits, a hang-up;
  and, from Java, an account on a TCP connection of its own registering,
  an account's `+sip.instance` and its own header field on its REGISTER,
  and the ceilings `SipralJava.open` raises read back from the library;
  run by failsafe against the packaged jar under `-Xcheck:jni`.
  `jvm.sh` without `--dry-run` runs all three again on an arm64 JVM under
  qemu.

## Publishing

The POM carries what Maven Central asks for (name,
description, URL, licences, developer, SCM, a sources jar); the signatures and
the javadoc jar are added when the bundle is assembled
(`docs/11-testing.md`, "Releasing"). The group id is
`org.sipral`, the property `sipral.groupId`, which the AAR's POM reads too
(`-Dsipral.groupId=...`, or `SIPRAL_GROUP_ID` for `jvm.sh`, names another
for one build); the artefact is `org.sipral:sipral-jvm`. Maven warns that
a group id is an expression, and the POM `jvm.sh` writes beside the jar is
the flattened one, with the group id and version written out.
