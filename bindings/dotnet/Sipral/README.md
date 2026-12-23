# Sipral

Session Initiation Protocol Rust Audio Layer.

A SIP phone or a voice agent in C#: accounts, calls, audio, encryption and NAT
traversal in one package, over a client stack written in memory-safe Rust.

```sh
dotnet add package Sipral
```

In the project file's `PropertyGroup`, have the build put this machine's native
library beside the program (a project that names a `RuntimeIdentifier` has it
there already):

```xml
<UseCurrentRuntimeIdentifier>true</UseCurrentRuntimeIdentifier>
```

```csharp
using Sipral;

using var stack = new SipralStack();
var account = stack.AddAccount(
    "sip:alice@example.com",
    registrarAddress: "203.0.113.10:5060",
    registrar: "sip:example.com",
    authUser: "alice",
    authPassword: "secret");
account.Register();
var call = stack.PlaceCall(account, "sip:bob@example.com");
await foreach (var change in call.Events)
{
    Console.WriteLine(change.Kind);
    if (change.Kind == SipralEventKind.CallEnded) break;
}
```

- **A softphone with no audio code.** On Windows and macOS the library opens
  the microphone and the loudspeaker itself, with the platform's echo
  cancellation, device choice, gain, mute and meters.
- **A voice agent with your audio.** `SipralAudio.Application` hands over each
  call's PCM at the rate you ask for, on every platform.
- **Encryption and NAT.** TLS, SRTP, DTLS-SRTP, STIR/SHAKEN, client
  certificates; STUN, TURN and ICE, and a call that moves to a new network.
- **The rest of a phone.** Transfer, local conferences, recording to a file or a
  SIPREC server, presence, busy lamps and real-time text.
- **One API for the 1.x line.** An application built on 1.0 runs with every
  later 1.x library.

The native library is inside for win-x64, win-arm64, osx-arm64, osx-x64,
linux-x64 and linux-arm64. The package needs .NET 10. `Sipral.Opus` is the same
binding with Opus, and `Sipral.Maui` the one for iOS and Android.

The binding's documentation:
https://github.com/SIPRAL/sipral/blob/main/bindings/dotnet/README.md

Licensing: AGPL-3.0-only, or a commercial licence for closed-source and
app-store distribution, one price per company with no royalties --
https://github.com/SIPRAL/sipral/blob/main/LICENSING.md

https://sipral.org
