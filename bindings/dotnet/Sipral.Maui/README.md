# Sipral for .NET MAUI

Session Initiation Protocol Rust Audio Layer.

A SIP phone for iOS and Android from one .NET MAUI project: accounts, calls,
encryption and NAT traversal in C#, over a client stack written in memory-safe
Rust. The library runs the microphone and the loudspeaker, with the platform's
echo cancellation.

```sh
dotnet add package Sipral.Maui
```

```csharp
// MauiProgram.cs
using Sipral;

builder.UseMauiApp<App>().UseSipral(out var lifecycle);

// once the microphone is granted: await SipralMicrophone.RequestAsync()
var stack = new SipralStack();
lifecycle.Stack = stack;
var account = stack.AddAccount(
    "sip:alice@example.com",
    registrarAddress: "203.0.113.10:5060",
    registrar: "sip:example.com",
    authUser: "alice",
    authPassword: "secret");
if (!await lifecycle.RestoreAsync(account, "work")) account.Register();
var call = stack.PlaceCall(account, "sip:bob@example.com");
```

- **The same API as the desktop package.** `SipralStack`, `Account`, `Call` and
  `CallMedia`: code written against `Sipral` compiles unchanged.
- **The background, handled.** `SipralAppLifecycle` writes the registration down
  on the way out, into the Keychain or the Android Keystore, and carries it on
  when the application comes back, even in a new process.
- **The permission, handled.** `SipralMicrophone` asks for the microphone, and
  the Android permissions are merged into your manifest.

The native library is inside for iOS (device and simulator, linked into the
application) and Android (arm64-v8a, armeabi-v7a, x86_64). The package needs
.NET 10, iOS 15 or Android 5.0 and later. The library runs the phone's audio
from Android 9 (API level 28); below it the stack opens in application mode and
each call's PCM is yours to play and capture (`SipralStack.AudioMode` says which).

An iOS application's `Info.plist` must carry `NSMicrophoneUsageDescription`; one
without CallKit calls `SipralAudioSession.Activate()` before its first call.
The codecs are G.722, G.711, L16 and G.729.

The binding's documentation:
https://github.com/SIPRAL/sipral/blob/main/bindings/dotnet/README.md

Licensing: AGPL-3.0-only, or a commercial licence for closed-source and
app-store distribution, one price per company with no royalties --
https://github.com/SIPRAL/sipral/blob/main/LICENSING.md

https://sipral.org
