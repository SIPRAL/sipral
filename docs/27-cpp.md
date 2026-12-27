<!--
SPDX-License-Identifier: AGPL-3.0-only OR LicenseRef-Sipral-Commercial
Copyright (c) 2026 Sipral
-->

# Sipral from C++

A C++17 program registers, calls, holds and hangs up with Sipral by including
one header. `bindings/cpp/include/sipral.hpp` puts classes, exceptions and
`std::function` handlers over the C ABI, with nothing to build: include it
beside `sipral.h` and link `libsipral_ffi` as a C program does. The library
under it is the one every other language package uses, so an application built
against ABI 1.k runs with every later 1.x library (`08-ffi.md`, "ABI 1.0").

```sh
cargo build --release -p sipral-ffi    # once, from the repository root
c++ -std=c++17 -I bindings/c/include -I bindings/cpp/include app.cpp \
    -L target/release -lsipral_ffi -Wl,-rpath,"$PWD/target/release"
```

It writes for you what a C program writes by hand around every call, under the
names the C ABI already uses:

- **Lifetimes.** `sipral::Stack` destroys its stack when it goes, after
  stopping the networking component if it was started and taking its message
  hook away; `sipral::Account` removes its account. Both move and neither
  copies. A `sipral::Call` holds two handles and nothing to free: the library
  forgets a call after `SIPRAL_EVENT_KIND_CALL_ENDED`, and `hangup()` is how
  one is ended.
- **Errors.** Every entry point that answers a status other than
  `SIPRAL_STATUS_OK` throws `sipral::Error`, carrying the status (`status()`)
  and the library's own sentence about it, behind the name of the call that
  failed (`what()`).
- **Handlers.** Events reach a `std::function<void(const sipral::Event &)>`
  given in `StackOptions::on_event`, on the thread inside `poll()` or `run()`;
  the message hook is a `std::function<sipral::Verdict(const sipral::Hooked &)>`
  (`03-core-signalling.md`, "A message hook"). An exception either throws is
  never let into the library: the message is kept as it was, the events after
  the one that threw are delivered all the same, and the first exception comes
  out of the next `poll()` or `run()`, after the call that ran the handler when
  that was one of them. `set_message_hook` may be called from any thread,
  asks again while another thread is inside the stack, and replaces the
  function only once the library has taken the change.
- **Time and seeds.** Every `now_ms` the C ABI asks for is read from
  `std::chrono::steady_clock`; a stack's two seeds come from
  `std::random_device`.

The whole C ABI stays within reach: each object's `handle()` is the C handle,
and `Event::raw()` the whole `sipral_event_t`, payload included, so any
`sipral_*` function can be called next to the classes.

## The classes

| | |
|---|---|
| `Stack(StackOptions)` | `sipral_stack_create`: bind address, transport, the event handler, ICE, and a STUN and a TURN server with how the TURN server is reached. `poll()`, `set_message_hook()`, `add_account()`, `call(handle)` for a call an event names |
| `Stack::start_network(NetworkOptions)`, `run(wait_ms)` | the networking component (`26-network.md`): trust, a client certificate, name servers, the name a SIP server is held to and how it is read, and the TURN server's own trust, name and client certificate; `run` is one turn of its loop. `open_media()`, `attach_media()`, `capture()` and `close_media()` carry a call's audio through it, with its STUN and TURN; `attach_video()` its video, whose pictures `Video::next()` hands out after each `run` |
| `Account` | `start_registration()`, `stop_registration()`, `place_call(target, media_address)`. `AccountOptions::webrtc` puts it on a PBX WebRTC line (DTLS-SRTP on `UDP/TLS/RTP/SAVPF`, ICE and BUNDLE, whatever `srtp` says), and `AccountOptions::unsolicited_mwi` takes the mailbox state a PBX sends with no subscription, as `SIPRAL_EVENT_KIND_MESSAGES_WAITING` with the account and no subscription, rather than refusing it 481. `AccountOptions::subscription_retry_max_seconds` and `registration_retry_max_seconds` cap how long a failed subscription, and the account's registration, waits before trying again |
| `Call` | `ring()` (180 Ringing, for a call that came in and is shown to somebody), `answer()`, `reject(code)`, `hangup()`, `hold()`, `resume()`, `send_dtmf()`, `media()` |
| `locate()`, `advertised_address()`, `has_network()` | where RFC 3263 finds a server, the local address toward it, and whether this library carries the networking component |
| `frame_samples()`, `playback()` | a call's frame size, and the next frame to play with whether it came from the far end |
| `far_end(stats)` | how this end's audio arrives at the far end, out of the `sipral_stream_stats_t` that `sipral_media_statistics` or `SIPRAL_EVENT_KIND_MEDIA_STATISTICS` gives: a `std::optional`, empty until the far end's first report, and on a call whose RTCP has a port of its own that nobody reads (`docs/05-media.md`) |

`interop/network/register-and-hold.cpp` is a whole program with them: it finds
Asterisk by NAPTR and SRV, registers over TLS, calls, hears the far end, holds,
resumes and hangs up with no networking code and no handle freed by hand, and
`scripts/lab.sh network` runs it after its C twin.

## Proven by the gate and the lab

`bindings/cpp/smoke.cpp` is compiled by `scripts/check.sh`'s `abi` area with
`-std=c++17 -Wall -Wextra -Wpedantic -Werror` and run against the release
library: a refused stack is an `Error` with its status, an account goes with
its object, an INVITE carries the header a hook added, a hook that throws
keeps the message and its exception comes out of `poll()`, a handler that
throws on one call still hears the next, a call that came
in is rung with 180 Ringing by `Call::ring()`, and a library
without the networking component answers `start_network` with
`SIPRAL_STATUS_NOT_SUPPORTED`. The lab program is compiled there too, and run
by the lab.
