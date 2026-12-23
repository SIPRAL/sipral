<!--
SPDX-License-Identifier: AGPL-3.0-only OR LicenseRef-Sipral-Commercial
Copyright (c) 2026 Sipral
-->

# 21 — Migrating from PJSIP

Move a softphone or a voice service from PJSIP's `pjsua` C API or its
`pjsua2` C++ layer to Sipral, and ship a memory-safe SIP stack with no
third-party GPL code in it, less memory, less processor time per call and one library file to
carry. Every concept you use today has its place in the table below, with a
complete program in C and in Python; the Swift, Kotlin, .NET, Dart and
Node.js layers have the same shape (`08-ffi.md`).

## What you gain

- **A product you can sell closed.** Sipral has no third-party GPL or LGPL
  code and was written clean-room, with a record per component (`CLEANROOM_AUDIT.md`). It
  comes under the AGPL-3.0 or a commercial licence, which covers closed apps
  and the app stores at one price per company, with no royalties and no
  per-seat or per-channel counting (`LICENSING.md`).
- **Memory safety where the network comes in.** The parsers, the media path and
  the DTLS handshake are Rust, and thirty fuzz targets over them ran about 61
  billion executions without a crash (`11-testing.md`, "Fuzzing").
- **A lighter client.** Measured side by side with `pjsua` 2.17: 6.0 MB of
  resident memory idle against 12.7 (22 December 2026), 1.77 s of processor
  time per three-minute call against 10.46 (8 October 2026), and one file of
  6.39 MB to ship against 22 files and 11.38 MB (`23-compared-with-pjsip.md`).
- **Calls with ICE that arrive.** With each client's default codecs,
  Sipral's authenticated INVITE is 1235 bytes and crosses UDP in one datagram;
  `pjsua`'s is 1868 bytes and leaves in IP fragments, which some NATs and
  firewalls drop.
- **Threads without a registry.** Any thread may call any entry point, with
  nothing to register first. A handle whose object is gone answers
  `SIPRAL_STATUS_STALE_HANDLE`.
- **Audio the way your product needs it.** The library opens the microphone
  and the loudspeaker itself on macOS, iOS, Windows and Android from API
  level 28, or hands your code PCM frame by frame, or carries the audio to a
  voice agent over a socket (`07-headless.md`). You choose per stack.
- **An upgrade that is a file copy.** An application built on Sipral 1.0
  runs with every later 1.x library, unchanged, and the gate checks it
  (`08-ffi.md`, "Versioning"). Nine language packages come from the same
  declaration.
- **A field failure you can read.** Each call's decisions as JSON with a
  reason code, a redacted log, and a recording that replays the session on
  your desk (`14-diagnostics.md`, `18-replay.md`).

## The port, step by step

1. Install the package for your language, or link `libsipral_ffi` and include
   `sipral.h`.
2. Choose who runs the sockets. The language layers own the signalling socket
   and one poll thread for you. A C or C++ program calls
   `sipral_network_run` in a library built with the networking component,
   which runs the sockets, the TLS and the NAPTR and SRV lookups
   (`26-network.md`), or keeps its own event loop, as in the C program below.
3. Choose who runs the audio: device mode or application mode ("Audio",
   below).
4. Replace the account and call functions with the table's third or fourth
   column, and your callback struct with one event callback.
5. Move buddies, messages, recording, logging and TLS with the sections that
   follow.
6. Raise `max_dialogs` in the configuration if the application holds more
   than 128 calls at once.

The PJSIP side of this guide is a paraphrase of PJSIP's public documentation
on docs.pjsip.org, cited by page title: the PJSUA2 guide ("General Concepts",
"The Endpoint", "Accounts", "Calls", "Working with Audio Media", "Presence
and Instant Messaging"), the PJSUA-LIB API reference ("PJSUA-API Basic API",
"PJSUA-API Media Manipulation") and the TLS guide ("SSL/TLS"). No PJSIP source
file or header was opened to write it (`02-clean-room.md`).

## The map

| Concept | PJSIP (`pjsua` / `pjsua2`) | Sipral C ABI | Sipral Python |
|---|---|---|---|
| Library lifetime | create, init with UA, log and media config, add transports, start, destroy ("The Endpoint"; "PJSUA-API Basic API") | `sipral_stack_create` with a `sipral_stack_config_t`, `sipral_stack_destroy` | `Stack(...)`, `with` or `close()` |
| Transport | a transport per protocol and port, created by the library | `sipral_network_start` and `sipral_network_run` for sockets the library runs; or the application's socket, with `transport` and `bind_address` in the config and further ones with `sipral_stack_transport_bind` | the `Stack` opens it: UDP, TCP or TLS (`signalling`), and a connection of its own for an account that asks (`stream_protocol`) |
| Event pump | worker threads, or the application polling the library's event handler | `sipral_stack_poll`, `sipral_stack_poll_transmit`, `sipral_stack_receive_*` | the `Stack`'s own poll thread |
| Callbacks | a callback struct (`pjsua`), virtual methods (`pjsua2`) | `event_callback` in the config: one `sipral_event_t` with a kind and a payload | `stack.events`, `call.events` (asyncio queues) |
| Account | account config with id URI, registrar and credentials; registration state callback ("Accounts") | `sipral_account_add`, `sipral_account_register`, `SIPRAL_EVENT_KIND_REGISTRATION_CHANGED` | `stack.add_account(...)`, `account.register()` |
| Outgoing call | make call from an account, call state callback ("Calls") | `sipral_call_place`, `SIPRAL_EVENT_KIND_CALL_PROGRESS` / `_CONFIRMED` / `_ENDED` | `stack.place_call(account, target)` |
| Incoming call | incoming call callback on the account, then answer ("Calls") | `SIPRAL_EVENT_KIND_INCOMING_CALL`, then `sipral_call_answer_media`, `sipral_call_reject` | `stack.answer_call(event)`, `stack.reject_call(event)` |
| Call media | media state callback, then connect the call's audio port to the sound device ("Calls") | `SIPRAL_EVENT_KIND_MEDIA_STARTED`, `sipral_call_media` for the call's media handle | `call.media` (`frames`, `send_audio`) |
| Sound device | port zero of the conference bridge; the null device for none | device mode, `sipral_audio_*` | `stack.audio` |
| Conference bridge | connect any port to any port, mixed ("Working with Audio Media") | `sipral_call_join` and `sipral_media_mix` for two calls and this end; `sipral_local_conference_create` and its siblings for any number, each call on its own codec | `LocalConference` |
| WAV player | a file player port | `sipral_media_set_app_rate`, then the file's PCM into `sipral_media_capture` | `call.media.set_app_rate`, `call.media.send_audio` |
| Recorder | a recorder port | `sipral_media_record_start_with`: WAV or Ogg Opus, mixed or stereo; `sipral_call_record_to` for a SIPREC server | `call.media.record`, `call.record_to` |
| Buddy / presence | buddy objects, subscribe, buddy state callback, publish own status ("Presence and Instant Messaging") | `sipral_account_subscribe` with the `presence` package, `SIPRAL_EVENT_KIND_PRESENCE_CHANGED`; `sipral_account_publish_presence` | `account.watch_presence`, `event.presence`, `account.publish_presence` |
| Instant message | send and receive on an account or a buddy | `sipral_account_message`, `SIPRAL_EVENT_KIND_MESSAGE_SENT` / `_RECEIVED` | `lib.sipral_account_message`, the events on `stack.events` |
| Logging | log config: level, console level, file, callback ("The Endpoint") | `sipral_stack_log`: a level and a callback, every line redacted | `stack.log_to()`, into Python's `logging` |
| Threads | worker thread count, register external threads ("General Concepts") | any thread, one at a time per stack, nothing to register | one poll thread per `Stack`, and one per call's media |
| DNS | the library's resolver | `server_uri`, located by RFC 3263 in the stack: the networking component answers its lookups, or the application does, on `SIPRAL_EVENT_KIND_LOOKUP_WANTED` with `sipral_account_looked_up`; or `registrar_address` names an address | `server_uri`, answered by the platform's resolver unless `resolver=` replaces it |
| TLS | TLS settings on the transport: CA list, verify flags, backend choice ("SSL/TLS") | the networking component's rustls (`sipral_network_config_t::trust`), or the application's TLS library with the stack told `SIPRAL_TRANSPORT_TLS` | `signalling=Transport.TLS` with `tls_trust`, and TURN over TLS; `22-tls.md` |

## Endpoint, transport, account and call, whole

The smallest complete port: two stacks on loopback, one calling the other,
the call confirmed at both ends and hung up. It shows the library lifetime,
the transport, the event pump, the callback, an account, and an outgoing and
an incoming call.

```c
/* Two stacks on loopback, one calling the other: endpoint, account and
 * call, with the application owning every socket and the clock. */
#include <arpa/inet.h>
#include <fcntl.h>
#include <netinet/in.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/socket.h>
#include <time.h>
#include <unistd.h>

#include "sipral.h"

struct end {
    const char *name;
    const char *address; /* host:port, what goes in Via and Contact */
    int sip;             /* the UDP socket this end's SIP uses */
    int media;           /* the UDP socket its call's audio would use */
    const char *media_address;
    sipral_handle_t stack;
    sipral_handle_t account;
    sipral_handle_t call;
    int confirmed;
    int ended;
};

static uint64_t now_ms(void)
{
    struct timespec ts;
    clock_gettime(CLOCK_MONOTONIC, &ts);
    return (uint64_t)ts.tv_sec * 1000u + (uint64_t)ts.tv_nsec / 1000000u;
}

static int entropy(uint8_t *out, size_t len)
{
    int fd = open("/dev/urandom", O_RDONLY);
    if (fd < 0) {
        return 0;
    }
    ssize_t got = read(fd, out, len);
    close(fd);
    return got == (ssize_t)len;
}

static int udp_socket(const char *host, uint16_t port)
{
    int fd = socket(AF_INET, SOCK_DGRAM, 0);
    struct sockaddr_in at = { 0 };
    at.sin_family = AF_INET;
    at.sin_port = htons(port);
    inet_pton(AF_INET, host, &at.sin_addr);
    if (fd < 0 || bind(fd, (struct sockaddr *)&at, sizeof at) != 0) {
        return -1;
    }
    fcntl(fd, F_SETFL, O_NONBLOCK);
    return fd;
}

/* Every event of one stack arrives here, on the thread that called
 * sipral_stack_poll: the place pjsua's callback struct used to be. */
static void on_event(const sipral_event_t *event, void *user_data)
{
    struct end *end = user_data;
    switch (event->kind) {
    case SIPRAL_EVENT_KIND_INCOMING_CALL:
        end->call = event->call;
        printf("%s: incoming call from %.*s\n", end->name,
               (int)event->payload.call.from_uri_len,
               (const char *)event->payload.call.from_uri);
        break;
    case SIPRAL_EVENT_KIND_CALL_CONFIRMED:
        end->confirmed = 1;
        printf("%s: call confirmed\n", end->name);
        break;
    case SIPRAL_EVENT_KIND_CALL_ENDED:
        end->ended = 1;
        printf("%s: call ended\n", end->name);
        break;
    default:
        break;
    }
}

static void say_last_error(const char *what)
{
    char why[256];
    size_t len = 0;
    sipral_last_error_message(why, sizeof why, &len);
    fprintf(stderr, "%s: %.*s\n", what, (int)len, why);
}

static int create_end(struct end *end)
{
    uint8_t seed[32];
    uint8_t media_seed[32];
    if (!entropy(seed, sizeof seed) || !entropy(media_seed, sizeof media_seed)) {
        return 0;
    }
    sipral_stack_config_t config;
    memset(&config, 0, sizeof config);
    config.size = sizeof config;
    config.event_callback = on_event;
    config.event_user_data = end;
    config.transport = SIPRAL_TRANSPORT_UDP;
    config.bind_address = end->address;
    config.bind_address_len = strlen(end->address);
    config.entropy = seed;
    config.entropy_len = sizeof seed;
    config.media_seed = media_seed;
    config.media_seed_len = sizeof media_seed;
    config.media_clock_unix_seconds = (uint64_t)time(NULL);
    config.audio = SIPRAL_AUDIO_APPLICATION;
    return sipral_stack_create(&config, &end->stack) == SIPRAL_STATUS_OK;
}

/* An account with no registrar never registers: every request it places
 * goes to registrar_address, here the other end directly. */
static int add_account(struct end *end, const char *aor, const char *contact, const char *peer)
{
    sipral_account_config_t account;
    memset(&account, 0, sizeof account);
    account.size = sizeof account;
    account.aor = aor;
    account.aor_len = strlen(aor);
    account.contact = contact;
    account.contact_len = strlen(contact);
    account.registrar_address = peer;
    account.registrar_address_len = strlen(peer);
    return sipral_account_add(end->stack, &account, &end->account) == SIPRAL_STATUS_OK;
}

static void split(const char *address, char *host, size_t capacity, uint16_t *port)
{
    const char *colon = strrchr(address, ':');
    size_t len = (size_t)(colon - address);
    if (len >= capacity) {
        len = capacity - 1;
    }
    memcpy(host, address, len);
    host[len] = '\0';
    *port = (uint16_t)atoi(colon + 1);
}

/* What pjsua's worker thread did: read the socket, hand the bytes in, let
 * the timers run, and write what the stack wants written. */
static void turn_once(struct end *end)
{
    uint8_t in[4096];
    struct sockaddr_in from;
    socklen_t from_len = sizeof from;
    ssize_t got;
    while ((got = recvfrom(end->sip, in, sizeof in, 0, (struct sockaddr *)&from, &from_len)) > 0) {
        char text[64];
        char host[INET_ADDRSTRLEN];
        inet_ntop(AF_INET, &from.sin_addr, host, sizeof host);
        snprintf(text, sizeof text, "%s:%u", host, ntohs(from.sin_port));
        sipral_stack_receive_datagram(end->stack, SIPRAL_TRANSPORT_MAIN, in, (size_t)got, text,
                                      strlen(text), NULL, 0, now_ms());
        from_len = sizeof from;
    }
    sipral_stack_poll(end->stack, now_ms(), NULL);

    uint8_t out[SIPRAL_MESSAGE_BYTES];
    char destination[128];
    char source[128];
    for (;;) {
        sipral_transmit_t transmit;
        memset(&transmit, 0, sizeof transmit);
        transmit.size = sizeof transmit;
        transmit.data = out;
        transmit.capacity = sizeof out;
        transmit.destination = destination;
        transmit.destination_capacity = sizeof destination - 1;
        transmit.source = source;
        transmit.source_capacity = sizeof source;
        if (sipral_stack_poll_transmit(end->stack, &transmit) != SIPRAL_STATUS_OK ||
            transmit.len == 0) {
            break;
        }
        destination[transmit.destination_len] = '\0';
        char host[64];
        uint16_t port;
        split(destination, host, sizeof host, &port);
        struct sockaddr_in to = { 0 };
        to.sin_family = AF_INET;
        to.sin_port = htons(port);
        inet_pton(AF_INET, host, &to.sin_addr);
        sendto(end->sip, out, transmit.len, 0, (struct sockaddr *)&to, sizeof to);
    }
}

int main(void)
{
    struct end alice = { "alice", "127.0.0.1:15060", -1, -1, "127.0.0.1:14000",
                         SIPRAL_HANDLE_NONE, SIPRAL_HANDLE_NONE, SIPRAL_HANDLE_NONE, 0, 0 };
    struct end bob = { "bob", "127.0.0.1:15062", -1, -1, "127.0.0.1:14002",
                       SIPRAL_HANDLE_NONE, SIPRAL_HANDLE_NONE, SIPRAL_HANDLE_NONE, 0, 0 };
    alice.sip = udp_socket("127.0.0.1", 15060);
    bob.sip = udp_socket("127.0.0.1", 15062);
    alice.media = udp_socket("127.0.0.1", 14000);
    bob.media = udp_socket("127.0.0.1", 14002);
    if (alice.sip < 0 || bob.sip < 0 || alice.media < 0 || bob.media < 0 ||
        !create_end(&alice) || !create_end(&bob) ||
        !add_account(&alice, "sip:alice@127.0.0.1", "sip:alice@127.0.0.1:15060", bob.address) ||
        !add_account(&bob, "sip:bob@127.0.0.1", "sip:bob@127.0.0.1:15062", alice.address)) {
        say_last_error("setup failed");
        return 1;
    }

    sipral_call_config_t call;
    memset(&call, 0, sizeof call);
    call.size = sizeof call;
    call.target = "sip:bob@127.0.0.1";
    call.target_len = strlen(call.target);
    call.media_address = alice.media_address;
    call.media_address_len = strlen(alice.media_address);
    if (sipral_call_place(alice.stack, alice.account, &call, &alice.call, now_ms()) !=
        SIPRAL_STATUS_OK) {
        say_last_error("sipral_call_place");
        return 1;
    }

    uint64_t deadline = now_ms() + 5000;
    int answered = 0;
    int hung_up = 0;
    while (now_ms() < deadline && !(alice.ended && bob.ended)) {
        turn_once(&alice);
        turn_once(&bob);
        if (bob.call != SIPRAL_HANDLE_NONE && !answered) {
            sipral_call_answer_media(bob.stack, bob.call, bob.media_address,
                                     strlen(bob.media_address), now_ms());
            answered = 1;
        }
        if (alice.confirmed && bob.confirmed && !hung_up) {
            sipral_call_hangup(alice.stack, alice.call, now_ms());
            hung_up = 1;
        }
        usleep(5000);
    }
    sipral_stack_destroy(alice.stack);
    sipral_stack_destroy(bob.stack);
    return alice.ended && bob.ended ? 0 : 1;
}
```

Built against the header and the library, it prints the call's five
events and exits 0:

```text
$ cargo build -p sipral-ffi
$ cc -std=c11 -D_DEFAULT_SOURCE -Wall -Wextra -Werror -Ibindings/c/include two_ends.c \
    -Ltarget/debug -lsipral_ffi -Wl,-rpath,"$PWD/target/debug" -o two_ends
$ ./two_ends
bob: incoming call from sip:alice@127.0.0.1
alice: call confirmed
bob: call confirmed
alice: call ended
bob: call ended
```

What moved, from a PJSIP application's point of view:

- **Library lifetime.** PJSIP's create, init and start become one
  `sipral_stack_create`, and its configuration objects (UA, media, log) one
  `sipral_stack_config_t`: zero it, set `size`, fill in what you need. The
  stack starts working with the first poll.
- **Transport.** Here the two UDP sockets are the program's, and each stack
  is told the address its socket answers at (`bind_address`), which goes in
  every `Via`. A TCP or TLS transport is a connection the program opens and
  names with `sipral_stack_transport_bind` (`22-tls.md` has one, over
  OpenSSL). With the networking component the library opens them all, and
  `turn_once` below becomes one call to `sipral_network_run`.
- **Event pump.** `turn_once` reads the socket, hands the bytes in, polls,
  and writes what the stack queued. A real application waits on its sockets
  until the stack's own deadline, `sipral_poll_result_t::next_poll_in_ms`.
- **Callbacks.** Every event arrives at one function, on the thread that
  polled, with nothing locked: the callback may call back into the stack.
- **Account.** A registering account names `registrar`, `auth_user` and
  `auth_password` and calls `sipral_account_register`; its progress is
  `SIPRAL_EVENT_KIND_REGISTRATION_CHANGED` with a `state` and a `failure`
  (`04-ua.md`). Leave `registrar` out, as here, and two stacks call each
  other directly; `registrar_address` is where requests go either way.
- **Call.** `media_address` is where this end will receive audio, a socket
  the application already holds. With it set the stack writes the offer and
  the answer itself (`sipral_call_answer_media` at the far end); without
  it the application brings its own SDP (`sipral_call_answer`).

The same program through the Python layer, where the `Stack` owns the
socket and the poll thread:

```python
"""Two stacks on loopback, one calling the other, through the Python layer."""

import asyncio

from sipral import Stack
from sipral._sipral_cffi import lib
from sipral.enums import AudioMode


async def main() -> None:
    loop = asyncio.get_running_loop()
    with Stack(loop=loop, audio=AudioMode.APPLICATION) as alice, Stack(
        loop=loop, audio=AudioMode.APPLICATION
    ) as bob:
        # no registrar: each account sends straight to the other stack
        to_bob = alice.add_account(
            "sip:alice@127.0.0.1",
            registrar_address=bob.bind_address,
            contact=f"sip:alice@{alice.bind_address}",
        )
        bob.add_account(
            "sip:bob@127.0.0.1",
            registrar_address=alice.bind_address,
            contact=f"sip:bob@{bob.bind_address}",
        )

        call = alice.place_call(to_bob, "sip:bob@127.0.0.1")
        while True:
            event = await bob.events.get()
            if event.kind == lib.SIPRAL_EVENT_KIND_INCOMING_CALL:
                answered = bob.answer_call(event)
                break

        while True:
            event = await call.events.get()
            print("alice:", event.kind_name)
            if event.kind == lib.SIPRAL_EVENT_KIND_CALL_CONFIRMED:
                call.hangup()
            if event.kind == lib.SIPRAL_EVENT_KIND_CALL_ENDED:
                break
        answered.close()
        call.close()


asyncio.run(main())
```

```text
$ PYTHONPATH=bindings/python SIPRAL_LIBRARY=target/debug python3 two_ends.py
alice: call progress
alice: call confirmed
alice: media started
alice: call ended
```

## Audio: the sound device, files, recording and conferences

In PJSIP audio goes through a conference bridge whose ports you connect
("Working with Audio Media"). In Sipral a call is heard as soon as it is up:
in device mode the library plays it and captures the microphone, and in
application mode your code exchanges PCM frames with the call's media handle,
taken with `sipral_call_media` once `SIPRAL_EVENT_KIND_MEDIA_STARTED`
arrives.

**Device mode**, for a softphone. The library opens the microphone and the
loudspeaker and pumps every call through them, with the platform's echo
cancellation as a switch and each call's own mute, gain and level meter. It
runs on macOS, iOS, Windows and Android from API level 28;
`SIPRAL_FEATURE_AUDIO_DEVICE` in `sipral_capabilities` says so at run time,
and application mode serves every other platform. In C each encoded packet
comes to your callback, to send from the call's own socket; the language
layers send it for you:

```c
#include <string.h>

#include "sipral.h"

/* Device mode: the library opens the platform's microphone and loudspeaker
 * and pumps every call through them. Each encoded packet still comes back
 * to the application, through this callback, to send from the call's own
 * media socket: the stack never opens a socket itself. */
void configure_device_mode(sipral_stack_config_t *config, sipral_audio_transmit_callback_t send,
                           void *user_data)
{
    config->audio = SIPRAL_AUDIO_DEVICE;
    config->audio_activation = SIPRAL_AUDIO_ACTIVATION_AUTOMATIC;
    config->audio_transmit_callback = send;
    config->audio_transmit_user_data = user_data;
}

/* The loudspeaker on device `id` from sipral_audio_device_at, and the
 * microphone muted: what pjsua's sound device selection and conference
 * port levels did. */
sipral_status_t speaker_and_mute(sipral_handle_t stack, uint32_t id)
{
    sipral_status_t status = sipral_audio_select(stack, SIPRAL_AUDIO_ROLE_SPEAKER, id);
    if (status != SIPRAL_STATUS_OK) {
        return status;
    }
    return sipral_audio_set_muted(stack, SIPRAL_AUDIO_DIRECTION_INPUT, 1);
}
```

```python
import asyncio

from sipral import Stack, features
from sipral.enums import AudioDirection, AudioMode, AudioRole, Feature


async def main() -> None:
    loop = asyncio.get_running_loop()
    # device mode is the default where the build has an audio backend
    # (macOS, Windows); AudioMode.APPLICATION is pjsua's null sound device
    with Stack(loop=loop) as stack:
        if stack.audio_mode != AudioMode.DEVICE:
            print("no audio backend here:", Feature.AUDIO_DEVICE in features())
            return
        for device in stack.audio.devices():
            print(device.id, device.name, device.input_channels, device.output_channels)
        speaker = next(d for d in stack.audio.devices() if d.output_channels and d.present)
        try:
            stack.audio.select(AudioRole.SPEAKER, speaker)
        except Exception as refused:  # noqa: BLE001 -- printed, not hidden
            print("speaker not chosen:", refused)
        stack.audio.set_muted(AudioDirection.INPUT, True)
        stack.audio.volume = 0.8
        print("selection:", stack.audio.selection(AudioRole.SPEAKER))


asyncio.run(main())
```

Device mode opens the devices when the first call is placed or answered
(`AudioActivation.AUTOMATIC`), so a device chosen earlier reads as chosen and
starts with the call.

**Application mode**, for a voice service, a bot, or an application with an
audio engine of its own. `sipral_media_capture` encodes the frame you hand in
and fills a packet to send; `sipral_media_playback` hands you the next frame
to play, out of the jitter buffer. `sipral_media_set_app_rate` lets your PCM
be 8, 16, 24 or 48 kHz whatever codec the call runs, and the library
resamples both ways.

**Playing a file into a call.** Hand the file's PCM in and it leaves one frame
at a time, on the call's clock:

```python
import wave


def play(media, path: str) -> None:
    """Send a 16-bit mono WAV at 8, 16, 24 or 48 kHz into a call."""
    with wave.open(path, "rb") as file:
        media.set_app_rate(file.getframerate())
        media.send_audio(file.readframes(file.getnframes()))
```

`play(call.media, "greeting.wav")` is the whole of it on a stack made with
`audio=AudioMode.APPLICATION`. In C, set the rate the same way and pass each
`frame_samples` of the file to `sipral_media_capture`, 20 ms apart.

**Recording a call.** `sipral_media_record_start_with`, or
`call.media.record(path)` in Python, writes both directions to WAV, or to Ogg
Opus in a build with Opus, mixed or with one party a side, and makes the file
crash-safe every five seconds. `sipral_call_record_to` sends the call to a
recording server instead (SIPREC, RFC 7866).

**A conference of three.** Join two calls and each far end hears the other and
this end's microphone. Join once, then mix frame by frame from the audio
thread, in application mode:

```c
#include <stddef.h>
#include <stdint.h>

#include "sipral.h"

/* Two calls this stack already has media on, joined into a conference of
 * three: once, with sipral_call_join, then one frame at a time from the
 * audio thread. `mic` is this end's frame; `speaker` receives what this
 * end's loudspeaker is owed; each packet is what one far end is owed, to
 * send from that call's media socket. */
sipral_status_t conference_frame(sipral_handle_t media_a, sipral_handle_t media_b, uint64_t now_ms,
                                 const int16_t *mic, int16_t *speaker, size_t frame_samples,
                                 sipral_media_packet_t *to_a, sipral_media_packet_t *to_b)
{
    return sipral_media_mix(media_a, media_b, now_ms, mic, frame_samples, speaker, frame_samples,
                            to_a, to_b);
}

sipral_status_t start_conference(sipral_handle_t stack, sipral_handle_t call_a,
                                 sipral_handle_t call_b)
{
    return sipral_call_join(stack, call_a, call_b);
}
```

Both calls need media running at one sample rate and one frame length
(`08-ffi.md`, "Two calls can be joined into a local conference of three").

**A conference of any size.** `sipral_local_conference_create` mixes any
number of calls, each on its own codec and rate, with a mute and a gain per
member, and records the mix. The language layers carry it as a class: Python's
and Swift's `LocalConference`, .NET's and Kotlin's `SipralLocalConference`
(`08-ffi.md`, "Any number of calls can be mixed in a local conference").

## Buddies, presence and messages

Watch an address with `sipral_account_subscribe` and the `presence` package.
The stack keeps the subscription alive, refreshes it, starts a new one after a
recoverable failure under the same handle, and reads each presence document
(PIDF, RFC 3863) for you: `SIPRAL_EVENT_KIND_PRESENCE_CHANGED` carries open or
closed, the activity a phone shows ("on the phone", "away"), the note and the
address. `event->message` in `SIPRAL_EVENT_KIND_NOTIFIED` has the NOTIFY
itself. The stack reads three more packages the same way: `dialog` for a busy
lamp field, `message-summary` for message waiting
(`SIPRAL_EVENT_KIND_MESSAGES_WAITING`) and `conference`
(`sipral_subscription_conference`). Publish this end's own status with
`sipral_account_publish_presence` (RFC 3903); the stack refreshes it.

```c
#include <string.h>

#include "sipral.h"

/* One SUBSCRIBE dialog per watched address. What it learns arrives as
 * SIPRAL_EVENT_KIND_PRESENCE_CHANGED, already read, with this subscription's
 * handle in event->payload.presence.subscription. */
sipral_status_t watch_presence(sipral_handle_t stack, sipral_handle_t account, const char *uri,
                               uint64_t now_ms, sipral_handle_t *out_subscription)
{
    static const char package[] = "presence";
    sipral_subscribe_config_t config;
    memset(&config, 0, sizeof config);
    config.size = sizeof config;
    config.target = uri;
    config.target_len = strlen(uri);
    config.package = package;
    config.package_len = strlen(package);
    return sipral_account_subscribe(stack, account, &config, out_subscription, now_ms);
}
```

**A buddy list** is a map from those handles to your contacts. In Python,
with the account of any stack registered at a server that carries presence:

```python
from sipral.enums import Activity, Basic


async def buddy_list(stack, account, addresses: list[str]) -> None:
    """Watch each address, publish this end's status, print what changes."""
    buddies = {account.watch_presence(address).handle: address for address in addresses}
    account.publish_presence(Basic.OPEN, Activity.ON_THE_PHONE, "back at three")
    while True:
        presence = (await stack.events.get()).presence
        if presence is not None and presence.subscription in buddies:
            print(
                buddies[presence.subscription],
                presence.basic.name,
                presence.activity.name,
                presence.note,
            )
```

**An instant message** is `sipral_account_message` (a MESSAGE outside any
dialog, RFC 3428), answered by `SIPRAL_EVENT_KIND_MESSAGE_SENT`; one that
arrives is `SIPRAL_EVENT_KIND_MESSAGE_RECEIVED`.

## Logging, errors and what to put in a bug report

`sipral_stack_log` takes a level and a callback, and every line that reaches
it is already redacted: no user name, number, address or credential, so a
customer can send you the file. In Python, `stack.log_to()` puts it in the
standard `logging` module. Beside the log:

- **Every failure answers.** A status code from the call that failed, and
  its reason in English in `sipral_last_error_message`, kept per thread
  until the next call on that thread.
- **Every change of state is an event**, with its reason in the payload:
  a registration's `failure` and `status_code`, a call's `end_reason` and
  `Reason` causes, a relay's `reason`.
- **The diagnostic record** (`14-diagnostics.md`): the endpoint's decisions
  and each call's, as JSON, bounded in memory, for a bug report.
- **A recording** (`18-replay.md`) of everything that crossed the boundary,
  which replays the session exactly.

```c
#include <stdio.h>
#include <stdlib.h>

#include "sipral.h"

/* Why the last call on this thread failed, in English. */
void print_last_error(const char *what, sipral_status_t status)
{
    char text[512];
    size_t len = 0;
    sipral_last_error_message(text, sizeof text, &len);
    fprintf(stderr, "%s: %s: %.*s\n", what, sipral_status_name(status), (int)len, text);
}

/* The stack's diagnostic record as JSON (docs/14-diagnostics.md): asked
 * once for its length, then read. The caller frees the result. */
char *diagnostics_json(sipral_handle_t stack)
{
    size_t needed = 0;
    sipral_stack_diagnostics_json(stack, NULL, 0, &needed);
    char *json = malloc(needed + 1);
    if (json == NULL ||
        sipral_stack_diagnostics_json(stack, json, needed, &needed) != SIPRAL_STATUS_OK) {
        free(json);
        return NULL;
    }
    json[needed] = '\0';
    return json;
}
```

## Threads and handles

PJSIP asks every thread the library did not create to register itself before
calling in ("General Concepts"). In Sipral that code goes away:

- In application mode every thread is yours. Device mode adds the audio
  engine's own, which calls the application through
  `audio_transmit_callback`, one encoded packet at a time.
- Any thread may call any entry point. Signalling on one stack is one
  thread at a time: a second thread that arrives meanwhile is told
  `SIPRAL_STATUS_BUSY` at once and calls again, as the language layers do for
  you. A call's media handle has a lock of its own, so the audio thread never
  waits on signalling.
- The event callback runs on the thread that called `sipral_stack_poll`,
  with nothing held: calling back into the stack from inside it is
  allowed, and so is destroying the stack.
- A handle names one object on one stack. Used after its object is gone it
  is `SIPRAL_STATUS_STALE_HANDLE`; used on another stack,
  `SIPRAL_STATUS_INVALID_HANDLE`. The idiomatic layers close their objects
  deterministically (`with` in Python, `using` in C#, `close()` in Swift and
  Kotlin), which is the moment the native object goes.

## TLS and DNS

A registrar or a proxy is an address (`registrar_address`) or a URI
(`server_uri`). For a URI the stack runs RFC 3263 — NAPTR when asked for,
SRV, A or AAAA — and keeps the order for failover to the next server. The
language layers answer its lookups with the platform's resolver, and the
networking component with its own; a C program that answers them itself does so
on `SIPRAL_EVENT_KIND_LOOKUP_WANTED`, and names a dialog's next hop on
`SIPRAL_EVENT_KIND_RESOLVE_NEEDED` with `sipral_stack_resolved`.

TLS runs where you want it. The Swift, Kotlin, .NET and Python layers, and the
Dart layer on an account's own connection, use the platform's own TLS and its
trust store; the networking component brings rustls, with TLS 1.2 and 1.3; and
a C program with a TLS library of its own binds its connection as
`SIPRAL_TRANSPORT_TLS`. Whoever opens the connection checks the certificate:
`22-tls.md` is the recipe per platform, with what RFC 5922 asks beyond an
ordinary HTTPS check, and how to trust a private authority or pin a PBX's own
certificate by its fingerprint.

## Saving a configuration

A Sipral configuration is a plain struct, or keyword arguments in the language
layers, so your settings stay in the format your application already uses:
read them, fill the struct, create the stack. `sipral_stack_settings`
(`stack.settings()` in Python) reads back what the stack runs with, every
default filled in. To pick a registration up where it stood after a restart,
keep the bytes `sipral_account_freeze` writes and hand them to
`sipral_account_thaw` (`16-lifecycle.md`): the account comes up restored, and
its next refresh confirms it. The bytes name the address of record, so store
them as you store an account.
