<!--
SPDX-License-Identifier: AGPL-3.0-only OR LicenseRef-Sipral-Commercial
Copyright (c) 2026 Sipral
-->

# Numbers

Ten thousand calls held in one process, five thousand with every audio packet
on time. A thousand on less than one processor core. A week of calls with no
error. A voice agent that hears the caller 31.5 ms after the
INVITE. This page has the figures, the conditions each was measured under, and
the command that measures it again.

| What | Figure | Measured |
|---|---|---|
| Calls held in one process | 10 000, set up at 499 a second, about 72 KB of memory each, none lost | 29 September 2026 |
| Calls in one process with every audio packet sent on time | 5 000, on eight audio threads | 29 September 2026 |
| Calls in the headless agent, one loop for signalling and audio | 1 000 of 1 000, on 0.86 of a core | 4 October 2026 |
| A voice agent's first audio frame after the INVITE | 31.5 ms, median of 300 calls | 7 October 2026 |
| Microphone to earpiece, one way | 30.8 ms, median | 27 September 2026 |
| A frame of G.711 through the jitter buffer, two hundred calls at once | 0.72 µs | 3 October 2026 |
| Setting a call up, inside the library | 146 to 243 µs at the caller | 2 October 2026 |
| A week without a restart | 3,337 calls, 6,795 registrations, no error, 6.07 MB | 15 October 2026 |
| The library | 5.90 MB, one file, video included | 28 December 2026 |
| Beside `pjsua`, baresip and `linphonec` | the least memory, idle and per call, and the least processor time per call of the four | 22 December 2026, [23-compared-with-pjsip.md](23-compared-with-pjsip.md) |

## Measure them again

```bash
./scripts/bench.sh                  # size, per-frame cost, signalling, memory, codecs
./scripts/bench.sh scale            # five, then ten thousand calls held
./scripts/soak.sh latency 300       # a voice agent's first frame and first reply
./scripts/soak.sh endurance 168     # a week of calls
./scripts/soak.sh compare 3         # four clients side by side, three hours
SOAK_MOVE_S="20 90" ./scripts/soak.sh compare 2   # the same, each moved to another address at random moments
./scripts/lab.sh drift              # an hour on six calls, clocks apart
./scripts/lab.sh drift-netem        # the same calls over an impaired link
./scripts/lab.sh latency            # microphone to earpiece
./scripts/lab.sh volume             # a hundred calls at once at a real PBX
```

`bench.sh` runs on any machine with the toolchain; `lab.sh` and `soak.sh` need
Docker. Every measurement is a test first: the load test fails if a thread was
ever told that another call's session was busy, the signalling test fails if a
call ends wrongly or one message goes missing, and the drift flow fails on a
single gap in the tone.

The Linux figures come from virtual machines with 32 vCPUs, Debian 13 and
kernel 6.12: an Intel Xeon E5-2698 v4 at 2.2 GHz, and a second one for the
voice agent's latency and the week. The Mac is an Apple silicon laptop with
eight cores, shared with other work while it measured. Every build is the
release profile.

## Ten thousand calls held, 29 September 2026

`./scripts/bench.sh scale` (`interop/harness/src/scale.rs`), on the Linux
machine. One process places the calls at 500 a second, another answers every
INVITE; once all are up they are held sixty seconds and hung up at the same
rate. Every call is G.711 over a UDP socket of its own at each end, a tone sent
both ways every twenty milliseconds and played out of the jitter buffer. One
thread runs all the signalling, and eight carry the audio. The figures are the
calling process's, read from `/proc/self` over the hold.

| This end, over the hold | 5 000 calls | 10 000 calls |
|---|---|---|
| Calls up | 5 000 | 10 000 |
| Set-up rate, first INVITE to last 2xx | 500 a second | 499 a second |
| Set-up, INVITE to 2xx: p50, p90 | 2.6, 6.3 ms | 7.5, 95.6 ms |
| Processor | 5.32 cores | 8.48 cores |
| Resident memory, peak | 363 MB | 718 MB |
| Audio packets a second, due each way | 250 000 | 500 000 |
| Audio packets a second, out and in | 249 980, 250 011 | 407 085, 403 591 |
| `poll_event`, each | 0.42 µs | 0.44 µs |

- **A call costs about 72 KB of resident memory**, the test program's own
  share included, and about a thousandth of a core while it carries audio. Two
  thirds of that processor time is the system reading and writing the sockets.
- **Asking for the next event costs the same at five and at ten thousand
  calls**: the engine reads the sessions that raised one.
- **Planning a server.** On this machine eight audio threads carry five
  thousand calls at the full fifty packets a second each; at ten thousand they
  sent four packets in five. Past five thousand, spread the audio over more
  threads, or read the sockets in batches (`recvmmsg`) or fewer of them, one
  port for many calls told apart by SSRC. The signalling thread spends 46 % of
  its time at ten thousand calls.

**Raise the ceiling for a server.** A stack accepts 128 calls at once by
default and keeps 256 server transactions, a softphone's ceiling and a guard
against a flood. Set `max_dialogs` and `max_server_transactions` in the
configuration; the run above used the calls plus 64, and twice the calls plus
256. At the ceiling, a call placed returns `SendError::LimitReached` in Rust
and `SIPRAL_STATUS_LIMIT_REACHED` (16) over the C ABI, and an INVITE that
arrives is answered `503 Service Unavailable` with `Retry-After: 2` and counted
in `sipral_counters_t::requests_refused_at_limit` (`08-ffi.md`, "Limits, and
what went out twice").

```bash
./scripts/bench.sh scale                           # 5 000, then 10 000
SIPRAL_SCALE_THREADS=12 ./scripts/bench.sh scale 10000
# a harness built elsewhere, e.g. in a container: SIPRAL_HARNESS=<path> ...
```

## A thousand calls on one thread, 4 October 2026

`crates/sipral/examples/headless-agent.rs` as shipped, started with
`--host 127.0.0.1 --max-calls 1000` and called by the same `scale` flow on the
Linux machine: a thousand calls placed at 500 a second, held thirty seconds,
each one echoing what it hears. One loop does its signalling and every call's
audio, with one more thread reading the SIP socket. Two runs:

| | A thousand calls |
|---|---|
| Calls up | 1 000 of 1 000 |
| Processor time while it holds them | 0.86 of one core, both runs |
| Resident memory, before the first call and with the thousand held | 5.8 and 5.9 MB; 94.1 and 95.0 MB |
| Set-up at 5 calls a second, INVITE to 2xx: p50, p90 | 1.3, 1.4 ms |
| Processor time over a minute with no call, standard input closed | too small to measure |

**Frames leave on a steady clock.** Captured on a clean link during a call from
Asterisk, the agent's frames left 20 ms apart with a standard deviation of 0.05
and 0.20 ms in two runs; `pjsua` 2.17, captured the same way beside it, read
0.49 to 0.66 ms in three. The loop turns on a fixed 10 ms grid while calls have
audio, a step chosen by what it costs. A hundred calls on loopback:

| Loop | Frames leave | Processor time, share of one core |
|---|---|---|
| 10 ms grid, as shipped | 20 ms apart | 13.29 to 13.91 % |
| 5 ms grid | 20 ms apart | 16.33 and 16.73 % |
| No grid, woken by the socket | 16, 24 or 28 ms apart | 11.74 and 12.39 % |

## A voice agent's first frame and first reply, 7 October 2026

`./scripts/soak.sh latency 300`: three hundred calls from the lab's Asterisk to
the headless socket application
(`crates/sipral/examples/headless-socket-agent.rs`), each answered and bridged
to the reference echo agent (`crates/sipral-headless/examples/agent.rs`), both
started with `--timings`, in two containers on the Linux machine reading one
clock. The figures are the stack's and the socket's own; the speech services
behind your agent add theirs.

| Figure | Median | 95th percentile | Min | Max |
|---|---|---|---|---|
| INVITE in, to the first audio frame read by the agent | 31.5 ms | 31.9 ms | 31.2 ms | 32.7 ms |
| The agent's first frame written, to the first RTP packet carrying it | 20.4 ms | 20.6 ms | 20.0 ms | 20.9 ms |

All 300 calls were timed and none failed. The first figure is the answer's
round trip (200 OK out, ACK back) and the next 20 ms media tick, which delivers
the caller's first frame. The second is one frame of the call's steady clock,
at its longest: the echo agent replies just after a tick, and a reply that
falls anywhere in the frame waits 10 ms on average.

## Microphone to earpiece, 27 September 2026

`./scripts/lab.sh latency` (`interop/harness/src/latency.rs`): a marker sent on
a call to Asterisk's echo extension every two seconds for two minutes, timed
until the same call plays it back, and halved. The path is capture, encode,
network, Asterisk, network, jitter buffer, decode and playback.

| One way | Value |
|---|---|
| Markers sent, come back | 58, 58 |
| Median, 90th percentile, maximum | 30.8, 31.0, 31.2 ms |
| Of the round trip: framing | 20.1 ms |
| Of the round trip: jitter buffer | 20.0 ms |

One frame of framing and one frame of buffer are the delay. On a clean path the
jitter buffer holds a single frame, and it grows and shrinks with what the
network does (`05-media.md`). Your devices and your network add their own.

## A hundred calls at once at a real PBX, 27 September 2026

`./scripts/lab.sh volume` (`interop/harness/src/volume.rs`): a hundred calls
placed at Asterisk 50 ms apart, held together and hung up together.

| | Asterisk 22.10.1 |
|---|---|
| Calls up | 100 of 100 |
| Set-up time: min, p50, p90, max | 9, 12, 14, 66 ms |
| This end's processor time | 23 % of one core |
| This end's peak memory | 10 192 KB |

`SIPRAL_VOLUME_CALLS` and `SIPRAL_VOLUME_STAGGER_MS` set how many and how fast,
for a server with a session-rate limit of its own.

## Signalling and memory, 2 October 2026, `1.0.0`

`crates/sipral-ffi/tests/signalling_load.rs`, run by `./scripts/bench.sh` on
the Mac: two stacks call each other in one process, a hundred calls at once and
then a thousand. Every call goes the way a call on a PBX goes: the INVITE is
challenged with a 401, sent again with digest credentials, answered with a 100,
a reliable 180 and its PRACK, a 200 and its ACK, then held by a re-INVITE,
resumed by another and hung up with a BYE. That is twenty-one messages and six
transactions a call.

| What | Calling end | Answering end |
|---|---|---|
| Setting one call up | 146–243 µs | 369–442 µs |
| One transaction | 41.6–56.5 µs | 107.9–112.7 µs |
| Messages a second, one stack | 62 000–84 000 | 31 000–32 000 |
| A live call's memory | 16.3–18.6 KB signalling and 48.4–48.5 KB media per end | the same range |

Time is what each stack spent inside the library, writing the offer and the
answer and opening each call's media session included. Memory is counted by the
test's own allocator, forty seconds after the calls came up, once the
transactions that brought them up are gone.

**A dialler that brings a hundred calls up a second spends about a fortieth of
a core setting them up**, and a switchboard that answers them under a
twentieth.

## A frame of audio, 3 October 2026

The load test of `./scripts/bench.sh` on the Mac: G.711 through
`sipral_media_receive` and `sipral_media_playback`, a minute of audio a call,
the detector of keypad digits listening on every frame. The median of three
runs:

| What | Per 20 ms frame |
|---|---|
| 200 calls on 4 threads | 0.72 µs |
| One call | 0.50 µs |
| The digit detector alone, silence | 0.17 µs |
| The digit detector alone, speech at −20 dBm0 | 1.35 µs |
| The digit detector alone, white noise at −10 dBm0 | 2.71 µs |

Two hundred calls at fifty frames a second cost under one per cent of a core at
0.72 µs a frame, and no call waited on another. The detector asks first whether
a window carries the energy of the quietest digit it accepts, and runs its
filters only on a window that does, so a pause costs almost nothing. Three
thousand generated cases, digits off frequency, twisted, short and under noise,
speech and music among them, gave the same events as running every filter on
every window.

## Opus against G.711, 2 October 2026

`./scripts/bench.sh`, the codec layer alone on the Mac, encode and decode
together, one call:

| Codec | Per 20 ms frame |
|---|---|
| PCMA (G.711 A-law) | 0.31 µs |
| PCMU (G.711 µ-law) | 0.51 µs |
| G.722 | 18.5 µs |
| Opus | 94.9 µs |
| G.729 | 99.6 µs |

One core encodes and decodes about two hundred Opus calls. Every coder keeps
its own state, so calls spread over threads without waiting on each other.

## Opus on a lossy link, 4 October 2026

Opus can carry a low-rate copy of each frame in the packet after it, and Sipral
rebuilds a lost frame from that copy. Two stacks on the Mac talk through the
lab's `lossy` and `mobile` profiles emulated packet by packet, two minutes of
generated speech a run, three seeds a profile:

| Profile, both directions, three runs | Lost on the way | Rebuilt from the copy | Left to concealment |
|---|---|---|---|
| `lossy` | 7.60 % | 36.8 % of the losses | 4.81 % |
| `mobile` | 3.92 % | 39.4 % of the losses | 2.38 % |

The encoder follows the loss the far end reports: 1.9 % of packets carried a
copy on a clean link, until the first report, and 55 to 56 % on the lossy ones.
The copy comes out of the frame's own bits, so a packet stays the same size, 85
to 88 bytes.

## An hour with the clocks apart, 29 September 2026

Two devices never run at exactly the same rate. `./scripts/lab.sh drift` holds
six calls to Asterisk's echo extension for an hour, their earpieces 250 ppm
slow, true and 250 ppm fast, each once taking one frame a callback and once
two, and fails on any gap in the tone. It passed:

| After an hour | Slow, one | Slow, two | True, one and two | Fast, one | Fast, two |
|---|---|---|---|---|---|
| Frames played | 179 455 | 179 454 | 179 500 | 179 545 | 179 544 |
| Skew measured | −250.7 ppm | −256.3 ppm | 0.0 ppm | +250.7 ppm | +245.1 ppm |
| Frames of drift absorbed (44.9 due) | 45 | 46 | 0 | 45 | 44 |
| Played as silence, the buffer run dry | 0 | 0 | 0 | 0 | 0 |
| Concealed, discarded late, discarded for overflow | 0, 0, 0 | 0, 0, 0 | 0, 0, 0 | 0, 0, 0 | 0, 0, 0 |
| R factor, MOS-LQ, at every report | 93, 4.4 | 93, 4.4 | 93, 4.4 | 93, 4.4 | 93, 4.4 |

**The drift was absorbed in the pauses, where nobody hears it**: a slow
earpiece drops a frame there, a fast one stretches one. Three-minute runs at ±2000 and
±5000 ppm passed the same way, with no frame run dry.

Real clocks ask for far less. Read over fifteen minutes on 27 September, a
laptop's loudspeaker ran 3.13 ppm off the machine's own clock and the machine's
8.8 ppm off network time; the Linux machine's ran 1.3 ppm off. The widest a USB
audio device may be and meet its specification is 2500 ppm (USB 2.0 §7.1.11),
which the buffer carries through a twenty-second talk spurt within its budget
of 100 ms (`05-media.md`).

`SIPRAL_DRIFT_MS`, `SIPRAL_DRIFT_REPORT_MS` and `SIPRAL_DRIFT_PPM` set the
length, the reports and the skew. `drift-netem` runs the same calls under a
profile of `interop/impairment/`; three minutes (`SIPRAL_DRIFT_MS=180000`) are
enough there, since a bad link moves the buffer's target within seconds.

## A week without a restart, 15 October 2026

`./scripts/soak.sh endurance` keeps the headless application and its agent up
against the lab's Asterisk: one call after another, each three minutes of tone
and then the "#" on which the agent hangs up, with the account registering
again every minute or two. Every minute it writes the application's memory,
processor time, descriptors, threads, calls, registrations and errors to
`samples.csv`. A week of it on the Linux machine, with the `1.2.0` code:

| 168 hours, 10,081 samples | |
|---|---|
| Calls, registrations, errors | 3,337, 6,795, none |
| Resident memory at one day, at the end | 6.02 MB, 6.07 MB |
| Processor time, mean | 2.17 % of one core, the same on the seventh day as on the first |
| Descriptors, threads | 7 to 8, 3 |

`crates/sipral-ffi/tests/endurance_memory.rs` runs the same work compressed,
under a counting allocator, and fails if what the library holds grows. Two
stacks together held 203,479 bytes in 613 blocks after 5,000 calls, and exactly
the same after 15,000 and after 35,000 calls and 70,428 registrations.

## The library's size, 28 December 2026

`libsipral_ffi.dylib`, the default features, `rustc 1.99.1`, C ABI 1.18:
5 902 192 bytes, stripped as the release profile builds it, with Opus, video,
the cryptography and everything else it needs inside. Before video it was
5 487 008.

The release profile builds for size (`opt-level = "s"`) and keeps full speed
(`3`) for the crates every frame, packet or SIP message goes through:
`sipral-core`, `sipral-ua`, `sipral`, `sipral-media` with its codecs,
`sipral-rtp`, `sipral-audio`, `sipral-io-common`, libopus, and the ciphers SRTP
runs (`Cargo.toml`). That is a measured choice: everything built for size came
to 5 026 544 bytes and ran SIP 19 to 76 % slower per transaction.
