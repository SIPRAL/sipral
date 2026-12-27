<!--
SPDX-License-Identifier: AGPL-3.0-only OR LicenseRef-Sipral-Commercial
Copyright (c) 2026 Sipral
-->

# Compared with PJSIP, baresip and Linphone

Four SIP clients, one Asterisk, the same scenarios. Of the four, Sipral uses
the least memory, and the least processor time per call from one call to a
hundred. It sends the smallest INVITE, and is the first to be heard again, on
its own, after the network changes:

| | Measured | Sipral | pjsua 2.17 | baresip | linphonec 5.3.105 |
|---|---|---|---|---|---|
| Resident memory, registered and idle | 22 December 2026 | **6.0 MB** | 12.7 MB | 11.6 MB | 56.9 MB |
| Processor time per call, one call up, % of a core | 22 December 2026 | **1.15** | 5.70 | 2.50 | 1.55 |
| Processor time per three-minute call, over three hours | 8 October 2026 | **1.77 s** | 10.46 s | 4.08 s | 2.84 s |
| The authenticated INVITE with ICE and each client's default codecs | 22 December 2026 | **1235 B, one datagram** | 1868 B, fragmented | 1475 B, fragmented | 1593 B, fragmented |
| Audio back after a new address, each client on its own | 22 December 2026 | **335 ms** | waits for a command | 1978 ms | 1631 ms |
| What an application ships, as installed | 22 December 2026 | **6.39 MB, 1 file** | 11.38 MB, 22 files | 13.46 MB, 23 files | 208.52 MB, 173 files |

On 22 December Sipral was the 1.4 tree and baresip 4.13.0; on 8 October, the
1.1 tree and 4.11.0. Sipral is its headless agent; the other three are the binaries a Linux distribution
ships: `pjsua`, PJSIP's own command-line client, baresip, and `linphonec`,
Linphone's console client. Every time is read off a packet capture taken in
the client's own network namespace, and memory and processor time from the
same `/proc` files for every one. The versions, the settings and the commands
are below, so you can run it on your own machine and check it.

## Run it

On a Linux machine with Docker, from the repository root:

```bash
cargo build --release -p sipral --example headless-agent
cargo build --release -p sipral-ffi
./scripts/lab.sh compare
SIPRAL_HEADLESS_AGENT=target/release/examples/headless-agent ./scripts/soak.sh compare 3
```

`scripts/lab.sh compare` builds a capture container (Debian trixie with
`tcpdump`, `tc` and `python3`) and one image per client from its
distribution's own packages and nothing else — `apk add pjsua` on Alpine,
`dnf install baresip baresip-opus baresip-g722` on Fedora, `apt-get install
linphone-cli` on Debian — brings the lab's Asterisk up, measures what each
ships, and runs every scenario for each client in turn. It takes about half
an hour. The scenario script is `interop/compare/compare.sh`; what it reads
out of each capture and each client's log is `interop/compare/wire.py`,
whose own tests run in `scripts/check.sh` against captures and logs they
write byte by byte. `scripts/soak.sh compare` is the endurance run ("Three
hours side by side" below); it takes no lab lock and runs under a Compose
project of its own.

The scenarios are five phases, run for each client: `size`, what an
application ships; `plain`, registering, a call each way, and memory and
processor time idle and with 1, 4, 10 and 100 calls offered; `ice`, the
INVITE with ICE; `netem`, one call over each of the `lossy`, `mobile` and
`satellite` profiles of `interop/impairment/`; and `move`, a call whose
client changes address, once left to notice by itself and once told, for the
clients whose console has a command for it. Every measurement is printed on a line that starts
`cmp`, and the captures and each client's log are kept in
`interop/pcap/compare/`. This page presents a selection of them.

A machine whose Rust build is not Linux names a Linux build of the agent
instead, and the run can be narrowed:

```bash
SIPRAL_HEADLESS_AGENT=/path/to/linux/headless-agent \
SIPRAL_FFI_LIB=/path/to/linux/libsipral_ffi.so \
SIPRAL_COMPARE_CLIENTS="sipral pjsua baresip linphone" \
SIPRAL_COMPARE_PHASES="size plain ice netem move" \
SIPRAL_COMPARE_CALLS="1 4 10 100" \
SIPRAL_COMPARE_PROFILES="lossy mobile satellite" \
SIPRAL_COMPARE_HOLD_S=30 SIPRAL_COMPARE_WINDOW_S=20 \
    ./scripts/lab.sh compare
```

The values shown are the defaults.

## What was run

| | The two runs of 22 December 2026 | The three hours of 8 October 2026 |
|---|---|---|
| Host | Debian 13, Linux 6.12.95, 16 cores, 7 GB, x86-64, a virtual machine doing other work at the same time | the same system with 32 cores and 62 GB |
| PBX | Asterisk 22.10.1 (`interop/compose.yaml`), one account `labuser-compare`, G.711 only, one contact at a time | Asterisk 22.10.1, an account a client |
| Sipral | the headless agent (`crates/sipral/examples/headless-agent.rs`) at `5adcd66f`, the 1.4.0 tree, release build, Rust 1.99.1, in `debian:trixie-slim`; `libsipral_ffi.so` from the same tree | the same at `9d75da6`, the 1.1 tree, Rust 1.99.0 |
| PJSIP | `pjsua` 2.17 from Alpine 3.24's package `pjsua-2.17-r0`, run as shipped | the same |
| baresip | 4.13.0 from Fedora 44's packages `baresip-4.13.0-1.fc44`, `baresip-opus` and `baresip-g722` of the same version | 4.11.0, `baresip-4.11.0-1.fc44` and its two packages |
| Linphone | `linphonec` 5.3.105 from Debian 13's package `linphone-cli 5.3.105-5`, with `liblinphone12 5.3.105-5`, `libbellesip3 5.3.105+dfsg-4`, `libmediastreamer2-14 1:5.3.105+dfsg-5` | the same |

**Why these distributions.** Each is one that packages the client: Alpine
PJSIP's `pjsua`, Fedora baresip with its codec modules, Debian Linphone's
console client. Every client is used as the binary its distribution ships,
which is what a user installs: no source of any of them is fetched, built or
read.

**How each client was run.** The agent:

```text
headless-agent --register labuser-compare@asterisk --registrar <asterisk>:5060 \
    --pass labpass --invite-burst 200 [--ice] [--codecs PCMU,PCMA] [--call sip:9008@asterisk]
```

It answers every call and plays back what it hears, one frame later.
`pjsua`, with its console on a named pipe so the script can type at it
(`interop/compare/pjsua.sh`):

```text
pjsua --null-audio --auto-answer=200 --auto-loop --max-calls=4 --no-tcp \
    --no-color --log-level=3 --app-log-level=3 --registrar=sip:asterisk \
    --id=sip:labuser-compare@asterisk --realm=* --username=labuser-compare \
    --password=labpass [--use-ice] [--dis-codec=* --add-codec=PCMA --add-codec=PCMU]
```

`--auto-loop` sends back what it receives, the same echo. baresip, with a
configuration `interop/compare/baresip.sh` writes and its console on a UDP
port the script types at (the registrar given by address, as to the agent):

```text
sip_listen 0.0.0.0:5060   call_max_calls 200   call_hold_other_calls no
audio_player aubridge,nil   audio_source aubridge,nil   rtp_stats yes
modules: opus g722 g711 auconv auresamp aubridge stun turn ice cons
         account menu echo netroam rtcpsummary
account: <sip:labuser-compare@asterisk>;auth_pass=labpass;outbound="sip:<asterisk>"
         [;medianat=ice] [;audio_codecs=PCMU/8000/1,PCMA/8000/1]
```

Its `echo` module answers every call and sends back what it receives.
`linphonec`, answering by itself, with the account and `max_calls=200` in a
linphonerc and its console on a named pipe (`interop/compare/linphone.sh`):

```text
linphonec -a -c linphonerc -d 0        # -d 5 for the bad-link calls, whose
                                       # statistics it prints only at that level
soundcard use files
play /usr/share/sounds/linphone/hello8000.wav
[codec disable 7, 2, 1, 0]             # G.711 alone: Opus, Speex 16k and 8k, G.729
[stun <coturn>:3478, firewall ice]     # ICE needs a STUN server named first
```

`linphonec` plays a file it ships to every call, so audio flows both ways
there too. Every client runs in a container that shares the capture
container's network namespace, so the capture sees exactly what the client
sent and received, and moving that container moves the client.

Settings chosen so the four are asked the same thing, and what each can hold:

- `pjsua --max-calls=4`, the limit Alpine's build was compiled with
  (`PJSUA_MAX_CALLS=4`). Past four calls offered, its cells say "4 up".
- `headless-agent --invite-burst 200`: the stack's guard against scanners
  (`sipral::Rate`) lets ten INVITEs from one address through at once unless it
  is told that the address is a switchboard, and this one offers a hundred
  within a second. The agent holds 128 calls unless `--max-calls` says more.
- baresip `call_max_calls 200` and `call_hold_other_calls no`, so that every
  call stays up beside the others.
- `linphonec max_calls=200`. Answering by itself it holds one call and answers
  the others `486 Busy here`, so its cells past one call say "1 up". Asterisk
  places its calls from call files, each with a caller of its own.

`pjsua` is measured as its whole process with this configuration, its
conference bridge included.

## Results, 22 December 2026: Sipral 1.4

Two full runs, one after the other. Each cell gives the second run, then the
first.

### Registering and answering

From the first request to the `200` that accepted it, every client challenged
once by Asterisk on what it sends:

| | Sipral | pjsua | baresip | linphonec |
|---|---|---|---|---|
| Registration, first REGISTER to its 200 | 3.9, 3.7 ms | 11.5, 12.0 ms | 6.3, 4.2 ms | 25.4, 23.1 ms |
| Incoming call, INVITE to the client's 200 | 0.7, 1.2 ms | 3.2, 3.9 ms | 2.3, 3.5 ms | 32.1, 21.9 ms |
| Outgoing call with ICE, every default codec | 3.6, 3.3 ms | 4.0, 4.2 ms | 3.9, 4.4 ms | 27.7, 27.9 ms |

### Memory and CPU

Read from the client's own `/proc/1`; a call is one Asterisk originated to a
cadenced tone, G.711 both ways.

**Resident and anonymous memory, MB** (anonymous: the `Anonymous:` line of
`smaps_rollup`, what the client itself allocated):

| Calls offered | Sipral | pjsua | baresip | linphonec |
|---|---|---|---|---|
| idle | 6.0 / 0.7 | 12.7 / 2.4 | 11.6 / 2.0 | 56.9 / 9.9 |
| 1 | 6.0 / 0.7 | 13.6 / 3.4 | 11.6 / 2.0 | 58.0 / 10.9 |
| 4 | 6.2 / 1.0 | 16.7 / 6.4 | 12.2 / 2.6 | 1 up: 58.0 / 10.9 |
| 10 | 6.8 / 1.5 | 4 up: 16.8 / 6.5 | 13.4 / 3.8 | 1 up: 58.3 / 11.1 |
| 100 | 14.5 / 9.0 | 4 up: 16.7 / 6.4 | 29.7 / 20.0 | 1 up: 59.8 / 12.7 |

The first run is within 0.3 MB of the second in every cell. **Sipral holds a
hundred calls in 14.5 MB**, and each call past the tenth adds 85 kB of
anonymous memory, against 183 to 185 kB for baresip.

**Processor time per call up, % of one core** (user plus system time of the
whole process over 20 s, divided by the calls up):

| Calls offered | Sipral | pjsua | baresip | linphonec |
|---|---|---|---|---|
| 1 | 1.15, 1.00 | 5.70, 5.70 | 2.50, 2.05 | 1.55, 1.55 |
| 4 | 0.48, 0.44 | 4.55, 4.56 | 2.04, 1.81 | 1 up: 1.65, 1.55 |
| 10 | 0.37, 0.34 | 4 up: 6.38, 5.06 | 1.86, 1.60 | 1 up: 1.85, 1.75 |
| 100 | 0.28, 0.27 | 4 up: 4.88, 4.55 | 1.66, 1.41 | 1 up: 2.00, 1.85 |

**A hundred Sipral calls take 28.35 % of one core**, 26.80 % in the first run;
the same hundred take baresip 166.45 and 141.30 %.

### The INVITE

The client's first INVITE in both runs, and, from the second run's capture,
the one it sent again after Asterisk's 401. "Fragmented" is a datagram over
the 1472 bytes a 1500-byte link carries in one IPv4 packet, which the
sender's IP layer split:

| | Sipral | pjsua | baresip | linphonec |
|---|---|---|---|---|
| No ICE | 922 / 1221 B | 1373, 1371 / 1672 B, the second fragmented | 944, 945 / 1227 B | 1135, 1134 / 1420 B |
| ICE, every default codec | 1087 / 1235 B, 1 candidate | 1570 / 1868 B, both fragmented, 2 candidates | 1192, 1194 / 1475 B, the second fragmented, 2 candidates | 1308, 1306 / 1593 B, the second fragmented, 2 candidates |
| ICE, G.711 alone | 953, 954 / 1252 B, 1 candidate | 1165 / 1464 B, 2 candidates | 1104, 1107 / 1387 B, 2 candidates | 1214 / 1499 B, the second fragmented, 2 candidates |
| Requests over 1300 bytes sent over UDP | none | yes | yes | yes |

With ICE and each client's default codecs on offer, **Sipral's authenticated
INVITE is the only one of the four that crosses UDP whole**. An IP fragment is lost on a
path whose NAT or firewall drops fragments, and the call with it. RFC 3261
§18.1.1 allows a datagram 1300 bytes when the path's MTU is unknown: Sipral
offers one candidate a stream, with RTCP multiplexed on RTP where the answer
allows (RFC 5761), writes a long request in SIP's compact form (§7.3.3), and
asks for a TCP or TLS connection for anything still longer
(`03-core-signalling.md`).

### A moved address

One call up, then the client's container taken off the lab network and put
back at a different address, as a laptop or a phone changes networks. The time
counts from the moment the new address existed, each client left to notice by
itself:

| | Sipral | pjsua | baresip | linphonec |
|---|---|---|---|---|
| First SIP from the new address | 317, 370 ms | waits for its application | 1968, 1970 ms | 1613, 1770 ms |
| Audio heard there again | 335, 391 ms | waits for its application | 1978, 1981 ms | 1631, 1783 ms |

The agent looks every half second at the address its route to the registrar
leaves from. When it changes, the stack binds its signalling there, registers
again and re-offers every call (`UserAgent::network_changed`,
`16-lifecycle.md`); an application that hears of the change from its platform
tells the stack at once. `pjsua` acts when its application tells it, its
console's `I` command.

### What each ships

What an application has to ship to make calls on Linux x86-64:

| MB of 10^6 bytes | Sipral | PJSIP | baresip | Linphone |
|---|---|---|---|---|
| Everything, as installed | 6.39 MB, 1 file | 11.38 MB, 22 files | 13.46 MB, 23 files | 208.52 MB, 173 files |

`interop/compare/size.sh` counts it in the images the clients ran from: the
stack's library — PJSIP's `libpjsua.so.2`; baresip's `libbaresip.so.28` with
the codec, NAT traversal and media encryption modules that match what Sipral's
library carries (`g711 g722 opus stun turn ice srtp dtls_srtp`); Linphone's
`liblinphone.so.12` — and every shared library those load, by `ldd`, each file
once. The C and C++ runtimes and the loader (glibc's or musl's libraries,
`libgcc_s`, `libstdc++`) are left out for every one alike, since any Linux
machine has them. Debian builds Linphone with video, and its codecs are in
that total.

`libsipral_ffi.so` is the release build of the tree, with Opus, the
cryptography and everything else it needs linked in: one file to sign, ship
and update. Every file counted is listed in `size-<client>.txt` beside the
captures.

## Three hours side by side, 8 October 2026

`scripts/soak.sh compare 3`: the four clients registered at once, each with an
account of its own on one Asterisk and a network namespace of its own, each
taking one call after another for three hours. A call is three minutes of
cadenced tone and a DTMF `#`, then Asterisk hangs up. The registration is held
to one or two minutes, so each client registers again all through the run.

Every minute, from each client's own process: resident and anonymous memory,
processor time and threads (`interop/compare/endurance.sh`). The raw samples,
a row a minute a client, are in
`interop/fixtures/compare-endurance-2026-10-08/`;
`interop/compare/endurance.py` reads the table out of them, and its tests hold
it to these figures. Growth is read from the end of the first hour, by least
squares over every row after it.

| | Sipral | pjsua | baresip | linphonec |
|---|---|---|---|---|
| Resident memory at one hour, at three hours | 6.1, 6.2 MB | 13.8, 13.9 MB | 12.4, 12.5 MB | 57.8, 58.1 MB |
| Anonymous memory at one, two and three hours | 832, 848, 848 kB | 3360, 3380, 3424 kB | 2316, 2340, 2380 kB | 11204, 11532, 11572 kB |
| Anonymous memory added after the first hour, per hour | 8.6 kB | 23.4 kB | 30.6 kB | 105.8 kB |
| The same, per call | 0.45 kB | 1.18 kB | 1.54 kB | 5.33 kB |
| Threads | 2 | 5 | 7 | 5, then 3 |
| Processor, mean over the three hours | 0.95 % of a core | 5.65 % | 2.21 % | 1.53 % |
| Processor time per call | 1.77 s | 10.46 s | 4.08 s | 2.84 s |

Each client held 59 three-minute calls to their end. **Sipral held the least
memory throughout, added the least per call, and spent the least processor time
on each**: 1.77 s for three minutes of audio both ways. Alone, it went on for a week, 3,337 calls and
6,795 registrations with its memory flat (`19-numbers.md`, "A week without a
restart").
