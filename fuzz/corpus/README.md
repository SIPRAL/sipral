<!-- SPDX-License-Identifier: AGPL-3.0-only OR LicenseRef-Sipral-Commercial -->
<!-- Copyright (c) 2026 Sipral -->

# The seed corpus

One directory per fuzz target, holding the inputs a run starts from. They are
committed, which the rest of a fuzzing corpus is not, for one reason: a clone
that gets forty-four targets and no corpus gets forty-four that begin from
the empty input, and a coverage-guided fuzzer then spends its first hours
rediscovering that a SIP message starts with a method name.

## Where these bytes come from

All of them are this project's. Nothing here is a capture of anybody's
traffic, and nothing came from another codebase.

- **Written by `tools/fuzz-seeds`**, which builds each seed with the library's
  own builders and encoders — `RequestBuilder`, `CompoundBuilder`,
  `PacketBuilder`, `MessageBuilder`, `ChannelData::encode`, `Protector`,
  `Connection` — or writes it out as text in that file, from the RFC or, for
  `dtmf_info`'s two bodies, from the ad hoc convention `docs/04-ua.md`
  names in its place. A seed is then handed to the same reader its target
  hands it to before it is written out, so one that is not the thing it
  claims to be fails the generator instead of sitting here doing nothing:
  the framer seeds go through the framer, the `websocket` seeds — server
  frames written out byte by byte from RFC 6455 §5.2, around the generator's
  own SIP messages — through `sipral_ua::websocket::FrameReader`, the
  control-channel seeds through
  the frame decoder and the JSON, the `headless_media` runs through a
  `HeadlessSession` driven step by step as the target drives one, the
  `turn_client` programs through a `TurnClient` answered the way the target
  answers one, each required to end with an allocation, the
  protected runs through an unprotector
  holding the target's own key, the DTLS runs through ends built as the
  target builds them, the `isup` messages — written by
  `sipral_core::isup::IsupBuilder`, numbers from the 555-01xx range set
  aside for fiction — through the ISUP reader, the `dtmf_info` seeds through
  `sipral_ua::dtmf::parse_info` itself, the `sdpfrag` bodies, written
  out as text from RFC 8840 §9.2's grammar, through
  `sipral_nat::ice::SdpFrag::parse`, and the `learned_route` calls —
  `Contact` and `Record-Route` lines in that target's own notation, from
  RFC 3261 §12.2.1.1 and §16.12 — each assembled into the message that
  opens its dialog the way the target assembles it, read, and made into a
  `sipral_core::dialog::Dialog` that has to hold the remote target and the
  kind of first hop the seed is named for. Two of those are the shapes of
  inputs that crashed that target, kept with their fixes. The
  `video_session` runs are packets and reports a second `VideoSession`
  sent, fed to a stream built as the target builds one, which has to hand
  out the frame, read the report or send the PLI each seed is named for.
- **One family is not read that way, and it is `builder`.** Its target does
  not parse its input at all: it cuts it into the five field values a caller
  controls and hands them to `RequestBuilder`. So what the generator checks
  for that seed is the cut — that the five pieces land on whole fields rather
  than halves of two — which is the thing about it that can be wrong.
- **One exception, `corpus/replay/registration-challenged`**, which is a copy
  of `fixtures/replay/registration-challenged.sipralrec`. That file is this
  project's own, under this project's licence, and the generator copies it
  rather than inventing a second recording.

Addresses and names come from the ranges reserved for documentation:
`192.0.2.0/24` (RFC 5737) and `example.com` (RFC 2606). No key material here
is a secret: the SRTP seeds are protected with the same fixed key the
`srtp_unprotect` target unprotects with, which is in the target's source. The
DTLS seeds are a handshake between two ends whose keys and random octets are
fixed, in `tools/fuzz-seeds` and in the `dtls_record` target alike, so every
secret in them can be computed again from this tree. The `stir_identity` seeds
carry a certificate chain and a PASSporT signed with P-256 keys made from
fixed scalars in `tools/fuzz-seeds`, for a number from the 555 range and
under `example.com`; nothing they sign is anybody's.

```sh
cargo run -p sipral-fuzz-seeds     # write this directory again
```

`tools/fuzz-seeds` owns this directory, README apart: what it does not write,
it removes. A seed dropped from the generator and left on disk would otherwise
stay in the tree for good, because the directory-level check below is happy as
long as every target has a directory and every directory a target.

## What does not belong here

What a run finds. `scripts/fuzz.sh` points libFuzzer at a scratch corpus under
`fuzz/target/`, so a run adds to that and leaves this directory alone; a
corpus that grew with every run would grow without bound and would be the
reason this directory used to be ignored. An input worth keeping — one that
reached something new, or one that crashed a target and has a fix beside it —
is copied in on purpose, with the commit that explains it.

`scripts/check.sh` reads this directory twice over. Its shape: every
subdirectory here has to be a target `fuzz/Cargo.toml` declares, every target
has to have one, and the whole of it has to stay under 200 KB. And its
content: every byte of every seed is read for the four things the rest of the
tree is read for — an address somebody could harvest, a forbidden project's
name, an assistant trace, and Romanian. A seed is a datagram as often as it is
a message, so the scan reads bytes rather than lines; the step in `check.sh`
says which of the four is matched how, and why the Romanian one needs an ASCII
letter on either side of the letter it is looking for.
