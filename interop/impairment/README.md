<!--
SPDX-License-Identifier: AGPL-3.0-only OR LicenseRef-Sipral-Commercial
Copyright (c) 2026 Sipral
-->

# Impairment profiles

The bad networks Sipral's calls are proven on, as files anybody can run.
`scripts/lab.sh netem` takes one by name, or runs all of them, and fails a
call whose audio does not hold up.

They are files so that every measurement can be repeated on the same network:
these are the fixtures the published numbers are measured against.

| Profile | What it is |
|---|---|
| `lossy` | bursty loss, jitter and reordering together — the general case |
| `mobile` | two per cent loss arriving in bursts, on a link whose delay moves |
| `satellite` | a geostationary carrier: half a second of round trip, and steady |
| `blackout` | the link disappears for eight seconds in the middle of the call |

`blackout` is the shape behind every report that says the call froze. It is an
interruption rather than a bad line, and it asks more of a jitter buffer: to
come back to its target after the gap, as well as to ride out loss and delay.

## Both directions

A profile is bad both ways, the way a real link is. `tc netem` shapes egress,
so `scripts/lab.sh`'s `bad_network` also redirects this container's ingress
through an `ifb` device (`ip link add ifb0 type ifb`, a `tc filter ... action
mirred egress redirect`) and applies the same `NETEM` there as `root netem`.
The far end plays its own fixed tone, so it is the ingress side that shapes the
audio measured here (`interop/harness/src/quality.rs`). `$link` is the egress
interface `DURING` and `REQUIRE` read, `$ifb` the ingress redirect, and the
runner checks both.

## What a profile file is

A shell fragment, sourced by the runner. Four names, of which two are optional:

- `WHY` — one line, what this shape is and where it comes from.
- `NETEM` — the arguments to `tc qdisc ... root netem`, or empty. Applied to
  `$link` (egress) and `$ifb` (ingress) alike.
- `REQUIRE` — a word that must appear in `tc qdisc show` on **both** `$link`
  and `$ifb` once the profile is applied. **Always set it.** `tc` accepts
  settings some kernels then discard in silence — on a 3.10 kernel `delay`
  goes and `loss` stays — so the runner reads both qdiscs back and reports a
  pass only when what was asked for is on both.
- `DWELL_MS` — how long the call stays up, when the default two seconds is not
  long enough to contain what the profile does.
- `DURING` — a shell fragment run in the background while the call is up, for a
  profile that changes the link mid-call rather than setting it once. `$link`
  and `$ifb` are both there to change. It must do its own read-back and echo
  `IMPAIRMENT-NOT-APPLIED` if what it asked for did not happen, a change that
  landed before the call was sending included. `blackout.sh` is the worked
  example: it waits until audio is visibly leaving through the egress qdisc,
  cuts both `$link` and `$ifb`, and afterwards reads `$ifb`'s own drop
  counter — the ingress side, what this end actually received — to show the
  outage took the call's packets rather than only its own attempts to send.
  Whatever it echoes before the marker is printed with the note.

## The audio quality gate

`scripts/lab.sh netem` also turns on `SIPRAL_AUDIO_GATE`, the harness's own
segmental-SNR and splice-continuity check against the lab's fixed tone
(`interop/harness/src/quality.rs`), and fails a profile whose call connects
and ends but whose audio does not hold up. `docs/11-testing.md` has the
method and the measured numbers each profile was calibrated against.

## Reading the numbers

`gemodel p r 1-h 1-k` is the four-state Gilbert-Elliott model, and it is what
makes loss bursty rather than uniform: `p` is the chance of falling into the
bad state, `r` of climbing out, and the last two are the loss rates inside each
state. Bursts at the same average are the harder test: they take a whole talk
spurt, as real links do.
