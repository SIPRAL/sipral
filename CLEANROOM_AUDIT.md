<!--
SPDX-License-Identifier: AGPL-3.0-only OR LicenseRef-Sipral-Commercial
Copyright (c) 2026 Sipral
-->

# Clean-room audit

Sipral is offered under AGPL-3.0-only or under a commercial licence. That second
arm exists only if one party holds every right in the code, which in turn means
no part of it may be derived from anyone else's implementation. The rules are in
[`docs/02-clean-room.md`](docs/02-clean-room.md); this file is the record of how
they were kept, component by component, so that the question can be answered
with a document rather than with a reassurance.

It is written for someone deciding whether to depend on this library, or to buy
a licence for it, and who needs to know where the code came from.

## The rule

Protocol code is written from the specification: the RFC text, or the ITU
Recommendation, read from the document rather than recalled. No source of
pjproject, sofia-sip, oSIP, eXosip, Linphone, belle-sip, bcg729, spandsp,
libnice, Janus or libsrtp is opened by anyone working on this tree, at any time,
for any reason. Most of them are copyleft implementations of the same protocols
and several of their owners sell commercial licences of their own; libsrtp is
permissive and is on the list anyway, because it is an implementation of RFC
3711 rather than an architecture to learn from.

Permissively licensed projects may be read for architecture and never copied.
Where that happened it is recorded below.

When a pattern feels familiar and its origin is not certain, it is written a
different way and the fact is written down. An hour spent on a second
implementation is cheaper than the alternative.

## The record

| Component | Written from | Implementation consulted |
|---|---|---|
| SIP messages, transactions, dialogs, SDP, authentication | RFC 3261 and the RFCs in [`docs/09-rfc-index.md`](docs/09-rfc-index.md), read as text | none; one reading of Asterisk, for a lab fault, is recorded below |
| Registration, calls, hold, transfer, subscriptions, lifecycle | the same | none |
| RTP, RTCP, jitter buffer, loss concealment, DTMF | RFC 3550, 3551, 4733 | none |
| SRTP and its SDES keying | RFC 3711, 4568, with errata 3712 and 6808 | none |
| STUN, TURN, ICE in both roles, trickle ICE, consent freshness | RFC 8489, 8656, 8445, 8838, 8839, 7675 | none |
| DTLS 1.2 and DTLS-SRTP | RFC 6347, 5246, 7627, 5764, 5763, 8122, 8827; the primitives are linked, see [`THIRD-PARTY-NOTICES.md`](THIRD-PARTY-NOTICES.md) | none |
| STIR/SHAKEN | RFC 8224, 8225, 8226, 8588 | none |
| SIP-T and SIP-I, the ISUP reader and writer | ITU-T Q.763 and Q.1912.5, RFC 3204, 3372 | none |
| Networking: sockets, DNS, TLS connections | RFC 3263 and 5922; TLS itself is linked, see [`THIRD-PARTY-NOTICES.md`](THIRD-PARTY-NOTICES.md) | none |
| VP8 and H.264 payload formats, picture feedback, their SDP (behind a feature that is off by default) | RFC 7741, 6184, 4585, 5104, read as text | none |
| G.711 A-law and µ-law | ITU-T G.711, and the companding law itself | none |
| G.722 | the text of ITU-T G.722, with its tables read from the printed Recommendation and two of its own printing errors corrected against the closed form | none |
| G.729 with Annexes A and B | the text of ITU-T G.729 (06/2012) and the Implementers' Guide G.Imp729 (10/2017); the trained tables the text does not print, copied mechanically from the table files of the software attachment; the arithmetic the text leaves open, settled against the ITU's conformance streams. See below | none |
| Opus | not implemented here; libopus is linked, see [`THIRD-PARTY-NOTICES.md`](THIRD-PARTY-NOTICES.md) | not applicable |
| Device I/O for macOS, iOS, Windows, Android and Linux | the platform's own published headers and documentation: Core Audio, WASAPI, the NDK's `AAudio.h`, PipeWire's and SPA's headers | none |
| The optional WebRTC echo canceller | not implemented here; the BSD-3-Clause library is linked, see [`THIRD-PARTY-NOTICES.md`](THIRD-PARTY-NOTICES.md) | not applicable |
| The C ABI and the bindings printed from it | written for this project; no other stack's ABI was examined | none |

Three permissively licensed projects were read for architecture, in September
2026, before the corresponding code was written, and nothing was copied from
them: **str0m** (MIT/Apache-2.0) for the shape of a sans-I/O design, **baresip
and libre** (BSD-3-Clause) for how a SIP stack divides into modules, and
**reSIProcate** (Vovida, a BSD-style licence) for the same. Their third-party
directories were not opened.

In December 2026 the Restsend projects were read for ideas, by readers who
wrote none of the code that followed and handed back only a list of
behaviours and test cases in their own words: **rsipstack**, **rustrtc** and
**RustPBX** (MIT), and **active-call**, **sipbot** and **sipmon** (MIT, as
their manifests declare) — their changelogs, documentation, issue threads,
commit messages without the diffs, the names of their tests and the comments
heading some files; of **opus-rs** (BSD-3-Clause) only the documentation,
the licence, the conformance records and the issues, none of the codec. Their
G.729 code and the crate built on it were not opened. What came of it was
written from the RFCs like everything else: a BYE on an early dialog answering
the INVITE 487 (RFC 3261 §15.1.2), a stateless response's `To` tag kept the
same for the same request (§8.2.7), RTCP on a port of its own following a far
end behind a NAT, a peer that announces an MKI and writes none, and the tests
around them.

Two programs under the GPL were read once each, by a reader who writes none of
Sipral's code and handed back plain words, with no code, identifier or
structure in them. On 27 September 2026 it was the application code of
**MicroSIP**, the SIP stack inside it left unopened, for a list of what a
desktop softphone asks of its stack. On 15 October 2026 it was **Asterisk**, to
learn why a lab PBX's message-waiting count stood still after its first NOTIFY;
the change that followed, requests other than INVITE told apart by their CSeq
number as well, was written from RFC 3261.

## The evidence

The history of this repository is the record: the design document for a
component is committed before the code that implements it, dated, and the
reasoning behind each judgement call is written next to the decision rather than
kept in someone's head. A file that disagrees with its design document is a bug
in one of the two.

`main` has been rewritten twice, both times to change a commit message and
never a commit's content: on 4 September 2026, when the repository held a
single commit and no protocol code, to take a private address out of its
metadata; and on 11 September 2026, one line of one message. Each rewrite is
checkable for what it claims — every tree object came out identical, so no
blob moved and the code history is the same history. It is not squashed and
not rebased, and what is evidence about it has never been altered.

`scripts/check.sh` fails the build when a source file contains pjproject,
pjsip, pjmedia, sofia-sip, osip2, exosip, linphone, bcg729, spandsp, libnice or
janus, in any capitalisation. It matches those strings and nothing cleverer, so
it is a backstop for the rule above and not a substitute for it.

## The one component a specification might not settle alone

G.729 is the codec where this gets tested, because the ITU publishes reference
code in C alongside the Recommendation and the obvious move is to read it. We
do not read it, and the reason is not the one most people would guess.

**The Recommendation grants no software licence.** Its only statement of rights
is a complete reservation: no part of the publication may be reproduced by any
means without the ITU's prior written permission. Its scope clause then says
that the reference C source and the test vectors are provided as an integral
part of that publication. So the reference implementation is not public-domain
material that happens to sit next to a standard. It is the standard, and it is
reserved.

That closes the question rather than complicating it. **The reason anyone wants
the reference code is to settle places where the text is ambiguous, and there is
an official document that exists to do exactly that**: the Implementers' Guide,
G.Imp729, which the ITU keeps in force alongside the Recommendation. The
Recommendation's own revision history shows the kind of thing it carries — the
2012 edition records the correction of a discrepancy found between one of its
equations and the C code. A discrepancy of that sort is precisely what would
otherwise send someone to the implementation, and the Guide answers it in prose.

So the procedure has four lines and no machinery:

1. Implement from the **text of the Recommendation**.
2. Settle ambiguities from the **Implementers' Guide**, not from code.
3. Judge correctness against the **ITU's conformance vectors**.
4. **Never open the reference implementation**, and never bcg729.

There is no two-team compartmentalisation here, no reading log, no isolation
procedure, because none of it has anything to act on: nobody opens anyone's
implementation of the codec.

**The test vectors do not enter this repository.** They are ITU material under
the same reservation, so they are used on a machine and not committed:
reproducing and distributing them here is the thing the reservation forbids.
What is published instead is ours — the conformance results, and the script that
produces them. Anyone can obtain the vectors from the ITU and re-run it.

This is why `fixtures/` holds the RFC 4475 corpus and nothing from the ITU. That
corpus is IETF Trust material, reproduced under the IETF Trust Legal Provisions,
and `fixtures/rfc4475/README.md` says so.

### What G.729 was built from, as it happened

The codec in `crates/sipral-media/src/g729/` is Annex A's encoder and
decoder, with Annex B's silence compression over them. What went into it,
by source:

- **The text.** G.729 (06/2012), main body, Annex A and Annex B, with
  Appendix II for the conditions it quotes from Annex B's software, read as
  the Recommendation's own PDF and a text extraction of it; the pages whose
  equations and figures the extraction garbled were read as rendered pages.
- **The Implementers' Guide.** G.Imp729 (10/2017) was read in full. It
  settled nothing for Annex A's encoder or decoder. For Annex B it records
  that the software's voice activity boundaries differ from the text's
  Table B.1 and that the software is what the streams follow, and gives the
  first of them.
- **The trained tables, and one exception to the four lines above.** The
  LSP codebooks and MA predictors, the gain codebooks and their maps, the
  interpolation filter and the encoder's preselection constants are
  numbers the text does not print; it defers them to the software
  attachment, and so does Annex B for its own (the SID quantizer's
  subsets and weights, the SID gains, the low-band filter, the detector's
  start-up factors). On counsel's advice and the owner's decision (23
  September 2026), those numbers — and nothing else — were copied out of
  the attachment's table files by a script, without anyone reading the files,
  into a list of named arrays of values. The Rust tables are written from
  that list and named from what the text calls each table;
  `g729/tables.rs` records which name came from which array, and every
  table with a formula in the text — the LP window, the lag window, the
  cosine grid, the interpolation filter — is checked against the formula.
  The rest of the attachment, the C source included, was never opened,
  listed or searched.
- **The conformance streams.** Where the text leaves the fixed-point
  arithmetic open, or where the streams and the text disagree, the ITU's
  conformance streams decided: each such constant or step says so where it
  is written. The streams were used on the machine where they were
  obtained and are not in this repository; the tests that read them are
  ignored unless pointed at a copy. Annex B leaves far more to its software
  than Annex A does — beyond constants, the arrangement of the comfort
  noise and the order of the SID quantizer's comparisons — and there too
  the procedure is the one the streams are produced with, each departure
  from the text named in `docs/05-media.md` and in the code. What is
  published is the result — every Annex A and Annex B stream decodes, and
  every Annex A and Annex B input encodes, to the reference bit for bit
  (`docs/05-media.md`) — and the tests that produce it.
- **Nothing else.** No other G.729 implementation was opened, and no
  source code for one was searched for.

## Reporting a concern

If you believe you recognise code in this repository, please say so privately
rather than in a public issue, and name the file and the lines: use GitHub's
private vulnerability reporting on this repository — the Security tab, then
"Report a vulnerability" — which is the route [`SECURITY.md`](SECURITY.md)
describes and is private between you and the maintainer. It will be examined,
and if the concern is sound the code will be rewritten and the fact recorded
here.
