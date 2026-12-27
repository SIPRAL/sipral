<!--
SPDX-License-Identifier: AGPL-3.0-only OR LicenseRef-Sipral-Commercial
Copyright (c) 2026 Sipral
-->

# Contributing

The fastest way to make Sipral work with your PBX, your carrier or your
product is to show us what it met there: a trace, a capture, a report.

## What helps most

**Interoperability reports.** The most useful thing anyone can send. The SIP
trace of an exchange with your registrar or carrier is worth more than a
patch.

**Anonymised captures.** Strip real numbers, real IPs and real Call-IDs before
you attach anything. If you cannot strip them, describe the exchange instead.

**Bug reports** with the Sipral version, the platform, what you expected and the
trace.

**Documentation corrections**, including where the design docs disagree with the
code.

## Code contributions

Open an issue before you write code. Sipral is dual-licensed, and it can offer
a commercial licence because one party holds every copyright in the tree. Code
is therefore accepted under a contributor licence agreement, signed before a
merge; it will be published in this file before the first patch is taken.

## Provenance

Sipral is written clean-room from the RFCs. Nothing derived from pjproject,
sofia-sip, oSIP, eXosip, Linphone, bcg729 or any other GPL or LGPL project
enters this tree, in any form, including a snippet pasted from a mailing list
or reproduced by a tool that memorised one.

By sending a patch you state that you wrote it from the specification, without
another implementation's source open while doing so. Read BSD-licensed code for
architectural ideas if you like, and write your own: the tree stays free of
copied code so that it can be licensed without asking anyone.

The rules are spelled out in [`docs/02-clean-room.md`](docs/02-clean-room.md).

## Conventions

- Code, comments, documentation and commit messages: English.
- Identifiers: English, always.
- Commit subjects: conventional prefix, imperative, lower case after the colon.
  `feat(core): parse Via headers with unknown parameters`
- Every source file carries the SPDX header. `scripts/check.sh` rejects files
  without it.
- `cargo fmt` and `cargo clippy -- -D warnings` pass before a commit exists.
- Every commit builds.
