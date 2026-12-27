# sipral-core

The SIP core of [Sipral](https://sipral.org), the Session Initiation Protocol Rust Audio Layer: message parsing, transactions, dialogs, SDP offer and answer, digest authentication, server location, and the ISUP a carrier gateway carries. Sans-I/O: it opens no socket and reads no clock, so every RFC 3261 timer is an ordinary unit test and a recorded session replays exactly. No external dependency.

Applications use it through [`sipral`](https://crates.io/crates/sipral), which names everything an application needs from here and keeps it the same across 1.x. This crate is one of `sipral`'s parts: its own API may change in any release, and each release of `sipral` takes it at exactly its own version.

Dual-licensed AGPL-3.0 / commercial: <https://sipral.org/terms/>.
