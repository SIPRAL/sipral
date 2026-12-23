# sipral-diag

The diagnostics of [Sipral](https://sipral.org), the Session Initiation Protocol Rust Audio Layer: a recorded session exported as pcapng that Wireshark reads as a call, with personal data and credentials redacted so that it can leave the organisation.

Applications use it through [`sipral`](https://crates.io/crates/sipral), which names everything an application needs from here and keeps it the same across 1.x. This crate is one of `sipral`'s parts: its own API may change in any release, and each release of `sipral` takes it at exactly its own version.

Dual-licensed AGPL-3.0 / commercial: <https://sipral.org/terms/>.
