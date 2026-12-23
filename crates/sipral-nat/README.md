# sipral-nat

What gets a call through NAT in [Sipral](https://sipral.org), the Session Initiation Protocol Rust Audio Layer: STUN and TURN clients, and ICE in the full and the lite role with restarts, trickle ICE and consent freshness. Sans-I/O, written from RFC 8489, 8656, 8445 and 7675.

Applications use it through [`sipral`](https://crates.io/crates/sipral), which names everything an application needs from here and keeps it the same across 1.x. This crate is one of `sipral`'s parts: its own API may change in any release, and each release of `sipral` takes it at exactly its own version.

Dual-licensed AGPL-3.0 / commercial: <https://sipral.org/terms/>.
