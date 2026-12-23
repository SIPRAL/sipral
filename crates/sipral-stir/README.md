# sipral-stir

STIR/SHAKEN both ways for [Sipral](https://sipral.org), the Session Initiation Protocol Rust Audio Layer: sign the calls an account places, and verify who is calling before the phone rings. PASSporTs, the Identity header and its certificates, from RFC 8224, 8225, 8226 and 8588, with every limit on hostile input fixed.

Applications use it through [`sipral`](https://crates.io/crates/sipral), which names everything an application needs from here and keeps it the same across 1.x. This crate is one of `sipral`'s parts: its own API may change in any release, and each release of `sipral` takes it at exactly its own version.

Dual-licensed AGPL-3.0 / commercial: <https://sipral.org/terms/>.
