# sipral-media

The audio of [Sipral](https://sipral.org), the Session Initiation Protocol Rust Audio Layer: Opus, G.722, G.711, L16 and G.729 Annexes A and B, bit-exact against the ITU conformance streams, with loss concealment, resampling, clock drift correction, comfort noise, conference mixing and in-band tone detection.

Applications use it through [`sipral`](https://crates.io/crates/sipral), which names everything an application needs from here and keeps it the same across 1.x. This crate is one of `sipral`'s parts: its own API may change in any release, and each release of `sipral` takes it at exactly its own version.

Dual-licensed AGPL-3.0 / commercial: <https://sipral.org/terms/>.
