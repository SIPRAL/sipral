# sipral-ua

The user agent of [Sipral](https://sipral.org), the Session Initiation Protocol Rust Audio Layer: accounts and registration, calls, hold, blind and attended transfer, subscriptions, messages and presence, calls announced by a push, and an account that sleeps, wakes and changes network with its phone. Sans-I/O: a year of registrations is a test that runs in a millisecond.

Applications use it through [`sipral`](https://crates.io/crates/sipral), which names everything an application needs from here and keeps it the same across 1.x. This crate is one of `sipral`'s parts: its own API may change in any release, and each release of `sipral` takes it at exactly its own version.

Dual-licensed AGPL-3.0 / commercial: <https://sipral.org/terms/>.
