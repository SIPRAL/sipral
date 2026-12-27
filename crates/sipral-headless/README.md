# sipral-headless

What an AI voice agent answers a phone call through with [Sipral](https://sipral.org), the Session Initiation Protocol Rust Audio Layer: the call's PCM in and out over a socket, with its events, DTMF and barge-in, to an agent in a process of its own and with no media server in between. The first audio frame reaches the agent 31.5 ms after the INVITE ([measured](https://github.com/SIPRAL/sipral/blob/main/docs/19-numbers.md)).

Applications use it through [`sipral`](https://crates.io/crates/sipral), which names everything an application needs from here and keeps it the same across 1.x. This crate is one of `sipral`'s parts: its own API may change in any release, and each release of `sipral` takes it at exactly its own version.

Dual-licensed AGPL-3.0 / commercial: <https://sipral.org/terms/>.
