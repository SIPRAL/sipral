# sipral-rtp

The media transport of [Sipral](https://sipral.org), the Session Initiation Protocol Rust Audio Layer: RTP and RTCP, an adaptive jitter buffer, telephone events, real-time text, RTCP-XR call quality, and SRTP up to AES-256-GCM. Sans-I/O: the application's sockets and clock, the crate's protocol.

Applications use it through [`sipral`](https://crates.io/crates/sipral), which names everything an application needs from here and keeps it the same across 1.x. This crate is one of `sipral`'s parts: its own API may change in any release, and each release of `sipral` takes it at exactly its own version.

Dual-licensed AGPL-3.0 / commercial: <https://sipral.org/terms/>.
