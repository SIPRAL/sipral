# sipral-dtls

DTLS 1.2 in Rust for DTLS-SRTP, written for [Sipral](https://sipral.org), the Session Initiation Protocol Rust Audio Layer: the handshake of RFC 5764 as client and as server, certificates checked against the signalled fingerprint, and the SRTP keys exported once both ends are verified. Sans-I/O, the protocol written here over RustCrypto's primitives.

Applications use it through [`sipral`](https://crates.io/crates/sipral), which names everything an application needs from here and keeps it the same across 1.x. This crate is one of `sipral`'s parts: its own API may change in any release, and each release of `sipral` takes it at exactly its own version.

Dual-licensed AGPL-3.0 / commercial: <https://sipral.org/terms/>.
