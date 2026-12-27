# sipral-net

The networking half of [Sipral](https://sipral.org), the Session Initiation Protocol Rust Audio Layer, ready to use: UDP and TCP sockets, TLS with rustls against the platform's trust store, a private authority or one pinned certificate, client certificates, and RFC 3263's NAPTR, SRV, A and AAAA lookups. With the `aws-lc-rs` feature its TLS offers the post-quantum hybrid X25519MLKEM768 first.

Add it beside [`sipral`](https://crates.io/crates/sipral) when your program drives the sans-I/O core directly and you want the sockets, the TLS and the DNS done for you ([guide](https://github.com/SIPRAL/sipral/blob/main/docs/26-network.md)); a C or C++ program reaches it through the C library built with `sipral-ffi`'s `network` feature. Use it at the same version as `sipral`: its API may change in any release.

Dual-licensed AGPL-3.0 / commercial: <https://sipral.org/terms/>.
