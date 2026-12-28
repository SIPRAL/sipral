// SPDX-License-Identifier: AGPL-3.0-only OR LicenseRef-Sipral-Commercial
// Copyright (c) 2026 Sipral

//! Networking ready to use beside the sans-I/O core: UDP and TCP sockets, TLS and the DNS lookups
//! of RFC 3263, so that a program in Rust, C or C++ starts from its first call.
//!
//! The core leaves the sockets to its caller (`docs/01-architecture.md`, "Who owns the sockets, the
//! resolver and TLS"). Every binding opens its own with the platform's APIs; an application that
//! drives the core directly, in Rust or through the C ABI, uses this crate or a layer of its own.
//! It is optional, reached from the C ABI through its `network` feature, and an application that
//! brings its own networking links none of it.
//!
//! # What is here
//!
//! - [`Network`]: the I/O half of the loop. It binds UDP sockets, opens TCP and TLS connections,
//!   answers the core's lookups, writes what the core wants written and hands back, through
//!   [`Network::wait`], everything that arrived as a [`Happening`]: a datagram, stream bytes, a
//!   connection made or refused with the reason, a lookup answered. The caller feeds those to the
//!   user agent as `Input`s and answers, exactly as it would with sockets of its own. A
//!   connection to a server that is not a SIP server — a TURN server's over TCP or TLS (RFC 8656
//!   §3.1) — is [`Network::connect_host`], with a [`HostTrust`] of its own, and a
//!   [`StreamSender`] or a [`MediaSender`] writes from an audio thread; a [`Waker`] ends the wait
//!   for a thread that has something for the loop to send.
//! - [`Resolver`]: RFC 3263's NAPTR, SRV, A and AAAA lookups (`docs/04-ua.md`), against the
//!   system's resolver configuration or the name servers the application names, with
//!   [`Resolver::locate`] running the core's own `Locator` to the end for a caller that wants an
//!   address before any stack exists.
//! - [`Trust`] and [`ClientCertificate`]: the same choices the bindings give a TLS connection —
//!   the platform's trust store, a private authority beside it or alone, one certificate pinned by
//!   its SHA-256 fingerprint — and a client certificate presented when the server asks for one.
//! - [`Failure`] and [`TlsFailure`]: why a connection failed, classified the way the bindings
//!   classify it, ready for the C ABI's `sipral_transport_failure_t`.
//!
//! # How a loop uses it
//!
//! ```no_run
//! use std::time::Duration;
//! use sipral_core::endpoint::TransportId;
//! use sipral_net::{Happening, Network, NetworkConfig};
//!
//! # fn run() -> std::io::Result<()> {
//! let mut network = Network::new(NetworkConfig::default())?;
//! let main = TransportId(0);
//! let local = network.bind_datagram(main, "192.0.2.10:0".parse().expect("an address"))?;
//! // tell the user agent: `Input::TransportBound { transport: main, local, .. }`
//! loop {
//!     // write what the agent has queued: `network.send(transport, destination, &payload)`
//!     for happening in network.wait(Some(Duration::from_millis(100))) {
//!         match happening {
//!             Happening::Datagram { .. } | Happening::StreamData { .. } => { /* `agent.receive` */ }
//!             Happening::LookedUp { .. } => { /* `agent.looked_up` */ }
//!             _ => {}
//!         }
//!     }
//! #   let _ = local;
//! #   break;
//! }
//! # Ok(())
//! # }
//! ```
//!
//! # How a server is checked
//!
//! A TLS connection is checked by rustls's `webpki` against the authorities of the platform's
//! trust store (read with `rustls-native-certs`), beside or instead of the application's own,
//! against the server name the caller gives, by the rules HTTPS uses: that is what every binding
//! checks too (`docs/22-tls.md`), and a `sip:` URI in `subjectAltName` naming the domain is
//! accepted besides, as RFC 5922 §7.1 reads one. With [`DomainRules::Rfc5922`] the name is read by
//! RFC 5922 alone: while a `sip:` URI is there no `dNSName` counts, and no wildcard ever does. A
//! pin replaces the chain, the name and the dates, and the handshake signature is still verified.
//! On Android the store is read from the system's certificate directory. On iOS the Security
//! framework evaluates the chain itself, against its own authorities and any the application adds,
//! as every app's TLS there is evaluated.
//!
//! With the `aws-lc-rs` feature, TLS offers the post-quantum hybrid X25519MLKEM768 first
//! (`docs/26-network.md`).

// tests say what they mean; the no-panic discipline is for the library
#![cfg_attr(
    test,
    allow(
        clippy::panic,
        clippy::unwrap_used,
        clippy::expect_used,
        clippy::indexing_slicing
    )
)]

mod failure;
mod network;
mod resolver;
mod stream;
mod trust;

pub use failure::{Failure, TlsFailure};
pub use network::{
    Happening, HostTrust, MediaSender, Network, NetworkConfig, StreamSender, StreamTarget, Waker,
};
pub use resolver::Resolver;
pub use sipral_core::domain_certificate::DomainRules;
pub use trust::{ClientCertificate, ClientCertificateError, Trust, TrustError};
