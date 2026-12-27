// SPDX-License-Identifier: AGPL-3.0-only OR LicenseRef-Sipral-Commercial
// Copyright (c) 2026 Sipral

//! What gets a call through NAT: STUN and TURN clients, and ICE in both the
//! lite and the full role, with restarts, trickle ICE and consent freshness.
//!
//! Sans-I/O, like the rest of the tree: the caller supplies the datagrams,
//! the time and the transaction ids, and takes back what to send, so every
//! race between two agents is a unit test.
//!
//! The hashes STUN needs are written out in this crate, each checked against
//! the digests published with its own specification.
//!
//! Written from RFC 8489, RFC 8445, RFC 8656, RFC 8839 and RFC 7675; see
//! `docs/02-clean-room.md` for why that matters here.

#![doc(
    html_logo_url = "https://sipral.org/brand/sipral-mark-256.png",
    html_favicon_url = "https://sipral.org/brand/favicon.svg"
)]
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

mod crypto;
mod demux;
pub mod ice;
pub mod stun;
pub mod turn;

pub use demux::{Demux, classify};
