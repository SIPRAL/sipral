// SPDX-License-Identifier: AGPL-3.0-only OR LicenseRef-Sipral-Commercial
// Copyright (c) 2026 Sipral

//! The SIP protocol core, sans-I/O: every timer and race an ordinary unit
//! test, and a recorded session replayed exactly ([`replay`]).
//!
//! Message parsing and serialization, the transaction layer (RFC 3261 timers
//! A through K), dialogs, SDP offer/answer, digest authentication, and the
//! ISUP a carrier gateway carries beside the SDP ([`isup`], ITU-T Q.763).
//!
//! The caller feeds bytes and the current time and gets back bytes and
//! events; the sockets, the threads and the clock are the caller's.
//!
//! Written from the RFCs listed in `docs/09-rfc-index.md`; see
//! `docs/02-clean-room.md` for why.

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

pub mod auth;
pub mod diag;
pub mod dialog;
pub mod domain_certificate;
pub mod endpoint;
pub mod isup;
pub mod msg;
pub mod pin;
pub mod replay;
pub mod sdp;
pub mod transaction;
