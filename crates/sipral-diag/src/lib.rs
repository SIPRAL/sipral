// SPDX-License-Identifier: AGPL-3.0-only OR LicenseRef-Sipral-Commercial
// Copyright (c) 2026 Sipral

//! Diagnostics a NOC can act on, made from a call's decision record
//! (`docs/14-diagnostics.md`) and a recorded session (`docs/18-replay.md`).
//!
//! - [`export()`]: a recording as a pcapng file that Wireshark reads as a call.
//! - [`export_replayed()`]: the same, plus the messages this end writes when
//!   the recording is replayed into a live layer.
//! - [`redact`]: strips personal data and credentials so a recording can
//!   leave the organisation.
//!
//! A recording holds the signalling that *arrived*, so [`export()`] gives the
//! far end's half, and [`export_replayed()`] both halves: it regenerates this
//! end's by replaying under the recorded seed (see
//! [`Arrival`](sipral_core::replay::Arrival)).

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

pub mod export;
pub mod packet;
pub mod pcapng;
pub mod redact;

pub use export::{ExportError, Replayed, export, export_replayed};
pub use redact::{
    Mode, RedactError, Redactor, derive_key, redact_message, redact_record, redact_record_json,
    redact_text, strip_secrets, strip_secrets_text,
};
