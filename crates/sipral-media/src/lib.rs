// SPDX-License-Identifier: AGPL-3.0-only OR LicenseRef-Sipral-Commercial
// Copyright (c) 2026 Sipral

//! Audio for a SIP call: the codecs PBXs and carriers speak, and everything
//! between them and a microphone or a voice agent.
//!
//! The codecs are [`g711`], [`g722`], [`l16`] and [`g729`], the last with its
//! Annexes A and B bit-exact against the ITU conformance streams. Around them:
//! [`plc`] fills the frames the network loses on the way, [`resample`] joins
//! the device rate to the codec rate, [`drift`] keeps two clocks that disagree
//! together over the length of a call, [`mix`] and [`nway`] make conferences,
//! and [`inband`] hears the tones in the audio.
//!
#![cfg_attr(
    feature = "opus",
    doc = "[`opus`] is the wideband default: libopus, linked and wrapped so
that it stops at this crate's edge, with its own concealment and forward
error correction in place of [`plc`] on an Opus stream. The `opus` feature,
on by default, brings it in; `docs/05-media.md` says when to build without
it.\n"
)]
#![cfg_attr(
    not(feature = "opus"),
    doc = "This build is without Opus: the `opus` feature is off and nothing
links libopus. `docs/05-media.md` says when to build it this way.\n"
)]
//!
//! [`vad`] decides whether a frame is speech or a pause, which the jitter
//! buffer's adjustment schedule and [`comfort_noise`]'s silence suppression
//! both need. [`comfort_noise`] is RFC 3389: the payload a carrier expects
//! during a suppressed silence, and the noise generated from it on receive.
//! [`processor`] is where echo cancellation, gain control and noise
//! suppression attach.
//!
//! No device, no socket, and no allocation after construction.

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

pub mod comfort_noise;
pub mod drift;
pub mod formats;
pub mod g711;
pub mod g722;
pub mod g729;
pub mod inband;
pub mod mix;
pub mod nway;
#[cfg(feature = "opus")]
pub mod opus;
pub mod plc;
pub mod processor;
pub mod resample;
pub mod vad;

pub use formats::l16;
