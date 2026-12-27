// SPDX-License-Identifier: AGPL-3.0-only OR LicenseRef-Sipral-Commercial
// Copyright (c) 2026 Sipral

//! What a video stream has counted, from its start, across every source it
//! followed and every address the call moved it to.

use std::time::Duration;

use super::VideoSession;
use crate::source::SequenceState;

/// What a [`VideoSession`] has counted since it opened.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
#[non_exhaustive]
pub struct VideoStatistics {
    /// RTP packets the pacer let out, those sent again among them.
    pub packets_sent: u64,
    /// Those of them sent again because the far end reported them missing.
    pub packets_resent: u64,
    /// Their octets, headers included and SRTP's own left out.
    pub octets_sent: u64,
    /// Frames taken for sending.
    pub frames_sent: u64,
    /// Those of them that were keyframes.
    pub keyframes_sent: u64,
    /// Times the encoder was asked for a keyframe, whoever wanted it.
    pub keyframes_requested: u64,
    /// RTP packets of the far end's that were taken.
    pub packets_received: u64,
    /// Packets that never came. One that arrives late or is sent again is
    /// taken back out of the count.
    pub packets_lost: u64,
    /// Frames put together whole.
    pub frames_received: u64,
    /// Frames given up on, for a packet missing or a payload that does not
    /// parse, or passed over while a keyframe was waited for.
    pub frames_dropped: u64,
    /// Times this end needed a keyframe of the far end's.
    pub keyframes_needed: u64,
    /// The interarrival jitter of the source followed (RFC 3550 §6.4.1).
    pub jitter: Duration,
    /// The packets of this stream the far end's last report counted lost;
    /// `None` until it reports.
    pub far_lost: Option<u32>,
}

/// The packets of the present run that have not come.
pub(super) fn missing(source: &SequenceState) -> u64 {
    if !source.is_valid() {
        return 0;
    }
    source
        .extended_highest()
        .saturating_sub(u64::from(source.base()))
        .saturating_add(1)
        .saturating_sub(source.received())
}

impl VideoSession {
    /// What the stream has counted so far.
    #[must_use]
    pub fn statistics(&self) -> VideoStatistics {
        let mut counted = self.counted;
        counted.packets_lost = counted
            .packets_lost
            .saturating_add(missing(&self.inbound.source));
        counted.jitter = self.rtcp.jitter();
        counted
    }
}
