// SPDX-License-Identifier: AGPL-3.0-only OR LicenseRef-Sipral-Commercial
// Copyright (c) 2026 Sipral

//! What a call's video runs on its own socket beside its packets: the DTLS association that keys it
//! ([`crate::dtls`]), as [`MediaSession`](crate::MediaSession) runs the audio's.

use std::net::SocketAddr;
use std::time::Instant;

use sipral_rtp::srtp::Rekeyed;

use super::{VideoDatagram, VideoStream};
use crate::dtls::Outcome;

impl VideoStream {
    /// Take a DTLS record, unless there is no association or it is not the far end's.
    pub(super) fn receive_record(
        &mut self,
        datagram: &[u8],
        from: SocketAddr,
        now: Instant,
    ) -> bool {
        let possible = from.ip() == self.session.destination().ip();
        let taken = self
            .dtls
            .as_mut()
            .is_some_and(|dtls| dtls.receive(datagram, from, possible, now));
        if taken {
            self.settle_handshake(now);
        }
        taken
    }

    /// Install the handshake's keys, or keep why there are none for the engine to report.
    fn settle_handshake(&mut self, now: Instant) {
        let Some(outcome) = self
            .dtls
            .as_mut()
            .and_then(crate::dtls::Association::take_outcome)
        else {
            return;
        };
        match outcome {
            Outcome::Keyed(exported) => {
                let suite = exported.suite;
                if self.session.keyed(exported.into_security()) {
                    self.suite = Some(suite);
                    self.ask_encoder(now);
                }
            }
            Outcome::Renewed(exported) => {
                self.suite = Some(exported.suite);
                self.session
                    .rekey_local(exported.policy, exported.local, Rekeyed::Key);
                self.session
                    .rekey_remote(exported.policy, exported.remote, Rekeyed::Key);
            }
            Outcome::Failed(error) => self.failed = Some((error, now)),
        }
    }

    /// The next handshake record owed to the far end: to where its media was heard from, or its own
    /// records before there was any.
    pub(super) fn poll_record(&mut self) -> Option<VideoDatagram> {
        let dtls = self.dtls.as_mut()?;
        let payload = dtls.take_outbound()?;
        let destination = dtls
            .peer()
            .filter(|_| !self.session.has_latched())
            .unwrap_or_else(|| self.session.destination());
        Some(VideoDatagram {
            local: self.local,
            destination,
            payload,
        })
    }

    pub(super) fn handshake_timeout(&mut self, now: Instant) {
        if let Some(dtls) = self.dtls.as_mut() {
            dtls.on_timeout(now);
            self.settle_handshake(now);
        }
    }

    /// Start a new association from this end, so tests can see the far end answer one.
    #[cfg(test)]
    pub(crate) fn start_the_handshake_over(&mut self, now: Instant) -> bool {
        self.dtls.as_mut().is_some_and(|dtls| dtls.start_over(now))
    }
}
