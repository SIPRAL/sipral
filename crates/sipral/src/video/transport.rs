// SPDX-License-Identifier: AGPL-3.0-only OR LicenseRef-Sipral-Commercial
// Copyright (c) 2026 Sipral

//! What a call's video runs on its own socket beside its packets, as
//! [`MediaSession`](crate::MediaSession) runs the audio's: the ICE agent that finds its path
//! ([`crate::ice`]) and the DTLS association that keys it ([`crate::dtls`]).

use std::net::SocketAddr;
use std::time::Instant;

#[cfg(feature = "ice")]
use sipral_nat::ice::{Candidate, Claim, RemoteIce};
#[cfg(feature = "dtls")]
use sipral_rtp::srtp::Rekeyed;

use super::{VideoDatagram, VideoStream};
#[cfg(feature = "dtls")]
use crate::dtls::{Origin, Outcome};
#[cfg(feature = "ice")]
use crate::error::MediaError;
#[cfg(feature = "ice")]
use crate::ice::{Ice, LocalIce, PathNews, Taken};

#[cfg(feature = "dtls")]
impl VideoStream {
    /// Take a DTLS record, unless there is no association or it is not the far end's.
    pub(super) fn receive_record(
        &mut self,
        datagram: &[u8],
        from: SocketAddr,
        now: Instant,
    ) -> bool {
        // the far end may shake hands on any pair that proved itself, not only the signalled host,
        // and a record from anywhere else has been dropped already (`Ice::handle_datagram`)
        let origin = if from.ip() == self.session.destination().ip() {
            Origin::Signalled
        } else {
            Origin::Unknown
        };
        #[cfg(feature = "ice")]
        let origin = if self.ice.is_some() {
            Origin::Proved
        } else {
            origin
        };
        let taken = self
            .dtls
            .as_mut()
            .is_some_and(|dtls| dtls.receive(datagram, (from, origin), now));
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
    /// records before there was any. None while there is no path: one taken could not be put back.
    pub(super) fn poll_record(&mut self, now: Instant) -> Option<VideoDatagram> {
        if self.session.is_suspended() {
            return None;
        }
        let dtls = self.dtls.as_mut()?;
        let payload = dtls.take_outbound()?;
        let destination = dtls
            .peer()
            .filter(|_| !self.session.has_latched())
            .unwrap_or_else(|| self.session.destination());
        let record = VideoDatagram::new(self.local, destination, payload);
        self.on_path(record, now)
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

#[cfg(feature = "ice")]
impl VideoStream {
    /// The pair ICE chose for the call's video, as local and remote address: `None` until it has
    /// one, and in a call whose video runs without ICE.
    #[must_use]
    pub fn ice_path(&self) -> Option<(SocketAddr, SocketAddr)> {
        self.ice
            .as_ref()
            .and_then(Ice::selected_pair)
            .map(|pair| (pair.local, pair.remote))
    }

    /// Give the agent, if there is one, the datagram first. `Ok` is the part of it that is the
    /// stream's; `Err` says the agent was done with it, and whether it was the call's at all.
    pub(super) fn receive_check<'a>(
        &mut self,
        datagram: &'a [u8],
        from: SocketAddr,
        now: Instant,
    ) -> Result<&'a [u8], bool> {
        let Some(ice) = self.ice.as_mut() else {
            return Ok(datagram);
        };
        // without a transaction id in the pool the agent can answer no check
        ice.top_up();
        let taken = ice.handle_datagram(from, datagram, now);
        self.follow_path(now);
        match taken {
            Taken::Consumed => Err(true),
            Taken::Foreign => Err(false),
            Taken::Data(range) => {
                self.follow_source();
                datagram.get(range).ok_or(false)
            }
        }
    }

    /// Let the latch follow the far end to the pair ICE selected: before there is one it may send
    /// on any pair that proved itself (RFC 8445 §12.1), and it hears of the choice a round trip
    /// after this end or before it.
    fn follow_source(&mut self) {
        let settled = self
            .ice
            .as_ref()
            .and_then(Ice::chosen_source)
            .is_some_and(|from| self.session.has_latched() && self.session.destination() == from);
        self.session.set_following(!settled);
    }

    /// Act on what the agent has to say: sending starts with a path and stops without one, and a
    /// lost one is the engine's to report.
    fn follow_path(&mut self, now: Instant) {
        let Some(ice) = self.ice.as_mut() else {
            return;
        };
        while let Some(news) = ice.poll_news() {
            match news {
                PathNews::Selected(_) => {
                    #[cfg(feature = "dtls")]
                    if let (Some(dtls), Some(from)) = (self.dtls.as_mut(), ice.chosen_source()) {
                        dtls.follow(from);
                    }
                    self.session.path_changed();
                }
                // the agent stays: a restart brings the path back, and without an agent the stream
                // would send where nobody agreed to be sent to (RFC 7675 §5.1)
                PathNews::Lost => {
                    self.failed.get_or_insert((MediaError::IcePathLost, now));
                    self.pathless = Some(now);
                    self.regained = None;
                }
            }
        }
        let routed = ice.route().is_some();
        if routed == self.session.is_suspended() {
            self.session.set_suspended(!routed);
            if routed {
                self.path_found(now);
            }
        }
    }

    fn path_found(&mut self, now: Instant) {
        #[cfg(feature = "dtls")]
        if let Some(dtls) = self.dtls.as_mut() {
            dtls.path_found(now);
        }
        if self.pathless.take().is_some() {
            self.regained = Some(now);
            self.news_told = false;
        }
        // whatever the encoder wrote meanwhile went nowhere
        self.ask_encoder(now);
    }

    /// The agent's next datagram: a check, an answer to one, or a keepalive.
    pub(super) fn poll_check(&mut self) -> Option<VideoDatagram> {
        let ice = self.ice.as_mut()?;
        ice.top_up();
        let way = ice.take_probe()?;
        let probe = ice.probe().to_vec();
        Some(VideoDatagram::over(self.local, way, probe))
    }

    /// Feed bytes off the connection to the relay's TURN server, for
    /// [`VideoStream::next_stream_frame`]: the server, or `None` for a relay without one.
    pub(crate) fn push_stream(&mut self, bytes: &[u8]) -> Option<SocketAddr> {
        let ice = self.ice.as_mut()?;
        let server = ice.stream_server()?;
        ice.top_up();
        ice.push_stream(bytes).then_some(server)
    }

    /// Copy the next whole message off that connection into `frame`; `Ok(false)` when none waits.
    ///
    /// # Errors
    ///
    /// As [`Ice::next_stream_frame`]: the relay is lost.
    pub(crate) fn next_stream_frame(
        &mut self,
        frame: &mut Vec<u8>,
        now: Instant,
    ) -> Result<bool, crate::TurnStreamError> {
        let Some(ice) = self.ice.as_mut() else {
            return Ok(false);
        };
        ice.top_up();
        let next = ice.next_stream_frame(frame, now);
        self.follow_path(now);
        next
    }

    /// Take one such message: the far end's, as [`VideoStream::receive`] takes a datagram the
    /// relay sent, or the relay's own.
    pub(crate) fn take_stream_frame(&mut self, frame: &[u8], now: Instant) {
        let Some((ice, server)) = self
            .ice
            .as_mut()
            .and_then(|ice| ice.stream_server().map(|server| (ice, server)))
        else {
            return;
        };
        ice.top_up();
        let taken = ice.take_stream_frame(frame, now);
        self.follow_path(now);
        if let Taken::Data(range) = taken
            && let Some(payload) = frame.get(range)
        {
            self.follow_source();
            self.receive_payload(payload, server, now);
        }
    }

    /// That connection closed, and the relay went with it (RFC 8656 §3.2).
    pub(crate) fn stream_closed(&mut self, now: Instant) {
        if let Some(ice) = self.ice.as_mut() {
            ice.stream_closed(now);
            self.follow_path(now);
        }
    }

    /// Run the stream over `ice`, if there is one: nothing of it leaves before a path is found.
    pub(crate) fn run_ice(&mut self, ice: Option<Ice>) {
        let waiting = ice.as_ref().is_some_and(|ice| ice.route().is_none());
        self.session.set_suspended(waiting);
        // an agent that chose its pair for the stream before this one says nothing of it again
        #[cfg(feature = "dtls")]
        if let (Some(dtls), Some(from)) = (
            self.dtls.as_mut(),
            ice.as_ref().and_then(Ice::chosen_source),
        ) {
            dtls.follow(from);
        }
        self.ice = ice;
    }

    /// The agent the stream runs.
    pub(crate) const fn agent(&self) -> Option<&Ice> {
        self.ice.as_ref()
    }

    /// Run on `agent`, which is on another socket, from now on, as [`crate::MediaSession`] does:
    /// the one before it back.
    pub(crate) fn move_ice(&mut self, agent: Ice) -> Option<Ice> {
        let left = self.ice.take();
        self.local = agent.local();
        #[cfg(feature = "dtls")]
        if let Some(dtls) = self.dtls.as_mut() {
            dtls.forget_peer();
            dtls.run_over(Some(&agent));
        }
        self.run_ice(Some(agent));
        left
    }

    pub(super) fn check_timeout(&mut self, now: Instant) {
        if let Some(ice) = self.ice.as_mut() {
            ice.top_up();
            ice.handle_timeout(now);
            self.follow_path(now);
        }
    }

    /// The agent of a stream that is over, for the one that takes its place.
    pub(crate) const fn take_agent(&mut self) -> Option<Ice> {
        self.ice.take()
    }

    /// One of the two descriptions says nothing of ICE for the stream any more: from now on it goes
    /// where the far end's says (RFC 8839 §4.2.5), and the agent is handed back.
    pub(crate) fn leave_ice(&mut self, now: Instant) -> Option<Ice> {
        let ice = self.ice.take()?;
        self.session.relocate(self.settled.plan.remote);
        self.session.set_following(false);
        #[cfg(feature = "dtls")]
        if let Some(dtls) = self.dtls.as_mut() {
            dtls.forget_peer();
        }
        if self.session.is_suspended() {
            self.session.set_suspended(false);
            self.path_found(now);
        }
        Some(ice)
    }

    /// Whether the stream runs an ICE agent.
    pub(crate) const fn runs_ice(&self) -> bool {
        self.ice.is_some()
    }

    /// Take up a restart both ends described, if there was one ([`Ice::follow`]).
    ///
    /// # Errors
    ///
    /// As [`Ice::follow`].
    pub(crate) fn follow_ice(
        &mut self,
        local: &LocalIce,
        remote: Option<&RemoteIce>,
        now: Instant,
    ) -> Result<(), MediaError> {
        let Some(ice) = self.ice.as_mut() else {
            return Ok(());
        };
        let followed = ice.follow(local, remote, now);
        self.follow_path(now);
        followed
    }

    /// The credentials of a restart offered or answered, `None` for one that will not happen
    /// ([`Ice::expect_restart`]).
    pub(crate) fn expect_ice_restart(&mut self, restarting: Option<&LocalIce>) {
        if let Some(ice) = self.ice.as_mut() {
            ice.expect_restart(restarting);
        }
    }

    /// Candidates the far end trickled for the stream; those of another generation are dropped
    /// (RFC 8838 §9).
    pub(crate) fn trickle_ice_remote(
        &mut self,
        generation: (&str, &str),
        candidates: &[Candidate],
        ended: bool,
        now: Instant,
    ) {
        if let Some(ice) = self.ice.as_mut() {
            ice.trickle_remote(generation, candidates, ended, now).ok();
            self.follow_path(now);
        }
    }

    /// Whose a datagram is by the stream's ICE, among streams that share a socket (RFC 8839 §7.3);
    /// `None` for a stream that runs none.
    pub(crate) fn claims(&self, from: SocketAddr, datagram: &[u8]) -> Option<Claim> {
        self.ice.as_ref().map(|ice| ice.claims(from, datagram))
    }
}
