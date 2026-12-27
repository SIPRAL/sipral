// SPDX-License-Identifier: AGPL-3.0-only OR LicenseRef-Sipral-Commercial
// Copyright (c) 2026 Sipral

//! Moving a call to another socket after a network change, and the ICE that goes with it: an offer
//! that describes the call at its new address restarts the ICE of every stream that changes
//! sockets, on another agent (`crate::ice::moves`).

use std::net::SocketAddr;
#[cfg(feature = "ice")]
use std::sync::Arc;
use std::time::Instant;

use sipral_core::sdp::{Connection, MediaDescription, SessionDescription};
#[cfg(feature = "ice")]
use sipral_core::sdp::{MediaPlan, RtcpPlan};
use sipral_ua::{CallHandle, UserAgent};

#[cfg(feature = "ice")]
use super::{AUDIO, describe_ice, withdraw_session_ice, withdraw_stream_ice};
use super::{Handed, Managed, MediaEngine, live_stream};
use crate::error::MediaError;
#[cfg(feature = "ice")]
use crate::ice::{Ice, LocalIce, moves::Path};
#[cfg(feature = "ice")]
use crate::share;

/// What an offer does to the ICE of its call's streams; `None` for a stream that runs no agent,
/// whose lines go if it had any.
#[cfg(feature = "ice")]
struct Paths {
    audio: Option<Path>,
    #[cfg(feature = "video")]
    video: Option<Path>,
}

#[cfg(feature = "ice")]
impl Paths {
    /// Write them on the offer.
    fn describe(&self, offer: &mut SessionDescription) {
        if !matches!(self.audio, Some(Path::Kept)) {
            let stream = offer
                .media
                .iter_mut()
                .find(|stream| stream.media == AUDIO && !stream.is_rejected());
            if let Some(stream) = stream {
                withdraw_stream_ice(stream);
            }
        }
        if let Some(local) = self.audio.as_ref().and_then(Path::local) {
            withdraw_session_ice(offer);
            describe_ice(offer, Some(local), None);
        }
        // the session's lines stand for as long as a stream needs them
        #[cfg(feature = "video")]
        let needed = self.audio.is_some() || self.video.is_some();
        #[cfg(not(feature = "video"))]
        let needed = self.audio.is_some();
        if !needed {
            withdraw_session_ice(offer);
        }
        #[cfg(feature = "video")]
        super::video::describe_path(offer, self.video.as_ref());
    }
}

impl Managed {
    /// Whether `described` has the call's audio, and its video if it has any, on the sockets they
    /// are on now.
    fn is_where(&self, described: &SessionDescription) -> bool {
        let is_at = |line: &MediaDescription, at: SocketAddr| {
            described.connection_of(line).and_then(Connection::ip) == Some(at.ip())
                && line.port == at.port()
        };
        #[cfg(feature = "video")]
        if let Some(at) = self.video.is_described_at()
            && let Some(line) = crate::video::position(described)
                .and_then(|index| described.media.get(index))
                .filter(|line| !line.is_rejected())
            && !is_at(line, at)
        {
            return false;
        }
        self.address.is_some_and(|address| {
            live_stream(described).is_some_and(|line| is_at(line, self.public.unwrap_or(address)))
        })
    }

    /// Where the last description this call agreed on says its audio is.
    pub(super) fn described_at(&self) -> Option<SocketAddr> {
        let local = self.local.as_ref()?;
        let stream = live_stream(local)?;
        let host = local.connection_of(stream).and_then(Connection::ip)?;
        Some(SocketAddr::new(host, stream.port))
    }
}

impl MediaEngine {
    /// Move a call's media to a new socket after a network change and offer that to the far end
    /// (RFC 3264 §8.3.1).
    ///
    /// [`UaEvent::CallAddressWanted`] names the calls; the application binds a new socket and
    /// passes its address. `public` is its outside address, as in [`CallMedia::public_address`];
    /// `None` uses `local`.
    ///
    /// Without ICE only `c=` and the `m=` port change. An SDES stream gets a new master key under
    /// the agreed tag and suite (RFC 4568 §7.1.4). The `o=` address stays (§8). A DTLS association
    /// survives the move (RFC 8842 §3.2), so `a=setup` is `actpass` and the fingerprint is
    /// unchanged.
    ///
    /// A call that runs ICE offers a restart (RFC 8445 §9) whose candidates are the new socket's:
    /// its own address, `public`, and the relay `readdress_with_relay` is handed. Nothing is sent
    /// from there until the far end has answered and a pair has passed its check
    /// ([`MediaEvent::PathChosen`]). The old path is over at once, and its relay waits in
    /// `poll_releasing_relay`. A far end that answers without ICE gets the call on its `c=` and
    /// `m=`, unless the call requires ICE (`MediaError::IceRequired`).
    ///
    /// Call [`UserAgent::rebind`] first so the re-INVITE carries the new `Contact` (RFC 3261
    /// §12.2). The new socket is the call's from now on, whatever the answer. After a refusal
    /// ([`UaEvent::SessionChangeFailed`]) a call without ICE goes on from there, and one with ICE
    /// has no path: move it again, to the same socket or another, or restart its ICE.
    ///
    /// # Errors
    ///
    /// [`MediaError::NoSuchCall`]; [`MediaError::NoDescription`]; `MediaError::Ice` for a socket
    /// ICE has no candidate for; [`MediaError::Signalling`], mainly [`UaError::ChangeInProgress`],
    /// and [`UaError::CannotRenegotiate`] for a call that is not up and whose far end takes no
    /// UPDATE. The call is then where it was, to be moved again later.
    ///
    /// [`CallMedia::public_address`]: crate::CallMedia::public_address
    /// [`MediaEvent::PathChosen`]: crate::MediaEvent::PathChosen
    /// [`UaError::CannotRenegotiate`]: crate::UaError::CannotRenegotiate
    /// [`UaError::ChangeInProgress`]: crate::UaError::ChangeInProgress
    /// [`UaEvent::CallAddressWanted`]: crate::UaEvent::CallAddressWanted
    /// [`UaEvent::SessionChangeFailed`]: crate::UaEvent::SessionChangeFailed
    pub fn readdress(
        &mut self,
        agent: &mut UserAgent,
        call: CallHandle,
        local: SocketAddr,
        public: Option<SocketAddr>,
        now: Instant,
    ) -> Result<(), MediaError> {
        let at = (local, public);
        self.offer_moved(agent, call, at, &mut Handed::nothing(), false, now)
    }

    /// Like [`MediaEngine::readdress`], with a TURN relay allocated for the new socket, as
    /// [`CallMedia::relay`](crate::CallMedia::relay). One that was not used comes back from
    /// [`MediaEngine::poll_returned_relay`], after an error too.
    ///
    /// # Errors
    ///
    /// As [`MediaEngine::readdress`].
    #[cfg(feature = "ice")]
    pub fn readdress_with_relay(
        &mut self,
        agent: &mut UserAgent,
        call: CallHandle,
        (local, public): (SocketAddr, Option<SocketAddr>),
        relay: crate::Relay,
        now: Instant,
    ) -> Result<(), MediaError> {
        let mut handed = Handed {
            relay: Some(relay),
            ..Handed::nothing()
        };
        let at = (local, public.or_else(|| handed.mapped()));
        let moved = self.offer_moved(agent, call, at, &mut handed, false, now);
        self.hand_back(handed);
        moved
    }

    /// Offer the call at `local`, or `public` from outside. `restart` asks every stream that runs
    /// ICE for a restart, those that stay where they are included.
    ///
    /// # Errors
    ///
    /// As [`MediaEngine::readdress`].
    #[cfg_attr(
        not(feature = "ice"),
        allow(unused_variables, clippy::needless_pass_by_ref_mut)
    )]
    pub(super) fn offer_moved(
        &mut self,
        agent: &mut UserAgent,
        call: CallHandle,
        (local, public): (SocketAddr, Option<SocketAddr>),
        handed: &mut Handed,
        restart: bool,
        now: Instant,
    ) -> Result<(), MediaError> {
        let managed = self.calls.get(&call).ok_or(MediaError::NoSuchCall)?;
        if managed.address.is_none() {
            return Err(MediaError::NoDescription);
        }
        let mut offer = managed.offer_again()?;
        let version = managed.version.saturating_add(1);
        let described = public.unwrap_or(local);
        let moved = managed.described_at() != Some(described);

        #[cfg(feature = "ice")]
        let paths = self.paths(call, (local, public), &mut handed.relay, restart, now)?;
        #[cfg(feature = "ice")]
        paths.describe(&mut offer);
        // RFC 4568 §7.1.4: a moved stream gets a new master key, so both ends restart with ROC zero
        if moved {
            let _ = self.fresh_key_line(call, &mut offer);
        }
        #[cfg(feature = "video")]
        let video_moved = self.video_moves(call);
        #[cfg(not(feature = "video"))]
        let video_moved = false;
        #[cfg(feature = "video")]
        if moved || video_moved {
            self.fresh_video_key(call, &mut offer);
        }
        let connection = Connection::new(described.ip());
        if offer.connection.is_some() {
            offer.connection = Some(connection.clone());
        }
        for stream in &mut offer.media {
            if stream.connection.is_some() {
                stream.connection = Some(connection.clone());
            }
            // text and video keep sockets of their own; a fax the application runs is on the call's
            if !matches!(stream.media.as_str(), crate::text::TEXT | "video")
                && !stream.is_rejected()
            {
                stream.port = described.port();
            }
            stream.offer_roles_again();
        }
        #[cfg(feature = "video")]
        self.readdress_video(call, &mut offer);
        offer.origin.version = version;

        if let Err(error) = agent.change_formats(call, &offer.to_bytes(), now) {
            // every relay goes back to where it waited for the offer
            #[cfg(feature = "ice")]
            if let Some(relay) = paths.audio.and_then(Path::into_relay) {
                handed.relay = Some(relay);
            }
            #[cfg(all(feature = "ice", feature = "video"))]
            self.video_stays(call, paths.video);
            return Err(error.into());
        }
        if let Some(managed) = self.calls.get_mut(&call) {
            managed.address = Some(local);
            managed.public = public;
            managed.moving = managed.moving || moved || video_moved;
        }
        #[cfg(all(feature = "ice", feature = "video"))]
        self.video_has_moved(call);
        #[cfg(feature = "ice")]
        self.take_up(call, paths, now);
        Ok(())
    }

    /// Whether `answer` takes the far end to the address this call was offered at and has not been
    /// agreed at. An answer to an offer that crossed this end's own does; it then need not be
    /// offered again (RFC 3261 §14.1).
    pub(super) fn is_moved_by(&self, call: CallHandle, answer: &SessionDescription) -> bool {
        self.calls
            .get(&call)
            .is_some_and(|managed| managed.moving && managed.is_where(answer))
    }

    /// The two ends have agreed on a description: one that has the call where it was offered ends
    /// the move.
    pub(super) fn moved_as_described(&mut self, call: CallHandle) {
        if let Some(managed) = self.calls.get_mut(&call)
            && managed.moving
            && managed
                .local
                .as_ref()
                .is_some_and(|local| managed.is_where(local))
        {
            managed.moving = false;
        }
    }
}

/// Without the feature an answer says where the call is.
#[cfg(not(feature = "ice"))]
impl MediaEngine {
    #[allow(clippy::unused_self)]
    pub(super) const fn answers_at(
        &self,
        _call: CallHandle,
        _offer: &sipral_core::sdp::SessionDescription,
        _ice: Option<&crate::ice::LocalIce>,
        described: SocketAddr,
    ) -> SocketAddr {
        described
    }
}

#[cfg(feature = "ice")]
impl MediaEngine {
    /// What the offer does to the ICE of the call's streams. The audio restarts where it is as
    /// well, unless only the video changes sockets.
    ///
    /// # Errors
    ///
    /// As [`Ice::path`]; nothing has changed then.
    fn paths(
        &mut self,
        call: CallHandle,
        at: (SocketAddr, Option<SocketAddr>),
        relay: &mut Option<crate::Relay>,
        restart: bool,
        now: Instant,
    ) -> Result<Paths, MediaError> {
        #[cfg(feature = "video")]
        let video = self.video_path(call, restart, now)?;
        #[cfg(feature = "video")]
        let restart = restart || video.as_ref().and_then(Path::local).is_none();
        #[cfg(not(feature = "video"))]
        let restart = {
            let _ = restart;
            true
        };
        match self.audio_path(call, at, relay, restart, now) {
            Ok(audio) => Ok(Paths {
                audio,
                #[cfg(feature = "video")]
                video,
            }),
            Err(error) => {
                #[cfg(feature = "video")]
                self.video_stays(call, video);
                Err(error)
            }
        }
    }

    fn audio_path(
        &mut self,
        call: CallHandle,
        at: (SocketAddr, Option<SocketAddr>),
        relay: &mut Option<crate::Relay>,
        restart: bool,
        now: Instant,
    ) -> Result<Option<Path>, MediaError> {
        let agreed = self
            .calls
            .get(&call)
            .and_then(|managed| managed.ice.as_ref());
        let (Some(agreed), Some(held)) = (agreed, self.sessions.get(&call)) else {
            return Ok(None);
        };
        let slot = share::lock(held);
        let Some(running) = slot.session.agent() else {
            return Ok(None);
        };
        running
            .path(agreed, at, relay, restart, &mut self.keys, now)
            .map(Some)
    }

    /// The offer has gone. A stream on another socket runs its next agent from now on, and one that
    /// restarts keeps its pair until the answer (RFC 8839 §4.4.3.1.1).
    fn take_up(&mut self, call: CallHandle, paths: Paths, now: Instant) {
        #[cfg(feature = "video")]
        self.take_up_video(call, paths.video, now);
        let held = self.sessions.get(&call).map(Arc::clone);
        let Some(managed) = self.calls.get_mut(&call) else {
            return;
        };
        let (Some(path), Some(held)) = (paths.audio, held) else {
            managed.ice = None;
            managed.restarting = None;
            return;
        };
        match path {
            Path::Kept => {}
            Path::Restarted(local) => {
                // checks under the new credentials may arrive before the answer; the agent keeps
                // them until the restart is taken up
                share::lock(&held).session.expect_ice_restart(Some(&local));
                managed.restarting = Some(local);
            }
            Path::Moved(local, next) => {
                managed.restarting = Some(local);
                let at = next.local();
                let left = share::lock(&held).session.move_ice(*next);
                if let Some(left) = left {
                    self.leave_fork_relay(call);
                    self.see_off(left, at, now);
                }
            }
        }
    }

    /// Have the relays of `left`, whose stream is on the socket at `next` now, deleted from the one
    /// they are on ([`MediaEngine::poll_releasing_relay`]).
    pub(super) fn see_off(&mut self, left: Ice, next: SocketAddr, now: Instant) {
        // a socket bound again at the same address: the server would take the deletion for the new
        // allocation's, which has the 5-tuple now (RFC 8656 §2.2)
        if left.local() == next {
            return;
        }
        let relays = left.leave(&mut self.keys, now);
        self.keep_releasing(relays);
    }

    /// Have the call's agent take up what the two descriptions say of ICE: a restart either end
    /// offered, or the answer to a move; and run without one where the far end has it no more.
    pub(super) fn follow_ice(&mut self, call: CallHandle, plan: &MediaPlan, now: Instant) {
        let Some(managed) = self.calls.get(&call) else {
            return;
        };
        let theirs = managed.remote.as_ref().zip(managed.peer_stream());
        let Some((said, (remote, stream))) = theirs.and_then(|(remote, stream)| {
            Some((
                sipral_nat::ice::parse_remote(remote, stream)?,
                (remote, stream),
            ))
        }) else {
            self.leave_ice(call, now);
            return;
        };
        // the answer to an offer that put RTCP on a port of its own says nothing of ICE
        // (`describe_stream_ice`), and the far end answers no check from then on
        let ours = managed.local.as_ref().and_then(|local| {
            let stream = super::live_stream(local)?;
            sipral_nat::ice::parse_remote(local, stream)
        });
        if ours.is_none() {
            self.leave_ice(call, now);
            return;
        }
        let (Some(local), Some(held)) = (managed.ice.as_ref(), self.sessions.get(&call)) else {
            return;
        };
        let split = matches!(plan.rtcp, RtcpPlan::SeparatePort { .. });
        let usable = local.peer(remote, stream, !split).is_some();
        let mut slot = share::lock(held);
        // an agent that comes to its first answer is started as a call's first one is
        // (`MediaEngine::build_ice`)
        if slot
            .session
            .agent()
            .is_some_and(|agent| agent.is_agreed_by(local))
        {
            if !usable {
                drop(slot);
                self.leave_ice(call, now);
                return;
            }
            if split {
                drop(slot);
                if managed.catalog.ice().requires() {
                    self.fail(call, MediaError::IceNeedsRtcpMux);
                } else {
                    self.leave_ice(call, now);
                }
                return;
            }
        }
        let followed = slot.session.follow_ice(Some(local), Some(&said), now);
        drop(slot);
        if let Err(error) = followed {
            self.fail(call, error);
        }
    }

    /// Where the answer to `offer` says the call's audio is: `described`, unless the far end has
    /// not agreed to that yet and does not hear of it with this answer. Then it is what it knows,
    /// or it would miss the address among the candidates it has (RFC 8839 §4.2.5). `ice` is what
    /// the answer says of ICE; one to a restart has the new socket's.
    pub(super) fn answers_at(
        &self,
        call: CallHandle,
        offer: &SessionDescription,
        ice: Option<&LocalIce>,
        described: SocketAddr,
    ) -> SocketAddr {
        let known = || {
            let slot = share::lock(self.sessions.get(&call)?);
            let ahead = slot.session.agent()?.is_ahead_of(ice?);
            let managed = self.calls.get(&call)?;
            let offered = super::wanted_stream(&managed.catalog, offer)?;
            sipral_nat::ice::parse_remote(offer, offered)?;
            managed.described_at().filter(|_| ahead)
        };
        known().unwrap_or(described)
    }
}
