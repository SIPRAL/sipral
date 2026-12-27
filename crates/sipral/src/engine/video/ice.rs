// SPDX-License-Identifier: AGPL-3.0-only OR LicenseRef-Sipral-Commercial
// Copyright (c) 2026 Sipral

//! The ICE of a call's video: an agent beside the audio's, described on the video line whenever
//! the audio line of the same description has its own, and restarted together with it.
//!
//! The session-level lines (`a=ice-lite`, `a=ice-pacing`) are the audio's to write
//! (`describe_ice`); everything here is on the one `m=` line.

use std::collections::VecDeque;
use std::net::SocketAddr;
use std::sync::Arc;
use std::time::Instant;

use sipral_core::sdp::{Attribute, MediaDescription, RtcpPlan, SessionDescription};
use sipral_nat::ice::SdpFrag;
use sipral_ua::CallHandle;

use super::super::{
    EarlyCheck, Handed, describe_stream_ice, live_stream, restarts_ice, splits_rtcp,
};
use super::{Beside, CallsVideo, Given, LineIce, Managed, MediaEngine, free_tag, managed_video};
use crate::codec::CodecCatalog;
use crate::error::MediaError;
use crate::event::MediaEvent;
use crate::ice::{Ice, LocalIce};
use crate::video::{self, CallVideo, Settled, VideoDatagram};

/// The relay a description was handed for its video ([`Handed`]).
#[derive(Default)]
pub(in super::super) struct HandedVideo {
    relay: Option<crate::Relay>,
    /// The agent that has it once the video line is written, and what the line says of it.
    drawn: Option<(LocalIce, Ice)>,
}

impl HandedVideo {
    /// Take `relay` for `video`, which is described by where the TURN server saw its socket, unless
    /// it has a public address already.
    pub(in super::super) fn of(video: Option<&mut CallVideo>, relay: Option<crate::Relay>) -> Self {
        if let (Some(video), Some(relay)) = (video, relay.as_ref()) {
            video.public = video.public.or_else(|| relay.mapped());
        }
        Self { relay, drawn: None }
    }

    /// The ICE of a video line beside `audio`, with an agent for it kept where it has a relay to
    /// hold. Another line of the same description gets the same.
    ///
    /// # Errors
    ///
    /// As [`LocalIce::beside`].
    fn draw(
        &mut self,
        audio: &LocalIce,
        keys: &mut sipral_core::auth::KeySource,
        video: &CallVideo,
        now: Instant,
    ) -> Result<LocalIce, MediaError> {
        if let Some((local, _)) = &self.drawn {
            return Ok(local.clone());
        }
        let at = (video.address, video.public);
        let (local, agent) = audio.beside(keys, at, &mut self.relay, now)?;
        self.drawn = agent.map(|agent| (local.clone(), agent));
        Ok(local)
    }

    /// No line was written after all.
    pub(super) fn undraw(&mut self) {
        if let Some((_, agent)) = self.drawn.take() {
            self.relay = agent.into_relays().pop();
        }
    }

    /// What was not used, live.
    pub(in super::super) fn into_relays(mut self) -> Option<crate::Relay> {
        self.undraw();
        self.relay
    }
}

/// Whether the live audio of a description runs ICE, as far as the description says.
fn audio_describes_ice(description: &SessionDescription) -> bool {
    live_stream(description).is_some_and(|stream| stream.attribute("ice-ufrag").is_some())
}

impl CallsVideo {
    /// Take up the restart this end offered, if `described`, which both ends agreed on, has it.
    pub(in super::super) fn restarted(&mut self, described: &SessionDescription) {
        let line = video::position(described).and_then(|index| described.media.get(index));
        if let Some(restarted) = self
            .restarting
            .take_if(|restarting| restarting.written_in(described, line))
        {
            self.ice = Some(restarted);
        }
    }

    /// The call goes on without ICE.
    pub(in super::super) fn withdraw_ice(&mut self) {
        self.ice = None;
        self.restarting = None;
    }
}

impl LineIce {
    /// Write it on the answer to `offered`.
    pub(super) fn describe(
        &self,
        line: &mut MediaDescription,
        offer: &SessionDescription,
        offered: &MediaDescription,
    ) {
        if self.mismatched {
            // RFC 8839 §4.2.5: this end does no ICE on the stream, and says why
            line.attributes.push(Attribute::flag("ice-mismatch"));
        } else if let Some(local) = self.local.as_ref().filter(|_| self.said) {
            // an answer has the offer's tag or none
            describe_stream_ice(line, local, Some((offer, Some(offered))), "");
        }
    }
}

impl MediaEngine {
    /// Write the ICE of the video line of an offer.
    ///
    /// # Errors
    ///
    /// As [`LocalIce::beside`].
    pub(super) fn offer_video_ice(
        &mut self,
        (video, handed): (&CallVideo, &mut Handed),
        beside: Beside<'_>,
        offer: &SessionDescription,
        line: &mut MediaDescription,
    ) -> Result<Option<LocalIce>, MediaError> {
        let Some(audio) = beside.ice.filter(|_| audio_describes_ice(offer)) else {
            return Ok(None);
        };
        let local = handed
            .video
            .draw(audio, &mut self.keys, video, beside.now)?;
        describe_stream_ice(line, &local, None, &free_tag(offer));
        Ok(Some(local))
    }

    /// What the answer to `offered`, the stream at `index` of `offer`, says of ICE; `answer` has
    /// its audio already. `None` refuses the line: the call requires ICE, and this has none that
    /// can be used.
    ///
    /// A stream that runs keeps the agent it has, or its lack of one, whatever the offer says;
    /// only a restart (RFC 8839 §4.4.1.1.1) gives it new credentials, and the candidates of a
    /// socket the far end has not agreed to yet.
    ///
    /// # Errors
    ///
    /// As [`LocalIce::beside`].
    pub(super) fn answer_video_ice(
        &mut self,
        (call, catalog): (CallHandle, &CodecCatalog),
        (video, handed): (&CallVideo, &mut Handed),
        beside: Beside<'_>,
        (offer, offered, index): (&SessionDescription, &MediaDescription, usize),
        answer: &SessionDescription,
    ) -> Result<Option<LineIce>, MediaError> {
        let running = self
            .videos
            .get(&call)
            .map(|held| video::lock(held).stream.runs_ice());
        let managed = self.calls.get(&call);
        // what an offer said that gave no agent is no stream's, and the next stream has none of it
        let held = managed
            .filter(|_| running == Some(true))
            .and_then(|managed| managed.video.ice.clone());
        let refused = catalog.ice().requires() && running.is_none();
        let without = |held, mismatched| {
            Ok((!refused).then_some(LineIce {
                local: held,
                said: false,
                mismatched,
            }))
        };
        let Some(audio) = beside.ice.filter(|_| audio_describes_ice(answer)) else {
            return without(held, false);
        };
        let Some(peer) = sipral_nat::ice::parse_remote(offer, offered) else {
            return without(held, false);
        };
        // as for the audio, RTCP on a port of its own would be a second component
        if running == Some(false) || splits_rtcp(offer, offered) {
            return without(held, false);
        }
        let muxed = offered.has_rtcp_mux();
        // two lite ends describe themselves and never check (RFC 8445 §6.1.1)
        let both_lite = audio.is_lite() && peer.lite;
        if audio.peer(offer, offered, muxed).is_none() && (refused || !both_lite) {
            let mismatched = sipral_nat::ice::ice_mismatch(offer, offered, &peer, muxed);
            return without(held, mismatched);
        }
        let local = match (held, self.videos.get(&call)) {
            (Some(held), Some(running)) => {
                let before = managed
                    .and_then(|managed| managed.remote.as_ref())
                    .and_then(|remote| Some((remote, remote.media.get(index)?)));
                let slot = video::lock(running);
                match slot.stream.agent() {
                    Some(agent) if restarts_ice(before, offer, Some(offered)) => {
                        agent.restarted(&held, video.public, &mut self.keys, beside.now)?
                    }
                    _ => held,
                }
            }
            _ => handed
                .video
                .draw(audio, &mut self.keys, video, beside.now)?,
        };
        Ok(Some(LineIce {
            local: Some(local),
            said: true,
            mismatched: false,
        }))
    }

    /// The agent the call's video is to run, as `ice_for` for the audio: `None` where one of the
    /// two lines says nothing of ICE, or nothing that can be used. The one that waited with a relay
    /// is that agent, or gives its relay back.
    ///
    /// # Errors
    ///
    /// [`MediaError::IceRequired`] for no agent where the call requires one,
    /// [`MediaError::IceNeedsRtcpMux`] where it requires one and the far end uses ICE and split RTP
    /// from RTCP, and [`MediaError::Ice`] for credentials the agent refuses.
    pub(super) fn video_agent(
        &mut self,
        call: CallHandle,
        given: &Given,
        settled: &Settled,
        now: Instant,
    ) -> Result<Option<Ice>, MediaError> {
        let mut waited = self.videos_gathered.remove(&call);
        let built = self.build_video_agent(call, given, (settled, &mut waited), now);
        if let Some(unused) = waited {
            self.release_video_ice(call, unused, now);
        }
        built
    }

    /// [`MediaEngine::video_agent`], leaving in `waited` an agent it does not return.
    ///
    /// # Errors
    ///
    /// As [`MediaEngine::video_agent`].
    fn build_video_agent(
        &mut self,
        call: CallHandle,
        given: &Given,
        (settled, waited): (&Settled, &mut Option<Ice>),
        now: Instant,
    ) -> Result<Option<Ice>, MediaError> {
        let managed = self.calls.get(&call).ok_or(MediaError::NoSuchCall)?;
        let Some(local) = managed.video.ice.clone() else {
            return Ok(None);
        };
        let split = matches!(settled.plan.rtcp, RtcpPlan::SeparatePort { .. });
        let peer = managed
            .remote
            .as_ref()
            .and_then(|remote| local.peer(remote, remote.media.get(settled.index)?, !split));
        let Some(peer) = peer else {
            return if managed.catalog.ice().requires() {
                Err(MediaError::IceRequired)
            } else {
                Ok(None)
            };
        };
        if split {
            return if managed.catalog.ice().requires() {
                Err(MediaError::IceNeedsRtcpMux)
            } else {
                Ok(None)
            };
        }
        let mut agent = match waited.take() {
            Some(agent) => agent,
            None => local.agent(given.video.address, self.keys.block(), now)?,
        };
        if let Err(error) = agent.set_remote(&peer, now) {
            *waited = Some(agent);
            return Err(error);
        }
        agent.take_heard(&managed.video.heard, &peer, now);
        Ok(Some(agent))
    }

    /// Keep the agent of a video line that went out with a relay until the video opens, as
    /// [`MediaEngine::keep`] the audio's.
    pub(in super::super) fn keep_video_agent(
        &mut self,
        call: CallHandle,
        handed: &mut HandedVideo,
        now: Instant,
    ) {
        let Some((_, agent)) = handed.drawn.take() else {
            return;
        };
        if let Some(before) = self.videos_gathered.remove(&call) {
            self.release_video_ice(call, before, now);
        }
        if let Some(relay) = agent.shared_relay() {
            self.video_fork_relays.insert(call, relay);
        }
        self.videos_gathered.insert(call, agent);
    }

    /// Give `branch` of the call `first` was forked from an agent on the relay its video line
    /// named ([`MediaEngine::branch_agent`] for the audio).
    pub(in super::super) fn video_branch_agent(
        &mut self,
        branch: CallHandle,
        first: CallHandle,
        now: Instant,
    ) {
        let Some(relay) = self.video_fork_relays.get(&first) else {
            return;
        };
        let line = self
            .calls
            .get(&branch)
            .and_then(|managed| Some((managed.video.ice.as_ref()?, managed.video.given.as_ref()?)));
        if let Some((local, given)) = line
            && let Ok(Some(agent)) =
                local.shared_agent(given.video.address, relay, &mut self.keys, now)
        {
            self.videos_gathered.insert(branch, agent);
        }
    }

    /// The call's video will not open: its waiting agent gives its relay back.
    pub(in super::super) fn let_go_video(&mut self, call: CallHandle, now: Instant) {
        if let Some(agent) = self.videos_gathered.remove(&call) {
            self.release_video_ice(call, agent, now);
        }
    }

    /// Let go of the agent of a stream that ended, unless another stream took it.
    pub(super) fn release_agent_of(&mut self, call: CallHandle, held: &video::Held, now: Instant) {
        let agent = video::lock(held).stream.take_agent();
        if let Some(agent) = agent {
            self.release_video_ice(call, agent, now);
        }
    }

    /// Give back every relay `agent` holds, from the video socket and among the video's farewells.
    pub(super) fn release_video_ice(&mut self, call: CallHandle, mut agent: Ice, now: Instant) {
        let local = agent.local();
        for (destination, transport, payload) in agent.release(now) {
            let way = (destination, transport);
            self.video_farewell(call, VideoDatagram::over(local, way, payload));
        }
        self.leave_video_fork_relay(call);
        self.keep_releasing(agent.into_releasing());
    }

    /// The video of `call` lets go of its fork's relay, as `leave_fork_relay` for the audio.
    pub(in super::super) fn leave_video_fork_relay(&mut self, call: CallHandle) {
        let root = self.root_of(call);
        let Some(relay) = self.video_fork_relays.get(&root) else {
            return;
        };
        let holds = |agent: Option<&Ice>| agent.and_then(Ice::shared_relay).as_ref() == Some(relay);
        let used = self.siblings_of(call).any(|sibling| {
            holds(self.videos_gathered.get(&sibling))
                || self
                    .videos
                    .get(&sibling)
                    .is_some_and(|held| holds(video::lock(held).stream.agent()))
        });
        if !used {
            self.video_fork_relays.remove(&root);
        }
    }

    /// The next datagram of an agent that waits for its video, for an application that polls the
    /// videos here.
    pub(super) fn poll_waiting_video(&mut self) -> Option<(CallHandle, VideoDatagram)> {
        let waiting = self.videos_gathered.iter_mut().find_map(|(call, agent)| {
            let way = agent.take_probe()?;
            let probe = agent.probe().to_vec();
            Some((*call, VideoDatagram::over(agent.local(), way, probe)))
        });
        waiting.or_else(|| {
            self.moving_relays().find_map(|(call, relay)| {
                let sent = relay.poll_transmit()?;
                let way = (sent.destination, sent.transport);
                Some((call, VideoDatagram::over(sent.local, way, sent.payload)))
            })
        })
    }

    /// The videos running on `local`.
    fn videos_at(&self, local: SocketAddr) -> impl Iterator<Item = &video::Held> {
        self.calls
            .iter()
            .filter(move |(_, managed)| managed.video.address() == Some(local))
            .filter_map(|(call, _)| self.videos.get(call))
    }

    /// Feed bytes off the TCP or TLS connection from a video socket to its call's TURN server, and
    /// say whether a video's relay runs over it. [`MediaEngine::receive_stream`] has the rest.
    ///
    /// # Errors
    ///
    /// As [`MediaEngine::receive_stream`].
    pub(in super::super) fn receive_video_stream(
        &mut self,
        local: SocketAddr,
        bytes: &[u8],
        now: Instant,
    ) -> Result<bool, crate::TurnStreamError> {
        // one of them puts the bytes together, and each message goes to whose it is
        let waiting = self.videos_gathered.iter_mut().find_map(|(call, agent)| {
            let server = agent
                .stream_server()
                .filter(|_| agent.local() == local && agent.push_stream(bytes))?;
            Some((*call, server))
        });
        let running = waiting.is_none().then(|| {
            self.videos_at(local).find_map(|held| {
                let server = video::lock(held).stream.push_stream(bytes)?;
                Some((Arc::clone(held), server))
            })
        });
        let running = running.flatten();
        let Some(server) = waiting
            .map(|(_, server)| server)
            .or_else(|| running.as_ref().map(|(_, server)| *server))
        else {
            for (_, relay) in self.moving_relays() {
                if relay.receive_stream(local, bytes, now)? {
                    return Ok(true);
                }
            }
            return Ok(false);
        };
        let mut frame = Vec::new();
        loop {
            let whole = match (&running, waiting) {
                (Some((held, _)), _) => video::lock(held)
                    .stream
                    .next_stream_frame(&mut frame, now)?,
                (None, Some((call, _))) => match self.videos_gathered.get_mut(&call) {
                    Some(agent) => {
                        agent.top_up();
                        agent.next_stream_frame(&mut frame, now)?
                    }
                    None => false,
                },
                (None, None) => false,
            };
            if !whole {
                return Ok(true);
            }
            self.take_video_frame(local, server, &frame, now);
        }
    }

    /// Deliver one message off the relay connection of a video socket: to the video it is for, or
    /// to an agent that waits for its video. The far end's media before that is dropped.
    fn take_video_frame(
        &mut self,
        local: SocketAddr,
        server: SocketAddr,
        frame: &[u8],
        now: Instant,
    ) {
        let claiming = self
            .videos_at(local)
            .find(|held| video::lock(held).stream.distance_of(server, frame) == 0)
            .map(Arc::clone);
        if let Some(held) = claiming {
            video::lock(&held).stream.take_stream_frame(frame, now);
            return;
        }
        let over = |agent: &Ice| agent.local() == local && agent.stream_server() == Some(server);
        if let Some(agent) = self.videos_gathered.values_mut().find(|agent| over(agent)) {
            agent.top_up();
            let _ = agent.take_stream_frame(frame, now);
        }
    }

    /// The connection from a video socket to its TURN server closed.
    pub(in super::super) fn video_stream_closed(&mut self, local: SocketAddr, now: Instant) {
        for agent in self.videos_gathered.values_mut() {
            if agent.local() == local {
                agent.stream_closed(now);
            }
        }
        for held in self.videos_at(local) {
            video::lock(held).stream.stream_closed(now);
        }
        for (_, relay) in self.moving_relays() {
            relay.stream_closed(local, now);
        }
    }

    /// Have the running stream's agent take up a restart the two descriptions agreed, or the answer
    /// to a move, or run without one where they agree on ICE no more.
    ///
    /// # Errors
    ///
    /// [`MediaError::IceRequired`] for the last where the call requires ICE, and
    /// [`MediaError::IceNeedsRtcpMux`] for a move it answered with RTCP on another port there.
    pub(super) fn follow_video_ice(
        &mut self,
        call: CallHandle,
        index: usize,
        now: Instant,
    ) -> Result<(), MediaError> {
        let (Some(managed), Some(held)) = (self.calls.get(&call), self.videos.get(&call)) else {
            return Ok(());
        };
        let described = |description: Option<&SessionDescription>| {
            let description = description?;
            sipral_nat::ice::parse_remote(description, description.media.get(index)?)
        };
        let remote = described(managed.remote.as_ref());
        // an agent that comes to its first answer is started as a first one is
        // (`MediaEngine::build_video_agent`)
        let mut unusable = false;
        let local = managed.video.ice.as_ref();
        if let Some(local) = local.filter(|local| {
            let slot = video::lock(held);
            let agent = slot.stream.agent();
            agent.is_some_and(|agent| agent.is_agreed_by(local))
        }) && let Some((theirs, line)) = managed
            .remote
            .as_ref()
            .and_then(|theirs| Some((theirs, theirs.media.get(index)?)))
        {
            let muxed = line.has_rtcp_mux();
            unusable = local.peer(theirs, line, muxed).is_none();
            if !unusable && !muxed {
                if managed.catalog.ice().requires() {
                    return Err(MediaError::IceNeedsRtcpMux);
                }
                unusable = true;
            }
        }
        if unusable || remote.is_none() || described(managed.local.as_ref()).is_none() {
            let required = managed.catalog.ice().requires();
            if required && self.video_runs_ice(call) {
                return Err(MediaError::IceRequired);
            }
            self.leave_video_ice(call, now);
            return Ok(());
        }
        let Some(local) = local else {
            return Ok(());
        };
        let followed = video::lock(held)
            .stream
            .follow_ice(local, remote.as_ref(), now);
        if let Err(error) = followed {
            self.events
                .push_back((call, MediaEvent::VideoFailed(error)));
        }
        Ok(())
    }

    /// The call's video goes on without ICE.
    fn leave_video_ice(&mut self, call: CallHandle, now: Instant) {
        let agent = self
            .videos
            .get(&call)
            .and_then(|held| video::lock(held).stream.leave_ice(now));
        managed_video(&mut self.calls, call, CallsVideo::withdraw_ice);
        if let Some(agent) = agent {
            self.release_video_ice(call, agent, now);
        }
    }

    /// Whether the call's video runs an ICE agent.
    pub(in super::super) fn video_runs_ice(&self, call: CallHandle) -> bool {
        self.videos
            .get(&call)
            .is_some_and(|held| video::lock(held).stream.runs_ice())
    }

    /// The far end refused the restart, which so never happened (RFC 8839 §4.4).
    pub(super) fn video_restart_refused(&mut self, call: CallHandle) {
        let mut refused = false;
        managed_video(&mut self.calls, call, |video| {
            refused = video.restarting.take().is_some();
        });
        if refused && let Some(held) = self.videos.get(&call) {
            video::lock(held).stream.expect_ice_restart(None);
        }
    }

    /// The video's part of what the far end trickled in an INFO, as `trickled_in` for the audio's.
    /// The section has to name the video line's tag: one without a tag is the audio's.
    pub(in super::super) fn video_trickled_in(
        &mut self,
        call: CallHandle,
        frag: &SdpFrag,
        now: Instant,
    ) {
        let Some(managed) = self.calls.get_mut(&call) else {
            return;
        };
        let line = |description: &SessionDescription| video::position(description);
        let Some(index) = managed
            .local
            .as_ref()
            .and_then(line)
            .or_else(|| managed.remote.as_ref().and_then(line))
        else {
            return;
        };
        let theirs = managed
            .remote
            .as_ref()
            .and_then(|remote| Some((remote, remote.media.get(index)?)));
        // the answer repeats the offer's tag, so either description has it
        let mid = managed
            .local
            .as_ref()
            .and_then(|local| local.media.get(index)?.mid())
            .or_else(|| theirs.and_then(|(_, stream)| stream.mid()));
        let named = frag
            .sections
            .iter()
            .any(|section| section.mid.as_deref() == mid);
        // or the end of all trickling, whichever streams the body names (RFC 8840 §4.4)
        let all_ended =
            frag.end_of_candidates && frag.sections.iter().all(|section| section.mid.is_some());
        if mid.is_none() || !(named || all_ended) {
            return;
        }
        let described =
            theirs.and_then(|(remote, stream)| sipral_nat::ice::parse_remote(remote, stream));
        let fresh = managed.video.heard.take_for(frag, mid, described.as_ref());
        if let (Some(fresh), Some(generation)) = (fresh, managed.video.heard.generation())
            && let Some(held) = self.videos.get(&call)
        {
            video::lock(held).stream.trickle_ice_remote(
                generation,
                &fresh,
                managed.video.heard.ended,
                now,
            );
        }
    }

    /// Keep a check that came to `local` ahead of the answer that lets a call's video run there.
    /// `alone` says no stream runs on the socket.
    ///
    /// Where another branch's does, the check of a full end names that branch's agent or is for one
    /// still to come; a lite end cannot tell, and lets the one that runs answer it.
    pub(super) fn keep_video_check(
        &mut self,
        (local, from): (SocketAddr, SocketAddr),
        alone: bool,
        datagram: &[u8],
        now: Instant,
    ) -> bool {
        let awaited = self.calls.iter().any(|(call, managed)| {
            managed.video.is_at(local)
                && !self.videos.contains_key(call)
                && managed
                    .video
                    .ice
                    .as_ref()
                    .is_some_and(|ice| (alone || !ice.is_lite()) && ice.is_check_for(datagram))
        });
        if awaited {
            self.keep_check(local, from, datagram, now);
        }
        awaited
    }

    /// Hand the stream that just opened the checks kept for it.
    pub(super) fn replay_video_checks(&mut self, call: CallHandle, at: SocketAddr, now: Instant) {
        let Some(held) = self.videos.get(&call).map(Arc::clone) else {
            return;
        };
        let mut slot = video::lock(&held);
        if !slot.stream.runs_ice() {
            return;
        }
        let lite = self
            .calls
            .get(&call)
            .and_then(|managed| managed.video.ice.as_ref())
            .is_some_and(LocalIce::is_lite);
        // those of a branch still to answer stay for it
        let (ours, others): (VecDeque<EarlyCheck>, VecDeque<EarlyCheck>) = self
            .early
            .remove(&at)
            .unwrap_or_default()
            .into_iter()
            .filter(|check| check.live(now))
            .partition(|check| lite || slot.stream.distance_of(check.from, &check.data) == 0);
        for check in ours {
            slot.stream.receive(&check.data, check.from, now);
        }
        if !others.is_empty() {
            self.early.insert(at, others);
        }
    }

    /// Forget the checks kept for the video socket of a call that is over, unless another call is
    /// on it.
    pub(in super::super) fn forget_video_checks(&mut self, ended: Option<&Managed>) {
        let Some(given) = ended.and_then(|managed| managed.video.given.as_ref()) else {
            return;
        };
        let socket = given.video.address;
        if !self
            .calls
            .values()
            .any(|managed| managed.video.is_at(socket))
        {
            self.early.remove(&socket);
        }
    }
}
