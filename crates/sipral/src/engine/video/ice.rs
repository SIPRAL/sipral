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

use super::super::{EarlyCheck, describe_stream_ice, live_stream, restarts_ice};
use super::{Beside, CallsVideo, Given, LineIce, Managed, MediaEngine, free_tag, managed_video};
use crate::codec::CodecCatalog;
use crate::error::MediaError;
use crate::event::MediaEvent;
use crate::ice::{Ice, LocalIce};
use crate::video::{self, CallVideo, Settled};

/// Whether the live audio of a description runs ICE, as far as the description says.
fn audio_describes_ice(description: &SessionDescription) -> bool {
    live_stream(description).is_some_and(|stream| stream.attribute("ice-ufrag").is_some())
}

impl CallsVideo {
    /// The restart this end offered was taken up.
    pub(in super::super) fn restarted(&mut self) {
        if let Some(restarted) = self.restarting.take() {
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
        video: &CallVideo,
        beside: Beside<'_>,
        offer: &SessionDescription,
        line: &mut MediaDescription,
    ) -> Result<Option<LocalIce>, MediaError> {
        let Some(audio) = beside.ice.filter(|_| audio_describes_ice(offer)) else {
            return Ok(None);
        };
        let local = audio.beside(&mut self.keys, video.address, video.public, beside.now)?;
        describe_stream_ice(line, &local, None, &free_tag(offer));
        Ok(Some(local))
    }

    /// What the answer to `offered`, the stream at `index` of `offer`, says of ICE; `answer` has
    /// its audio already. `None` refuses the line: the call requires ICE, and this has none that
    /// can be used.
    ///
    /// A stream that runs keeps the agent it has, or its lack of one, whatever the offer says;
    /// only a restart (RFC 8839 §4.4.1.1.1) gives it new credentials.
    ///
    /// # Errors
    ///
    /// As [`LocalIce::beside`].
    pub(super) fn answer_video_ice(
        &mut self,
        (call, catalog): (CallHandle, &CodecCatalog),
        video: &CallVideo,
        beside: Beside<'_>,
        (offer, offered, index): (&SessionDescription, &MediaDescription, usize),
        answer: &SessionDescription,
    ) -> Result<Option<LineIce>, MediaError> {
        let running = self.videos.get(&call).map(|held| {
            let slot = video::lock(held);
            (slot.stream.runs_ice(), slot.stream.ice_candidates())
        });
        let managed = self.calls.get(&call);
        // what an offer said that gave no agent is no stream's, and the next stream has none of it
        let held = managed
            .filter(|_| running.as_ref().is_some_and(|(agent, _)| *agent))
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
        if running.as_ref().is_some_and(|(agent, _)| !agent) {
            return without(held, false);
        }
        let muxed = offered.has_rtcp_mux();
        // two lite ends describe themselves and never check (RFC 8445 §6.1.1)
        let both_lite = audio.is_lite() && peer.lite;
        if audio.peer(offer, offered, muxed).is_none() && (refused || !both_lite) {
            let mismatched = sipral_nat::ice::ice_mismatch(offer, offered, &peer, muxed);
            return without(held, mismatched);
        }
        let local = match (held, running) {
            (Some(held), Some((_, candidates))) => {
                let before = managed
                    .and_then(|managed| managed.remote.as_ref())
                    .and_then(|remote| Some((remote, remote.media.get(index)?)));
                if restarts_ice(before, offer, Some(offered)) {
                    held.restarted(&mut self.keys, candidates)?
                } else {
                    held
                }
            }
            _ => audio.beside(&mut self.keys, video.address, video.public, beside.now)?,
        };
        Ok(Some(LineIce {
            local: Some(local),
            said: true,
            mismatched: false,
        }))
    }

    /// The agent the call's video is to run, as `ice_for` for the audio: `None` where one of the
    /// two lines says nothing of ICE, or nothing that can be used.
    ///
    /// # Errors
    ///
    /// [`MediaError::IceRequired`] for no agent where the call requires one,
    /// [`MediaError::IceNeedsRtcpMux`] for a far end that uses ICE and split RTP from RTCP, and
    /// [`MediaError::Ice`] for credentials the agent refuses.
    pub(super) fn video_agent(
        &mut self,
        call: CallHandle,
        given: &Given,
        settled: &Settled,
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
            return Err(MediaError::IceNeedsRtcpMux);
        }
        let mut agent = local.agent(given.video.address, self.keys.block(), now)?;
        agent.set_remote(&peer, now)?;
        agent.take_heard(&managed.video.heard, &peer, now);
        Ok(Some(agent))
    }

    /// Have the running stream's agent take up a restart the two descriptions agreed.
    pub(super) fn follow_video_ice(&mut self, call: CallHandle, index: usize, now: Instant) {
        let (Some(managed), Some(held)) = (self.calls.get(&call), self.videos.get(&call)) else {
            return;
        };
        let Some(local) = managed.video.ice.as_ref() else {
            return;
        };
        let remote = managed
            .remote
            .as_ref()
            .and_then(|remote| sipral_nat::ice::parse_remote(remote, remote.media.get(index)?));
        let followed = video::lock(held)
            .stream
            .follow_ice(local, remote.as_ref(), now);
        if let Err(error) = followed {
            self.events
                .push_back((call, MediaEvent::VideoFailed(error)));
        }
    }

    /// Whether the call's video runs an ICE agent.
    pub(in super::super) fn video_runs_ice(&self, call: CallHandle) -> bool {
        self.videos
            .get(&call)
            .is_some_and(|held| video::lock(held).stream.runs_ice())
    }

    /// Restart the ICE of the call's video in `offer`, which has lost its ICE lines: `None` for a
    /// video that runs none.
    ///
    /// # Errors
    ///
    /// As [`LocalIce::restarted`].
    pub(in super::super) fn restart_video_ice(
        &mut self,
        call: CallHandle,
        offer: &mut SessionDescription,
    ) -> Result<Option<LocalIce>, MediaError> {
        let running = self.videos.get(&call).and_then(|held| {
            let slot = video::lock(held);
            slot.stream.runs_ice().then(|| slot.stream.ice_candidates())
        });
        let local = self
            .calls
            .get(&call)
            .and_then(|managed| managed.video.ice.clone());
        let (Some(running), Some(local), Some(index)) = (running, local, video::position(offer))
        else {
            return Ok(None);
        };
        let restarted = local.restarted(&mut self.keys, running)?;
        let tag = free_tag(offer);
        if let Some(line) = offer.media.get_mut(index) {
            describe_stream_ice(line, &restarted, None, &tag);
        }
        Ok(Some(restarted))
    }

    /// The offer that restarts the video's ICE is on its way: the far end's checks can come before
    /// its answer.
    pub(in super::super) fn restarting_video_ice(
        &mut self,
        call: CallHandle,
        restarted: Option<LocalIce>,
    ) {
        if let Some(held) = self.videos.get(&call)
            && restarted.is_some()
        {
            video::lock(held)
                .stream
                .expect_ice_restart(restarted.as_ref());
        }
        managed_video(&mut self.calls, call, |video| video.restarting = restarted);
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
