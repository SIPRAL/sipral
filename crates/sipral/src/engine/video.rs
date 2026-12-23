// SPDX-License-Identifier: AGPL-3.0-only OR LicenseRef-Sipral-Commercial
// Copyright (c) 2026 Sipral

//! A call's video, joined to its signalling: the line written into each description beside the
//! audio's, and the stream opened, followed and closed as the two ends agree ([`crate::video`]).
//!
//! Everything here runs after the audio's own part of the same step, on a description or a session
//! that is already right without it, so that a call without video is the call it always was.

use std::net::SocketAddr;
use std::sync::Arc;
use std::time::Instant;

use sipral_core::sdp::{
    Attribute, Connection, CryptoPolicy, CryptoSuite, Direction, KeySalt, Keying, MediaDescription,
    SessionDescription, SrtpSupport,
};
use sipral_ua::{CallHandle, PictureRequest, UaError, UserAgent};

use super::{AUDIO, FAREWELL_CEILING, Managed, MediaEngine, draw, draw_key_for, live_stream};
use crate::capabilities::SrtpKeying;
use crate::codec::CodecCatalog;
use crate::error::MediaError;
use crate::event::MediaEvent;
use crate::keying;
use crate::session::{StreamEncryption, StreamIdentity};
use crate::share;
use crate::video::{self, CallVideo, Given, Settled, VideoDatagram, VideoShare, VideoStream};

/// What a call was given for video, and a change to it on its way to the far end.
///
/// What was given stands after the far end refuses it, so that a far end whose user says yes a
/// moment later, with an offer of its own, is answered; it is gone once a video that ran ends.
#[derive(Clone, Debug, Default)]
pub(super) struct CallsVideo {
    given: Option<Given>,
    /// The direction this end asked for and the `o=` version of the offer that asks: what was given
    /// keeps its own until that very offer is agreed, since the far end's own can come between.
    asked: Option<(u64, Direction)>,
    /// Whether this end offered video and has not heard what became of it.
    offered: bool,
    /// What the INVITE offered. Every phone a proxy sent it to answers that offer, whatever became
    /// of the first one's video.
    invited: Option<CallVideo>,
}

impl CallsVideo {
    /// For another branch of a forked call: the INVITE's offer, not answered yet, for a stream with
    /// numbers of its own.
    pub(super) fn for_branch(&self, agent: &mut UserAgent) -> Self {
        Self {
            given: self.invited.clone().map(|video| Given {
                video,
                identity: numbers(agent),
            }),
            asked: None,
            offered: self.invited.is_some(),
            invited: self.invited.clone(),
        }
    }

    fn forget(&mut self) {
        *self = Self {
            invited: self.invited.take(),
            ..Self::default()
        };
    }

    /// The socket the call was given for its video, for as long as it may be used.
    pub(super) fn address(&self) -> Option<std::net::SocketAddr> {
        self.given.as_ref().map(|given| given.video.address)
    }

    fn video_mut(&mut self) -> Option<&mut CallVideo> {
        self.given.as_mut().map(|given| &mut given.video)
    }
}

/// The starting numbers of a call's video.
fn numbers(agent: &mut UserAgent) -> StreamIdentity {
    draw(agent).0
}

/// Whether the live audio of a description this end wrote carries SDES keys.
fn audio_keyed(description: &SessionDescription) -> bool {
    live_stream(description)
        .is_some_and(|stream| keying::is_secure(&stream.proto) || keying::wrote_crypto(stream))
}

impl MediaEngine {
    /// Add the call's video to an offer this end is about to send, after its audio.
    pub(super) fn offer_video(
        &mut self,
        agent: &mut UserAgent,
        catalog: &CodecCatalog,
        video: Option<CallVideo>,
        offer: &mut SessionDescription,
    ) -> CallsVideo {
        let Some(video) = video.filter(|_| video::allowed_under(catalog)) else {
            return CallsVideo::default();
        };
        let given = Given {
            video,
            identity: numbers(agent),
        };
        let line = self.video_line(catalog, &given.video, offer);
        let at = offer
            .media
            .iter()
            .position(|stream| stream.media == AUDIO)
            .map_or(offer.media.len(), |audio| audio + 1);
        offer.media.insert(at, line);
        CallsVideo {
            invited: Some(given.video.clone()),
            given: Some(given),
            asked: None,
            offered: true,
        }
    }

    /// The video line of an offer, keyed where the call's audio is.
    fn video_line(
        &mut self,
        catalog: &CodecCatalog,
        video: &CallVideo,
        offer: &SessionDescription,
    ) -> MediaDescription {
        let srtp = if catalog.srtp().offers() {
            let keys = self.draw_offer_keys(catalog);
            catalog.offering(Some(keys), None).srtp
        } else if audio_keyed(offer) {
            // a far end that keyed the audio of a call whose policy would not have offered to
            SrtpSupport::Sdes(keying::offer_lines(self.draw_offer_keys(catalog)))
        } else {
            SrtpSupport::None
        };
        let mux = catalog.capabilities().rtcp_mux;
        video::offer(video, srtp, mux, offer.connection.as_ref())
    }

    /// Answer the offer's video, if this call was given a socket for it, in the place the answer
    /// refused it.
    pub(super) fn answer_video(
        &mut self,
        agent: &mut UserAgent,
        (call, catalog): (CallHandle, &CodecCatalog),
        video: Option<CallVideo>,
        offer: &SessionDescription,
        answer: &mut SessionDescription,
    ) -> CallsVideo {
        let given = video.map(|video| Given {
            video,
            identity: numbers(agent),
        });
        if let Some(given) = given.as_ref()
            && let Some(index) = self.answer_video_line(catalog, &given.video, None, offer, answer)
        {
            allow(agent, call, index, given.video.direction);
        }
        CallsVideo {
            given,
            ..CallsVideo::default()
        }
    }

    /// The same for a re-offer in a call: what it was given stands, and a running stream repeats
    /// its key. A far end that starts its video on a call given none is reported, for the
    /// application to add its own ([`MediaEngine::add_video`]).
    pub(super) fn answer_video_again(
        &mut self,
        agent: &mut UserAgent,
        (call, catalog): (CallHandle, &CodecCatalog),
        offer: &SessionDescription,
        answer: &mut SessionDescription,
    ) {
        let Some(offered) = video::position(offer) else {
            return;
        };
        let given = self
            .calls
            .get(&call)
            .and_then(|managed| managed.video.given.as_ref())
            .map(|given| given.video.clone());
        let Some(video) = given else {
            let had = self
                .calls
                .get(&call)
                .and_then(|managed| managed.remote.as_ref())
                .and_then(|remote| remote.media.get(offered))
                .is_some_and(video::is_live);
            if !had {
                self.events.push_back((call, MediaEvent::VideoOffered));
            }
            return;
        };
        // RFC 4568 §7.1.4: a stream described at another address or port starts under a new key
        let in_force = self
            .videos
            .get(&call)
            .filter(|_| !self.video_moved(call))
            .and_then(|held| keying::key_in_force(video::lock(held).stream.keying()));
        let line = self.answer_video_line(catalog, &video, in_force.as_ref(), offer, answer);
        if let Some(index) = line {
            allow(agent, call, index, video.direction);
        }
    }

    /// Answer the first of the offer's video lines this end can take, and say which; the others
    /// stay refused, an RTP/SAVPF line beside its RTP/AVP twin among them.
    fn answer_video_line(
        &mut self,
        catalog: &CodecCatalog,
        video: &CallVideo,
        in_force: Option<&(CryptoSuite, KeySalt)>,
        offer: &SessionDescription,
        answer: &mut SessionDescription,
    ) -> Option<usize> {
        // a call without audio is not one this engine runs
        live_stream(answer)?;
        let audio_keyed = audio_keyed(answer);
        let lines = offer.media.iter().enumerate();
        for (index, offered) in lines.filter(|(_, stream)| video::is_live(stream)) {
            // RFC 4568 §7.1.2: a key of its own, never the audio's; one in force is repeated
            let keys =
                keying::acceptable(offered, catalog.srtp_suites()).map(|line| match in_force {
                    Some((suite, keys)) if *suite == line.suite => keys.clone(),
                    _ => draw_key_for(line.suite, &mut self.keys),
                });
            let Ok(crypto) = keying::answering(catalog, offered, keys.as_ref()) else {
                continue;
            };
            let line = video::answer(
                video,
                catalog,
                (offer, offered),
                audio_keyed,
                crypto,
                answer.connection.as_ref(),
            );
            if let (Some(line), Some(refused)) = (line, answer.media.get_mut(index)) {
                *refused = line;
                return Some(index);
            }
        }
        None
    }

    /// Whether the call's video has an address its last description does not say
    /// ([`MediaEngine::move_video`]).
    pub(super) fn video_moved(&self, call: CallHandle) -> bool {
        let described = || {
            let managed = self.calls.get(&call)?;
            let local = managed.local.as_ref()?;
            let stream = local.media.get(video::position(local)?)?;
            let now = managed.video.given.as_ref()?.video.described();
            let host = local.connection_of(stream).and_then(Connection::ip);
            Some(stream.port != now.port() || host != Some(now.ip()))
        };
        described().unwrap_or(false)
    }

    /// Work out what the two descriptions agreed on video and make the stream match it. The audio
    /// has been settled first, and without it there is no video.
    pub(super) fn settle_video(&mut self, call: CallHandle, now: Instant) {
        let Some(audio) = self.sessions.get(&call) else {
            return;
        };
        let (audio_keyed, heard) = {
            let audio = &share::lock(audio).session;
            (audio.plan().keying.is_some(), audio.heard_slot())
        };
        let Some(managed) = self.calls.get(&call) else {
            return;
        };
        let (Some(local), Some(remote), Some(given)) = (
            managed.local.as_ref(),
            managed.remote.as_ref(),
            managed.video.given.clone(),
        ) else {
            return;
        };
        // an offer of the far end's own, agreed while this end's is on its way, says nothing of it
        let offered = managed.video.offered && video::position(local).is_some();
        let version = local.origin.version;
        match video::settle(&managed.catalog, local, remote, audio_keyed) {
            Ok(Some(settled)) => {
                managed_video(&mut self.calls, call, |video| {
                    video.offered = false;
                    if let Some((_, direction)) = video.asked.take_if(|(at, _)| *at == version)
                        && let Some(video) = video.video_mut()
                    {
                        video.direction = direction;
                    }
                });
                self.follow_video(call, &given, settled, now);
                if let Some(held) = self.videos.get(&call) {
                    video::lock(held).stream.listen_beside(heard);
                }
            }
            Ok(None) => {
                if self.close_video(call, now) {
                    // it does not come back by itself at the next offer with video in it
                    managed_video(&mut self.calls, call, CallsVideo::forget);
                    self.events.push_back((call, MediaEvent::VideoEnded));
                } else if offered {
                    managed_video(&mut self.calls, call, |video| video.offered = false);
                    self.events.push_back((call, MediaEvent::VideoRefused));
                }
            }
            Err(error) => {
                self.close_video(call, now);
                managed_video(&mut self.calls, call, CallsVideo::forget);
                self.events
                    .push_back((call, MediaEvent::VideoFailed(error)));
            }
        }
    }

    /// Open the call's video on what was settled, or have the running stream follow it.
    fn follow_video(&mut self, call: CallHandle, given: &Given, settled: Settled, now: Instant) {
        let direction = settled.plan.direction;
        let running = self.videos.get(&call).map(Arc::clone);
        let followed = running.and_then(|held| {
            let mut slot = video::lock(&held);
            if slot.stream.is_on(&settled, given.video.address) {
                return Some(Ok(false));
            }
            slot.stream.follows(&settled).then(|| {
                slot.stream
                    .adopt(settled.clone(), given.video.address, now)
                    .map(|()| true)
            })
        });
        let event = match followed {
            Some(Ok(false)) => return,
            Some(Ok(true)) => Ok(MediaEvent::VideoChanged { direction }),
            Some(Err(error)) => Err(error),
            None => {
                // a stream that moves between plain and keyed is another one: the shares of the old
                // one ended, and the application takes a new one
                if self.close_video(call, now) {
                    self.events.push_back((call, MediaEvent::VideoEnded));
                }
                self.open_video(call, given, settled, now)
                    .map(|()| MediaEvent::VideoStarted { direction })
            }
        };
        match event {
            Ok(event) => self.events.push_back((call, event)),
            Err(error) => {
                self.close_video(call, now);
                self.events
                    .push_back((call, MediaEvent::VideoFailed(error)));
            }
        }
    }

    fn open_video(
        &mut self,
        call: CallHandle,
        given: &Given,
        settled: Settled,
        now: Instant,
    ) -> Result<(), MediaError> {
        let managed = self.calls.get(&call).ok_or(MediaError::NoSuchCall)?;
        // the audio's own name, which is what lets a far end pair the two (RFC 3550 §6.5.1)
        let at = managed
            .public
            .or(managed.address)
            .unwrap_or(settled.plan.local);
        let cname = crate::session::cname(&managed.config, at.ip());
        let stream = VideoStream::open(given, settled, &cname, self.clock, now)?;
        self.videos.insert(call, video::hold(stream));
        Ok(())
    }

    /// Close the call's video, if it runs, with its RTCP BYE. Whether it ran.
    pub(super) fn close_video(&mut self, call: CallHandle, now: Instant) -> bool {
        let Some(held) = self.videos.remove(&call) else {
            return false;
        };
        let mut slot = video::lock(&held);
        // ended first, under the lock, so that a waiting share sends nothing after the BYE
        slot.ended = true;
        if let Some(bye) = slot.stream.goodbye(now) {
            if self.video_farewells.len() >= FAREWELL_CEILING {
                self.video_farewells.pop_front();
            }
            self.video_farewells.push_back((call, bye));
        }
        true
    }

    /// Tell the call's video whether this end holds the call.
    pub(super) fn hold_video(&mut self, call: CallHandle, holding: bool, now: Instant) {
        if let Some(held) = self.videos.get(&call) {
            video::lock(held).stream.set_holding(holding, now);
        }
    }

    /// The far end refused the offer that changed the call's video.
    pub(super) fn video_change_refused(&mut self, call: CallHandle) {
        let mut refused = false;
        managed_video(&mut self.calls, call, |video| {
            refused = core::mem::take(&mut video.offered);
            video.asked = None;
        });
        if refused {
            self.events.push_back((call, MediaEvent::VideoRefused));
        }
    }

    /// A fresh key for the call's video beside the audio's (`fresh_key_line`), under the tag and
    /// suite it runs with.
    pub(super) fn fresh_video_key(&mut self, call: CallHandle, offer: &mut SessionDescription) {
        let agreed =
            self.videos
                .get(&call)
                .and_then(|held| match video::lock(held).stream.keying() {
                    Some(Keying::Sdes { local, .. }) => Some((local.tag, local.suite)),
                    _ => None,
                });
        let Some((tag, suite)) = agreed else {
            return;
        };
        let line = CryptoPolicy::new(tag, suite, draw_key_for(suite, &mut self.keys))
            .to_crypto()
            .attribute();
        if let Some(index) = video::position(offer)
            && let Some(stream) = offer.media.get_mut(index)
        {
            replace_keys(stream, vec![line]);
        }
    }

    /// Write the call's video line at the addresses it has now, for a call that moves
    /// ([`MediaEngine::readdress`]).
    pub(super) fn readdress_video(&self, call: CallHandle, offer: &mut SessionDescription) {
        let Some(index) = video::position(offer) else {
            return;
        };
        let session = offer.connection.clone();
        if let Some(given) = self
            .calls
            .get(&call)
            .and_then(|managed| managed.video.given.as_ref())
            && let Some(stream) = offer.media.get_mut(index)
        {
            stream.port = given.video.described().port();
            video::connect(stream, &given.video, session.as_ref());
        }
    }

    /// How the call's video is protected, for [`MediaEngine::encryption`].
    pub(super) fn video_encryption(&self, call: CallHandle) -> Option<StreamEncryption> {
        let slot = video::lock(self.videos.get(&call)?);
        let suite = keying::key_in_force(slot.stream.keying()).map(|(suite, _)| suite);
        Some(StreamEncryption {
            media: sipral_core::sdp::video::VIDEO,
            encrypted: slot.stream.is_encrypted(),
            key_exchange: suite.map(|_| SrtpKeying::Sdes),
            suite: suite.map(keying::transform),
            authenticated: false,
            awaiting_keys: false,
        })
    }

    pub(super) fn video_timeout(&mut self, now: Instant) {
        if self.videos_by_share {
            return;
        }
        for held in self.videos.values() {
            video::lock(held).stream.handle_timeout(now);
        }
    }

    pub(super) fn video_deadline(&self) -> Option<Instant> {
        self.videos
            .values()
            .filter_map(|held| {
                let slot = video::lock(held);
                let stream = &slot.stream;
                let own = (!self.videos_by_share)
                    .then(|| stream.poll_timeout())
                    .flatten();
                [own, stream.picture_deadline()].into_iter().flatten().min()
            })
            .min()
    }

    /// Ask by SIP INFO for the keyframes no RTCP message was agreed for.
    pub(super) fn ask_for_pictures(&self, agent: &mut UserAgent, now: Instant) {
        for (call, held) in &self.videos {
            // the lock is let go before the agent is asked for anything
            let due = video::lock(held).stream.take_picture_request(now);
            // a call on its way out, or a far end that does not take the request: the picture comes
            // back with the next keyframe the far end sends of itself
            if due && let Ok(PictureRequest::Waiting) = agent.request_picture(*call, now) {
                video::lock(held).stream.ask_again();
            }
        }
    }

    /// The INFO that asked for a keyframe got no answer, or one that says not now.
    pub(super) fn picture_request_failed(&self, call: CallHandle) {
        if let Some(held) = self.videos.get(&call) {
            video::lock(held).stream.ask_again();
        }
    }

    /// The far end asked for a keyframe by SIP INFO.
    pub(super) fn picture_requested(&mut self, call: CallHandle, now: Instant) {
        if let Some(held) = self.videos.get(&call) {
            video::lock(held).stream.keyframe_requested(now);
            // no datagram of the video's own says so to the thread that drives it
            self.events
                .push_back((call, MediaEvent::VideoKeyframeRequested));
        }
    }
}

/// Tell the user agent which way the call's video may flow when nothing is held: it answers the far
/// end's holds itself, from this end's last description, and an answer says no more than its offer
/// allowed.
fn allow(agent: &mut UserAgent, call: CallHandle, index: usize, direction: Direction) {
    // the call is there: it is being answered
    agent.direct_stream(call, index, direction).ok();
}

fn managed_video(
    calls: &mut std::collections::BTreeMap<CallHandle, Managed>,
    call: CallHandle,
    change: impl FnOnce(&mut CallsVideo),
) {
    if let Some(managed) = calls.get_mut(&call) {
        change(&mut managed.video);
    }
}

/// Put `lines` where a stream's `a=crypto` lines stood.
fn replace_keys(stream: &mut MediaDescription, lines: Vec<Attribute>) {
    let at = stream
        .attributes
        .iter()
        .position(|attribute| attribute.name == "crypto")
        .unwrap_or(stream.attributes.len());
    stream
        .attributes
        .retain(|attribute| attribute.name != "crypto");
    let at = at.min(stream.attributes.len());
    stream.attributes.splice(at..at, lines);
}

/// Video in a call.
impl MediaEngine {
    /// The call's video, for any thread that has frames to send or to show. `None` while it has
    /// none: [`MediaEvent::VideoStarted`] says when it does.
    #[must_use]
    pub fn video(&self, call: CallHandle) -> Option<VideoShare> {
        self.videos.get(&call).map(VideoShare::of)
    }

    /// Leave every call's video to the threads that hold its [`VideoShare`]: they call
    /// [`VideoStream::handle_timeout`](crate::VideoStream::handle_timeout) and
    /// [`VideoStream::poll_transmit`](crate::VideoStream::poll_transmit) themselves, at the times
    /// [`VideoStream::poll_timeout`](crate::VideoStream::poll_timeout) gives. The engine's own
    /// timers no longer wake for a stream's packets, and [`MediaEngine::poll_video`] gives only the
    /// RTCP BYEs of videos that ended.
    pub const fn drive_video_by_share(&mut self) {
        self.videos_by_share = true;
    }

    /// Whether the far end's last description has video: for a call that came in, whether to give
    /// its answer a socket for it ([`CallMedia::video`](crate::CallMedia::video)), and for a
    /// running one without video, whether the far end wanted it.
    #[must_use]
    pub fn far_end_offers_video(&self, call: CallHandle) -> bool {
        self.calls
            .get(&call)
            .and_then(|managed| managed.remote.as_ref())
            .and_then(video::position)
            .is_some()
    }

    /// Add video to a call that has none, with a re-INVITE. The far end's answer comes as
    /// [`MediaEvent::VideoStarted`] or [`MediaEvent::VideoRefused`], the audio untouched either
    /// way.
    ///
    /// # Errors
    ///
    /// [`MediaError::NoSuchCall`]; [`MediaError::NoDescription`] before the call is described;
    /// [`MediaError::NoVideo`] for a call that runs ICE or DTLS-SRTP, and
    /// [`MediaError::VideoRunning`] for one that has video; [`MediaError::KeysWouldTravelInClear`]
    /// as for the call itself; [`MediaError::Signalling`], mainly
    /// [`UaError::ChangeInProgress`](crate::UaError::ChangeInProgress).
    pub fn add_video(
        &mut self,
        agent: &mut UserAgent,
        call: CallHandle,
        video: CallVideo,
        now: Instant,
    ) -> Result<(), MediaError> {
        let managed = self.calls.get(&call).ok_or(MediaError::NoSuchCall)?;
        let catalog = managed.catalog.clone();
        let mut offer = managed.offer_again()?;
        if self.videos.contains_key(&call) || video::position(&offer).is_some() {
            return Err(MediaError::VideoRunning);
        }
        if !video::allowed_under(&catalog) {
            return Err(MediaError::NoVideo);
        }
        let direction = video.direction;
        let line = self.video_line(&catalog, &video, &offer);
        // RFC 3264 §8.1: the slot of a stream refused or removed before is used again
        let index = offer
            .media
            .iter()
            .position(|stream| stream.media == sipral_core::sdp::video::VIDEO)
            .unwrap_or(offer.media.len());
        if let Some(slot) = offer.media.get_mut(index) {
            *slot = line;
        } else {
            offer.media.push(line);
        }
        let in_clear = super::sdes_in_clear(&catalog, &offer, agent.call_signalling_secure(call))?;
        self.offer_changed(agent, call, offer, Some((index, direction)), now)?;
        if in_clear {
            self.mark_keys_in_clear(call, now);
        }
        let identity = numbers(agent);
        managed_video(&mut self.calls, call, |was| {
            was.forget();
            was.given = Some(Given { video, identity });
            was.offered = true;
        });
        Ok(())
    }

    /// Change which way a call's video may flow: `RecvOnly` turns this end's camera off and keeps
    /// the far end's picture. Reported as [`MediaEvent::VideoChanged`] once the far end agrees. On
    /// a held call it is what the call resumes with.
    ///
    /// # Errors
    ///
    /// [`MediaError::NoSuchCall`]; [`MediaError::NoVideo`] for a call without video;
    /// [`MediaError::Signalling`], mainly
    /// [`UaError::ChangeInProgress`](crate::UaError::ChangeInProgress), as for a video this end
    /// offered and the far end has not answered.
    pub fn direct_video(
        &mut self,
        agent: &mut UserAgent,
        call: CallHandle,
        direction: Direction,
        now: Instant,
    ) -> Result<(), MediaError> {
        let (offer, index) = self.described_video(call)?;
        let version = self.offer_changed(agent, call, offer, Some((index, direction)), now)?;
        managed_video(&mut self.calls, call, |was| {
            was.asked = version.map(|version| (version, direction));
        });
        Ok(())
    }

    /// Take the video out of a call and leave its audio: [`MediaEvent::VideoEnded`] once the far
    /// end agrees. On a call whose video the far end refused, it only takes back what the call was
    /// given, so that a video the far end adds later is not answered; nothing is sent.
    ///
    /// # Errors
    ///
    /// As [`MediaEngine::direct_video`].
    pub fn remove_video(
        &mut self,
        agent: &mut UserAgent,
        call: CallHandle,
        now: Instant,
    ) -> Result<(), MediaError> {
        let running = self.videos.contains_key(&call);
        if let Some(managed) = self.calls.get_mut(&call)
            && !running
            && !managed.video.offered
            && managed.video.given.take().is_some()
        {
            managed.video.invited = None;
            return Ok(());
        }
        let (mut offer, index) = self.described_video(call)?;
        if let Some(stream) = offer.media.get_mut(index) {
            stream.withdraw();
        }
        self.offer_changed(agent, call, offer, None, now)?;
        Ok(())
    }

    /// The call's last description of itself and where its video stands in it.
    fn described_video(&self, call: CallHandle) -> Result<(SessionDescription, usize), MediaError> {
        let managed = self.calls.get(&call).ok_or(MediaError::NoSuchCall)?;
        let offer = managed.offer_again()?;
        match video::position(&offer) {
            Some(index) => Ok((offer, index)),
            // on its way to the far end, and in neither description yet
            None if managed.video.offered => Err(UaError::ChangeInProgress.into()),
            None => Err(MediaError::NoVideo),
        }
    }

    /// Offer the description, with the stream at `directed` going that way: the `o=` version it went
    /// under then.
    fn offer_changed(
        &self,
        agent: &mut UserAgent,
        call: CallHandle,
        mut offer: SessionDescription,
        directed: Option<(usize, Direction)>,
        now: Instant,
    ) -> Result<Option<u64>, MediaError> {
        let managed = self.calls.get(&call).ok_or(MediaError::NoSuchCall)?;
        offer.origin.version = managed.version.saturating_add(1);
        for stream in &mut offer.media {
            stream.offer_roles_again();
        }
        let bytes = offer.to_bytes();
        let Some((index, direction)) = directed else {
            agent.change_formats(call, &bytes, now)?;
            return Ok(None);
        };
        let version = agent.change_stream(call, &bytes, index, direction, now)?;
        Ok(Some(version))
    }

    /// Give the call's video another socket, for the [`MediaEngine::readdress`] about to move the
    /// call: its re-INVITE then describes both. `public` as in
    /// [`CallVideo::public`](crate::CallVideo). Pictures leave from the new socket at once, whatever
    /// the far end answers.
    ///
    /// # Errors
    ///
    /// [`MediaError::NoSuchCall`], and [`MediaError::NoVideo`] for a call without video.
    pub fn move_video(
        &mut self,
        call: CallHandle,
        address: SocketAddr,
        public: Option<SocketAddr>,
    ) -> Result<(), MediaError> {
        let managed = self.calls.get_mut(&call).ok_or(MediaError::NoSuchCall)?;
        let video = managed.video.video_mut().ok_or(MediaError::NoVideo)?;
        video.address = address;
        video.public = public;
        if let Some(held) = self.videos.get(&call) {
            video::lock(held).stream.set_local(address);
        }
        Ok(())
    }

    /// Hand in a datagram that arrived on `local`, a call's video socket or the port after it.
    /// `false` when no call's video took it.
    ///
    /// A thread that holds the call's [`VideoShare`] can hand it to the stream itself.
    pub fn receive_video(
        &mut self,
        local: SocketAddr,
        from: SocketAddr,
        datagram: &[u8],
        now: Instant,
    ) -> bool {
        let here = |managed: &Managed| {
            managed.video.given.as_ref().is_some_and(|given| {
                let rtp = given.video.address;
                rtp == local
                    || (rtp.ip() == local.ip() && rtp.port().checked_add(1) == Some(local.port()))
            })
        };
        // the branches of a forked call share a socket: the one whose far end this comes from
        let ours = self
            .videos
            .iter()
            .filter(|(call, _)| self.calls.get(call).is_some_and(here))
            .min_by_key(|(_, held)| video::lock(held).stream.distance_of(from));
        ours.is_some_and(|(_, held)| video::lock(held).stream.receive(datagram, from, now))
    }

    /// The next datagram any call's video has to send, and from which call. Loop until `None`, at
    /// the times [`MediaEngine::poll_timeout`] gives. A call that ended still says its RTCP BYE
    /// here.
    ///
    /// A thread that holds the call's [`VideoShare`] can poll the stream itself.
    #[must_use]
    pub fn poll_video(&mut self, now: Instant) -> Option<(CallHandle, VideoDatagram)> {
        if let Some(farewell) = self.video_farewells.pop_front() {
            return Some(farewell);
        }
        if self.videos_by_share {
            return None;
        }
        self.videos.iter().find_map(|(call, held)| {
            video::lock(held)
                .stream
                .poll_transmit(now)
                .map(|datagram| (*call, datagram))
        })
    }
}
