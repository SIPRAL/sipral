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
#[cfg(feature = "dtls")]
use sipral_dtls::setup::{Party, Setup};
use sipral_ua::{CallHandle, PictureRequest, UaError, UaEvent, UserAgent};

use super::{
    AUDIO, FAREWELL_CEILING, Handed, Managed, MediaEngine, Side, draw, draw_key_for, keyed,
    live_stream,
};
use crate::capabilities::SrtpKeying;
use crate::codec::{CodecCatalog, Keyed};
use crate::error::MediaError;
use crate::event::MediaEvent;
use crate::ice::LocalIce;
use crate::keying::{self, Shape};
use crate::session::{StreamEncryption, StreamIdentity};
use crate::share;
use crate::video::{
    self, CallVideo, Given, Keys, Opening, Settled, VideoDatagram, VideoShare, VideoStream,
};

#[cfg(feature = "ice")]
mod ice;
#[cfg(feature = "ice")]
pub(super) use ice::HandedVideo;
#[cfg(feature = "ice")]
mod moves;
#[cfg(feature = "ice")]
pub(super) use moves::{NextSocket, describe_path};

/// What the call's audio line was written with, for the video to have the like of its own.
#[derive(Clone, Copy)]
pub(super) struct Beside<'a> {
    /// What it names, where the call has a handshake.
    dtls: Option<Keyed<'a>>,
    #[cfg_attr(not(feature = "ice"), allow(dead_code))]
    ice: Option<&'a LocalIce>,
    #[cfg_attr(not(feature = "ice"), allow(dead_code))]
    now: Instant,
}

impl<'a> Beside<'a> {
    pub(super) fn of(
        dtls: Option<&'a (String, String)>,
        ice: Option<&'a LocalIce>,
        now: Instant,
    ) -> Self {
        Self {
            dtls: keyed(dtls),
            ice,
            now,
        }
    }
}

/// What the answer to a video line says of ICE.
#[derive(Debug, Default)]
struct LineIce {
    /// What the video has for its later descriptions, and for its agent.
    local: Option<LocalIce>,
    /// Whether the line has it.
    #[cfg_attr(not(feature = "ice"), allow(dead_code))]
    said: bool,
    /// Whether the offer's own addresses contradict each other.
    #[cfg_attr(not(feature = "ice"), allow(dead_code))]
    mismatched: bool,
}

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
    /// Whether the call still describes a video that is over, for an offer without it to say so
    /// ([`MediaEngine::withdraw_videos`]).
    leaving: bool,
    /// The `o=` version of that offer, until the far end has answered it: what becomes of it is
    /// nothing the application asked for.
    withdrawn: Option<u64>,
    /// What the INVITE offered. Every phone a proxy sent it to answers that offer, whatever became
    /// of the first one's video.
    invited: Option<(CallVideo, Option<LocalIce>)>,
    /// The credentials and candidates of its descriptions, `None` where they say nothing of ICE.
    ice: Option<LocalIce>,
    /// Those of a restart this end offered.
    #[cfg(feature = "ice")]
    restarting: Option<LocalIce>,
    /// What the far end trickled for the video.
    #[cfg(feature = "ice")]
    heard: crate::ice::Heard,
}

/// A call's [`CallsVideo`], which takes room only once something is written in it: most calls have
/// no video, and each would carry over a kilobyte for it.
#[derive(Clone, Debug, Default)]
pub(super) struct ItsVideo(Option<Box<CallsVideo>>);

impl From<CallsVideo> for ItsVideo {
    fn from(video: CallsVideo) -> Self {
        Self((!video.is_nothing()).then(|| Box::new(video)))
    }
}

impl ItsVideo {
    /// Make `change` to it, and give the room back when nothing is left written.
    fn change(&mut self, change: impl FnOnce(&mut CallsVideo)) {
        if let Some(video) = &mut self.0 {
            change(video);
            if video.is_nothing() {
                self.0 = None;
            }
        } else {
            let mut video = CallsVideo::default();
            change(&mut video);
            *self = video.into();
        }
    }
}

impl std::ops::Deref for ItsVideo {
    type Target = CallsVideo;

    fn deref(&self) -> &CallsVideo {
        static NOTHING: std::sync::LazyLock<CallsVideo> =
            std::sync::LazyLock::new(CallsVideo::default);
        self.0.as_deref().unwrap_or(&NOTHING)
    }
}

impl std::ops::DerefMut for ItsVideo {
    fn deref_mut(&mut self) -> &mut CallsVideo {
        self.0.get_or_insert_default()
    }
}

impl CallsVideo {
    /// Whether it says no more than that of a call that never had video.
    fn is_nothing(&self) -> bool {
        // each field named, so that one added is asked about here too
        let Self {
            given,
            asked,
            offered,
            leaving,
            withdrawn,
            invited,
            ice,
            #[cfg(feature = "ice")]
            restarting,
            #[cfg(feature = "ice")]
            heard,
        } = self;
        #[cfg(feature = "ice")]
        if restarting.is_some()
            || heard.generation.is_some()
            || !heard.candidates.is_empty()
            || heard.ended
        {
            return false;
        }
        given.is_none()
            && asked.is_none()
            && !offered
            && !leaving
            && withdrawn.is_none()
            && invited.is_none()
            && ice.is_none()
    }

    /// Where the call's descriptions have its video, when this end gave it any.
    pub(super) fn is_described_at(&self) -> Option<SocketAddr> {
        let video = &self.given.as_ref()?.video;
        Some(video.public.unwrap_or(video.address))
    }

    /// For another branch of a forked call: the INVITE's offer, not answered yet, for a stream with
    /// numbers of its own, and an agent of its own under the credentials offered.
    pub(super) fn for_branch(&self, agent: &mut UserAgent) -> Self {
        let Some((video, ice)) = self.invited.clone() else {
            return Self::default();
        };
        Self {
            given: Some(Given {
                video: video.clone(),
                identity: numbers(agent),
            }),
            offered: true,
            ice: ice.clone(),
            invited: Some((video, ice)),
            ..Self::default()
        }
    }

    fn forget(&mut self) {
        *self = Self {
            invited: self.invited.take(),
            withdrawn: self.withdrawn,
            ..Self::default()
        };
    }

    /// Whether the call has nothing left of its video but the line that describes it.
    pub(super) const fn is_over(&self) -> bool {
        self.given.is_none() && !self.offered
    }

    /// The socket the call was given for its video, for as long as it may be used.
    pub(super) fn address(&self) -> Option<std::net::SocketAddr> {
        self.given.as_ref().map(|given| given.video.address)
    }

    fn video_mut(&mut self) -> Option<&mut CallVideo> {
        self.given.as_mut().map(|given| &mut given.video)
    }

    /// Whether `local` is the call's video socket, or the port after it.
    fn is_at(&self, local: SocketAddr) -> bool {
        self.given.as_ref().is_some_and(|given| {
            let rtp = given.video.address;
            rtp == local
                || (rtp.ip() == local.ip() && rtp.port().checked_add(1) == Some(local.port()))
        })
    }
}

/// The starting numbers of a call's video.
fn numbers(agent: &mut UserAgent) -> StreamIdentity {
    draw(agent).0
}

/// The starting numbers of a stream that takes another's place in a call, new ones: the call offers
/// the same SDES key again, and one key, SSRC and index for two packets is one keystream for both
/// (RFC 3711 §9.1).
fn numbers_after(keys: &mut sipral_core::auth::KeySource) -> StreamIdentity {
    let block = keys.block();
    let word = |at: usize| {
        block
            .get(at..at + 8)
            .and_then(|octets| octets.try_into().ok())
            .map_or(0, u64::from_be_bytes)
    };
    let half = |at: usize| {
        block
            .get(at..at + 4)
            .and_then(|octets| octets.try_into().ok())
            .map_or(0, u32::from_be_bytes)
    };
    StreamIdentity {
        ssrc: half(0),
        // below 2^15, as for the first ones (RFC 4568 §6.4)
        sequence: u16::try_from(half(4) & 0x7fff).unwrap_or(0),
        timestamp: half(8),
        seed: word(16),
    }
}

/// A tag no stream of an offer has yet, for its video line; the audio's is zero.
fn free_tag(offer: &SessionDescription) -> String {
    let taken = |tag: &str| offer.media.iter().any(|stream| stream.mid() == Some(tag));
    (1..=offer.media.len() + 1)
        .map(|tag| tag.to_string())
        .find(|tag| !taken(tag))
        .unwrap_or_default()
}

/// How a description this end wrote keys its live audio: by the handshake only where it wrote no
/// SDES line beside the fingerprint.
fn audio_shape(description: &SessionDescription) -> Shape {
    let Some(stream) = live_stream(description) else {
        return Shape::Clear;
    };
    if keying::wrote_crypto(stream) {
        Shape::Sdes
    } else if stream.attribute("fingerprint").is_some() {
        Shape::Dtls
    } else if keying::is_secure(&stream.proto) {
        Shape::Sdes
    } else {
        Shape::Clear
    }
}

/// What keys a running video stream, for the answer to a re-offer to keep.
#[derive(Debug, Default)]
struct InForce {
    /// Its SDES key, where the answer may repeat it.
    key: Option<(CryptoSuite, KeySalt)>,
    /// This end's role in its association, and the far end's fingerprints.
    #[cfg(feature = "dtls")]
    association: Option<(sipral_dtls::Role, Vec<String>)>,
}

impl InForce {
    fn of(stream: &VideoStream, moved: bool) -> Self {
        Self {
            // RFC 4568 §7.1.4: a stream described at another address or port starts under a new key
            key: keying::key_in_force(stream.keying()).filter(|_| !moved),
            #[cfg(feature = "dtls")]
            association: stream.association(),
        }
    }

    /// The `a=setup` that answers `offered`: the role in force while the association goes on (RFC
    /// 8842 §5.3), and a role for a new one where the offer asks for that, with another certificate
    /// or the role this end does not have.
    #[cfg(feature = "dtls")]
    fn setup(
        &self,
        offer: &SessionDescription,
        offered: &MediaDescription,
    ) -> Result<Setup, MediaError> {
        let theirs = super::setup_in(offer, Some(offered));
        let fingerprints = super::fingerprints_in(offer, Some(offered));
        self.association
            .as_ref()
            .filter(|(_, had)| crate::dtls::same_fingerprints(had, &fingerprints))
            .and_then(|(role, _)| crate::dtls::setup_to_keep(*role, theirs.as_deref()).ok())
            .map_or_else(
                || crate::dtls::setup_to_write(Party::Answerer, theirs.as_deref()),
                Ok,
            )
    }
}

impl MediaEngine {
    /// Add the call's video to an offer this end is about to send, after its audio.
    ///
    /// # Errors
    ///
    /// As [`MediaEngine::video_line`].
    pub(super) fn offer_video(
        &mut self,
        agent: &mut UserAgent,
        catalog: &CodecCatalog,
        (video, handed): (Option<CallVideo>, &mut Handed),
        beside: Beside<'_>,
        offer: &mut SessionDescription,
    ) -> Result<CallsVideo, MediaError> {
        let Some(video) = video else {
            return Ok(CallsVideo::default());
        };
        let given = Given {
            video,
            identity: numbers(agent),
        };
        let (line, ice) = self.video_line(catalog, (&given.video, handed), beside, offer)?;
        let at = offer
            .media
            .iter()
            .position(|stream| stream.media == AUDIO)
            .map_or(offer.media.len(), |audio| audio + 1);
        offer.media.insert(at, line);
        Ok(CallsVideo {
            invited: Some((given.video.clone(), ice.clone())),
            given: Some(given),
            offered: true,
            ice,
            ..CallsVideo::default()
        })
    }

    /// The video line of an offer, keyed where the call's audio is and running ICE where it does.
    ///
    /// # Errors
    ///
    /// [`MediaError::Ice`] for a socket ICE has no candidate for, as for the audio's.
    fn video_line(
        &mut self,
        catalog: &CodecCatalog,
        (video, handed): (&CallVideo, &mut Handed),
        beside: Beside<'_>,
        offer: &SessionDescription,
    ) -> Result<(MediaDescription, Option<LocalIce>), MediaError> {
        let dtls = beside.dtls;
        let policy = catalog.srtp();
        let (srtp, mux) = if policy.offers() {
            let keys = (!policy.wants_dtls() || policy.falls_back())
                .then(|| self.draw_offer_keys(catalog));
            let offered = catalog.offering(keys, dtls);
            (offered.srtp, offered.rtcp_mux)
        } else {
            let srtp = if audio_shape(offer) == Shape::Clear {
                SrtpSupport::None
            } else {
                // a far end that keyed the audio of a call whose policy would not have offered to
                SrtpSupport::Sdes(keying::offer_lines(self.draw_offer_keys(catalog)))
            };
            (srtp, catalog.capabilities().rtcp_mux)
        };
        let line = video::offer(video, catalog, (srtp, mux), offer.connection.as_ref());
        let mut line = super::fall_back(line, catalog, dtls);
        if let Some(audio) = live_stream(offer) {
            crate::webrtc::offer_beside(audio, &mut line, &free_tag(offer));
        }
        let ice = self.offer_video_ice((video, handed), beside, offer, &mut line)?;
        Ok((line, ice))
    }

    /// Add the video of a call that came in to what it is answered with: the answer to its offer,
    /// or, when it brought none, an offer.
    ///
    /// # Errors
    ///
    /// As [`MediaEngine::video_line`].
    pub(super) fn first_video(
        &mut self,
        agent: &mut UserAgent,
        (call, catalog): (CallHandle, &CodecCatalog),
        given: (Option<CallVideo>, &mut Handed),
        beside: Beside<'_>,
        offered: Option<&SessionDescription>,
        description: &mut SessionDescription,
    ) -> Result<CallsVideo, MediaError> {
        match offered {
            Some(offer) => {
                self.answer_video(agent, (call, catalog), given, beside, offer, description)
            }
            None => self.offer_video(agent, catalog, given, beside, description),
        }
    }

    /// Answer the offer's video, if this call was given a socket for it, in the place the answer
    /// refused it.
    ///
    /// # Errors
    ///
    /// As [`MediaEngine::video_line`].
    pub(super) fn answer_video(
        &mut self,
        agent: &mut UserAgent,
        (call, catalog): (CallHandle, &CodecCatalog),
        (video, handed): (Option<CallVideo>, &mut Handed),
        beside: Beside<'_>,
        offer: &SessionDescription,
        answer: &mut SessionDescription,
    ) -> Result<CallsVideo, MediaError> {
        let Some(video) = video else {
            return Ok(CallsVideo::default());
        };
        let numbered = (call, catalog);
        let taken = (&video, &mut *handed);
        let line = self.answer_video_line(numbered, taken, beside, offer, answer)?;
        if let Some((index, _)) = line {
            allow(agent, call, index, video.direction);
        } else {
            #[cfg(feature = "ice")]
            handed.video.undraw();
        }
        Ok(CallsVideo {
            given: Some(Given {
                video,
                identity: numbers(agent),
            }),
            ice: line.and_then(|(_, ice)| ice),
            // a far end may trickle before it is answered
            #[cfg(feature = "ice")]
            heard: self
                .calls
                .get(&call)
                .map(|managed| managed.video.heard.clone())
                .unwrap_or_default(),
            ..CallsVideo::default()
        })
    }

    /// The same for a re-offer in a call: what it was given stands, and a running stream repeats
    /// its key. A far end that starts its video on a call given none is reported, for the
    /// application to add its own ([`MediaEngine::add_video`]).
    ///
    /// What the video has of ICE once the answer is sent ([`MediaEngine::answered_video_ice`]).
    pub(super) fn answer_video_again(
        &mut self,
        agent: &mut UserAgent,
        (call, catalog): (CallHandle, &CodecCatalog),
        beside: Beside<'_>,
        offer: &SessionDescription,
        answer: &mut SessionDescription,
    ) -> Option<LocalIce> {
        let (given, ice) = self
            .calls
            .get(&call)
            .map(|managed| {
                let video = &managed.video;
                let given = video.given.as_ref().map(|given| given.video.clone());
                (given, video.ice.clone())
            })
            .unwrap_or_default();
        let Some(offered) = video::position(offer) else {
            return ice;
        };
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
            return None;
        };
        // a relay comes with a socket, and this one's was handed over with it, if at all
        let given = (&video, &mut Handed::nothing());
        match self.answer_video_line((call, catalog), given, beside, offer, answer) {
            Ok(Some((index, ice))) => {
                allow(agent, call, index, video.direction);
                ice
            }
            Ok(None) => None,
            // the line stays refused, and the rest of the answer stands
            Err(error) => {
                self.events
                    .push_back((call, MediaEvent::VideoFailed(error)));
                None
            }
        }
    }

    /// The answer to a re-offer has gone out with `ice` on its video. A far end that restarted may
    /// check under the new credentials before the exchange is complete here, so the running agent
    /// keeps those checks.
    pub(super) fn answered_video_ice(&mut self, call: CallHandle, ice: Option<LocalIce>) {
        let Some(managed) = self.calls.get_mut(&call) else {
            return;
        };
        #[cfg(feature = "ice")]
        if let (Some(before), Some(after)) = (&managed.video.ice, &ice)
            && before.credentials() != after.credentials()
            && let Some(held) = self.videos.get(&call)
        {
            video::lock(held).stream.expect_ice_restart(Some(after));
        }
        managed.video.change(|video| video.ice = ice);
    }

    /// Answer the first of the offer's video lines this end can take, and say which, and its ICE;
    /// the others stay refused, an RTP/SAVPF line beside its RTP/AVP twin among them.
    ///
    /// # Errors
    ///
    /// As [`MediaEngine::video_line`].
    fn answer_video_line(
        &mut self,
        (call, catalog): (CallHandle, &CodecCatalog),
        (video, handed): (&CallVideo, &mut Handed),
        beside: Beside<'_>,
        offer: &SessionDescription,
        answer: &mut SessionDescription,
    ) -> Result<Option<(usize, Option<LocalIce>)>, MediaError> {
        // a call without audio is not one this engine runs
        let Some(beside_it) = live_stream(answer).cloned() else {
            return Ok(None);
        };
        let audio = audio_shape(answer);
        let moved = self.video_moved(call);
        let in_force = self
            .videos
            .get(&call)
            .map(|held| InForce::of(&video::lock(held).stream, moved))
            .unwrap_or_default();
        let lines = offer.media.iter().enumerate();
        for (index, offered) in lines.filter(|(_, stream)| video::is_live(stream)) {
            let keyed = (&in_force, beside.dtls);
            let Some(keys) = self.video_keys(catalog, keyed, (offer, offered)) else {
                continue;
            };
            let here = (offer, offered, index);
            let given = (video, &mut *handed);
            let Some(ice) = self.answer_video_ice((call, catalog), given, beside, here, answer)?
            else {
                continue;
            };
            #[cfg(feature = "ice")]
            let known = self
                .video_answers_at(call, ice.local.as_ref().filter(|_| ice.said))
                .map(|address| CallVideo {
                    address,
                    public: None,
                    ..video.clone()
                });
            #[cfg(feature = "ice")]
            let video = known.as_ref().unwrap_or(video);
            let line = video::answer(
                video,
                catalog,
                (offer, offered),
                audio,
                (&keys, ice.said),
                answer.connection.as_ref(),
            );
            if let (Some(mut line), Some(refused)) = (line, answer.media.get_mut(index)) {
                crate::webrtc::name_beside(&beside_it, &mut line);
                #[cfg(feature = "ice")]
                ice.describe(&mut line, offer, offered);
                *refused = line;
                return Ok(Some((index, ice.local)));
            }
        }
        Ok(None)
    }

    /// What to key the answer to `offered` with, `None` where its keys are ones this end cannot
    /// answer: a handshake where the offer names a certificate and this end's policy has one, and
    /// SDES otherwise.
    fn video_keys(
        &mut self,
        catalog: &CodecCatalog,
        (in_force, dtls): (&InForce, Option<Keyed<'_>>),
        (offer, offered): (&SessionDescription, &MediaDescription),
    ) -> Option<Keys> {
        #[cfg(feature = "dtls")]
        if let Some(keyed) = dtls.filter(|_| {
            keying::is_secure(&offered.proto)
                && !super::fingerprints_in(offer, Some(offered)).is_empty()
        }) {
            let setup = in_force.setup(offer, offered).ok()?;
            return Some(Keys::Dtls(
                keyed.fingerprint.to_owned(),
                setup.name().to_owned(),
            ));
        }
        #[cfg(not(feature = "dtls"))]
        let _ = (dtls, offer);
        // RFC 4568 §7.1.2: a key of its own, never the audio's; one in force is repeated
        let key = keying::acceptable(offered, catalog.srtp_suites()).map(|line| {
            match in_force.key.as_ref() {
                Some((suite, key)) if *suite == line.suite => key.clone(),
                _ => draw_key_for(line.suite, &mut self.keys),
            }
        });
        let crypto = keying::answering(catalog, offered, key.as_ref()).ok()?;
        Some(crypto.map_or(Keys::Plain, Keys::Sdes))
    }

    /// Without the feature no line says anything of ICE.
    #[cfg(not(feature = "ice"))]
    #[allow(clippy::unused_self, clippy::unnecessary_wraps)]
    fn offer_video_ice(
        &self,
        _video: (&CallVideo, &mut Handed),
        _beside: Beside<'_>,
        _offer: &SessionDescription,
        _line: &mut MediaDescription,
    ) -> Result<Option<LocalIce>, MediaError> {
        Ok(None)
    }

    /// Without the feature no line says anything of ICE.
    #[cfg(not(feature = "ice"))]
    #[allow(clippy::unused_self, clippy::unnecessary_wraps)]
    fn answer_video_ice(
        &self,
        _call: (CallHandle, &CodecCatalog),
        _video: (&CallVideo, &mut Handed),
        _beside: Beside<'_>,
        _offered: (&SessionDescription, &MediaDescription, usize),
        _answer: &SessionDescription,
    ) -> Result<Option<LineIce>, MediaError> {
        Ok(Some(LineIce::default()))
    }

    /// Whether the next offer of the call gives its video another address.
    pub(super) fn video_moves(&self, call: CallHandle) -> bool {
        #[cfg(feature = "ice")]
        if self.video_moves.contains_key(&call) {
            return true;
        }
        self.video_moved(call)
    }

    /// Whether the call's video has an address its last description does not say
    /// ([`MediaEngine::move_video`]).
    fn video_moved(&self, call: CallHandle) -> bool {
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
            self.video_without_audio(call, now);
            return;
        };
        let (audio, heard) = {
            let audio = &share::lock(audio).session;
            (Shape::of(audio.plan().keying.as_ref()), audio.heard_slot())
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
        #[cfg(feature = "ice")]
        let coming = managed.video.offered && !offered;
        let version = local.origin.version;
        match video::settle(&managed.catalog, local, remote, audio) {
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
                #[cfg(feature = "ice")]
                if !coming {
                    self.let_go_video(call, now);
                }
                if self.close_video(call, now) {
                    // it does not come back by itself at the next offer with video in it
                    managed_video(&mut self.calls, call, CallsVideo::forget);
                    self.events.push_back((call, MediaEvent::VideoEnded));
                } else if offered {
                    managed_video(&mut self.calls, call, |video| video.offered = false);
                    self.events.push_back((call, MediaEvent::VideoRefused));
                }
            }
            Err(error) => self.fail_video(call, error, now),
        }
    }

    /// Both ends have described the call and its audio could not start: a video offered beside it
    /// does not start either, and whoever waits for it is told.
    #[cfg_attr(not(feature = "ice"), allow(unused_variables))]
    fn video_without_audio(&mut self, call: CallHandle, now: Instant) {
        let mut waited = false;
        if let Some(managed) = self.calls.get_mut(&call)
            && managed.remote.is_some()
            && managed
                .local
                .as_ref()
                .is_some_and(|local| video::position(local).is_some())
        {
            waited = core::mem::take(&mut managed.video.offered);
        }
        if waited {
            #[cfg(feature = "ice")]
            self.let_go_video(call, now);
            self.events.push_back((call, MediaEvent::VideoRefused));
        }
    }

    /// The call's video cannot start or go on: close it, forget what it was given, so that no later
    /// re-offer brings it back unasked, and say so. The audio goes on.
    fn fail_video(&mut self, call: CallHandle, error: MediaError, now: Instant) {
        self.close_video(call, now);
        #[cfg(feature = "ice")]
        self.let_go_video(call, now);
        managed_video(&mut self.calls, call, |video| {
            video.forget();
            video.leaving = true;
        });
        self.events
            .push_back((call, MediaEvent::VideoFailed(error)));
    }

    /// Offer without its video each call that still describes one that is over, so that the far end
    /// stops sending it. One in the middle of another change, or not up yet, is offered once it can
    /// be.
    pub(super) fn withdraw_videos(&mut self, agent: &mut UserAgent, now: Instant) {
        let leaving: Vec<(CallHandle, Option<(SessionDescription, usize)>)> = self
            .calls
            .iter()
            .filter(|(_, managed)| managed.video.leaving)
            .map(|(call, managed)| {
                // a video the far end refused is out of the call already
                let described = managed
                    .local
                    .as_ref()
                    .zip(managed.remote.as_ref())
                    .and_then(|(local, remote)| {
                        let index = video::position(local)?;
                        video::is_live(remote.media.get(index)?).then_some(index)
                    })
                    .filter(|_| managed.video.is_over());
                let offer = described.and_then(|index| Some((managed.offer_again().ok()?, index)));
                (*call, offer)
            })
            .collect();
        for (call, offer) in leaving {
            let offered = offer.map(|(offer, index)| {
                self.offer_changed(agent, call, offer, (index, Direction::Inactive), now)
            });
            if matches!(
                offered,
                Some(Err(MediaError::Signalling(
                    UaError::ChangeInProgress | UaError::CannotRenegotiate
                )))
            ) {
                continue;
            }
            managed_video(&mut self.calls, call, |video| {
                video.leaving = false;
                if let Some(Ok(version)) = offered {
                    video.withdrawn = Some(version);
                }
            });
        }
    }

    /// Whether `event` is what became of an offer without a video that is over: the application
    /// asked for no change, and is told of none that failed.
    pub(super) fn about_withdrawal(&mut self, event: &UaEvent) -> bool {
        match event {
            UaEvent::SessionChanged { call, local, .. } => {
                let version = local
                    .as_deref()
                    .and_then(|bytes| super::parse(bytes).ok())
                    .map(|described| described.origin.version);
                managed_video(&mut self.calls, *call, |video| {
                    video.withdrawn.take_if(|at| Some(*at) == version);
                });
                false
            }
            UaEvent::SessionChangeFailed { call, retry_in, .. } => {
                let mut ours = false;
                managed_video(&mut self.calls, *call, |video| {
                    ours = video.withdrawn.is_some();
                    if retry_in.is_none() {
                        video.withdrawn = None;
                    }
                });
                ours
            }
            _ => false,
        }
    }

    /// Report the streams that failed since the last time, a handshake that came to nothing among
    /// them. The thread that found out may be the one that runs the video, so this end looks.
    pub(super) fn video_failures(&mut self, now: Instant) {
        let failed: Vec<(CallHandle, MediaError)> = self
            .videos
            .iter()
            .filter_map(|(call, held)| Some((*call, video::lock(held).stream.take_failure()?)))
            .collect();
        for (call, error) in failed {
            match error {
                // the stream has stopped sending by itself, and a restart may find it a path again
                #[cfg(feature = "ice")]
                MediaError::IcePathLost => self
                    .events
                    .push_back((call, MediaEvent::VideoFailed(error))),
                _ => self.fail_video(call, error, now),
            }
        }
        #[cfg(feature = "ice")]
        for (call, held) in &self.videos {
            if video::lock(held).stream.take_regained() {
                self.events.push_back((*call, MediaEvent::VideoPathFound));
            }
        }
    }

    /// Open the call's video on what was settled, or have the running stream follow it.
    fn follow_video(&mut self, call: CallHandle, given: &Given, settled: Settled, now: Instant) {
        let direction = settled.plan.direction;
        #[cfg(feature = "ice")]
        if let Err(error) = self.follow_video_ice(call, settled.index, now) {
            return self.fail_video(call, error, now);
        }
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
                // a stream that moves between plain and keyed, or to another association, is another
                // one: the shares of the old one ended, and the application takes a new one
                let replaced = self.end_video(call, now);
                if replaced.is_some() {
                    self.events.push_back((call, MediaEvent::VideoEnded));
                }
                let opened = self.open_video(call, given, settled, replaced.as_ref(), now);
                #[cfg(feature = "ice")]
                if let Some(held) = replaced {
                    self.release_agent_of(call, &held, now);
                }
                opened.map(|()| MediaEvent::VideoStarted { direction })
            }
        };
        match event {
            Ok(event) => self.events.push_back((call, event)),
            Err(error) => self.fail_video(call, error, now),
        }
    }

    /// Open the call's video, in place of `replaced` where one ran: its path goes on, since ICE
    /// restarts only when a description says so.
    #[cfg_attr(not(feature = "ice"), allow(unused_variables))]
    fn open_video(
        &mut self,
        call: CallHandle,
        given: &Given,
        settled: Settled,
        replaced: Option<&video::Held>,
        now: Instant,
    ) -> Result<(), MediaError> {
        #[cfg(feature = "dtls")]
        let handshake = self.video_handshake(call, &settled, now)?;
        #[cfg(feature = "ice")]
        let ice = match replaced.and_then(|held| video::lock(held).stream.take_agent()) {
            Some(agent) => Some(agent),
            None => self.video_agent(call, given, &settled, now)?,
        };
        let managed = self.calls.get(&call).ok_or(MediaError::NoSuchCall)?;
        // the audio's own name, which is what lets a far end pair the two (RFC 3550 §6.5.1)
        let at = managed
            .public
            .or(managed.address)
            .unwrap_or(settled.plan.local);
        let cname = crate::session::cname(&managed.config, at.ip());
        let opening = Opening {
            cname: &cname,
            clock: self.clock,
            #[cfg(feature = "dtls")]
            handshake,
            now,
        };
        let mut given = given.clone();
        if replaced.is_some() {
            given.identity = numbers_after(&mut self.keys);
        }
        let mut stream = match VideoStream::open(&given, settled, opening) {
            Ok(stream) => stream,
            Err(error) => {
                #[cfg(feature = "ice")]
                if let Some(agent) = ice {
                    self.release_video_ice(call, agent, now);
                }
                return Err(error);
            }
        };
        #[cfg(feature = "ice")]
        stream.run_ice(ice);
        stream.start(now);
        self.videos.insert(call, video::hold(stream));
        #[cfg(feature = "ice")]
        self.replay_video_checks(call, given.video.address, now);
        Ok(())
    }

    /// The handshake the call's video is to be keyed by, an association of its own under the
    /// certificate the call named (`handshake_for` is the audio's).
    #[cfg(feature = "dtls")]
    fn video_handshake(
        &mut self,
        call: CallHandle,
        settled: &Settled,
        now: Instant,
    ) -> Result<Option<crate::dtls::Handshake>, MediaError> {
        let (Some(Keying::Dtls { fingerprints, .. }), Some(role)) =
            (settled.plan.keying.as_ref(), settled.role)
        else {
            return Ok(None);
        };
        let identity = self.identity_for(Some(call), now)?;
        let managed = self.calls.get(&call).ok_or(MediaError::NoSuchCall)?;
        let profiles = crate::dtls::profiles(managed.catalog.srtp_suites())?;
        let keys = &mut self.keys;
        crate::dtls::Handshake::in_role(&identity, fingerprints, role, profiles, keys, now)
            .map(Some)
    }

    /// Close the call's video, if it runs, saying so to the far end ([`VideoStream::goodbye`]) and
    /// giving its relay back. Whether it ran.
    pub(super) fn close_video(&mut self, call: CallHandle, now: Instant) -> bool {
        let ended = self.end_video(call, now);
        // last, since the goodbyes may have used the relay
        #[cfg(feature = "ice")]
        {
            if let Some(held) = &ended {
                self.release_agent_of(call, held, now);
            }
            self.forget_video_move(call);
        }
        ended.is_some()
    }

    /// The same, for the stream that takes its place.
    fn end_video(&mut self, call: CallHandle, now: Instant) -> Option<video::Held> {
        let held = self.videos.remove(&call)?;
        let mut slot = video::lock(&held);
        for bye in slot.stream.goodbye(now) {
            self.video_farewell(call, bye);
        }
        slot.end();
        drop(slot);
        Some(held)
    }

    /// Queue one of the last datagrams of a call's video for [`MediaEngine::poll_video`], dropping
    /// the oldest past [`FAREWELL_CEILING`].
    fn video_farewell(&mut self, call: CallHandle, datagram: VideoDatagram) {
        if self.video_farewells.len() >= FAREWELL_CEILING {
            self.video_farewells.pop_front();
        }
        self.video_farewells.push_back((call, datagram));
    }

    /// Tell the call's video whether this end holds the call.
    pub(super) fn hold_video(&mut self, call: CallHandle, holding: bool, now: Instant) {
        if let Some(held) = self.videos.get(&call) {
            video::lock(held).stream.set_holding(holding, now);
        }
    }

    /// The far end refused the offer that changed the call's video.
    pub(super) fn video_change_refused(&mut self, call: CallHandle, now: Instant) {
        #[cfg(feature = "ice")]
        self.video_restart_refused(call);
        #[cfg(not(feature = "ice"))]
        let _ = now;
        let mut refused = false;
        managed_video(&mut self.calls, call, |video| {
            refused = core::mem::take(&mut video.offered);
            video.asked = None;
        });
        if refused {
            #[cfg(feature = "ice")]
            self.let_go_video(call, now);
            self.events.push_back((call, MediaEvent::VideoRefused));
        }
    }

    /// A fresh key for the call's video beside the audio's (`fresh_key_line`), under the tag and
    /// suite it runs with.
    /// `false` where it has none.
    pub(super) fn fresh_video_key(
        &mut self,
        call: CallHandle,
        offer: &mut SessionDescription,
    ) -> bool {
        let agreed =
            self.videos
                .get(&call)
                .and_then(|held| match video::lock(held).stream.keying() {
                    Some(Keying::Sdes { local, .. }) => Some((local.tag, local.suite)),
                    _ => None,
                });
        let Some((tag, suite)) = agreed else {
            return false;
        };
        let Some(stream) = video::position(offer).and_then(|index| offer.media.get_mut(index))
        else {
            return false;
        };
        let line = CryptoPolicy::new(tag, suite, draw_key_for(suite, &mut self.keys))
            .to_crypto()
            .attribute();
        replace_keys(stream, vec![line]);
        true
    }

    /// Write the call's video line at the addresses it has once the offer has gone, for a call that
    /// moves ([`MediaEngine::readdress`]).
    pub(super) fn readdress_video(&self, call: CallHandle, offer: &mut SessionDescription) {
        let Some(index) = video::position(offer) else {
            return;
        };
        let given = self
            .calls
            .get(&call)
            .and_then(|managed| managed.video.given.as_ref());
        let Some(video) = given.map(|given| given.video.clone()) else {
            return;
        };
        #[cfg(feature = "ice")]
        let video = match self.video_moves.get(&call) {
            Some(next) => CallVideo {
                address: next.address,
                public: next.public,
                ..video
            },
            None => video,
        };
        let session = offer.connection.clone();
        if let Some(stream) = offer.media.get_mut(index) {
            stream.port = video.described().port();
            video::connect(stream, &video, session.as_ref());
        }
    }

    /// How the call's video is protected, for [`MediaEngine::encryption`].
    pub(super) fn video_encryption(&self, call: CallHandle) -> Option<StreamEncryption> {
        let slot = video::lock(self.videos.get(&call)?);
        let encrypted = slot.stream.is_encrypted();
        let key_exchange = slot.stream.keying().map(|keying| match keying {
            Keying::Sdes { .. } => SrtpKeying::Sdes,
            Keying::Dtls { .. } => SrtpKeying::Dtls,
        });
        Some(StreamEncryption {
            media: sipral_core::sdp::video::VIDEO,
            encrypted,
            key_exchange,
            suite: slot.stream.suite(),
            // no keys come of a certificate the signalling did not name
            authenticated: encrypted && key_exchange == Some(SrtpKeying::Dtls),
            awaiting_keys: slot.stream.is_awaiting_keys(),
        })
    }

    pub(super) fn video_timeout(&mut self, now: Instant) {
        if self.videos_by_share {
            return;
        }
        for held in self.videos.values() {
            video::lock(held).stream.handle_timeout(now);
        }
        self.video_failures(now);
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
                [own, stream.engine_deadline()].into_iter().flatten().min()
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
        managed.video.change(change);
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
    /// last datagrams of videos that ended. A relay whose call waits for its answer is kept alive
    /// through `MediaEngine::poll_waiting_transmit`, as the audio's is.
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
    /// [`MediaError::VideoRunning`] for one that has video; `MediaError::Ice` for a socket ICE has
    /// no candidate for, in a call that runs it; [`MediaError::KeysWouldTravelInClear`] as for the
    /// call itself; [`MediaError::Signalling`], mainly
    /// [`UaError::ChangeInProgress`](crate::UaError::ChangeInProgress).
    pub fn add_video(
        &mut self,
        agent: &mut UserAgent,
        call: CallHandle,
        video: CallVideo,
        now: Instant,
    ) -> Result<(), MediaError> {
        self.add_video_handed(agent, call, (video, &mut Handed::nothing()), now)
    }

    /// Like [`MediaEngine::add_video`], with a TURN relay for the video as
    /// [`CallMedia::video_relay`](crate::CallMedia::video_relay). One that was not used comes back
    /// from [`MediaEngine::poll_returned_relay`], after an error too.
    ///
    /// # Errors
    ///
    /// As [`MediaEngine::add_video`].
    #[cfg(feature = "ice")]
    pub fn add_video_with_relay(
        &mut self,
        agent: &mut UserAgent,
        call: CallHandle,
        mut video: CallVideo,
        relay: crate::Relay,
        now: Instant,
    ) -> Result<(), MediaError> {
        let mut handed = Handed {
            video: HandedVideo::of(Some(&mut video), Some(relay)),
            ..Handed::nothing()
        };
        let added = self.add_video_handed(agent, call, (video, &mut handed), now);
        self.hand_back(handed);
        added
    }

    fn add_video_handed(
        &mut self,
        agent: &mut UserAgent,
        call: CallHandle,
        (video, handed): (CallVideo, &mut Handed),
        now: Instant,
    ) -> Result<(), MediaError> {
        let managed = self.calls.get(&call).ok_or(MediaError::NoSuchCall)?;
        let catalog = managed.catalog.clone();
        let mut offer = managed.offer_again()?;
        if self.videos.contains_key(&call) || video::position(&offer).is_some() {
            return Err(MediaError::VideoRunning);
        }
        #[cfg(feature = "ice")]
        let audio_ice = managed.ice.clone();
        #[cfg(not(feature = "ice"))]
        let audio_ice = None;
        let direction = video.direction;
        let dtls = self.dtls_lines(&catalog, Side::Offering, None, Some(call), now)?;
        let beside = Beside::of(dtls.as_ref(), audio_ice.as_ref(), now);
        let given = (&video, &mut *handed);
        let (line, ice) = self.video_line(&catalog, given, beside, &offer)?;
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
        self.offer_changed(agent, call, offer, (index, direction), now)?;
        if in_clear {
            self.mark_keys_in_clear(call, now);
        }
        #[cfg(feature = "dtls")]
        {
            let named = self.named(dtls.is_some());
            if let Some(managed) = self.calls.get_mut(&call) {
                managed.dtls_identity = managed.dtls_identity.take().or(named);
            }
        }
        #[cfg(feature = "ice")]
        self.keep_video_agent(call, &mut handed.video, now);
        let identity = numbers(agent);
        managed_video(&mut self.calls, call, |was| {
            was.forget();
            was.given = Some(Given { video, identity });
            was.offered = true;
            was.ice = ice;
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
        let version = self.offer_changed(agent, call, offer, (index, direction), now)?;
        managed_video(&mut self.calls, call, |was| {
            was.asked = Some((version, direction));
        });
        Ok(())
    }

    /// Take the video out of a call and leave its audio: [`MediaEvent::VideoEnded`] once the far
    /// end agrees. One this end answered and that has not started yet does not start, and goes as
    /// soon as the call can be changed, with no event. On a call whose video the far end refused,
    /// it only takes back what the call was given, so that a video the far end adds later is not
    /// answered; nothing is sent.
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
            && managed.video.given.is_some()
        {
            managed.video.given = None;
            managed.video.invited = None;
            managed.video.leaving = true;
            #[cfg(feature = "ice")]
            self.let_go_video(call, now);
            self.withdraw_videos(agent, now);
            return Ok(());
        }
        let (mut offer, index) = self.described_video(call)?;
        offer.leave_out(|at, _| at == index);
        self.offer_changed(agent, call, offer, (index, Direction::Inactive), now)?;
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
        &mut self,
        agent: &mut UserAgent,
        call: CallHandle,
        mut offer: SessionDescription,
        (index, direction): (usize, Direction),
        now: Instant,
    ) -> Result<u64, MediaError> {
        let managed = self.calls.get_mut(&call).ok_or(MediaError::NoSuchCall)?;
        offer.origin.version = managed.version.saturating_add(1);
        for stream in &mut offer.media {
            stream.offer_roles_again();
        }
        let version = agent.change_stream(call, &offer.to_bytes(), index, direction, now)?;
        // the far end's own offer may cross this one, and its answer is another description
        managed.version = version;
        Ok(version)
    }

    /// Give the call's video another socket, for the [`MediaEngine::readdress`] about to move the
    /// call: its re-INVITE then describes both. `public` as in
    /// [`CallVideo::public`](crate::CallVideo). Pictures leave from the new socket at once, whatever
    /// the far end answers.
    ///
    /// A video that runs ICE stays where it is until that re-INVITE goes, which offers a restart of
    /// its own agent as [`MediaEngine::readdress`] does of the audio's. One not moved before a
    /// `readdress` keeps its socket and its path.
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
        #[cfg(feature = "ice")]
        if self.video_runs_ice(call) {
            let next = NextSocket {
                address,
                public,
                relay: None,
            };
            self.move_video_next(call, next);
            return Ok(());
        }
        let managed = self.calls.get_mut(&call).ok_or(MediaError::NoSuchCall)?;
        let video = managed.video.video_mut().ok_or(MediaError::NoVideo)?;
        video.address = address;
        video.public = public;
        if let Some(held) = self.videos.get(&call) {
            video::lock(held).stream.set_local(address);
        }
        Ok(())
    }

    /// Like [`MediaEngine::move_video`], with a TURN relay allocated for the new socket, as
    /// [`CallMedia::video_relay`](crate::CallMedia::video_relay). One that was not used comes back
    /// from [`MediaEngine::poll_returned_relay`]: at once for a video without ICE and after an
    /// error, else with the offer that had no use for it.
    ///
    /// # Errors
    ///
    /// As [`MediaEngine::move_video`].
    #[cfg(feature = "ice")]
    pub fn move_video_with_relay(
        &mut self,
        call: CallHandle,
        (address, public): (SocketAddr, Option<SocketAddr>),
        relay: crate::Relay,
    ) -> Result<(), MediaError> {
        let public = public.or_else(|| relay.mapped());
        if self.video_runs_ice(call) {
            let next = NextSocket {
                address,
                public,
                relay: Some(crate::relay::Kept::new(relay, &mut self.keys)),
            };
            self.move_video_next(call, next);
            return Ok(());
        }
        self.return_relay(Some(relay));
        self.move_video(call, address, public)
    }

    /// Hand in a datagram that arrived on `local`, a call's video socket or the port after it.
    /// `false` when no call's video took it.
    ///
    /// Where a proxy forked the call, the branches share the socket and each takes its own far
    /// end's. A check that arrives before the answer it belongs to is kept for the stream to come.
    ///
    /// A thread that holds the call's [`VideoShare`] can hand it to the stream itself.
    pub fn receive_video(
        &mut self,
        local: SocketAddr,
        from: SocketAddr,
        datagram: &[u8],
        now: Instant,
    ) -> bool {
        // the branches of a forked call share a socket: the one whose far end this comes from
        let nearest = self
            .videos
            .iter()
            .filter(|(call, _)| {
                self.calls
                    .get(call)
                    .is_some_and(|managed| managed.video.is_at(local))
            })
            .map(|(_, held)| (video::lock(held).stream.distance_of(from, datagram), held))
            .min_by_key(|(distance, _)| *distance)
            .map(|(distance, held)| (distance, Arc::clone(held)));
        #[cfg(feature = "ice")]
        if nearest.as_ref().is_none_or(|(distance, _)| *distance > 0)
            && (self.keep_video_check((local, from), nearest.is_none(), datagram, now)
                || self.receive_waiting(local, from, datagram, now))
        {
            return true;
        }
        nearest.is_some_and(|(_, held)| video::lock(&held).stream.receive(datagram, from, now))
    }

    /// The next datagram any call's video has to send, and from which call. Loop until `None`, at
    /// the times [`MediaEngine::poll_timeout`] gives. A call that ended still says its RTCP BYE
    /// here, and gives its relay back; one still to be answered keeps the relay alive.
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
        #[cfg(feature = "ice")]
        if let Some(waiting) = self.poll_waiting_video() {
            return Some(waiting);
        }
        self.videos.iter().find_map(|(call, held)| {
            video::lock(held)
                .stream
                .poll_transmit(now)
                .map(|datagram| (*call, datagram))
        })
    }
}
