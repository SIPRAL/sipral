// SPDX-License-Identifier: AGPL-3.0-only OR LicenseRef-Sipral-Commercial
// Copyright (c) 2026 Sipral

//! One end of the calls the video probes place: its endpoint, and each call's
//! sockets, camera and ledger.

use std::net::{IpAddr, SocketAddr};
use std::rc::Rc;
use std::sync::atomic::{AtomicU8, Ordering};
use std::time::{Duration, Instant};

use sipral::{
    Account, AccountId, CallHandle, CallMedia, CallVideo, CodecCatalog, Direction, EndpointConfig,
    Event, MediaConfig, MediaEvent, Rate, Relays, UaEvent, VideoEvent, VideoFormat,
};

use super::ledger::{Ledger, Reel, Sent};
use super::{BIT_RATE, Line, PICTURE, Sockets, WEBRTC_DATAGRAM};
use crate::audio::Media;
use crate::{Endpoint, catalog, run_folded, uri};

/// Every end of a run is bound with these, and its own number in the first
/// octet (`main.rs`'s `tests::endpoint_identity_constants_are_distinct`).
pub(crate) const SEED: u8 = 28;
pub(crate) const MEDIA_SEED: u8 = 72;

/// How many ends this run has bound.
static BOUND: AtomicU8 = AtomicU8::new(0);

/// What an end is told of itself before it is bound.
#[derive(Clone, Copy)]
pub(super) struct Terms<'a> {
    pub(super) ip: IpAddr,
    pub(super) user: &'a str,
    /// The server the end registers at: its domain, its address and the
    /// password. `None` for an end that is called and calls directly.
    pub(super) server: Option<(&'a str, SocketAddr, &'a str)>,
    pub(super) line: Line,
}

/// Whether pictures leave, and which goes next.
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
enum Rolling {
    Off,
    /// A first picture is offered, and not taken yet.
    Waiting,
    On,
    /// The one picture that pushes the last of the film out, then nothing.
    Pushing,
}

/// A camera that shows a film: twenty-five pictures a second, over and over,
/// and from its first keyframe whenever one is asked for.
struct Camera {
    rolling: Rolling,
    next: usize,
    due: Instant,
    /// Pictures still to send before it stops by itself.
    left: Option<u32>,
    marked: bool,
    refused: Option<String>,
}

/// Keyframes asked of this end, over RTCP or by SIP INFO, and those by INFO.
#[derive(Clone, Copy, Default, Debug)]
pub(super) struct Asked {
    pub(super) total: u32,
    pub(super) by_info: u32,
}

/// One call.
pub(super) struct Leg {
    pub(super) call: CallHandle,
    pub(super) sockets: Sockets,
    camera: Camera,
    /// What this end sent.
    pub(super) ledger: Ledger,
    pub(super) confirmed: Option<Instant>,
    /// Which way its video may flow, while it has one.
    pub(super) video: Option<Direction>,
    /// Re-INVITEs agreed, by either end.
    pub(super) changes: u32,
    pub(super) asked: Asked,
    /// What the stream last told the encoder to aim for.
    pub(super) bit_rate: Option<u32>,
    pub(super) ended: bool,
    /// When anything last came to the video's sockets.
    pub(super) heard: Instant,
}

impl Leg {
    /// Show the film from its start, `count` pictures of it or until told to
    /// stop, from when the call takes the first.
    pub(super) fn roll(&mut self, count: Option<u32>, now: Instant) {
        self.camera = Camera {
            rolling: Rolling::Waiting,
            next: 0,
            due: now,
            left: count,
            marked: false,
            refused: None,
        };
    }

    /// Stop after one picture more, which pushes out the last.
    pub(super) const fn stop(&mut self) {
        if matches!(self.camera.rolling, Rolling::On) {
            self.camera.rolling = Rolling::Pushing;
        } else {
            self.camera.rolling = Rolling::Off;
        }
    }

    pub(super) fn is_rolling(&self) -> bool {
        self.camera.rolling != Rolling::Off
    }

    /// Why the call does not take a first picture, while it does not.
    pub(super) fn refused(&self) -> Option<&str> {
        self.camera.refused.as_deref()
    }

    /// Send the next picture at once, as the one captured with the sound's
    /// mark.
    pub(super) const fn mark(&mut self, now: Instant) {
        self.camera.marked = true;
        self.camera.due = now;
    }

    /// Go on from the film's first picture, a keyframe.
    pub(super) const fn begin_again(&mut self) {
        self.camera.next = 0;
    }

    /// Give the call's video other sockets: where they are.
    fn change_sockets(&mut self) -> Result<SocketAddr, String> {
        self.sockets = Sockets::bind(self.sockets.local.ip())?;
        Ok(self.sockets.local)
    }

    fn shoot(&mut self, endpoint: &Endpoint, reel: &Reel, now: Instant) -> Result<(), String> {
        let camera = &mut self.camera;
        if camera.rolling == Rolling::Off || now < camera.due {
            return Ok(());
        }
        let push = camera.rolling == Rolling::Pushing;
        // not the picture a showing starts with: one the server never gives on
        // would be taken for it when the next showing's arrives
        let index = if push { 1 } else { camera.next };
        let taken = endpoint
            .engine
            .video(self.call)
            .ok_or_else(|| "the call has no video".to_owned())
            .and_then(|share| {
                share
                    .with(|stream| stream.send_frame(reel.picture(index), now))
                    .map_err(|why| format!("the video is out of reach: {why:?}"))?
                    .map_err(|why| why.to_string())
            });
        if let Err(why) = taken {
            if camera.rolling == Rolling::Waiting {
                camera.refused = Some(why);
                return Ok(());
            }
            return Err(format!("picture {index} was not taken: {why}"));
        }
        self.ledger.went(Sent {
            index,
            at: now,
            marked: std::mem::take(&mut camera.marked),
            push,
        });
        camera.refused = None;
        if camera.rolling == Rolling::Waiting {
            camera.due = now;
        }
        // a loop that fell behind does not send what it missed all at once
        camera.due = (camera.due + PICTURE).max(now + PICTURE / 2);
        if push {
            camera.rolling = Rolling::Off;
            return Ok(());
        }
        camera.rolling = Rolling::On;
        camera.next = (index + 1) % reel.len().max(1);
        camera.left = camera.left.map(|left| left.saturating_sub(1));
        if camera.left == Some(0) {
            camera.rolling = Rolling::Pushing;
        }
        Ok(())
    }
}

/// A whole picture that arrived.
pub(super) struct Picture {
    /// Which of the end's calls it came on.
    pub(super) leg: usize,
    pub(super) data: Vec<u8>,
    pub(super) keyframe: bool,
    pub(super) arrived: Instant,
    /// When the stream says to show it.
    pub(super) shown: Instant,
}

pub(super) struct End {
    pub(super) endpoint: Endpoint,
    pub(super) account: AccountId,
    pub(super) catalog: CodecCatalog,
    pub(super) reel: Rc<Reel>,
    /// What its calls' video may be: the film's own format unless a probe
    /// says otherwise.
    pub(super) formats: Vec<VideoFormat>,
    ip: IpAddr,
    /// Whether the calls this end answers are given video.
    pub(super) with_video: bool,
    pub(super) registered: bool,
    pub(super) legs: Vec<Leg>,
    /// What happened to the calls' video, for a failure to tell.
    pub(super) story: Vec<String>,
    /// The TURN servers this end has relays on, for a probe of those
    /// ([`super::relayed`]), each with the relays no call holds.
    pub(super) relays: Vec<Relays>,
    /// Sockets of this end's that no call is on: bound for one to move to, or
    /// left by one, with a relay to keep or to give back.
    pub(super) spare: Vec<Sockets>,
}

impl End {
    /// Bind an end on a socket of its own, and register it if it has a server.
    pub(super) fn bind(terms: &Terms<'_>, reel: Rc<Reel>, now: Instant) -> Result<Self, String> {
        let mut config = EndpointConfig::default();
        // two streams described with ICE and DTLS are past RFC 3261 §18.1.1's
        // 1300 bytes, and this harness opens no TCP
        config.datagram_limit.max_datagram_bytes = WEBRTC_DATAGRAM;
        let number = BOUND.fetch_add(1, Ordering::Relaxed);
        let numbered = |seed: u8| {
            let mut pattern = [seed; 32];
            if let Some(first) = pattern.first_mut() {
                *first = number;
            }
            run_folded(pattern)
        };
        let mut endpoint = Endpoint::bind_with(
            config,
            numbered(SEED),
            numbered(MEDIA_SEED),
            SocketAddr::new(terms.ip, 0),
            catalog(),
            now,
        )?;
        // one caller places every call here, and faster than a person does
        endpoint.agent.limit_invites(Rate::unlimited());
        let account = if let Some((domain, remote, pass)) = terms.server {
            let account = endpoint.account(terms.user, pass, domain, remote)?;
            let _ = endpoint.agent.register(account, now);
            account
        } else {
            let identity = uri(&format!("sip:{}@{}", terms.user, endpoint.local))?;
            endpoint.agent.add_account(Account::unregistered(
                identity.clone(),
                identity,
                endpoint.transport,
                endpoint.local,
            ))
        };
        let catalog = terms.line.catalog(&mut endpoint, account)?;
        Ok(Self {
            endpoint,
            account,
            catalog,
            formats: vec![reel.kind().format()],
            reel,
            ip: terms.ip,
            with_video: true,
            registered: terms.server.is_none(),
            legs: Vec::new(),
            story: Vec::new(),
            relays: Vec::new(),
            spare: Vec::new(),
        })
    }

    fn video_at(&self, at: SocketAddr) -> CallVideo {
        CallVideo::new(at, self.formats.clone())
    }

    /// Place or answer a call with sockets of its own, its audio's beside its
    /// RTCP's so that the far end's reports arrive.
    pub(super) fn open(
        &mut self,
        video: bool,
        now: Instant,
        act: impl FnOnce(&mut Endpoint, SocketAddr, CallMedia) -> Result<CallHandle, String>,
    ) -> Result<CallHandle, String> {
        let mut audio = Sockets::bind(self.ip)?;
        let mut sockets = Sockets::bind(self.ip)?;
        let mut media = CallMedia::new(self.catalog.clone(), MediaConfig::default());
        if video {
            media = media.video(self.video_at(sockets.local));
        }
        if !self.relays.is_empty() {
            media = media
                .relay(self.first_relay(&mut audio)?)
                .video_relay(self.first_relay(&mut sockets)?);
        }
        let call = act(&mut self.endpoint, audio.local, media)?;
        let through = std::mem::take(&mut audio.through);
        let mut audio = Media::beside(audio.rtp, audio.rtcp, now);
        audio.confine(&through);
        self.endpoint.media.insert(call, audio);
        self.legs.push(Leg {
            call,
            sockets,
            camera: Camera {
                rolling: Rolling::Off,
                next: 0,
                due: now,
                left: None,
                marked: false,
                refused: None,
            },
            ledger: Ledger::default(),
            confirmed: None,
            video: None,
            changes: 0,
            asked: Asked::default(),
            bit_rate: None,
            ended: false,
            heard: now,
        });
        Ok(call)
    }

    /// Offer this end's video on a call that has none.
    pub(super) fn add_video(&mut self, leg: usize, now: Instant) -> Result<(), String> {
        let leg = self.legs.get(leg).ok_or("no such call")?;
        let (call, video) = (leg.call, self.video_at(leg.sockets.local));
        self.endpoint
            .engine
            .add_video(&mut self.endpoint.agent, call, video, now)
            .map_err(|why| format!("cannot add video: {why}"))
    }

    /// Give a call other sockets, its audio's and its video's, and offer it
    /// there.
    pub(super) fn move_call(&mut self, leg: usize, now: Instant) -> Result<(), String> {
        let ip = self.ip;
        let leg = self.legs.get_mut(leg).ok_or("no such call")?;
        let video = leg.change_sockets()?;
        let audio = Sockets::bind(ip)?;
        let at = audio.local;
        self.endpoint
            .media
            .get_mut(&leg.call)
            .ok_or("the call has no audio")?
            .move_to(audio.rtp, audio.rtcp);
        let Endpoint { engine, agent, .. } = &mut self.endpoint;
        engine
            .move_video(leg.call, video, None)
            .and_then(|()| engine.readdress(agent, leg.call, at, None, now))
            .map_err(|why| format!("cannot offer the call at {at}: {why}"))
    }

    /// Take a call's sockets away and tell nobody, as a NAT that changes its
    /// ports does: nothing arrives at the new ones, and what leaves them
    /// comes from an address the far end does not know.
    pub(super) fn cut(&mut self, leg: usize) -> Result<(), String> {
        let audio = Sockets::bind(self.ip)?;
        let leg = self.legs.get_mut(leg).ok_or("no such call")?;
        leg.change_sockets()?;
        self.endpoint
            .media
            .get_mut(&leg.call)
            .ok_or("the call has no audio")?
            .move_to(audio.rtp, audio.rtcp);
        Ok(())
    }

    pub(super) fn audible(&self, leg: usize) -> u32 {
        self.legs
            .get(leg)
            .and_then(|leg| self.endpoint.media.get(&leg.call))
            .map_or(0, |media| media.heard().audible)
    }

    /// Drop the calls that ended, their sockets with them.
    pub(super) fn sweep(&mut self) {
        let Self { legs, endpoint, .. } = self;
        legs.retain(|leg| {
            if leg.ended {
                endpoint.media.remove(&leg.call);
            }
            !leg.ended
        });
    }

    /// One turn of everything this end runs, and the pictures it took.
    pub(super) fn turn(&mut self, now: Instant) -> Result<Vec<Picture>, String> {
        for event in self.endpoint.pump(now) {
            self.on_event(&event, now)?;
        }
        self.endpoint.run_media(now);
        self.endpoint.timers(now);
        self.endpoint.flush();
        let engine = &mut self.endpoint.engine;
        for leg in &mut self.legs {
            let heard = &mut leg.heard;
            leg.sockets.read(|local, from, datagram| {
                *heard = now;
                if !super::relayed::takes(&mut self.relays, (local, from), datagram, now) {
                    engine.receive_video(local, from, datagram, now);
                }
            });
        }
        for leg in &mut self.legs {
            leg.shoot(&self.endpoint, &self.reel, now)?;
        }
        if !self.relays.is_empty() {
            self.run_relays(now);
        }
        while let Some((call, sent)) = self.endpoint.engine.poll_video(now) {
            let leg = self.legs.iter().find(|leg| leg.call == call);
            let own = leg.map(|leg| &leg.sockets);
            if let Some(sockets) = self
                .spare
                .iter()
                .find(|spare| spare.is_at(sent.local))
                .or(own)
            {
                sockets.write(sent.local, sent.destination, &sent.payload);
            }
        }
        Ok(self.take_pictures())
    }

    fn take_pictures(&mut self) -> Vec<Picture> {
        let mut pictures = Vec::new();
        for (at, leg) in self.legs.iter_mut().enumerate() {
            let Some(share) = self.endpoint.engine.video(leg.call) else {
                continue;
            };
            let _ = share.with(|stream| {
                while let Some(event) = stream.poll_event() {
                    match event {
                        VideoEvent::Frame { frame, arrived } => pictures.push(Picture {
                            leg: at,
                            shown: stream.shown_at(frame.timestamp, arrived),
                            keyframe: frame.keyframe,
                            data: frame.data,
                            arrived,
                        }),
                        VideoEvent::KeyframeRequested => {
                            leg.asked.total += 1;
                            leg.camera.next = 0;
                        }
                        VideoEvent::BitRate(told) => leg.bit_rate = Some(told),
                        _ => {}
                    }
                }
            });
        }
        pictures
    }

    fn on_event(&mut self, event: &Event, now: Instant) -> Result<(), String> {
        match event {
            Event::Signalling(UaEvent::Registered { .. }) => self.registered = true,
            Event::Signalling(UaEvent::RegistrationFailed { status, .. }) => {
                return Err(format!("the registration was refused {status:?}"));
            }
            Event::Signalling(UaEvent::IncomingCall { call, .. }) => {
                let call = *call;
                let video = self.with_video;
                self.open(video, now, |endpoint, local, media| {
                    endpoint
                        .engine
                        .answer_with(&mut endpoint.agent, call, local, media, now)
                        .map(|()| call)
                        .map_err(|why| format!("cannot answer: {why}"))
                })?;
            }
            Event::Signalling(signal) => self.on_signal(signal, now),
            Event::Media { call, event } => return self.on_media(*call, event, now),
            _ => {}
        }
        Ok(())
    }

    fn on_signal(&mut self, event: &UaEvent, now: Instant) {
        let (UaEvent::CallConfirmed { call, .. }
        | UaEvent::SessionChanged { call, .. }
        | UaEvent::SessionChangeFailed { call, .. }
        | UaEvent::PictureRequested { call, .. }
        | UaEvent::CallEnded { call, .. }) = event
        else {
            return;
        };
        let Some(leg) = self.legs.iter_mut().find(|leg| leg.call == *call) else {
            return;
        };
        match event {
            UaEvent::CallConfirmed { .. } => leg.confirmed = Some(now),
            UaEvent::SessionChanged { .. } => leg.changes += 1,
            UaEvent::SessionChangeFailed { status, .. } => self
                .story
                .push(format!("a re-INVITE was refused {status:?}")),
            UaEvent::PictureRequested { .. } => leg.asked.by_info += 1,
            UaEvent::CallEnded { reason, .. } => {
                leg.ended = true;
                leg.camera.rolling = Rolling::Off;
                self.story.push(format!("a call ended {reason}"));
            }
            _ => {}
        }
    }

    fn on_media(
        &mut self,
        call: CallHandle,
        event: &MediaEvent,
        now: Instant,
    ) -> Result<(), String> {
        let Some(at) = self.legs.iter().position(|leg| leg.call == call) else {
            return Ok(());
        };
        let video = match event {
            MediaEvent::VideoStarted { direction } => {
                if let Some(share) = self.endpoint.engine.video(call) {
                    let _ = share.with(|stream| stream.set_bit_rate(BIT_RATE, now));
                }
                Some(*direction)
            }
            MediaEvent::VideoChanged { direction } => Some(*direction),
            MediaEvent::VideoEnded => None,
            MediaEvent::VideoOffered => {
                self.story.push(format!("{event:?}"));
                return self.add_video(at, now);
            }
            MediaEvent::VideoFailed(why) => return Err(format!("the video failed: {why}")),
            MediaEvent::Failed(why) => return Err(format!("the audio failed: {why}")),
            MediaEvent::VideoRefused => {
                self.story.push(format!("{event:?}"));
                return Ok(());
            }
            _ => return Ok(()),
        };
        self.story.push(format!("{event:?}"));
        if let Some(leg) = self.legs.get_mut(at) {
            leg.video = video;
        }
        Ok(())
    }
}

/// How long an unanswered wait of a probe lasts: well past the ten seconds a
/// loaded machine needs over its own loopback.
pub(super) const PATIENCE: Duration = Duration::from_secs(20);
