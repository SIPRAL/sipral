// SPDX-License-Identifier: AGPL-3.0-only OR LicenseRef-Sipral-Commercial
// Copyright (c) 2026 Sipral

//! `--video-relay <turn> <other turn> [seconds]`: a call whose audio and video
//! reach the far end through relays alone, moved from one TURN server to
//! another and back.
//!
//! The near end lets nothing cross its sockets but what goes to and comes from
//! the two servers, as on a network that blocks the rest, so a relay that is
//! missing or gone is a call without a picture.
//!
//! - The call comes up through relays on the first server.
//! - Its sockets stay and it is offered with relays on the second: the ones on
//!   the first server are nobody's any more and have to go back at once, each
//!   by a Refresh of lifetime zero (RFC 8656 §8) the server answers.
//! - The video is given a new socket with a relay on the first server, and the
//!   offer that takes it there waits for `seconds`: longer than the server
//!   keeps an allocation nobody refreshes, while the film goes on where it is.
//! - Then the offer goes, and the call has to come up through the relay that
//!   waited; the ones on the second server go back.
//! - At the end of the call the last ones do.
//!
//! `SIPRAL_TURN_USER` and `SIPRAL_TURN_PASSWORD` are the credential on both.
//! `scripts/lab.sh video` reads the servers' own logs beside this: as many
//! allocations deleted as made, on each.
//!
//! # What fails it
//!
//! A path that does not go through the server it should, a picture missing or
//! changed once the path is there, silence, or a relay not given back within
//! the wait.

use std::net::SocketAddr;
use std::rc::Rc;
use std::time::{Duration, Instant};

use sipral::{Relay, RelayEvent, Relays};

use super::end::{End, PATIENCE};
use super::ledger::Reel;
use super::meeting::{Meeting, Place, Through};
use super::{Kind, Line, Sockets};

/// The film shown after each step: two seconds.
const PICTURES: u32 = 50;
/// Past the ten minutes an allocation lasts unless it is asked for longer
/// (RFC 8656 §3.2).
const WAITING: u32 = 660;
/// Pictures a second.
const RATE: u32 = 25;

pub(super) fn run(args: &[String]) -> Result<u32, String> {
    let usage = "which servers: <turn address:port> <other turn address:port> [seconds]";
    let [first, second, rest @ ..] = args else {
        return Err(usage.to_owned());
    };
    let server = |text: &String| {
        let (name, port) = text.rsplit_once(':').ok_or(usage)?;
        let port = port.parse().map_err(|_| usage)?;
        crate::resolve(name, port).ok_or_else(|| format!("cannot resolve {text}"))
    };
    let servers = [server(first)?, server(second)?];
    let seconds = match rest.first() {
        Some(text) => text.parse().map_err(|_| format!("{text} is no number"))?,
        None => WAITING,
    };
    let reel = Rc::new(Reel::load(Kind::H264)?);
    let what = "a call moved from one TURN server to another and back";
    Ok(super::verdict(what, relayed(servers, seconds, &reel)))
}

fn relayed(servers: [SocketAddr; 2], seconds: u32, reel: &Rc<Reel>) -> Result<String, String> {
    let credential = |name: &str| std::env::var(name).map_err(|_| format!("{name} is not set"));
    let user = credential("SIPRAL_TURN_USER")?;
    let password = credential("SIPRAL_TURN_PASSWORD")?;
    let [first, second] = servers;
    let place = Place::Direct;
    let mut meeting = Meeting::open(&place, Through::Echo, Line::WebRtc, reel)?;
    let engine = &mut meeting.near.endpoint.engine;
    let relays = servers.map(|server| engine.relays(server, &user, &password));
    meeting.near.relays = relays.into();
    let leg = meeting.call(true)?;
    through(&mut meeting, leg, first)?;

    // the same sockets, relays on the other server
    let (audio, video) = meeting.near.at(leg)?;
    meeting.near.divert(leg, second)?;
    let taken = meeting.allocate(second, &[audio, video])?;
    let started = Instant::now();
    meeting.near.offer(leg, taken, (audio, video))?;
    meeting.near.divert(leg, first)?;
    let back = given_back(&mut meeting, first, started)?;
    through(&mut meeting, leg, second)?;

    // a socket for the video to go to, with a relay that waits for the offer
    let next = meeting.near.spare_sockets()?;
    let waiting = meeting.allocate(first, &[next])?.pop().ok_or("no relay")?;
    let call = meeting.near.legs.get(leg).ok_or("the call is gone")?.call;
    let engine = &mut meeting.near.endpoint.engine;
    engine
        .move_video_with_relay(call, (next, None), waiting)
        .map_err(|why| format!("cannot move the video to {next}: {why}"))?;
    let sides = meeting.sides();
    meeting.film(sides, leg, seconds.max(1) * RATE)?;

    // the offer, and the audio with it
    let beside = meeting.near.spare_sockets()?;
    let relay = meeting.allocate(first, &[beside])?;
    let started = Instant::now();
    meeting.near.offer(leg, relay, (beside, next))?;
    meeting.near.take_sockets(leg, beside, next)?;
    let again = given_back(&mut meeting, second, started)?;
    through(&mut meeting, leg, first)?;

    let started = Instant::now();
    meeting.end_calls()?;
    meeting.until("the last relays given back", PATIENCE, |this, _| {
        Ok(!this.near.gives_back(first))
    })?;
    let last = started.elapsed();
    meeting.close(&place)?;
    Ok(format!(
        "relays left on {first} given back in {} ms, those on {second} in {} ms, the last ones in \
         {} ms; one waited {seconds} s for its offer and carried the call",
        back.as_millis(),
        again.as_millis(),
        last.as_millis()
    ))
}

/// See that both streams go through `server`, and show the film and hear the
/// tone over it: the far end knows the near one by a relayed address there.
fn through(this: &mut Meeting, leg: usize, server: SocketAddr) -> Result<(), String> {
    let mut last = [None; 2];
    let found = this.until("a path for each stream", PATIENCE, |this, _| {
        last = this.far.as_mut().ok_or("no far end")?.peers(leg)?;
        let there = |peer: &Option<SocketAddr>| peer.is_some_and(|peer| peer.ip() == server.ip());
        Ok(last.iter().all(there))
    });
    found.map_err(|why| format!("{why}: the audio and the video go to {last:?}, not {server}"))?;
    let sides = this.sides();
    this.warm_up(sides, leg)?;
    this.film(sides, leg, PICTURES)?;
    this.listen(leg)
}

/// Wait until the relays the near end's call leaves on `server` have gone: how
/// long after `started` the last one went.
fn given_back(
    this: &mut Meeting,
    server: SocketAddr,
    started: Instant,
) -> Result<Duration, String> {
    this.until("a relay on its way back", PATIENCE, |this, _| {
        Ok(this.near.gives_back(server))
    })?;
    this.until("the relays given back", PATIENCE, |this, _| {
        Ok(!this.near.gives_back(server))
    })?;
    Ok(started.elapsed())
}

/// Whether a server's answer to one of `relays` arrived.
pub(super) fn takes(
    relays: &mut [Relays],
    (local, from): (SocketAddr, SocketAddr),
    datagram: &[u8],
    now: Instant,
) -> bool {
    relays
        .iter_mut()
        .any(|relays| relays.receive(local, from, datagram, now))
}

impl Meeting {
    /// Relays on `server` for sockets of the near end's, allocated while its
    /// call goes on.
    fn allocate(&mut self, server: SocketAddr, at: &[SocketAddr]) -> Result<Vec<Relay>, String> {
        let now = Instant::now();
        let relays = self.near.for_server(server)?;
        for local in at {
            relays.allocate(*local, now);
        }
        let mut taken = Vec::new();
        self.until("a relay", PATIENCE, |this, _| {
            let relays = this.near.for_server(server)?;
            if let Some(RelayEvent::Failed { failure, .. }) = relays.poll_event() {
                return Err(format!("{server} gave no relay: {failure}"));
            }
            for local in at.iter().skip(taken.len()) {
                let Some(relay) = relays.take(*local) else {
                    return Ok(false);
                };
                taken.push(relay);
            }
            Ok(true)
        })?;
        Ok(taken)
    }
}

impl End {
    fn servers(&self) -> Vec<SocketAddr> {
        self.relays.iter().map(Relays::server).collect()
    }

    fn for_server(&mut self, server: SocketAddr) -> Result<&mut Relays, String> {
        self.relays
            .iter_mut()
            .find(|relays| relays.server() == server)
            .ok_or_else(|| format!("no relays on {server}"))
    }

    /// Whether a relay of `server` that no call holds is still on a socket here.
    fn gives_back(&self, server: SocketAddr) -> bool {
        let relays = self.relays.iter().find(|relays| relays.server() == server);
        relays.is_some_and(|relays| self.sockets().any(|sockets| relays.holds(sockets)))
    }

    /// Where this end's sockets are: its calls' and the spare ones.
    fn sockets(&self) -> impl Iterator<Item = SocketAddr> {
        let video = self.legs.iter().map(|leg| leg.sockets.local);
        let audio = self.legs.iter().filter_map(|leg| self.audio_at(leg.call));
        video
            .chain(audio)
            .chain(self.spare.iter().map(|spare| spare.local))
    }

    fn audio_at(&self, call: sipral::CallHandle) -> Option<SocketAddr> {
        let port = self.endpoint.media.get(&call)?.port().ok()?;
        Some(SocketAddr::new(self.endpoint.local.ip(), port))
    }

    /// Where a call's audio and its video are.
    fn at(&self, leg: usize) -> Result<(SocketAddr, SocketAddr), String> {
        let leg = self.legs.get(leg).ok_or("no such call")?;
        let audio = self.audio_at(leg.call).ok_or("the call has no audio")?;
        Ok((audio, leg.sockets.local))
    }

    /// Where the audio and the video of a call go by the path ICE chose.
    fn peers(&mut self, leg: usize) -> Result<[Option<SocketAddr>; 2], String> {
        let call = self.legs.get(leg).ok_or("the call is gone")?.call;
        let engine = &mut self.endpoint.engine;
        let audio = engine.session(call).and_then(|session| session.ice_path());
        let video = engine
            .video(call)
            .and_then(|share| share.with(|stream| stream.ice_path()).ok()?);
        Ok([audio, video].map(|path| path.map(|(_, peer)| peer)))
    }

    /// A relay on the first server for a socket no call has yet, which reaches
    /// the servers alone from here on.
    pub(super) fn first_relay(&mut self, sockets: &mut Sockets) -> Result<Relay, String> {
        sockets.through = self.servers();
        let relays = self.relays.first_mut().ok_or("no TURN server")?;
        let started = Instant::now();
        relays.allocate(sockets.local, started);
        loop {
            let now = Instant::now();
            while let Some(sent) = relays.poll_transmit() {
                sockets.write(sent.local, sent.destination, &sent.payload);
            }
            sockets.read(|local, from, datagram| {
                relays.receive(local, from, datagram, now);
            });
            if let Some(relay) = relays.take(sockets.local) {
                return Ok(relay);
            }
            if now > started + PATIENCE {
                return Err(format!("{} gave no relay", relays.server()));
            }
            if relays.poll_timeout().is_some_and(|due| due <= now) {
                relays.handle_timeout(now);
            }
            std::thread::sleep(Duration::from_millis(1));
        }
    }

    /// Sockets no call is on yet: where they are.
    fn spare_sockets(&mut self) -> Result<SocketAddr, String> {
        let mut sockets = Sockets::bind(self.endpoint.local.ip())?;
        sockets.through = self.servers();
        let at = sockets.local;
        self.spare.push(sockets);
        Ok(at)
    }

    /// Offer the call at `audio` and `video`, with the last of `relays` for
    /// the video if there are two, and the first for the audio.
    fn offer(
        &mut self,
        leg: usize,
        mut relays: Vec<Relay>,
        (audio, video): (SocketAddr, SocketAddr),
    ) -> Result<(), String> {
        let call = self.legs.get(leg).ok_or("no such call")?.call;
        let (engine, agent) = (&mut self.endpoint.engine, &mut self.endpoint.agent);
        if relays.len() > 1
            && let Some(relay) = relays.pop()
        {
            engine
                .move_video_with_relay(call, (video, None), relay)
                .map_err(|why| format!("cannot move the video to {video}: {why}"))?;
        }
        let relay = relays.pop().ok_or("no relay for the audio")?;
        engine
            .readdress_with_relay(agent, call, (audio, None), relay, Instant::now())
            .map_err(|why| format!("cannot offer the call at {audio}: {why}"))
    }

    /// What `server` sends the call's audio is an answer to a relay's own
    /// requests from here on.
    fn divert(&mut self, leg: usize, server: SocketAddr) -> Result<(), String> {
        let call = self.legs.get(leg).ok_or("no such call")?.call;
        let media = self.endpoint.media.get_mut(&call);
        media.ok_or("the call has no audio")?.intercept(&[server]);
        Ok(())
    }

    /// Put a call on two of the spare sockets, its own spare from here on.
    fn take_sockets(
        &mut self,
        leg: usize,
        audio: SocketAddr,
        video: SocketAddr,
    ) -> Result<(), String> {
        let mut spare = |at| {
            let place = self.spare.iter().position(|spare| spare.local == at);
            place.map(|place| self.spare.swap_remove(place))
        };
        let (audio, video) = spare(audio).zip(spare(video)).ok_or("no such sockets")?;
        let leg = self.legs.get_mut(leg).ok_or("no such call")?;
        let mut left = vec![std::mem::replace(&mut leg.sockets, video)];
        let ip = self.endpoint.local.ip();
        let media = self.endpoint.media.get_mut(&leg.call);
        let media = media.ok_or("the call has no audio")?;
        media.intercept(&[]);
        let port = media.port()?;
        if let (rtp, Some(rtcp)) = media.move_to(audio.rtp, audio.rtcp) {
            let mut sockets = Sockets::of(rtp, rtcp, SocketAddr::new(ip, port));
            sockets.through = audio.through;
            left.push(sockets);
        }
        self.spare.append(&mut left);
        Ok(())
    }

    /// Carry what the relays no call holds have to say, and take in what
    /// arrives for them.
    pub(super) fn run_relays(&mut self, now: Instant) {
        let mut audio = Vec::new();
        for (call, ended) in self.legs.iter().map(|leg| (leg.call, leg.ended)) {
            let Some(local) = self.audio_at(call) else {
                continue;
            };
            audio.push((call, local));
            let Some(media) = self.endpoint.media.get_mut(&call) else {
                continue;
            };
            let arrived = if ended {
                media.take_late()
            } else {
                media.take_intercepted()
            };
            for (from, datagram) in arrived {
                takes(&mut self.relays, (local, from), &datagram, now);
            }
        }
        let engine = &mut self.endpoint.engine;
        for sockets in &mut self.spare {
            sockets.read(|local, from, datagram| {
                if !takes(&mut self.relays, (local, from), datagram, now) {
                    engine.receive_video(local, from, datagram, now);
                }
            });
        }
        while let Some(relay) = engine.poll_releasing_relay() {
            let server = relay.server();
            if let Some(relays) = self.relays.iter_mut().find(|it| it.server() == server) {
                relays.see_off(relay);
            }
        }
        while let Some(relay) = engine.poll_returned_relay() {
            self.story
                .push(format!("a relay on {} came back unused", relay.server()));
        }
        for relays in &mut self.relays {
            if relays.poll_timeout().is_some_and(|due| due <= now) {
                relays.handle_timeout(now);
            }
            while let Some(sent) = relays.poll_transmit() {
                let video = self.legs.iter().map(|leg| &leg.sockets);
                let mut sockets = self.spare.iter().chain(video);
                if let Some(sockets) = sockets.find(|sockets| sockets.is_at(sent.local)) {
                    sockets.write(sent.local, sent.destination, &sent.payload);
                    continue;
                }
                let call = audio.iter().find(|(_, local)| *local == sent.local);
                if let Some(media) = call.and_then(|(call, _)| self.endpoint.media.get(call)) {
                    media.send(sent.destination, &sent.payload);
                }
            }
        }
    }
}
