// SPDX-License-Identifier: AGPL-3.0-only OR LicenseRef-Sipral-Commercial
// Copyright (c) 2026 Sipral

//! How the ends of a video probe meet: one end and a server's echo, two ends
//! and a server that bridges them, or two ends with nothing between them. The
//! probes run in terms of what each end sent and what arrived, whichever.

use std::net::{IpAddr, Ipv4Addr, SocketAddr};
use std::rc::Rc;
use std::time::{Duration, Instant};

use sipral::{OutgoingCall, Uri};

use super::end::{End, PATIENCE, Terms};
use super::ledger::{Ledger, Reel, Sent};
use super::{ASTERISK_ECHO, FREESWITCH_VIDEO_ECHO, Kind, Line};
use crate::{resolve, route_to, uri};

/// The extension of both servers that rings the second account
/// (`interop/asterisk/extensions.conf`, `interop/freeswitch/lab.xml`).
const BRIDGE: &str = "9019";
/// How long after a call is up its picture is left to find its way: a server
/// starts its echo or its bridge only once it has answered.
const SETTLING: Duration = Duration::from_millis(500);
/// How long the last of the first pictures is waited for before they are shown
/// again: many times what the slowest server holds one.
const UNSHOWN: Duration = Duration::from_secs(3);
/// Audible frames that say the sound is there: half a second of them.
const AUDIBLE: u32 = 25;

/// Where a probe's calls go.
#[derive(Clone, PartialEq, Eq, Debug)]
pub(super) enum Place {
    /// Two ends of this binary, one calling the other.
    Direct,
    Server {
        name: String,
        remote: SocketAddr,
    },
}

/// What a server does with a probe's call.
#[derive(Clone, Copy, PartialEq, Eq)]
pub(super) enum Through {
    Echo,
    Bridge,
}

impl Place {
    /// Read `direct` or `<server>:<port>`, and give back what follows.
    ///
    /// # Errors
    /// When it is neither, or the name has no address.
    pub(super) fn read(args: &[String]) -> Result<(Self, &[String]), String> {
        let (at, rest) = args
            .split_first()
            .ok_or("where to: direct, or <server>:<port>")?;
        if at == "direct" {
            return Ok((Self::Direct, rest));
        }
        let (name, port) = at
            .rsplit_once(':')
            .and_then(|(name, port)| Some((name, port.parse().ok()?)))
            .ok_or_else(|| format!("{at} is neither direct nor <server>:<port>"))?;
        let remote = resolve(name, port).ok_or_else(|| format!("cannot resolve {at}"))?;
        let name = name.to_owned();
        Ok((Self::Server { name, remote }, rest))
    }

    pub(super) fn is_freeswitch(&self) -> bool {
        matches!(self, Self::Server { name, .. } if name == "freeswitch")
    }

    /// The accounts of the calling end and of the one it reaches.
    fn users(&self, line: Line) -> (&'static str, &'static str) {
        if self.is_freeswitch() {
            return ("labuser-caller", "labuser-callee");
        }
        let near = match line {
            Line::Plain => "labuser-video",
            Line::Sdes => "labuser-video-srtp",
            Line::Dtls => "labuser-video-dtls",
            Line::WebRtc => "labuser-video-webrtc",
        };
        (near, "labuser-video-callee")
    }

    fn extension(&self, through: Through) -> &'static str {
        match through {
            Through::Bridge => BRIDGE,
            Through::Echo if self.is_freeswitch() => FREESWITCH_VIDEO_ECHO,
            Through::Echo => ASTERISK_ECHO,
        }
    }
}

impl std::fmt::Display for Place {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::Direct => f.write_str("two ends, nothing between them"),
            Self::Server { name, .. } => write!(f, "at {name}"),
        }
    }
}

/// Which end something happened at.
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub(super) enum Side {
    Near,
    Far,
}

/// A picture that arrived as one that was sent.
#[derive(Clone, Copy)]
pub(super) struct Shown {
    pub(super) side: Side,
    pub(super) sent: Sent,
    pub(super) keyframe: bool,
    pub(super) arrived: Instant,
    pub(super) at: Instant,
}

pub(super) struct Meeting {
    pub(super) near: End,
    /// The other end, unless a server echoes the call.
    pub(super) far: Option<End>,
    target: Uri,
    to: SocketAddr,
    /// What arrived in the last turn.
    pub(super) shown: Vec<Shown>,
    ending: bool,
}

impl Meeting {
    /// Bind the ends and have them registered where there is a server.
    pub(super) fn open(
        place: &Place,
        through: Through,
        line: Line,
        reel: &Rc<Reel>,
    ) -> Result<Self, String> {
        let now = Instant::now();
        let pass = std::env::var("SIPRAL_PASS").unwrap_or_else(|_| "labpass".to_owned());
        let (user, other) = place.users(line);
        let bind = |user, server, line, ip| {
            let terms = Terms {
                ip,
                user,
                server,
                line,
            };
            End::bind(&terms, Rc::clone(reel), now)
        };
        let (near, far, target, to) = match place {
            Place::Direct => {
                // RFC 8445 §5.1.1.1: a loopback address is no candidate
                let ip = if line == Line::WebRtc {
                    route_to(SocketAddr::from(([192, 0, 2, 1], 9)))
                } else {
                    IpAddr::V4(Ipv4Addr::LOCALHOST)
                };
                let near = bind("near", None, line, ip)?;
                let far = bind("far", None, line, ip)?;
                let to = far.endpoint.local;
                (near, Some(far), format!("sip:far@{to}"), to)
            }
            Place::Server { name, remote } => {
                let ip = route_to(*remote);
                // FreeSWITCH keeps its accounts under its own address
                let domain = if place.is_freeswitch() {
                    remote.ip().to_string()
                } else {
                    name.clone()
                };
                let server = Some((domain.as_str(), *remote, pass.as_str()));
                let near = bind(user, server, line, ip)?;
                let far = match through {
                    Through::Echo => None,
                    Through::Bridge => Some(bind(other, server, Line::Plain, ip)?),
                };
                let extension = place.extension(through);
                (near, far, format!("sip:{extension}@{domain}"), *remote)
            }
        };
        let mut this = Self {
            near,
            far,
            target: uri(&target)?,
            to,
            shown: Vec::new(),
            ending: false,
        };
        this.until("the registration", PATIENCE, |this, _| {
            Ok(this.ends().all(|end| end.registered))
        })?;
        Ok(this)
    }

    pub(super) fn ends(&self) -> impl Iterator<Item = &End> {
        std::iter::once(&self.near).chain(self.far.as_ref())
    }

    pub(super) fn ends_mut(&mut self) -> impl Iterator<Item = &mut End> {
        std::iter::once(&mut self.near).chain(self.far.as_mut())
    }

    /// The end whose pictures arrive at `side`.
    pub(super) const fn sender_to(&mut self, side: Side) -> &mut End {
        match (side, self.far.as_mut()) {
            (Side::Near, Some(far)) => far,
            _ => &mut self.near,
        }
    }

    /// The sides pictures arrive at.
    pub(super) const fn sides(&self) -> &'static [Side] {
        if self.far.is_some() {
            &[Side::Near, Side::Far]
        } else {
            &[Side::Near]
        }
    }

    pub(super) fn ledger(&mut self, side: Side, leg: usize) -> Result<&mut Ledger, String> {
        self.sender_to(side)
            .legs
            .get_mut(leg)
            .map(|leg| &mut leg.ledger)
            .ok_or_else(|| "the call is gone".to_owned())
    }

    /// One turn of both ends; what arrived is in [`Meeting::shown`].
    fn turn(&mut self, now: Instant) -> Result<(), String> {
        self.shown.clear();
        let mut arrived = Vec::new();
        for picture in self.near.turn(now)? {
            arrived.push((Side::Near, picture));
        }
        if let Some(far) = &mut self.far {
            arrived.extend(far.turn(now)?.into_iter().map(|it| (Side::Far, it)));
        }
        for (side, picture) in arrived {
            let reel = Rc::clone(&self.near.reel);
            let ledger = self.ledger(side, picture.leg)?;
            if let Some(sent) = ledger.came(&reel, &picture.data) {
                self.shown.push(Shown {
                    side,
                    sent,
                    keyframe: picture.keyframe,
                    arrived: picture.arrived,
                    at: picture.shown,
                });
            }
        }
        if !self.ending && self.ends().any(|end| end.legs.iter().any(|leg| leg.ended)) {
            return Err("a call ended by itself".to_owned());
        }
        Ok(())
    }

    /// Run both ends until `done` says so.
    ///
    /// # Errors
    /// What went wrong at either end, or that `what` did not happen in
    /// `limit`; with what the calls' video went through.
    pub(super) fn until(
        &mut self,
        what: &str,
        limit: Duration,
        mut done: impl FnMut(&mut Self, Instant) -> Result<bool, String>,
    ) -> Result<(), String> {
        let start = Instant::now();
        let outcome = loop {
            let now = Instant::now();
            match self.turn(now).and_then(|()| done(self, now)) {
                Ok(false) if now.saturating_duration_since(start) > limit => {
                    break Err(format!("{what} did not happen in {limit:?}"));
                }
                Ok(false) => {}
                Ok(true) => break Ok(()),
                Err(why) => break Err(why),
            }
            let read = Instant::now();
            let mut came = false;
            for end in self.ends_mut() {
                came |= end.endpoint.read_sip(read);
            }
            if !came {
                std::thread::sleep(Duration::from_millis(2));
            }
        };
        outcome.map_err(|why| self.told(&why))
    }

    /// `why`, and what the calls' video went through at each end.
    fn told(&self, why: &str) -> String {
        let story: Vec<String> = self.ends().map(|end| end.story.join(", ")).collect();
        let refused = self
            .ends()
            .flat_map(|end| end.legs.iter().filter_map(super::end::Leg::refused))
            .next()
            .map_or_else(String::new, |refused| {
                format!("; no picture left: {refused}")
            });
        format!("{why}{refused} [{}]", story.join(" | "))
    }

    /// Run both ends for `span`.
    pub(super) fn carry(&mut self, span: Duration) -> Result<(), String> {
        let start = Instant::now();
        self.until("", span + PATIENCE, |_, now| {
            Ok(now.saturating_duration_since(start) >= span)
        })
    }

    /// Place a call, with video or without: which of the calls it is.
    pub(super) fn place(&mut self, video: bool) -> Result<usize, String> {
        let now = Instant::now();
        let (target, to, account) = (self.target.clone(), self.to, self.near.account);
        self.near.open(video, now, |endpoint, local, media| {
            let outgoing = OutgoingCall::new(target).to_address(endpoint.transport, to);
            endpoint
                .engine
                .place_with(&mut endpoint.agent, account, outgoing, local, media, now)
                .map_err(|why| format!("cannot place the call: {why}"))
        })?;
        Ok(self.near.legs.len() - 1)
    }

    /// Whether the call is up at both ends, its video with it if it has any.
    pub(super) fn is_up(&self, leg: usize, video: bool) -> bool {
        self.ends().all(|end| {
            end.legs
                .get(leg)
                .is_some_and(|leg| leg.confirmed.is_some() && (!video || leg.video.is_some()))
        })
    }

    /// Place a call and wait for it to be up.
    pub(super) fn call(&mut self, video: bool) -> Result<usize, String> {
        let leg = self.place(video)?;
        let what = if video { "a call with video" } else { "a call" };
        self.until(what, PATIENCE, |this, _| Ok(this.is_up(leg, video)))?;
        self.carry(SETTLING)?;
        Ok(leg)
    }

    pub(super) fn roll(&mut self, sides: &[Side], leg: usize, count: Option<u32>) {
        let now = Instant::now();
        for side in sides {
            if let Some(leg) = self.sender_to(*side).legs.get_mut(leg) {
                leg.roll(count, now);
            }
        }
    }

    /// Show the film until a picture has arrived at each of `sides`, and
    /// count from there: a server drops what comes before its echo or its
    /// bridge has started, which [`super::first`] measures.
    ///
    /// A picture lost there leaves the end it was for waiting for a keyframe,
    /// and a camera that has stopped has none to give: it is shown again, as
    /// one that never stopped would have gone on, and the run says so.
    pub(super) fn warm_up(&mut self, sides: &[Side], leg: usize) -> Result<(), String> {
        let start = Instant::now();
        loop {
            for side in sides {
                self.ledger(*side, leg)?.start_over();
            }
            self.roll(sides, leg, None);
            self.until("the first picture", PATIENCE, |this, _| {
                let mut all = true;
                for side in sides {
                    all &= this.ledger(*side, leg)?.arrived > 0;
                }
                Ok(all)
            })?;
            for side in sides {
                if let Some(leg) = self.sender_to(*side).legs.get_mut(leg) {
                    leg.stop();
                }
            }
            let stopped = Instant::now();
            let mut whole = false;
            self.until("", PATIENCE, |this, now| {
                whole = this.is_shown(sides, leg)?;
                Ok(whole || now.saturating_duration_since(stopped) > UNSHOWN)
            })?;
            if whole {
                break;
            }
            let lost = self.unshown(sides, leg)?;
            if start.elapsed() > PATIENCE {
                return Err(self.told(&format!("the first pictures did not all arrive: {lost}")));
            }
            println!("        the first pictures are shown again: {lost}");
        }
        for side in sides {
            self.ledger(*side, leg)?.start_over();
        }
        Ok(())
    }

    /// What has not arrived at each of `sides`, and the keyframes asked for.
    fn unshown(&mut self, sides: &[Side], leg: usize) -> Result<String, String> {
        let mut said = Vec::new();
        for side in sides {
            let sender = self.sender_to(*side).legs.get(leg);
            let sender = sender.ok_or("the call is gone")?;
            said.push(format!(
                "at the {side:?} end {}, {} keyframes asked for in the call",
                sender.ledger.told(),
                sender.asked.total
            ));
        }
        Ok(said.join("; "))
    }

    /// Whether every picture towards `sides` has gone and arrived.
    fn is_shown(&mut self, sides: &[Side], leg: usize) -> Result<bool, String> {
        for side in sides {
            let sender = self.sender_to(*side).legs.get_mut(leg);
            let sender = sender.ok_or("the call is gone")?;
            if sender.is_rolling() || sender.ledger.waiting() > 0 {
                return Ok(false);
            }
        }
        Ok(true)
    }

    /// Whether every picture towards every side arrived, late ones excused.
    pub(super) fn judge(&mut self, leg: usize, now: Instant) -> Result<(), String> {
        for side in self.sides() {
            self.ledger(*side, leg)?
                .judge(now, PATIENCE)
                .map_err(|why| format!("at the {side:?} end, {why}"))?;
        }
        Ok(())
    }

    /// Show `count` pictures towards each of `sides`, all of which have to
    /// arrive as they were sent.
    pub(super) fn film(&mut self, sides: &[Side], leg: usize, count: u32) -> Result<(), String> {
        for side in sides {
            self.ledger(*side, leg)?.start_over();
        }
        self.roll(sides, leg, Some(count));
        self.until(
            "the end of the film",
            PATIENCE * 2 + super::PICTURE * count,
            {
                |this, now| {
                    this.judge(leg, now)?;
                    this.is_shown(sides, leg)
                }
            },
        )
    }

    /// Hear half a second of the tone at every end.
    pub(super) fn listen(&mut self, leg: usize) -> Result<(), String> {
        let before: Vec<u32> = self.ends().map(|end| end.audible(leg)).collect();
        self.until(
            "half a second of sound at every end",
            PATIENCE,
            |this, _| {
                Ok(this
                    .ends()
                    .zip(&before)
                    .all(|(end, before)| end.audible(leg) >= before + AUDIBLE))
            },
        )
    }

    /// Hang every call up, and wait for both ends to have.
    pub(super) fn end_calls(&mut self) -> Result<(), String> {
        self.ending = true;
        let now = Instant::now();
        let End { endpoint, legs, .. } = &mut self.near;
        for leg in legs.iter().filter(|leg| !leg.ended) {
            endpoint
                .agent
                .hangup(leg.call, now)
                .map_err(|why| format!("cannot hang up: {why}"))?;
        }
        self.until("the end of the calls", PATIENCE, |this, _| {
            Ok(this.ends().all(|end| end.legs.iter().all(|leg| leg.ended)))
        })
    }

    /// Hang every call up, and forget them once both ends have.
    pub(super) fn hang_up(&mut self) -> Result<(), String> {
        self.end_calls()?;
        // the goodbyes of their video go with the turn after
        self.carry(Duration::ZERO)?;
        self.ends_mut().for_each(End::sweep);
        self.ending = false;
        Ok(())
    }

    /// Hang up and give the registrations back.
    pub(super) fn close(mut self, place: &Place) -> Result<(), String> {
        self.hang_up()?;
        if *place != Place::Direct {
            for end in self.ends_mut() {
                crate::join::give_back(&mut end.endpoint, end.account);
            }
        }
        Ok(())
    }
}

/// The films of a probe that runs with each codec.
pub(super) const KINDS: [Kind; 2] = [Kind::H264, Kind::Vp8];

#[cfg(test)]
mod tests {
    use super::super::ledger::tests::synthetic;
    use super::*;

    #[test]
    fn a_place_is_two_ends_or_a_server_and_its_port() {
        let args = |text: &str| text.split(' ').map(str::to_owned).collect::<Vec<_>>();
        let given = args("direct 20");
        let (place, rest) = Place::read(&given).unwrap();
        assert_eq!((place, rest), (Place::Direct, &args("20")[..]));
        let given = args("127.0.0.1:5060");
        let (place, rest) = Place::read(&given).unwrap();
        assert!(rest.is_empty() && !place.is_freeswitch());
        assert_eq!(place.extension(Through::Echo), ASTERISK_ECHO);
        assert!(Place::read(&args("127.0.0.1")).is_err());
        assert!(Place::read(&[]).is_err());
    }

    /// Two ends over the loopback: the film whole both ways and the tone at
    /// both, then a picture the far end never sent.
    #[test]
    fn a_film_crosses_between_two_ends_and_a_strange_picture_fails_it() {
        let reel = Rc::new(synthetic(60));
        let mut meeting = Meeting::open(&Place::Direct, Through::Echo, Line::Plain, &reel).unwrap();
        let leg = meeting.call(true).unwrap();
        let sides = meeting.sides();
        meeting.warm_up(sides, leg).unwrap();
        meeting.film(sides, leg, 30).unwrap();
        for side in sides {
            let ledger = meeting.ledger(*side, leg).unwrap();
            assert_eq!((ledger.sent, ledger.arrived), (30, 30));
        }
        meeting.listen(leg).unwrap();

        let strange = synthetic(120).picture(110).to_vec();
        let ledger = meeting.ledger(Side::Near, leg).unwrap();
        ledger.start_over();
        assert_eq!(ledger.came(&reel, &strange), None);
        let why = meeting.judge(leg, Instant::now()).unwrap_err();
        assert!(why.contains("changed"), "{why}");
        meeting.close(&Place::Direct).unwrap();
    }
}
