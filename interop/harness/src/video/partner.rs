// SPDX-License-Identifier: AGPL-3.0-only OR LicenseRef-Sipral-Commercial
// Copyright (c) 2026 Sipral

//! `--video-partner call <sip uri> <address:port>`, `take <address:port>` and
//! `browser <address:port>`: one call with video in VP8 to another client, or
//! from it, or one each way with a phone in a browser, which this end reaches
//! through the proxy at the address as the WebRTC line `webrtc-sipral`.
//!
//! The other client sends pictures of its own, so none is known in advance:
//! what arrives is written to `partner.ivf` beside the films, for FFmpeg to
//! decode and `interop/video/partners.sh` to compare with what the client was
//! given to show. This end shows it the film.
//!
//! In each call the client's pictures are counted for four seconds, a keyframe
//! is asked of it three times, and then this end's packets stop for a second
//! and a half: whoever watches has lost the film, and has to ask for a
//! keyframe to see it again: the film has none but its first, and is long
//! enough for the client to give up waiting. The film goes on from one. The line
//! `look: the film is there` says so, for a script to take a picture of what
//! the client shows; `dial: <sip uri>` says where this end waits for a call.
//!
//! # What fails it
//!
//! No picture within the wait, fewer than five a second, a keyframe that is
//! not there within two seconds of a request, a client that does not ask for
//! one after the gap, or a call that ends by itself.

use std::io::Write as _;
use std::net::{IpAddr, SocketAddr};
use std::path::PathBuf;
use std::rc::Rc;
use std::time::{Duration, Instant};

use sipral::OutgoingCall;

use super::end::{End, PATIENCE, Picture, Terms};
use super::ledger::{Reel, middle_and_worst};
use super::{Kind, Line};
use crate::{resolve, route_to, uri};

const COUNTED: Duration = Duration::from_secs(4);
/// Pictures wanted in that time: five a second.
const WANTED: usize = 20;
const REQUESTS: usize = 3;
/// How long a keyframe may take to come once it was asked for.
const OBEYED: Duration = Duration::from_secs(2);
/// Between a keyframe and the next request.
const APART: Duration = Duration::from_millis(1500);
/// How long this end's pictures are lost: longer than the second a packet
/// waits to be sent again.
const LOST: Duration = Duration::from_millis(1500);
/// How long a client may take to ask for a keyframe once pictures come again.
const ASKING: Duration = Duration::from_secs(10);
/// Of the film after the gap, before and while the client's own picture of it
/// is taken.
const SHOWING: Duration = Duration::from_secs(3);
const LOOKING: Duration = Duration::from_secs(6);

pub(super) fn run(args: &[String]) -> Result<u32, String> {
    let words: Vec<&str> = args.iter().map(String::as_str).collect();
    let address = |text: &str| {
        let (name, port) = text.rsplit_once(':')?;
        resolve(name, port.parse().ok()?)
    };
    let usage = "call <sip uri> <address:port>, take <address:port>, or browser <address:port>";
    let reel = Rc::new(Reel::load(Kind::Vp8)?);
    let mut guest = Guest::default();
    match words.as_slice() {
        ["call", target, at] => {
            let at = address(at).ok_or(usage)?;
            let mut near = bind(route_to(at), None, &reel)?;
            Ok(guest.verdict("a call to it", &mut near, |near| place(near, target, at)))
        }
        ["take", from] => {
            let from = address(from).ok_or(usage)?;
            let mut near = bind(route_to(from), None, &reel)?;
            say(&format!("dial: sip:near@{}", near.endpoint.local));
            Ok(guest.verdict("a call from it", &mut near, |_| Ok(())))
        }
        ["browser", at] => {
            let at = address(at).ok_or(usage)?;
            let mut near = bind(route_to(at), Some(at), &reel)?;
            let target = "sip:webrtc-browser@kamailio";
            let out = guest.verdict("a call to it", &mut near, |near| {
                call_until_taken(near, target, at)
            });
            say(&format!("dial: {BROWSER_LINE}"));
            let back = guest.verdict("a call from it", &mut near, |_| Ok(()));
            crate::join::give_back(&mut near.endpoint, near.account);
            Ok(out + back)
        }
        _ => Err(usage.to_owned()),
    }
}

/// The line of the lab's proxy a browser calls (`interop/kamailio/kamailio.cfg`).
const BROWSER_LINE: &str = "sip:webrtc-sipral@kamailio";

fn bind(ip: IpAddr, server: Option<SocketAddr>, reel: &Rc<Reel>) -> Result<End, String> {
    let server = server.map(|remote| ("kamailio", remote, "webrtcpass"));
    let line = if server.is_some() {
        Line::WebRtc
    } else {
        Line::Plain
    };
    let user = server.map_or("near", |_| "webrtc-sipral");
    let terms = Terms {
        ip,
        user,
        server,
        line,
    };
    let mut near = End::bind(&terms, Rc::clone(reel), Instant::now())?;
    until(&mut near, "the registration", PATIENCE, |near, _, _| {
        Ok(near.registered)
    })?;
    Ok(near)
}

fn place(near: &mut End, target: &str, to: SocketAddr) -> Result<(), String> {
    let now = Instant::now();
    let (target, account) = (uri(target)?, near.account);
    near.open(true, now, |endpoint, local, media| {
        let outgoing = OutgoingCall::new(target).to_address(endpoint.transport, to);
        endpoint
            .engine
            .place_with(&mut endpoint.agent, account, outgoing, local, media, now)
            .map_err(|why| format!("cannot place the call: {why}"))
    })?;
    Ok(())
}

/// Call a client that comes up on its own time, until it is there.
fn call_until_taken(near: &mut End, target: &str, to: SocketAddr) -> Result<(), String> {
    let started = Instant::now();
    loop {
        place(near, target, to)?;
        until(near, "an answer", PATIENCE, |near, _, _| {
            Ok(near
                .legs
                .iter()
                .all(|leg| leg.ended || leg.confirmed.is_some()))
        })?;
        near.sweep();
        if !near.legs.is_empty() {
            return Ok(());
        }
        if started.elapsed() > 3 * PATIENCE {
            return Err("it never took a call".to_owned());
        }
        until(near, "", PATIENCE, |_, _, since| {
            Ok(since > Duration::from_secs(1))
        })?;
    }
}

/// Run this end until `done` says so, which is handed what came in the turn
/// and how long it has been.
fn until(
    near: &mut End,
    what: &str,
    limit: Duration,
    mut done: impl FnMut(&mut End, Vec<Picture>, Duration) -> Result<bool, String>,
) -> Result<(), String> {
    let start = Instant::now();
    loop {
        let now = Instant::now();
        let since = now.saturating_duration_since(start);
        let pictures = near.turn(now)?;
        if done(near, pictures, since)? {
            return Ok(());
        }
        if since > limit {
            return Err(format!("{what} did not happen in {limit:?}"));
        }
        if !near.endpoint.read_sip(Instant::now()) {
            std::thread::sleep(Duration::from_millis(2));
        }
    }
}

/// End the call, whatever came of it.
fn hang_up(near: &mut End) -> Result<(), String> {
    for leg in &near.legs {
        // one the far end has ended by now is over all the same
        let _ = near.endpoint.agent.hangup(leg.call, Instant::now());
    }
    until(near, "the end of the call", PATIENCE, |near, _, _| {
        Ok(near.legs.iter().all(|leg| leg.ended))
    })?;
    near.sweep();
    Ok(())
}

/// The other client's end of the calls.
#[derive(Default)]
struct Guest {
    /// Every picture of the last call.
    pictures: Vec<Vec<u8>>,
}

impl Guest {
    /// Run one call, which `start` places if this end does, and say what came
    /// of it.
    fn verdict(
        &mut self,
        what: &str,
        near: &mut End,
        start: impl FnOnce(&mut End) -> Result<(), String>,
    ) -> u32 {
        near.story.clear();
        self.pictures.clear();
        let outcome = start(near)
            .and_then(|()| self.call(near))
            .and_then(|said| self.write(near).map(|()| said));
        let outcome = hang_up(near)
            .and(outcome)
            .map_err(|why| format!("{why} [{}]", near.story.join(", ")));
        super::verdict(&format!("{what}, with video both ways"), outcome)
    }

    fn write(&self, near: &End) -> Result<(), String> {
        let folder = std::env::var_os("SIPRAL_VIDEO_DIR").map(PathBuf::from);
        let folder = folder.ok_or("SIPRAL_VIDEO_DIR names no directory")?;
        near.reel.write(&folder.join("partner.ivf"), &self.pictures)
    }

    /// Run the call for `span`: how many of its pictures were keyframes.
    fn watch(&mut self, near: &mut End, span: Duration) -> Result<usize, String> {
        let mut keyframes = 0;
        self.wait(near, "", span + PATIENCE, |_, keyframe, since| {
            keyframes += usize::from(keyframe);
            since >= span
        })?;
        Ok(keyframes)
    }

    /// Run the call until `done`, which is told whether a keyframe came.
    fn wait(
        &mut self,
        near: &mut End,
        what: &str,
        limit: Duration,
        mut done: impl FnMut(&End, bool, Duration) -> bool,
    ) -> Result<(), String> {
        until(near, what, limit, |near, pictures, since| {
            if near.legs.iter().any(|leg| leg.ended) {
                return Err("the call ended by itself".to_owned());
            }
            let mut keyframe = false;
            for picture in pictures {
                keyframe |= picture.keyframe;
                self.pictures.push(picture.data);
            }
            Ok(done(near, keyframe, since))
        })
    }

    fn call(&mut self, near: &mut End) -> Result<String, String> {
        self.wait(near, "a call with video", 3 * PATIENCE, |near, _, _| {
            let leg = near.legs.first();
            leg.is_some_and(|leg| leg.confirmed.is_some() && leg.video.is_some())
        })?;
        let answered = Instant::now();
        let leg = near.legs.first_mut().ok_or("the call is gone")?;
        leg.roll(None, answered);
        let call = leg.call;
        self.wait(near, "the first picture", PATIENCE, |_, key, _| key)?;
        let first = answered.elapsed();

        let had = self.pictures.len();
        let unasked = self.watch(near, COUNTED)?;
        let counted = self.pictures.len() - had;
        if counted < WANTED {
            return Err(format!("only {counted} pictures came in {COUNTED:?}"));
        }

        let mut obeyed = Vec::new();
        for _ in 0..REQUESTS {
            let asked = Instant::now();
            let share = near.endpoint.engine.video(call).ok_or("no video")?;
            share
                .with(|stream| stream.request_keyframe(asked))
                .map_err(|why| format!("the video is out of reach: {why:?}"))?;
            self.wait(
                near,
                "a keyframe that was asked for",
                OBEYED,
                |_, key, _| key,
            )?;
            obeyed.push(asked.elapsed());
            self.watch(near, APART)?;
        }

        let asked = |near: &End| near.legs.first().map_or(0, |leg| leg.asked.total);
        let before = asked(near);
        let leg = near.legs.first_mut().ok_or("the call is gone")?;
        // from the film's only keyframe, so that none comes again by itself
        leg.begin_again();
        leg.sockets.lose_media(Instant::now() + LOST);
        self.watch(near, LOST)?;
        let what = "a request for a keyframe after the gap";
        let gap = Instant::now();
        self.wait(near, what, ASKING, |near, _, _| asked(near) > before)?;
        let gap = gap.elapsed();
        self.watch(near, SHOWING)?;
        say("look: the film is there");
        self.watch(near, LOOKING)?;

        let leg = near.legs.first().ok_or("the call is gone")?;
        let by_info = leg.asked.by_info;
        Ok(format!(
            "the first picture {} ms after the answer, {counted} in {} s with {unasked} keyframes \
             unasked; asked for one, it came in {}; the client asked for one {} ms after a gap, \
             {by_info} by INFO",
            first.as_millis(),
            COUNTED.as_secs(),
            middle_and_worst(&obeyed),
            gap.as_millis(),
        ))
    }
}

fn say(line: &str) {
    println!("  {line}");
    let _ = std::io::stdout().flush();
}
