// SPDX-License-Identifier: AGPL-3.0-only OR LicenseRef-Sipral-Commercial
// Copyright (c) 2026 Sipral

//! `--video-voice <user> <server:port> <heard.wav> sound|film`: the client of
//! the voice lab (`interop/voice/lab.py`) whose calls differ in the picture
//! alone. It registers, takes one call, writes what it hears to the file a
//! frame at a time as it plays, and leaves when the call ends. With `film` it
//! takes the video it is offered and sends its film, over and over, for as
//! long as the call lasts; with `sound` it turns the video down. All the rest
//! is one program at one pace, so a difference in the sound is the picture's
//! doing.
//!
//! # What fails it
//!
//! No registration, no call, a film without a picture sent, or media that
//! fails.

use std::rc::Rc;
use std::time::{Duration, Instant};

use sipral::{H264Format, VideoCodec, VideoFormat};

use super::end::{End, PATIENCE, Terms};
use super::ledger::Reel;
use super::{Kind, Line};
use crate::{resolve, route_to};

/// For the lab to call once the line is registered, and for its call to end.
const CALLED: Duration = Duration::from_secs(60);
const LASTING: Duration = Duration::from_secs(600);

pub(super) fn run(args: &[String]) -> Result<u32, String> {
    let usage = "<user> <server:port> <heard.wav> sound|film";
    let [user, server, heard, what] = args else {
        return Err(usage.to_owned());
    };
    let film = match what.as_str() {
        "film" => true,
        "sound" => false,
        _ => return Err(usage.to_owned()),
    };
    let (name, port) = server.rsplit_once(':').ok_or(usage)?;
    let remote = resolve(name, port.parse().map_err(|_| usage)?).ok_or("no such server")?;
    let pass = std::env::var("SIPRAL_PASS").unwrap_or_else(|_| "labpass".to_owned());
    let terms = Terms {
        ip: route_to(remote),
        user,
        server: Some((name, remote, &pass)),
        line: Line::Plain,
    };
    let reel = Rc::new(Reel::load(Kind::H264)?);
    let mut end = End::bind(&terms, reel, Instant::now())?;
    // Asterisk rings a client with H.264 and no parameters, which is the
    // Baseline profile a picture slice to a packet (RFC 6184 §8.1)
    end.formats = vec![VideoFormat::new(
        Kind::H264.payload(),
        VideoCodec::H264(H264Format::default()),
    )];
    let mut client = Client {
        end,
        said: String::new(),
    };
    client.until("the registration", PATIENCE, |end| Ok(end.registered))?;
    let outcome = client.listen(heard, film);
    crate::join::give_back(&mut client.end.endpoint, client.end.account);
    let said = client.said;
    Ok(super::verdict(
        &format!("a call with {what}"),
        outcome.map(|()| said),
    ))
}

struct Client {
    end: End,
    said: String,
}

impl Client {
    fn until(
        &mut self,
        what: &str,
        limit: Duration,
        mut done: impl FnMut(&mut End) -> Result<bool, String>,
    ) -> Result<(), String> {
        let started = Instant::now();
        loop {
            let now = Instant::now();
            self.end.turn(now)?;
            if done(&mut self.end)? {
                return Ok(());
            }
            if started.elapsed() > limit {
                return Err(format!("{what} did not happen in {limit:?}"));
            }
            if !self.end.endpoint.read_sip(Instant::now()) {
                std::thread::sleep(Duration::from_millis(1));
            }
        }
    }

    /// Run the call to its end, the film in it once there is video to send it
    /// on.
    fn last(&mut self, film: bool) -> Result<(), String> {
        self.until("the end of the call", LASTING, |end| {
            let leg = end.legs.first_mut().ok_or("the call is gone")?;
            if film && leg.video.is_some() && !leg.is_rolling() && !leg.ended {
                leg.roll(None, Instant::now());
            }
            Ok(leg.ended)
        })?;
        let sent = self.end.legs.first().map_or(0, |leg| leg.ledger.sent);
        if film && sent == 0 {
            return Err("no picture was sent".to_owned());
        }
        self.said = format!("{sent} pictures sent");
        Ok(())
    }

    fn listen(&mut self, heard: &str, film: bool) -> Result<(), String> {
        self.end.with_video = film;
        self.until("a call", CALLED, |end| Ok(!end.legs.is_empty()))?;
        let leg = self.end.legs.first().ok_or("the call is gone")?;
        let media = self.end.endpoint.media.get_mut(&leg.call);
        media.ok_or("the call has no audio")?.record(heard);
        self.last(film)?;
        let leg = self.end.legs.first().ok_or("the call is gone")?;
        let media = self.end.endpoint.media.get_mut(&leg.call);
        media.ok_or("the call has no audio")?.finish_recording()
    }
}
