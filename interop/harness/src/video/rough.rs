// SPDX-License-Identifier: AGPL-3.0-only OR LicenseRef-Sipral-Commercial
// Copyright (c) 2026 Sipral

//! `--video-rough <seconds> <address:port> vp8|h264`: one call with video
//! between two ends of this binary, 127.0.0.1 and 127.0.0.2, over whatever
//! `interop/video/links.sh` has put between the two, with an encoder that
//! does what the call's stream tells it.
//!
//! The encoder connects to the address, and is asked for twenty-five pictures
//! a second, one line each: the picture's number, the bits a second to aim
//! for, and a 1 if it has to be a keyframe. It answers each with an octet, 1
//! for a keyframe, the picture's length in four octets, the highest first,
//! and the picture; a length of none is a picture it left out. The bit rate
//! is the one the stream settles on by the far end's reports, and a keyframe
//! is asked for when the stream says so, and never otherwise.
//!
//! What left and what arrived are written beside the films as `sent.ivf` and
//! `shown.ivf`, each picture at its own number in time, so that one that is
//! missing is the one before it standing still. How the two look is for
//! FFmpeg to say.
//!
//! # What fails it
//!
//! A call that does not come up or ends by itself, an encoder that stops, a
//! keyframe it was asked for and did not make, a picture that arrived other
//! than it left, or none at all. The line `figures` has what the script holds
//! against the link.

use std::io::{ErrorKind, Read as _, Write as _};
use std::net::{IpAddr, Ipv4Addr, SocketAddr, TcpListener, TcpStream};
use std::path::{Path, PathBuf};
use std::rc::Rc;
use std::time::{Duration, Instant};

use sipral::OutgoingCall;

use super::end::{End, PATIENCE, Terms};
use super::ledger::{Reel, percentile};
use super::{Kind, Line, PICTURE};
use crate::uri;

const NEAR: IpAddr = IpAddr::V4(Ipv4Addr::LOCALHOST);
const FAR: IpAddr = IpAddr::V4(Ipv4Addr::new(127, 0, 0, 2));
/// The most the encoder may be told: plenty for the film's 640x360.
const MOST: u32 = 1_200_000;
/// For the encoder to start and connect.
const COMING_UP: Duration = Duration::from_secs(60);
/// For the last pictures to cross.
const TRAILING: Duration = Duration::from_secs(1);

pub(super) fn run(args: &[String]) -> Result<u32, String> {
    let usage = "<seconds> <address:port> vp8|h264";
    let [seconds, at, codec] = args else {
        return Err(usage.to_owned());
    };
    let seconds: u32 = seconds.parse().map_err(|_| usage)?;
    let at: SocketAddr = at.parse().map_err(|_| usage)?;
    let kind = match codec.as_str() {
        "vp8" => Kind::Vp8,
        "h264" => Kind::H264,
        _ => return Err(usage.to_owned()),
    };
    let folder = std::env::var_os("SIPRAL_VIDEO_DIR").map(PathBuf::from);
    let folder = folder.ok_or("SIPRAL_VIDEO_DIR names no directory")?;
    let listener = TcpListener::bind(at).map_err(|why| format!("no {at}: {why}"))?;
    let mut encoder = Encoder::accept(&listener)?;
    let outcome = Showing::new(kind, seconds * 25).and_then(|mut showing| {
        let said = showing.run(&mut encoder)?;
        showing.write(&folder)?;
        Ok(said)
    });
    Ok(super::verdict(
        &format!("{seconds} s of {} from an encoder that obeys", kind.name()),
        outcome,
    ))
}

/// The encoder at the other end of a connection.
struct Encoder {
    stream: TcpStream,
    /// What it wrote that is not a whole answer yet.
    unread: Vec<u8>,
}

/// One picture as it was encoded, or `None` for one left out.
type Encoded = Option<(bool, Vec<u8>)>;

impl Encoder {
    fn accept(listener: &TcpListener) -> Result<Self, String> {
        let failed = |why: std::io::Error| format!("no encoder: {why}");
        listener.set_nonblocking(true).map_err(failed)?;
        let started = Instant::now();
        loop {
            match listener.accept() {
                Ok((stream, _)) => {
                    stream.set_nonblocking(true).map_err(failed)?;
                    stream.set_nodelay(true).map_err(failed)?;
                    return Ok(Self {
                        stream,
                        unread: Vec::new(),
                    });
                }
                Err(why) if why.kind() != ErrorKind::WouldBlock => return Err(failed(why)),
                Err(_) if started.elapsed() > COMING_UP => {
                    return Err(format!("no encoder connected in {COMING_UP:?}"));
                }
                Err(_) => std::thread::sleep(Duration::from_millis(20)),
            }
        }
    }

    fn ask(&mut self, number: u32, bit_rate: u32, keyframe: bool) -> Result<(), String> {
        let line = format!("{number} {bit_rate} {}\n", u8::from(keyframe));
        self.stream
            .write_all(line.as_bytes())
            .map_err(|why| format!("the encoder is gone: {why}"))
    }

    /// The next answer, once all of it is here.
    fn answer(&mut self) -> Result<Option<Encoded>, String> {
        let mut some = [0; 16_384];
        loop {
            match self.stream.read(&mut some) {
                Ok(0) => return Err("the encoder is gone".to_owned()),
                Ok(len) => self
                    .unread
                    .extend_from_slice(some.get(..len).unwrap_or_default()),
                Err(why) if why.kind() == ErrorKind::WouldBlock => break,
                Err(why) => return Err(format!("the encoder is gone: {why}")),
            }
        }
        Ok(take_answer(&mut self.unread))
    }
}

fn take_answer(unread: &mut Vec<u8>) -> Option<Encoded> {
    let &[keyframe, a, b, c, d] = unread.first_chunk()?;
    let len = usize::try_from(u32::from_be_bytes([a, b, c, d])).ok()?;
    if unread.len() < 5 + len {
        return None;
    }
    let rest = unread.split_off(5 + len);
    let whole = std::mem::replace(unread, rest);
    let picture = whole.get(5..).unwrap_or_default().to_vec();
    Some((len > 0).then_some((keyframe == 1, picture)))
}

/// A picture that left.
struct Left {
    number: u32,
    at: Instant,
    data: Vec<u8>,
    /// How long after its capture it was whole at the far end.
    took: Option<Duration>,
}

struct Showing {
    kind: Kind,
    count: u32,
    near: End,
    far: End,
    left: Vec<Left>,
    /// When each whole picture arrived, in the order they did.
    arrivals: Vec<Instant>,
    rates: Vec<u32>,
    keyframes: u32,
    refused: u32,
}

impl Showing {
    fn new(kind: Kind, count: u32) -> Result<Self, String> {
        let reel = Rc::new(Reel::load(kind)?);
        let bind = |ip, user| {
            let terms = Terms {
                ip,
                user,
                server: None,
                line: Line::Plain,
            };
            End::bind(&terms, Rc::clone(&reel), Instant::now())
        };
        Ok(Self {
            kind,
            count,
            near: bind(NEAR, "near")?,
            far: bind(FAR, "far")?,
            left: Vec::new(),
            arrivals: Vec::new(),
            rates: Vec::new(),
            keyframes: 0,
            refused: 0,
        })
    }

    /// Run both ends until `done`, which is given the instant.
    fn until(
        &mut self,
        what: &str,
        limit: Duration,
        mut done: impl FnMut(&mut Self, Instant) -> Result<bool, String>,
    ) -> Result<(), String> {
        let started = Instant::now();
        loop {
            let now = Instant::now();
            self.near.turn(now)?;
            for picture in self.far.turn(now)? {
                self.arrived(&picture.data, picture.arrived)?;
            }
            if done(self, now)? {
                return Ok(());
            }
            if now.saturating_duration_since(started) > limit {
                return Err(format!("{what} did not happen in {limit:?}"));
            }
            let read = self.near.endpoint.read_sip(Instant::now());
            if !(self.far.endpoint.read_sip(Instant::now()) || read) {
                std::thread::sleep(Duration::from_millis(1));
            }
        }
    }

    fn arrived(&mut self, data: &[u8], at: Instant) -> Result<(), String> {
        let plain = self.kind.plain(data);
        let left = self
            .left
            .iter_mut()
            .rev()
            .find(|left| left.took.is_none() && self.kind.plain(&left.data) == plain)
            .ok_or("a picture arrived that never left")?;
        left.took = Some(at.saturating_duration_since(left.at));
        self.arrivals.push(at);
        Ok(())
    }

    fn run(&mut self, encoder: &mut Encoder) -> Result<String, String> {
        let now = Instant::now();
        let to = self.far.endpoint.local;
        let target = uri(&format!("sip:far@{to}"))?;
        let account = self.near.account;
        let call = self.near.open(true, now, |endpoint, local, media| {
            let outgoing = OutgoingCall::new(target).to_address(endpoint.transport, to);
            endpoint
                .engine
                .place_with(&mut endpoint.agent, account, outgoing, local, media, now)
                .map_err(|why| format!("cannot place the call: {why}"))
        })?;
        self.until("a call with video", PATIENCE, |this, _| {
            Ok([&this.near, &this.far].iter().all(|end| {
                end.legs
                    .first()
                    .is_some_and(|leg| leg.confirmed.is_some() && leg.video.is_some())
            }))
        })?;
        let share = self.near.endpoint.engine.video(call).ok_or("no video")?;
        share
            .with(|stream| stream.adapt_bit_rate(MOST, Instant::now()))
            .map_err(|why| format!("the video is out of reach: {why:?}"))?;

        let started = Instant::now();
        let shot = |number: u32| started + PICTURE * number;
        let mut asked = 0;
        let mut waiting = std::collections::VecDeque::new();
        // a call's first picture is a keyframe, asked for or not
        let mut wanted = true;
        let mut heard = 0;
        let limit = PICTURE * self.count + PATIENCE;
        self.until("the last picture", limit, |this, now| {
            if this
                .near
                .legs
                .iter()
                .chain(&this.far.legs)
                .any(|leg| leg.ended)
            {
                return Err("the call ended by itself".to_owned());
            }
            let leg = this.near.legs.first().ok_or("the call is gone")?;
            if leg.asked.total > heard {
                heard = leg.asked.total;
                wanted = true;
            }
            if asked < this.count && now >= shot(asked) {
                let rate = leg.bit_rate.ok_or("the stream named no bit rate")?;
                encoder.ask(asked, rate, wanted)?;
                waiting.push_back((asked, wanted));
                this.rates.push(rate);
                wanted = false;
                asked += 1;
            }
            while let Some(encoded) = encoder.answer()? {
                let (number, owed) = waiting.pop_front().ok_or("a picture nobody asked for")?;
                let Some((keyframe, data)) = encoded else {
                    wanted |= owed;
                    continue;
                };
                if owed && !keyframe {
                    return Err(format!("picture {number} was to be a keyframe and is not"));
                }
                this.keyframes += u32::from(keyframe);
                let share = this.near.endpoint.engine.video(call).ok_or("no video")?;
                let taken = share
                    .with(|stream| stream.send_frame(&data, shot(number)))
                    .map_err(|why| format!("the video is out of reach: {why:?}"))?;
                if taken.is_err() {
                    // the stream asks for the keyframe this calls for
                    this.refused += 1;
                    continue;
                }
                this.left.push(Left {
                    number,
                    at: shot(number),
                    data,
                    took: None,
                });
            }
            Ok(asked == this.count && waiting.is_empty())
        })?;
        let over = Instant::now();
        self.until("", PATIENCE, |_, now| {
            Ok(now.saturating_duration_since(over) > TRAILING)
        })?;
        let said = self.figures(over);
        let _ = self.near.endpoint.agent.hangup(call, Instant::now());
        self.until("the end of the call", PATIENCE, |this, _| {
            Ok(this.near.legs.iter().all(|leg| leg.ended))
        })?;
        said
    }

    fn figures(&self, over: Instant) -> Result<String, String> {
        let first = *self.arrivals.first().ok_or("no picture arrived")?;
        let mut still = over.saturating_duration_since(*self.arrivals.last().unwrap_or(&first));
        for pair in self.arrivals.windows(2) {
            let [before, after] = pair else { continue };
            still = still.max(after.saturating_duration_since(*before));
        }
        let took: Vec<Duration> = self.left.iter().filter_map(|left| left.took).collect();
        let (low, high) = (self.rates.iter().min(), self.rates.iter().max());
        let kilobits = |rate: Option<&u32>| rate.map_or(0, |rate| rate / 1000);
        let mean = self.rates.iter().map(|&rate| u64::from(rate)).sum::<u64>()
            / u64::try_from(self.rates.len()).unwrap_or(1).max(1)
            / 1000;
        // bits over milliseconds are kilobits over seconds
        let bits: usize = self.left.iter().map(|left| left.data.len() * 8).sum();
        let used =
            u128::try_from(bits).unwrap_or(u128::MAX) / (PICTURE * self.count).as_millis().max(1);
        println!(
            "  figures still_ms={} arrived={} asked={} highest_kbps={}",
            still.as_millis(),
            took.len(),
            self.count,
            kilobits(high),
        );
        Ok(format!(
            "{} of {} pictures arrived, each as it left, median {} ms and 95 in 100 within {} ms; \
             the longest still {} ms; {} keyframes, {} pictures refused; told {} to {} kbit/s, \
             {mean} on average, of which it used {used}",
            took.len(),
            self.count,
            percentile(&took, 50).as_millis(),
            percentile(&took, 95).as_millis(),
            still.as_millis(),
            self.keyframes,
            self.refused,
            kilobits(low),
            kilobits(high),
        ))
    }

    fn write(&self, folder: &Path) -> Result<(), String> {
        for (name, all) in [("sent.ivf", true), ("shown.ivf", false)] {
            let pictures = self
                .left
                .iter()
                .filter(|left| all || left.took.is_some())
                .map(|left| (left.number, left.data.as_slice()));
            let path = folder.join(name);
            std::fs::write(&path, numbered_ivf(self.kind, pictures)?)
                .map_err(|why| format!("cannot write {}: {why}", path.display()))?;
        }
        Ok(())
    }
}

/// An IVF file of 640x360 pictures at twenty-five a second, each at the
/// instant its number gives it.
fn numbered_ivf<'a>(
    kind: Kind,
    pictures: impl Iterator<Item = (u32, &'a [u8])>,
) -> Result<Vec<u8>, String> {
    let mut out = b"DKIF\0\0\x20\0".to_vec();
    out.extend_from_slice(match kind {
        Kind::Vp8 => b"VP80",
        Kind::H264 => b"H264",
    });
    for size in [640_u16, 360] {
        out.extend_from_slice(&size.to_le_bytes());
    }
    for word in [25_u32, 1, 0, 0] {
        out.extend_from_slice(&word.to_le_bytes());
    }
    for (number, picture) in pictures {
        let len = u32::try_from(picture.len()).map_err(|_| "a picture over 4 GB")?;
        out.extend_from_slice(&len.to_le_bytes());
        out.extend_from_slice(&u64::from(number).to_le_bytes());
        out.extend_from_slice(picture);
    }
    Ok(out)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn an_answer_is_taken_once_it_is_whole() {
        let whole = [&[1, 0, 0, 0, 3][..], b"abc", &[0, 0, 0, 0, 0], &[0, 0]].concat();
        let mut unread = Vec::new();
        for octet in whole.get(..7).unwrap() {
            unread.push(*octet);
            assert!(take_answer(&mut unread).is_none());
        }
        unread.extend_from_slice(whole.get(7..).unwrap());
        assert_eq!(
            take_answer(&mut unread).unwrap(),
            Some((true, b"abc".to_vec()))
        );
        assert_eq!(take_answer(&mut unread).unwrap(), None);
        assert!(take_answer(&mut unread).is_none());
        assert_eq!(unread, [0, 0]);
    }

    #[test]
    fn a_picture_missing_leaves_its_place_empty() {
        let pictures = [(0, &b"one"[..]), (4, &b"two"[..])];
        let file = numbered_ivf(Kind::Vp8, pictures.into_iter()).unwrap();
        assert_eq!(file.get(..12).unwrap(), b"DKIF\0\0\x20\0VP80");
        let (header, read) = super::super::ivf(&file).unwrap();
        assert_eq!(header.len(), 32);
        assert_eq!(read, [b"one", b"two"]);
        assert_eq!(file.get(32 + 15 + 4), Some(&4));
    }
}
