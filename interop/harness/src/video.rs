// SPDX-License-Identifier: AGPL-3.0-only OR LicenseRef-Sipral-Commercial
// Copyright (c) 2026 Sipral

//! A film beside a call's audio, in H.264 and in VP8.
//!
//! Two things are run here, both on films an encoder that is not this stack's
//! made: FFmpeg writes them, and `scripts/lab.sh` hands over the directory
//! that holds them in `SIPRAL_VIDEO_DIR`, as `film.h264` (Annex B, an access
//! unit delimiter before every picture) and `film.ivf` (VP8).
//!
//! [`run_all`] is a call to Asterisk's echo (9008) by an account that allows
//! video, once per film, once more under SDES and once on a WebRTC line, whose
//! video finds its own path and shakes its own hands. FreeSWITCH's echo (9018)
//! then gets the first three. Each plays the whole film at its own pace, holds and resumes the call, plays it again and hangs up;
//! every picture has to come back as it was sent, whole and in order, and the
//! audio with it. What came back is written beside the film for FFmpeg to
//! decode.
//!
//! [`exchange`] is one stream straight to or from FFmpeg's own RTP, with no
//! call: the packets this stack writes read by another implementation, and
//! the other's read by this one.
//!
//! # What fails it
//!
//! The video never starting, a picture missing, altered or out of order, a
//! frame taken while the call is held, no keyframe asked for once it is
//! resumed, too little audio, or a call that ends by itself.

use std::fs;
use std::io::ErrorKind;
use std::net::{IpAddr, SocketAddr, UdpSocket};
use std::path::{Path, PathBuf};
use std::process::ExitCode;
use std::time::{Duration, Instant, SystemTime, UNIX_EPOCH};

use sipral::{
    AccountSrtp, CallHandle, CallMedia, CallVideo, CodecCatalog, EndpointConfig, Event, H264Format,
    MediaConfig, MediaEvent, OutgoingCall, PacketizationMode, ProfileLevelId, SrtpPolicy, UaEvent,
    VideoCodec, VideoEvent, VideoFormat, VideoFrameRefused, Vp8Format, WallClock,
};
use sipral_rtp::video::{VideoFormat as Payload, VideoRtcp, VideoSession, VideoStreamConfig};

use crate::{Endpoint, catalog, place_call, route_to, run_folded, uri};

mod bridge;
mod changes;
pub(crate) mod echo;
pub(crate) mod end;
mod first;
mod ledger;
mod long;
mod many;
mod meeting;
mod moving;
mod partner;
mod relayed;
mod rough;
mod sync;
mod voice;

/// `interop/asterisk/extensions.conf`'s echo.
const ASTERISK_ECHO: &str = "9008";
/// `interop/freeswitch/lab.xml`'s echo of pictures.
const FREESWITCH_VIDEO_ECHO: &str = "9018";

/// This flow's own endpoint identities, one pair per call, Asterisk's first
/// (`main.rs`'s `tests::endpoint_identity_constants_are_distinct`).
pub(crate) const SEEDS: [u8; 7] = [102, 103, 104, 112, 119, 121, 122];
pub(crate) const MEDIA_SEEDS: [u8; 7] = [105, 106, 107, 114, 115, 116, 118];

const PATIENCE: Duration = Duration::from_secs(20);
/// Between the video starting and the first picture: the echo is an
/// application Asterisk runs only once it has answered.
const SETTLING: Duration = Duration::from_millis(500);
/// For the last pictures of a film to come back.
const TRAILING: Duration = Duration::from_millis(800);
const HELD: Duration = Duration::from_secs(1);
const ENDING: Duration = Duration::from_secs(5);
const AUDIBLE_WANTED: u32 = 25;
/// The largest request a WebRTC line sends as one datagram, with two streams
/// described in it: what Asterisk's own SIP stack reads.
const WEBRTC_DATAGRAM: u32 = 4000;
/// The films are made at 25 pictures a second.
const PICTURE: Duration = Duration::from_millis(40);
const BIT_RATE: u32 = 1_500_000;

#[derive(Clone, Copy, PartialEq, Eq, Debug)]
enum Kind {
    H264,
    Vp8,
}

impl Kind {
    const fn payload(self) -> u8 {
        match self {
            Self::H264 => 97,
            Self::Vp8 => 96,
        }
    }

    const fn name(self) -> &'static str {
        match self {
            Self::H264 => "H.264",
            Self::Vp8 => "VP8",
        }
    }

    const fn file(self) -> &'static str {
        match self {
            Self::H264 => "film.h264",
            Self::Vp8 => "film.ivf",
        }
    }

    fn format(self) -> VideoFormat {
        let codec = match self {
            Self::H264 => VideoCodec::H264(H264Format::new(
                ProfileLevelId::CONSTRAINED_BASELINE_3_1,
                PacketizationMode::NonInterleaved,
            )),
            Self::Vp8 => VideoCodec::Vp8(Vp8Format::default()),
        };
        VideoFormat::new(self.payload(), codec)
    }

    /// What of a picture crosses a call. H.264 loses its access unit
    /// delimiters, which RTP has a marker bit for, and has its start codes
    /// written anew: the units are what counts.
    fn plain(self, picture: &[u8]) -> Vec<u8> {
        match self {
            Self::Vp8 => picture.to_vec(),
            Self::H264 => units(picture)
                .into_iter()
                .filter(|unit| !is_delimiter(unit))
                .flat_map(|unit| [&[0, 0, 0, 1], unit].concat())
                .collect(),
        }
    }

    const fn rtp(self) -> Payload {
        match self {
            Self::H264 => Payload::H264(PacketizationMode::NonInterleaved),
            Self::Vp8 => Payload::Vp8,
        }
    }
}

/// A film as its encoder wrote it, one entry a picture.
struct Film {
    kind: Kind,
    /// The IVF header, for writing another.
    header: Vec<u8>,
    pictures: Vec<Vec<u8>>,
}

impl Film {
    fn read(path: &Path, kind: Kind) -> Result<Self, String> {
        let bytes =
            fs::read(path).map_err(|why| format!("cannot read {}: {why}", path.display()))?;
        let (header, pictures) = match kind {
            Kind::H264 => (Vec::new(), access_units(&bytes)),
            Kind::Vp8 => ivf(&bytes).ok_or("the IVF file ends part-way through a picture")?,
        };
        if pictures.len() < 50 {
            return Err(format!(
                "{} has {} pictures",
                path.display(),
                pictures.len()
            ));
        }
        Ok(Self {
            kind,
            header,
            pictures,
        })
    }

    fn write(&self, path: &Path, pictures: &[Vec<u8>]) -> Result<(), String> {
        let mut out = self.header.clone();
        for (at, picture) in pictures.iter().enumerate() {
            if self.kind == Kind::Vp8 {
                let len = u32::try_from(picture.len()).map_err(|_| "a picture over 4 GB")?;
                out.extend_from_slice(&len.to_le_bytes());
                out.extend_from_slice(&u64::try_from(at).unwrap_or(0).to_le_bytes());
            }
            out.extend_from_slice(picture);
        }
        fs::write(path, out).map_err(|why| format!("cannot write {}: {why}", path.display()))
    }

    /// How `got` differs from the film, if it does.
    fn differs(&self, got: &[Vec<u8>]) -> Option<String> {
        if let Some(at) = self
            .pictures
            .iter()
            .zip(got)
            .position(|(sent, got)| !self.same(sent, got))
        {
            return Some(format!(
                "picture {at} of {} came back changed",
                self.pictures.len()
            ));
        }
        (got.len() != self.pictures.len()).then(|| {
            format!(
                "{} of {} pictures came back",
                got.len(),
                self.pictures.len()
            )
        })
    }

    /// Take out the first picture where it was sent once more to push the last
    /// one out: at the end of this showing, or what a hold left of it, at the
    /// start of the next.
    fn without_the_push(&self, got: &mut Vec<Vec<u8>>) {
        let Some(first) = self.pictures.first() else {
            return;
        };
        let is_first = |picture: Option<&Vec<u8>>| picture.is_some_and(|got| self.same(first, got));
        if is_first(got.get(1)) {
            got.remove(0);
        }
        if got.len() > self.pictures.len() && is_first(got.last()) {
            got.pop();
        }
    }

    fn same(&self, sent: &[u8], got: &[u8]) -> bool {
        self.kind.plain(sent) == self.kind.plain(got)
    }
}

/// The NAL units of an Annex B stream (H.264 Annex B.1.1).
fn units(stream: &[u8]) -> Vec<&[u8]> {
    let mut starts: Vec<usize> = stream
        .windows(3)
        .enumerate()
        .filter(|(_, window)| *window == [0, 0, 1])
        .map(|(at, _)| at + 3)
        .collect();
    starts.push(stream.len() + 3);
    starts
        .windows(2)
        .filter_map(|pair| {
            let [from, to] = pair else { return None };
            let unit = stream.get(*from..to.saturating_sub(3))?;
            let end = unit.iter().rposition(|octet| *octet != 0)? + 1;
            unit.get(..end)
        })
        .collect()
}

fn is_delimiter(unit: &[u8]) -> bool {
    unit.first().is_some_and(|octet| octet & 0x1f == 9)
}

/// The access units of a stream with a delimiter before each.
fn access_units(stream: &[u8]) -> Vec<Vec<u8>> {
    let mut pictures: Vec<Vec<u8>> = Vec::new();
    for unit in units(stream) {
        if is_delimiter(unit) || pictures.is_empty() {
            pictures.push(Vec::new());
        }
        if let Some(picture) = pictures.last_mut() {
            picture.extend_from_slice(&[0, 0, 0, 1]);
            picture.extend_from_slice(unit);
        }
    }
    pictures
}

/// An IVF file: its header, and its pictures, each behind twelve octets that
/// start with its length.
fn ivf(bytes: &[u8]) -> Option<(Vec<u8>, Vec<Vec<u8>>)> {
    let header = usize::from(u16::from_le_bytes(bytes.get(6..8)?.try_into().ok()?));
    let (header, mut rest) = bytes.split_at_checked(header)?;
    let mut pictures = Vec::new();
    while !rest.is_empty() {
        let len = usize::try_from(u32::from_le_bytes(rest.get(..4)?.try_into().ok()?)).ok()?;
        pictures.push(rest.get(12..12 + len)?.to_vec());
        rest = rest.get(12 + len..)?;
    }
    Some((header.to_vec(), pictures))
}

/// The RTP socket a call's video is described at, and the RTCP one after it.
struct Sockets {
    rtp: UdpSocket,
    rtcp: UdpSocket,
    local: SocketAddr,
    inbox: Vec<u8>,
    /// The only addresses this end reaches and hears, on a network that lets
    /// nothing else through; empty for one that lets everything.
    through: Vec<SocketAddr>,
    /// Until when this end's pictures are lost on the way.
    losing: Option<Instant>,
}

impl Sockets {
    fn bind(ip: IpAddr) -> Result<Self, String> {
        let bound = |port| -> std::io::Result<UdpSocket> {
            let socket = UdpSocket::bind(SocketAddr::new(ip, port))?;
            socket.set_nonblocking(true)?;
            Ok(socket)
        };
        for _ in 0..64 {
            let rtp = bound(0).map_err(|why| format!("no video socket: {why}"))?;
            let local = rtp
                .local_addr()
                .map_err(|why| format!("no video socket: {why}"))?;
            if local.port() % 2 == 0
                && let Ok(rtcp) = bound(local.port() + 1)
            {
                return Ok(Self::of(rtp, rtcp, local));
            }
        }
        Err("no two ports side by side for video".to_owned())
    }

    fn of(rtp: UdpSocket, control: UdpSocket, local: SocketAddr) -> Self {
        Self {
            rtp,
            rtcp: control,
            local,
            inbox: vec![0; 65_535],
            through: Vec::new(),
            losing: None,
        }
    }

    /// Lose every packet of the pictures sent until `until`; reports and
    /// checks go.
    const fn lose_media(&mut self, until: Instant) {
        self.losing = Some(until);
    }

    /// Whether `address` is one of the two.
    fn is_at(&self, address: SocketAddr) -> bool {
        address.ip() == self.local.ip()
            && (self.local.port()..=self.local.port() + 1).contains(&address.port())
    }

    fn write(&self, from: SocketAddr, to: SocketAddr, datagram: &[u8]) {
        if !self.through.is_empty() && !self.through.contains(&to) {
            return;
        }
        if self.losing.is_some_and(|until| Instant::now() < until) && is_media(datagram) {
            return;
        }
        let socket = if from.port() == self.local.port() {
            &self.rtp
        } else {
            &self.rtcp
        };
        // a burst can find the socket's buffer full; a phone waits for it as
        // this does, since what is dropped here is a hole in a picture
        for _ in 0..200 {
            match socket.send_to(datagram, to) {
                Err(why) if why.kind() == ErrorKind::WouldBlock => {
                    std::thread::sleep(Duration::from_micros(250));
                }
                _ => return,
            }
        }
    }

    /// Everything that has arrived, each with where it came from and to.
    fn read(&mut self, mut each: impl FnMut(SocketAddr, SocketAddr, &[u8])) {
        let control = SocketAddr::new(self.local.ip(), self.local.port() + 1);
        for (socket, local) in [(&self.rtp, self.local), (&self.rtcp, control)] {
            while let Ok((len, from)) = socket.recv_from(&mut self.inbox) {
                if !self.through.is_empty() && !self.through.contains(&from) {
                    continue;
                }
                each(local, from, self.inbox.get(..len).unwrap_or_default());
            }
        }
    }
}

/// Whether a datagram is RTP and not RTCP (RFC 5761 §4), a check or a
/// handshake (RFC 7983 §7).
fn is_media(datagram: &[u8]) -> bool {
    matches!(datagram, [128..=191, kind, ..] if !(64..=95).contains(&(kind & 0x7f)))
}

/// Where the call is.
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
enum Stage {
    Registering,
    Calling,
    Settling,
    Filming,
    Trailing,
    Holding,
    Held,
    Resuming,
    Ending,
}

/// The lab this runs against.
pub(crate) struct Lab<'a> {
    pub(crate) server: &'a str,
    pub(crate) remote: SocketAddr,
    pub(crate) pass: &'a str,
}

/// What an account of the lab's asks of the media.
#[derive(Clone, Copy, PartialEq, Eq)]
enum Line {
    Plain,
    Sdes,
    Dtls,
    WebRtc,
}

impl Line {
    /// As it is said after what a call was: nothing for the plain one.
    const fn said(self) -> &'static str {
        match self {
            Self::Plain => "",
            Self::Sdes => ", under SDES",
            Self::Dtls => ", under DTLS-SRTP",
            Self::WebRtc => ", on a WebRTC line",
        }
    }

    /// What such a line's calls offer and answer with.
    ///
    /// # Errors
    /// When the account cannot be made a WebRTC line.
    fn catalog(
        self,
        endpoint: &mut Endpoint,
        account: sipral::AccountId,
    ) -> Result<CodecCatalog, String> {
        Ok(match self {
            Self::Plain => catalog(),
            Self::Sdes => catalog().with_srtp(SrtpPolicy::Required),
            Self::Dtls => catalog().with_srtp(SrtpPolicy::DtlsRequired),
            Self::WebRtc => {
                let mut terms = AccountSrtp::default();
                terms.webrtc = Some(true);
                endpoint
                    .engine
                    .set_account_srtp(account, terms)
                    .map_err(|why| format!("no WebRTC line: {why}"))?;
                endpoint.engine.account_catalog(account)
            }
        })
    }
}

/// One of the calls: the film in it, the account that places it, what that one
/// asks of the media, and the extension that echoes it.
type Showing = (Kind, &'static str, Line, &'static str);

const AT_ASTERISK: [Showing; 4] = [
    (Kind::H264, "labuser-video", Line::Plain, ASTERISK_ECHO),
    (Kind::Vp8, "labuser-video", Line::Plain, ASTERISK_ECHO),
    (Kind::H264, "labuser-video-srtp", Line::Sdes, ASTERISK_ECHO),
    (
        Kind::H264,
        "labuser-video-webrtc",
        Line::WebRtc,
        ASTERISK_ECHO,
    ),
];

const AT_FREESWITCH: [Showing; 3] = [
    (
        Kind::H264,
        "labuser-caller",
        Line::Plain,
        FREESWITCH_VIDEO_ECHO,
    ),
    (
        Kind::Vp8,
        "labuser-caller",
        Line::Plain,
        FREESWITCH_VIDEO_ECHO,
    ),
    (
        Kind::H264,
        "labuser-caller",
        Line::Sdes,
        FREESWITCH_VIDEO_ECHO,
    ),
];

/// The calls to `lab.server`. How many failed.
pub(crate) fn run_all(lab: &Lab<'_>) -> u32 {
    let Some(films) = std::env::var_os("SIPRAL_VIDEO_DIR").map(PathBuf::from) else {
        println!("  FAIL  a film beside a call — SIPRAL_VIDEO_DIR names no directory");
        return 1;
    };
    let mut failures = 0;
    // FreeSWITCH keeps its accounts under its own address
    let address = lab.remote.ip().to_string();
    let (showings, seeds, server) = if lab.server == "freeswitch" {
        (&AT_FREESWITCH[..], AT_ASTERISK.len(), address.as_str())
    } else {
        (&AT_ASTERISK[..], 0, lab.server)
    };
    let lab = &Lab { server, ..*lab };
    for (at, showing) in showings.iter().enumerate() {
        let (kind, _, line, _) = *showing;
        let what = format!("a film beside a call in {}{}", kind.name(), line.said());
        let seeds = (
            SEEDS.get(seeds + at).copied().unwrap_or_default(),
            MEDIA_SEEDS.get(seeds + at).copied().unwrap_or_default(),
        );
        match Film::read(&films.join(kind.file()), kind)
            .and_then(|film| Filming::start(lab, showing, seeds, &film)?.finish(&films))
        {
            Ok(said) => println!("  pass  {what}{said}"),
            Err(why) => {
                println!("  FAIL  {what} — {why}");
                failures += 1;
            }
        }
    }
    failures
}

/// The automatic probes, each by a flag of its own and the place its calls
/// go: `--video-sync asterisk:5060`, or `direct` for two ends of this binary
/// with nothing between them. `None` for another flag.
pub(crate) fn probe(flag: &str, args: &[String]) -> Option<ExitCode> {
    let run: fn(&[String]) -> Result<u32, String> = match flag {
        "--video-sync" => sync::run,
        "--video-bridge" => bridge::run,
        "--video-changes" => changes::run,
        "--video-move" => moving::run,
        "--video-partner" => partner::run,
        "--video-relay" => relayed::run,
        "--video-rough" => rough::run,
        "--video-voice" => voice::run,
        "--video-first" => first::run,
        "--video-many" => many::run,
        "--video-many-one" => many::run_one,
        "--video-long" => long::run,
        _ => return None,
    };
    Some(match crate::begin_run().and_then(|_| run(args)) {
        Ok(0) => ExitCode::SUCCESS,
        Ok(failures) => ExitCode::from(u8::try_from(failures).unwrap_or(u8::MAX)),
        Err(why) => {
            println!("  FAIL  {flag} — {why}");
            ExitCode::FAILURE
        }
    })
}

/// Say what became of one probe, and how many failures that makes.
fn verdict(what: &str, outcome: Result<String, String>) -> u32 {
    match outcome {
        Ok(said) => {
            println!("  pass  {what}   ({said})");
            0
        }
        Err(why) => {
            println!("  FAIL  {what} — {why}");
            1
        }
    }
}

/// One call with one film in it.
struct Filming<'a> {
    endpoint: Endpoint,
    account: sipral::AccountId,
    sockets: Sockets,
    line: Line,
    /// Where the video's own ICE agent found the far end.
    path: Option<SocketAddr>,
    film: &'a Film,
    /// FreeSWITCH gives a picture on once the next has come, so one more goes
    /// after the last of the film.
    pushed: bool,
    call: Option<CallHandle>,
    stage: Stage,
    since: Instant,
    /// Pictures of the film sent in this showing.
    shown: usize,
    showings: Vec<Vec<Vec<u8>>>,
    asked: Asked,
    ended: bool,
}

/// Keyframes asked of this end, by the stream and by SIP INFO.
#[derive(Clone, Copy, Default)]
struct Asked {
    total: u32,
    by_info: u32,
    before_resuming: u32,
}

impl<'a> Filming<'a> {
    fn start(
        lab: &Lab<'_>,
        &(_, user, line, extension): &Showing,
        (seed, media_seed): (u8, u8),
        film: &'a Film,
    ) -> Result<Self, String> {
        let now = Instant::now();
        let ip = route_to(lab.remote);
        let mut config = EndpointConfig::default();
        if line == Line::WebRtc {
            // such an offer is past RFC 3261 §18.1.1's 1300 bytes from the first INVITE on, and
            // this harness opens no TCP
            config.datagram_limit.max_datagram_bytes = WEBRTC_DATAGRAM;
        }
        let mut endpoint = Endpoint::bind_with(
            config,
            run_folded([seed; 32]),
            run_folded([media_seed; 32]),
            SocketAddr::new(ip, 0),
            catalog(),
            now,
        )?;
        let sockets = Sockets::bind(ip)?;
        let account = endpoint.account(user, lab.pass, lab.server, lab.remote)?;
        let catalog = line.catalog(&mut endpoint, account)?;
        let target = uri(&format!("sip:{extension}@{}", lab.server))?;
        let _ = endpoint.agent.register(account, now);
        let mut this = Self {
            endpoint,
            account,
            sockets,
            line,
            path: None,
            film,
            pushed: extension == FREESWITCH_VIDEO_ECHO,
            call: None,
            stage: Stage::Registering,
            since: now,
            shown: 0,
            showings: vec![Vec::new()],
            asked: Asked::default(),
            ended: false,
        };
        while this.stage != Stage::Ending || !(this.ended || this.since.elapsed() > ENDING) {
            let now = Instant::now();
            for event in this.endpoint.pump(now) {
                if this.stage == Stage::Registering
                    && matches!(event, Event::Signalling(UaEvent::Registered { .. }))
                {
                    let video = CallVideo::new(this.sockets.local, vec![film.kind.format()]);
                    let media =
                        CallMedia::new(catalog.clone(), MediaConfig::default()).video(video);
                    let outgoing = OutgoingCall::new(target.clone())
                        .to_address(this.endpoint.transport, lab.remote);
                    this.call = Some(place_call(
                        &mut this.endpoint,
                        account,
                        outgoing,
                        media,
                        lab.remote,
                        now,
                    )?);
                    this.enter(Stage::Calling, now);
                } else {
                    this.on_event(&event, now)?;
                }
            }
            this.carry(now);
            this.advance(now)?;
            if !this.endpoint.read_sip(Instant::now()) {
                std::thread::sleep(Duration::from_millis(2));
            }
        }
        Ok(this)
    }

    fn enter(&mut self, stage: Stage, now: Instant) {
        self.stage = stage;
        self.since = now;
    }

    fn on_event(&mut self, event: &Event, now: Instant) -> Result<(), String> {
        match event {
            Event::Media {
                event: MediaEvent::VideoStarted { .. },
                ..
            } if self.stage == Stage::Calling => {
                if let Some(share) = self.call.and_then(|call| self.endpoint.engine.video(call)) {
                    let _ = share.with(|stream| stream.set_bit_rate(BIT_RATE, now));
                }
                self.enter(Stage::Settling, now);
            }
            Event::Media {
                event: MediaEvent::VideoRefused,
                ..
            } => return Err("the video was refused".to_owned()),
            Event::Media {
                event: MediaEvent::VideoEnded,
                ..
            } if self.stage != Stage::Ending => return Err("the video ended".to_owned()),
            Event::Media {
                event: MediaEvent::VideoFailed(why),
                ..
            } => return Err(format!("the video failed: {why}")),
            Event::Signalling(UaEvent::SessionChanged { .. }) if self.stage == Stage::Holding => {
                self.while_held(now)?;
                self.enter(Stage::Held, now);
            }
            Event::Signalling(UaEvent::SessionChanged { .. }) if self.stage == Stage::Resuming => {
                self.showings.push(Vec::new());
                self.shown = 0;
                self.enter(Stage::Settling, now);
            }
            Event::Signalling(UaEvent::RegistrationFailed { status, .. }) => {
                return Err(format!("the registration was refused {status:?}"));
            }
            Event::Signalling(UaEvent::SessionChangeFailed { status, .. }) => {
                return Err(format!("a re-INVITE was refused {status:?}"));
            }
            Event::Signalling(UaEvent::PictureRequested { .. }) => self.asked.by_info += 1,
            Event::Signalling(UaEvent::CallEnded { reason, .. }) => {
                self.ended = true;
                if self.stage != Stage::Ending {
                    return Err(format!("the call ended {reason} ({:?})", self.stage));
                }
            }
            _ => {}
        }
        Ok(())
    }

    /// A held call has nowhere to show a picture.
    fn while_held(&mut self, now: Instant) -> Result<(), String> {
        let first = self.film.pictures.first().ok_or("an empty film")?;
        match self.send(first, now) {
            Err(why) if why == VideoFrameRefused::NotSending.to_string() => Ok(()),
            Err(why) => Err(why),
            Ok(()) => Err("a picture was taken while the call was held".to_owned()),
        }
    }

    fn send(&self, picture: &[u8], now: Instant) -> Result<(), String> {
        let share = self
            .call
            .and_then(|call| self.endpoint.engine.video(call))
            .ok_or("the call has no video")?;
        share
            .with(|stream| stream.send_frame(picture, now))
            .map_err(|why| format!("the video is out of reach: {why:?}"))?
            .map(|_| ())
            .map_err(|why| why.to_string())
    }

    /// The media both ways, and what the video says.
    fn carry(&mut self, now: Instant) {
        self.endpoint.run_media(now);
        self.endpoint.timers(now);
        self.endpoint.flush();
        let engine = &mut self.endpoint.engine;
        self.sockets.read(|local, from, datagram| {
            engine.receive_video(local, from, datagram, now);
        });
        while let Some((_, sent)) = engine.poll_video(now) {
            self.sockets
                .write(sent.local, sent.destination, &sent.payload);
        }
        let Some(share) = self.call.and_then(|call| engine.video(call)) else {
            return;
        };
        let _ = share.with(|stream| {
            while let Some(event) = stream.poll_event() {
                match event {
                    VideoEvent::Frame { frame, .. } => {
                        if let Some(showing) = self.showings.last_mut() {
                            showing.push(frame.data);
                        }
                    }
                    VideoEvent::KeyframeRequested => self.asked.total += 1,
                    _ => {}
                }
            }
        });
    }

    /// Whether the video has the path and the keys its line asks for.
    fn ready(&mut self) -> Result<(), String> {
        if self.line != Line::WebRtc {
            return Ok(());
        }
        let share = self
            .call
            .and_then(|call| self.endpoint.engine.video(call))
            .ok_or("the call has no video")?;
        let (path, keyed) = share
            .with(|stream| (stream.ice_path(), stream.suite().is_some()))
            .map_err(|why| format!("the video is out of reach: {why:?}"))?;
        self.path = path.map(|(_, remote)| remote);
        match (path, keyed) {
            (Some(_), true) => Ok(()),
            (None, _) => Err("the video's ICE agent found no path".to_owned()),
            (_, false) => Err("the video's handshake never ended".to_owned()),
        }
    }

    fn advance(&mut self, now: Instant) -> Result<(), String> {
        let waited = now.saturating_duration_since(self.since);
        match self.stage {
            Stage::Registering | Stage::Calling | Stage::Holding | Stage::Resuming
                if waited > PATIENCE =>
            {
                return Err(format!(
                    "nothing happened in {PATIENCE:?} ({:?})",
                    self.stage
                ));
            }
            Stage::Settling if waited >= SETTLING => match self.ready() {
                Ok(()) => self.enter(Stage::Filming, now),
                Err(why) if waited > PATIENCE => return Err(why),
                Err(_) => {}
            },
            Stage::Filming => {
                let due = PICTURE * u32::try_from(self.shown).unwrap_or(u32::MAX);
                if waited >= due {
                    if let Some(picture) = self.film.pictures.get(self.shown) {
                        self.send(picture, now)
                            .map_err(|why| format!("picture {}: {why}", self.shown))?;
                        self.shown += 1;
                    } else {
                        if self.pushed {
                            let first = self.film.pictures.first().ok_or("an empty film")?;
                            self.send(first, now)?;
                        }
                        self.enter(Stage::Trailing, now);
                    }
                }
            }
            Stage::Trailing if waited >= TRAILING => {
                let call = self.call.ok_or("no call")?;
                if self.showings.len() == 1 {
                    self.asked.before_resuming = self.asked.total;
                    self.endpoint
                        .agent
                        .hold(call, now)
                        .map_err(|why| format!("no hold: {why}"))?;
                    self.enter(Stage::Holding, now);
                } else {
                    let _ = self.endpoint.agent.hangup(call, now);
                    self.enter(Stage::Ending, now);
                }
            }
            Stage::Held if waited >= HELD => {
                let call = self.call.ok_or("no call")?;
                self.endpoint
                    .agent
                    .resume(call, now)
                    .map_err(|why| format!("no resume: {why}"))?;
                self.enter(Stage::Resuming, now);
            }
            _ => {}
        }
        Ok(())
    }

    /// Judge the call and write what came back of its first showing.
    fn finish(mut self, films: &Path) -> Result<String, String> {
        let audible = self
            .call
            .and_then(|call| self.endpoint.media.get(&call))
            .map_or(0, |media| media.heard().audible);
        crate::join::give_back(&mut self.endpoint, self.account);
        if self.pushed {
            for showing in &mut self.showings {
                self.film.without_the_push(showing);
            }
        }
        let said = format!(
            "{} pictures each way before a hold and {} after it, {audible} audible frames, \
             {} keyframes asked for, {} of them by INFO{}",
            self.showings.first().map_or(0, Vec::len),
            self.showings.get(1).map_or(0, Vec::len),
            self.asked.total,
            self.asked.by_info,
            self.path
                .map_or_else(String::new, |path| format!(", its own path to {path}")),
        );
        for (at, showing) in self.showings.iter().enumerate() {
            self.film.write(
                &films.join(format!("back-{at}-{}", self.film.kind.file())),
                showing,
            )?;
            if let Some(why) = self.film.differs(showing) {
                return Err(format!("showing {at}: {why} [{said}]"));
            }
        }
        if self.asked.total <= self.asked.before_resuming {
            return Err(format!("no keyframe was asked for after the hold [{said}]"));
        }
        if audible < AUDIBLE_WANTED {
            return Err(format!("too little audio came back [{said}]"));
        }
        Ok(format!("   ({said})"))
    }
}

/// `--video-rtp send|receive h264|vp8 <address> <film> [<out>]`: play the
/// film to `address`, or take one there until it stops, compare it with the
/// film and write it out.
pub(crate) fn exchange(args: &[String]) -> ExitCode {
    let outcome = match args {
        [way, kind, address, film, rest @ ..] => {
            let kind = if kind == "vp8" { Kind::Vp8 } else { Kind::H264 };
            address
                .parse()
                .map_err(|_| format!("{address} is not an address"))
                .and_then(|address| {
                    let film = Film::read(Path::new(film), kind)?;
                    if way == "send" {
                        play(&film, address)
                    } else {
                        take(&film, address, rest.first().map(Path::new))
                    }
                })
        }
        _ => Err("usage: --video-rtp send|receive h264|vp8 <address> <film> [<out>]".to_owned()),
    };
    match outcome {
        Ok(said) => {
            println!("  ok    {said}");
            ExitCode::SUCCESS
        }
        Err(why) => {
            println!("  FAIL  {why}");
            ExitCode::FAILURE
        }
    }
}

fn session(kind: Kind, remote: SocketAddr, now: Instant) -> VideoSession {
    let config = VideoStreamConfig::new(
        0x5190_1a1b,
        kind.payload(),
        65_500,
        u32::MAX - 90_000,
        remote,
        kind.rtp(),
        "film@sipral",
    )
    .with_pacing_rate(BIT_RATE * 5 / 2)
    .with_rtcp(VideoRtcp::SeparatePort(SocketAddr::new(
        remote.ip(),
        remote.port() + 1,
    )));
    VideoSession::new(&config, now, 0.5)
}

fn play(film: &Film, remote: SocketAddr) -> Result<String, String> {
    let sockets = Sockets::bind(route_to(remote))?;
    let start = Instant::now();
    let mut session = session(film.kind, remote, start);
    let unix = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map_or(0, |since| since.as_secs());
    let clock = WallClock::from_unix(start, unix, 0);
    let control = SocketAddr::new(sockets.local.ip(), sockets.local.port() + 1);
    let mut shown = 0_u32;
    let mut packets = 0_u32;
    let mut pictures = film.pictures.iter();
    loop {
        let now = Instant::now();
        if now >= start + PICTURE * shown {
            match pictures.next() {
                Some(picture) => {
                    session
                        .send_frame(picture, now)
                        .map_err(|why| format!("picture {shown}: {why}"))?;
                    shown += 1;
                }
                None if session.queued() == 0 => break,
                None => {}
            }
        }
        while let Some(packet) = session.poll_transmit(now) {
            sockets.write(sockets.local, packet.to, &packet.datagram);
            packets += 1;
        }
        while let Some(report) = session.poll_rtcp(now, clock.at(now), 0.5) {
            sockets.write(control, report.to, &report.datagram);
        }
        std::thread::sleep(Duration::from_millis(1));
    }
    // which is how the other end knows that the film is over
    let now = Instant::now();
    let bye = session
        .goodbye(now, clock.at(now))
        .ok_or("the stream had no goodbye to say")?;
    sockets.write(control, bye.to, &bye.datagram);
    Ok(format!("{shown} pictures sent in {packets} packets"))
}

fn take(film: &Film, at: SocketAddr, out: Option<&Path>) -> Result<String, String> {
    let socket = UdpSocket::bind(at).map_err(|why| format!("cannot bind {at}: {why}"))?;
    socket
        .set_read_timeout(Some(Duration::from_millis(100)))
        .map_err(|why| why.to_string())?;
    println!("  note  taking the film at {at}");
    let start = Instant::now();
    let mut session = session(film.kind, SocketAddr::new(at.ip(), 9), start);
    let mut pictures = Vec::new();
    let mut last = None;
    let mut inbox = vec![0; 65_535];
    loop {
        let got = socket.recv_from(&mut inbox);
        let now = Instant::now();
        if let Ok((len, from)) = got {
            let _ = session.receive(inbox.get(..len).unwrap_or_default(), from, now);
            last = Some(now);
        }
        session.handle_timeout(now);
        while let Some(event) = session.poll_event() {
            if let VideoEvent::Frame { frame, .. } = event {
                pictures.push(frame.data);
            }
        }
        let quiet = last.map_or(start + PATIENCE, |last| last + Duration::from_secs(2));
        if now > quiet {
            break;
        }
    }
    if let Some(out) = out {
        film.write(out, &pictures)?;
    }
    film.differs(&pictures).map_or_else(
        || Ok(format!("all {} pictures arrived as made", pictures.len())),
        Err,
    )
}

#[cfg(test)]
mod tests {
    use super::{access_units, is_media, ivf, units};

    #[test]
    fn a_stream_is_cut_at_its_delimiters_and_its_units_at_their_start_codes() {
        let stream = [
            &[0, 0, 0, 1, 9, 0x10][..],
            &[0, 0, 0, 1, 0x67, 1, 2],
            &[0, 0, 1, 0x65, 3, 0, 0, 3, 1],
            &[0, 0, 0, 1, 9, 0x30],
            &[0, 0, 1, 0x41, 4],
        ]
        .concat();
        assert_eq!(units(&stream).len(), 5);
        assert_eq!(units(&stream)[2], [0x65, 3, 0, 0, 3, 1]);
        let pictures = access_units(&stream);
        assert_eq!(pictures.len(), 2);
        assert_eq!(units(&pictures[0]), units(&stream)[..3]);
    }

    #[test]
    fn a_picture_is_told_from_what_shares_its_port() {
        assert!(is_media(&[0x80, 96, 0, 1]) && is_media(&[0x90, 0xe1, 0, 1]));
        assert!(!is_media(&[0x80, 200, 0, 1]), "a sender report");
        assert!(!is_media(&[0x81, 206, 0, 1]), "a picture loss indication");
        assert!(!is_media(&[0, 1, 0, 0]) && !is_media(&[22, 0xfe, 0xfd]));
    }

    #[test]
    fn an_ivf_file_is_read_to_its_last_picture_or_not_at_all() {
        let mut file = vec![0; 32];
        file[6] = 32;
        for picture in [&b"one"[..], b"other"] {
            file.push(u8::try_from(picture.len()).unwrap());
            file.extend_from_slice(&[0; 11]);
            file.extend_from_slice(picture);
        }
        let (header, pictures) = ivf(&file).unwrap();
        assert_eq!(header.len(), 32);
        assert_eq!(pictures, [b"one".to_vec(), b"other".to_vec()]);
        file.pop();
        assert_eq!(ivf(&file), None);
    }
}
