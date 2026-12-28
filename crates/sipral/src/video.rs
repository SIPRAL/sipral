// SPDX-License-Identifier: AGPL-3.0-only OR LicenseRef-Sipral-Commercial
// Copyright (c) 2026 Sipral

//! Video in a call: the `m=video` stream offered and answered beside the audio, and the stream it
//! runs on, behind the `video` feature.
//!
//! A call has video when it was given a socket and formats for it ([`CallVideo`], through
//! [`CallMedia::video`](crate::CallMedia::video) or
//! [`MediaEngine::add_video`](crate::MediaEngine::add_video)). Without, an offered `m=video` is
//! answered with port zero in its place (RFC 3264 §6), and nothing about the call's audio is
//! different either way: the audio stream is written, planned and run by the code that did it
//! before, and video never takes its lock.
//!
//! Nothing here encodes or decodes a picture. The application hands in what its encoder wrote,
//! VP8 or H.264, and takes back whole encoded frames for its decoder. [`VideoStream`] sits behind a
//! lock of its own, reached from any thread through a [`VideoShare`], so that a keyframe of a
//! hundred kilobytes being cut up and encrypted never holds up the thread that runs the audio.
//!
//! # Keys
//!
//! The video line has keys of its own, under the call's own policy and suites: an SDES line (RFC
//! 4568 §7.1.2: a master key is one stream's), or a DTLS association run on its own socket with the
//! certificate the call's audio names. It is never less protected than the audio beside it
//! ([`protected_enough`]).
//!
//! # A transport of its own
//!
//! The video has its socket and, in a call that runs ICE, an agent of its own there, with its own
//! credentials and candidates and the audio's role and tiebreaker
//! ([`LocalIce::beside`](crate::ice::LocalIce)). No picture, report or handshake record leaves
//! before that agent has a path, and losing it stops the video alone. Its TURN relay is its own too
//! ([`CallMedia::video_relay`](crate::CallMedia)): a server knows an allocation by the socket it
//! was asked for from.
//!
//! Nothing of it is bundled with the audio's: an offer from here never puts it
//! in a BUNDLE group, and one that does is answered with the video outside the group, which RFC 9143
//! §7.3.2 lets an answerer do where the line has an address of its own. One that has none
//! ([`stands_alone`]) is refused.

use std::net::SocketAddr;
use std::sync::{Arc, Mutex, MutexGuard, OnceLock, PoisonError, Weak};
use std::time::{Duration, Instant};

use sipral_core::sdp::video::{
    AgreedVideo, VIDEO, VideoAgreement, VideoCapabilities, VideoFormat, VideoPlan,
};
use sipral_core::sdp::{
    Attribute, Connection, Crypto, Direction, Keying, MediaDescription, RtcpPlan,
    SessionDescription, SrtpSupport, StreamAnswer,
};
#[cfg(feature = "ice")]
use sipral_nat::ice::Claim;
use sipral_rtp::avpf::{
    FeedbackPayload, PictureFeedbackSupport, picture_feedback_negotiated, video_answer_attributes,
};
use sipral_rtp::is_rtcp;
use sipral_rtp::srtp::Suite;
use sipral_rtp::video::{
    AssemblerConfig, H264Input, Heard, VideoEvent, VideoReceived, VideoRtcp, VideoRtcpReceived,
    VideoSendError, VideoSession, VideoStatistics, VideoStreamConfig, VideoTransmit, shown_at,
};

use crate::clock::WallClock;
use crate::codec::CodecCatalog;
use crate::error::MediaError;
use crate::keying::{self, Shape};
use crate::session::{Draws, Rekey, StreamIdentity};
use crate::share::SessionUnavailable;

#[cfg(any(feature = "dtls", feature = "ice"))]
mod transport;

/// Where the audio session says what is heard when, for the picture to follow without either thread
/// waiting for the other's stream.
pub(crate) type HeardSlot = Arc<Mutex<Option<Heard>>>;

/// The least between two keyframes asked for by SIP INFO.
const ASK_SPACING: Duration = Duration::from_secs(1);

/// Where a call's video goes and what it may carry, handed in with [`CallMedia`](crate::CallMedia).
#[derive(Clone, Debug)]
#[non_exhaustive]
pub struct CallVideo {
    /// The socket video arrives at: one of its own, never the audio's.
    pub address: SocketAddr,
    /// That socket's address as seen from outside, written in the description instead. In a call
    /// that runs ICE it is the video's server-reflexive candidate as well, or a lite end's one
    /// host candidate, and has to be known by now: the video's description has every candidate
    /// there is, even in a call that trickles the audio's.
    pub public: Option<SocketAddr>,
    /// What this end encodes and decodes, most preferred first. Keys and multiplexing are the
    /// call's own and are not read from here.
    pub capabilities: VideoCapabilities,
    /// The feedback asked for and answered: Generic NACKs, PLIs and FIRs.
    pub feedback: PictureFeedbackSupport,
    /// How the application's H.264 encoder writes a frame.
    pub h264_input: H264Input,
    /// Which way pictures may flow: what an offer says, and the most an answer allows.
    /// `RecvOnly` shows the far end's picture without turning this end's camera on.
    pub direction: Direction,
}

impl CallVideo {
    /// Video both ways on the socket at `address`, in these formats, with NACK, PLI and FIR.
    #[must_use]
    pub fn new(address: SocketAddr, formats: Vec<VideoFormat>) -> Self {
        Self {
            address,
            public: None,
            // PBXes refuse RTP/AVPF and take the feedback lines on RTP/AVP
            capabilities: VideoCapabilities::new(formats).with_feedback_profile(false),
            feedback: PictureFeedbackSupport::ALL,
            h264_input: H264Input::default(),
            direction: Direction::SendRecv,
        }
    }

    /// The same, allowed to flow `direction` only.
    #[must_use]
    pub const fn with_direction(mut self, direction: Direction) -> Self {
        self.direction = direction;
        self
    }

    /// The same, described by the socket's address as seen from outside. As for the audio, one
    /// mapping is one port, so RTCP is asked for on the same one (RFC 5761).
    #[must_use]
    pub const fn with_public_address(mut self, public: SocketAddr) -> Self {
        self.public = Some(public);
        self
    }

    /// The same, asking for and answering this feedback.
    #[must_use]
    pub const fn with_feedback(mut self, feedback: PictureFeedbackSupport) -> Self {
        self.feedback = feedback;
        self
    }

    /// The same, for an H.264 encoder that writes `input`.
    #[must_use]
    pub const fn with_h264_input(mut self, input: H264Input) -> Self {
        self.h264_input = input;
        self
    }

    /// The address a description gives the stream.
    pub(crate) fn described(&self) -> SocketAddr {
        self.public.unwrap_or(self.address)
    }
}

/// What one call's video opens with: what it was given, and its starting numbers.
#[derive(Clone, Debug)]
pub(crate) struct Given {
    pub(crate) video: CallVideo,
    pub(crate) identity: StreamIdentity,
}

/// Whether video keyed as `video` may stand beside audio keyed as `audio` under the call's policy:
/// never less protected. Keys in the signalling are less than a handshake's, unless the policy has
/// the call take either.
pub(crate) fn protected_enough(catalog: &CodecCatalog, audio: Shape, video: Shape) -> bool {
    let policy = catalog.srtp();
    match video {
        Shape::Clear => audio == Shape::Clear && !policy.requires(),
        Shape::Sdes => {
            policy.falls_back()
                || (audio != Shape::Dtls && !(policy.wants_dtls() && policy.requires()))
        }
        Shape::Dtls => policy.wants_dtls(),
    }
}

/// Whether an offered line has a transport to run on outside its BUNDLE group. RFC 9143 §7.3.2 has
/// an answerer move one out of the group only where its address is its own: a `bundle-only` line
/// has none, and one at the address of another in the group runs on that one's. The placeholder of a
/// description that trickles (RFC 8840 §4.1.1) is no address yet.
fn stands_alone(offer: &SessionDescription, offered: &MediaDescription) -> bool {
    const PLACEHOLDER: u16 = 9;
    if offered.has_flag("bundle-only") {
        return false;
    }
    if offered.port == PLACEHOLDER || !crate::webrtc::bundled(offer, offered) {
        return true;
    }
    let host = |stream| {
        offer
            .connection_of(stream)
            .map(|connection| connection.address.as_str())
    };
    !offer.media.iter().any(|other| {
        !core::ptr::eq(other, offered)
            && !other.is_rejected()
            && other.port == offered.port
            && host(other) == host(offered)
            && crate::webrtc::bundled(offer, other)
    })
}

/// The video line of an offer, in a call under `catalog`. `mux` says whether the call asks for RTCP
/// on the RTP port, and `session` is the description's own `c=`.
pub(crate) fn offer(
    video: &CallVideo,
    catalog: &CodecCatalog,
    (srtp, mux): (SrtpSupport, bool),
    session: Option<&Connection>,
) -> MediaDescription {
    // a WebRTC endpoint takes the feedback profile and no other
    let profile = video.capabilities.feedback_profile || catalog.webrtc();
    let mut stream = video
        .capabilities
        .clone()
        .with_feedback_profile(profile)
        .with_rtcp_mux(mux || video.public.is_some())
        .with_srtp(srtp)
        .offer(video.described().port(), video.direction);
    let at = before_direction(&stream);
    stream.attributes.splice(
        at..at,
        video.feedback.offer_attributes(FeedbackPayload::All),
    );
    connect(&mut stream, video, session);
    stream
}

/// Give the stream a `c=` line of its own where its socket is not at the session's address.
pub(crate) fn connect(
    stream: &mut MediaDescription,
    video: &CallVideo,
    session: Option<&Connection>,
) {
    let own = Connection::new(video.described().ip());
    stream.connection = (session != Some(&own)).then_some(own);
}

/// Where a line's own attributes go: before its direction.
fn before_direction(stream: &MediaDescription) -> usize {
    stream
        .attributes
        .iter()
        .position(|attribute| attribute.direction().is_some())
        .unwrap_or(stream.attributes.len())
}

/// Whether a stream is video that neither end refused so far.
pub(crate) fn is_live(stream: &MediaDescription) -> bool {
    stream.media == VIDEO && !stream.is_rejected()
}

/// Where the first live video stream of a description stands.
pub(crate) fn position(description: &SessionDescription) -> Option<usize> {
    description.media.iter().position(is_live)
}

/// What the answer to a video line keys it with.
#[derive(Clone, Debug)]
pub(crate) enum Keys {
    Plain,
    Sdes(Crypto),
    /// The `a=fingerprint` and `a=setup` of the answer.
    #[cfg(feature = "dtls")]
    Dtls(String, String),
}

impl Keys {
    const fn shape(&self) -> Shape {
        match self {
            Self::Plain => Shape::Clear,
            Self::Sdes(_) => Shape::Sdes,
            #[cfg(feature = "dtls")]
            Self::Dtls(..) => Shape::Dtls,
        }
    }

    fn lines(&self) -> Vec<Attribute> {
        match self {
            Self::Plain => Vec::new(),
            Self::Sdes(crypto) => vec![crypto.attribute()],
            #[cfg(feature = "dtls")]
            Self::Dtls(fingerprint, setup) => vec![
                Attribute::with_value("fingerprint", fingerprint),
                Attribute::with_value("setup", setup),
            ],
        }
    }
}

/// The answer to `offered`, one video stream of `offer`, or `None` to leave it refused: no format
/// in common, a transport this stream does not run on, or no keys where the call's audio or policy
/// has them. `audio` is how the answer keys the call's audio, and `ice` whether an agent is to find
/// the stream's path.
pub(crate) fn answer(
    video: &CallVideo,
    catalog: &CodecCatalog,
    (offer, offered): (&SessionDescription, &MediaDescription),
    audio: Shape,
    (keys, ice): (&Keys, bool),
    session: Option<&Connection>,
) -> Option<MediaDescription> {
    let shape = keys.shape();
    // one association keys RTP and RTCP both (RFC 5764 §4.2), the agent here has the one component,
    // and an offer that says so leaves no other way (RFC 8858 §4.3)
    let mux_only = offered.has_rtcp_mux_only();
    let must_mux = shape == Shape::Dtls || ice || mux_only;
    if !protected_enough(catalog, audio, shape)
        || !stands_alone(offer, offered)
        || (must_mux && !offered.has_rtcp_mux())
    {
        return None;
    }
    let mux = must_mux
        || catalog.capabilities().rtcp_mux
        || video.public.is_some()
        || crate::webrtc::mux_required(offer, offered);
    let mut accepted = video.capabilities.clone().with_rtcp_mux(mux).accept(
        offered,
        video.described().port(),
        video.direction,
    )?;
    // one format, so that what arrives and what is sent is the same one: the offerer's first
    // that this end takes (RFC 3264 §6.1)
    accepted.formats.truncate(1);
    let payload: u8 = accepted.formats.first()?.parse().ok()?;
    accepted.attributes.retain(|attribute| {
        attribute.name != "fmtp"
            || attribute
                .value
                .as_deref()
                .and_then(|value| value.split(' ').next())
                .and_then(|named| named.parse().ok())
                == Some(payload)
    });
    if let Some(mid) = offered.mid() {
        // RFC 5888 §9.2
        accepted = accepted.with_attribute(Attribute::with_value("mid", mid));
    }
    for line in video_answer_attributes(offered, &[payload], video.feedback) {
        accepted = accepted.with_attribute(line);
    }
    for line in keys.lines() {
        accepted = accepted.with_attribute(line);
    }
    let mut alone = offer.clone();
    alone.media = vec![offered.clone()];
    let mut stream = alone
        .answer(
            offer.origin.clone(),
            Connection::new(video.described().ip()),
            &[StreamAnswer::Accept(accepted)],
        )
        .ok()?
        .media
        .pop()?;
    if mux_only {
        crate::webrtc::add_mux_only(&mut stream);
    }
    connect(&mut stream, video, session);
    Some(stream)
}

/// What a pair of descriptions settled for a call's video: the plan, and the feedback both agreed.
#[derive(Clone, Debug, PartialEq, Eq)]
pub(crate) struct Settled {
    pub(crate) plan: VideoPlan,
    /// Where the stream stands in both descriptions.
    pub(crate) index: usize,
    feedback: PictureFeedbackSupport,
    /// This end's role in the DTLS association the two agreed; `None` where they agreed none, or
    /// put it off (`holdconn`).
    #[cfg(feature = "dtls")]
    pub(crate) role: Option<sipral_dtls::Role>,
}

impl Settled {
    /// The format this end sends.
    fn first(&self) -> Option<&AgreedVideo> {
        self.plan.formats.first()
    }

    fn sends(&self) -> bool {
        matches!(
            self.plan.direction,
            Direction::SendRecv | Direction::SendOnly
        )
    }

    fn receives(&self) -> bool {
        matches!(
            self.plan.direction,
            Direction::SendRecv | Direction::RecvOnly
        )
    }

    fn rtcp(&self) -> VideoRtcp {
        match self.plan.rtcp {
            RtcpPlan::Muxed => VideoRtcp::Muxed,
            RtcpPlan::SeparatePort { remote, .. } => VideoRtcp::SeparatePort(remote),
            RtcpPlan::Off => VideoRtcp::Off,
        }
    }

    /// Whether the far end wrote its H.264 parameter sets in its description.
    fn sets_known(&self) -> bool {
        self.plan.formats.iter().any(|agreed| {
            matches!(&agreed.codec, VideoAgreement::H264(h264) if h264.remote_parameter_sets.is_some())
        })
    }

    /// Every number a packet may arrive under, and the format it names.
    fn accepted(&self) -> Vec<(u8, sipral_rtp::video::VideoFormat)> {
        self.plan
            .formats
            .iter()
            .map(|agreed| (agreed.payload_in, format_of(&agreed.codec)))
            .collect()
    }
}

/// The payload format of an agreed codec.
fn format_of(codec: &VideoAgreement) -> sipral_rtp::video::VideoFormat {
    match codec {
        VideoAgreement::H264(agreed) => {
            sipral_rtp::video::VideoFormat::H264(agreed.packetization_mode)
        }
        // the only other one this build negotiates
        _ => sipral_rtp::video::VideoFormat::Vp8,
    }
}

/// This end's role in the association a stream's two `a=setup` lines agree.
#[cfg(feature = "dtls")]
fn role_of(
    local: &SessionDescription,
    ours: &MediaDescription,
    keying: Option<&Keying>,
) -> Result<Option<sipral_dtls::Role>, MediaError> {
    use sipral_dtls::setup::Setup;
    let Some(Keying::Dtls { setup: theirs, .. }) = keying else {
        return Ok(None);
    };
    let read = |written: &str| Setup::parse(written).map_err(|_| MediaError::DtlsRole);
    let ours = crate::engine::setup_in(local, Some(ours)).ok_or(MediaError::DtlsRole)?;
    crate::dtls::role_after(read(&ours)?, theirs.as_deref().map(read).transpose()?)
}

/// What the two descriptions agreed on video, `None` when there is none or one end refused it.
/// `audio` is how the call's audio is keyed.
///
/// # Errors
///
/// [`MediaError::SrtpRequired`] for a stream protected less than the call's policy or its audio
/// ask, [`MediaError::UnusableKeying`] for keys this build will not be held to,
/// [`MediaError::NoDtlsSrtp`] for a handshake the call has none of, [`MediaError::DtlsNeedsRtcpMux`]
/// and [`MediaError::DtlsRole`] as for the audio, and [`MediaError::Description`] when the streams
/// pair up and the plan still cannot be read.
pub(crate) fn settle(
    catalog: &CodecCatalog,
    local: &SessionDescription,
    remote: &SessionDescription,
    audio: Shape,
) -> Result<Option<Settled>, MediaError> {
    let Some((index, (ours, theirs))) = local
        .media
        .iter()
        .zip(&remote.media)
        .enumerate()
        .find(|(_, (ours, theirs))| is_live(ours) && is_live(theirs))
    else {
        return Ok(None);
    };
    let Some(plan) = local.video_plan(remote, index)? else {
        return Ok(None);
    };
    let shape = Shape::of(plan.keying.as_ref());
    match &plan.keying {
        Some(Keying::Dtls { .. }) if !catalog.srtp().wants_dtls() => {
            return Err(MediaError::NoDtlsSrtp);
        }
        _ if !protected_enough(catalog, audio, shape) => return Err(MediaError::SrtpRequired),
        // best effort: both wrote keys and none resulted
        None if keying::wrote_crypto(ours) && keying::wrote_crypto(theirs) => {
            return Err(MediaError::UnusableKeying);
        }
        Some(Keying::Sdes { remote, .. }) if !keying::peer_line_holds(theirs, remote.tag) => {
            return Err(MediaError::UnusableKeying);
        }
        // RFC 5764 §4.2: without it there would be two associations, and this runs one
        #[cfg(feature = "dtls")]
        Some(Keying::Dtls { .. }) if matches!(plan.rtcp, RtcpPlan::SeparatePort { .. }) => {
            return Err(MediaError::DtlsNeedsRtcpMux);
        }
        _ => {}
    }
    #[cfg(feature = "dtls")]
    let role = role_of(local, ours, plan.keying.as_ref())?;
    let feedback = plan
        .formats
        .first()
        .map_or_else(PictureFeedbackSupport::default, |agreed| {
            picture_feedback_negotiated(ours, theirs, (agreed.payload_in, agreed.payload))
        });
    Ok(Some(Settled {
        plan,
        index,
        feedback,
        #[cfg(feature = "dtls")]
        role,
    }))
}

/// A datagram of a call's video on its way out.
#[derive(Clone, Debug, PartialEq, Eq)]
#[non_exhaustive]
pub struct VideoDatagram {
    /// The socket it leaves from: the call's video socket, or the port after it for RTCP where the
    /// descriptions did not multiplex the two.
    pub local: SocketAddr,
    /// Whether that is the port after the video socket's.
    pub from_next_port: bool,
    /// Where it goes.
    pub destination: SocketAddr,
    /// What is sent.
    pub payload: Vec<u8>,
    /// How it leaves: a datagram from `local`, or, for a relay reached over TCP or TLS
    /// ([`Relays::over`](crate::Relays::over)), bytes to write in order on `local`'s connection to
    /// `destination`.
    #[cfg(feature = "ice")]
    pub transport: crate::TurnTransport,
}

impl VideoDatagram {
    /// One that leaves from the video socket itself.
    fn new(local: SocketAddr, destination: SocketAddr, payload: Vec<u8>) -> Self {
        Self {
            local,
            from_next_port: false,
            destination,
            payload,
            #[cfg(feature = "ice")]
            transport: crate::TurnTransport::Udp,
        }
    }

    /// One of the stream's agent's, or for its relay.
    #[cfg(feature = "ice")]
    pub(crate) fn over(
        local: SocketAddr,
        (destination, transport): (SocketAddr, crate::TurnTransport),
        payload: Vec<u8>,
    ) -> Self {
        Self {
            transport,
            ..Self::new(local, destination, payload)
        }
    }
}

/// Why a frame was not sent.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
#[non_exhaustive]
pub enum VideoFrameRefused {
    /// The call does not have this end sending: it is held, or its camera is off.
    NotSending,
    /// The stream did not take it.
    Stream(VideoSendError),
}

impl core::fmt::Display for VideoFrameRefused {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        match self {
            Self::NotSending => f.write_str("the call's video is not sending"),
            Self::Stream(error) => write!(f, "{error}"),
        }
    }
}

impl core::error::Error for VideoFrameRefused {}

/// One call's video, both ways.
#[derive(Debug)]
pub struct VideoStream {
    session: VideoSession,
    settled: Settled,
    /// Whether this end holds the call. The descriptions leave a held call `sendonly`, for the
    /// music its audio may play; a camera has nothing to send the held.
    holding: bool,
    local: SocketAddr,
    clock: WallClock,
    draws: Draws,
    /// A keyframe to ask for by SIP INFO, where no RTCP message was agreed for it: the engine
    /// sends it, no sooner than `ask_after`.
    ask_by_info: bool,
    ask_after: Instant,
    heard: HeardSlot,
    /// The agent that finds the stream's path; without one it goes where the descriptions say, or
    /// where the far end is heard from.
    #[cfg(feature = "ice")]
    ice: Option<crate::ice::Ice>,
    #[cfg(feature = "dtls")]
    dtls: Option<crate::dtls::Association>,
    /// The suite a handshake agreed.
    suite: Option<Suite>,
    /// Why the stream cannot go on, and since when, for the engine to report.
    failed: Option<(MediaError, Instant)>,
    /// Since when the stream is without the path it lost, until it finds another.
    #[cfg(feature = "ice")]
    pathless: Option<Instant>,
    /// When it found one again, for the engine to report after the loss.
    regained: Option<Instant>,
    /// Whether [`VideoStream::take_engine_call`] has said so.
    news_told: bool,
}

/// What a stream opens with beside what it was given and what was settled.
#[derive(Debug)]
#[cfg_attr(not(feature = "dtls"), derive(Clone, Copy))]
pub(crate) struct Opening<'a> {
    pub(crate) cname: &'a str,
    pub(crate) clock: WallClock,
    #[cfg(feature = "dtls")]
    pub(crate) handshake: Option<crate::dtls::Handshake>,
    pub(crate) now: Instant,
}

impl VideoStream {
    /// Open the stream `settled` describes.
    ///
    /// # Errors
    ///
    /// [`MediaError::UnusableKeying`] for a crypto line this build will not be held to.
    pub(crate) fn open(
        given: &Given,
        settled: Settled,
        opening: Opening<'_>,
    ) -> Result<Self, MediaError> {
        let Opening {
            cname, clock, now, ..
        } = opening;
        let agreed = settled.first().ok_or(MediaError::StreamRefused)?;
        let mut draws = Draws::new(given.identity.seed);
        let config = VideoStreamConfig::new(
            given.identity.ssrc,
            agreed.payload,
            given.identity.sequence,
            given.identity.timestamp,
            settled.plan.remote,
            format_of(&agreed.codec),
            cname,
        )
        .with_accepted(settled.accepted())
        .with_h264_input(given.video.h264_input)
        .with_feedback(settled.feedback)
        .with_rtcp(settled.rtcp())
        .with_assembler(AssemblerConfig::default().with_sets_known(settled.sets_known()))
        .with_fir_sequence(draws.word().to_be_bytes()[0]);
        let mut session = VideoSession::new(&config, now, draws.unit());
        match &settled.plan.keying {
            None => {}
            Some(Keying::Sdes { local, remote }) => {
                session = session.with_security(keying::security(local, remote)?);
            }
            #[cfg(feature = "dtls")]
            Some(Keying::Dtls { .. }) => session = session.awaiting_keys(crate::dtls::MOST),
            #[cfg(not(feature = "dtls"))]
            Some(Keying::Dtls { .. }) => return Err(MediaError::NoDtlsSrtp),
        }
        session.set_receiving(settled.receives());
        Ok(Self {
            session,
            settled,
            holding: false,
            local: given.video.address,
            clock,
            draws,
            ask_by_info: false,
            ask_after: now,
            heard: HeardSlot::default(),
            #[cfg(feature = "ice")]
            ice: None,
            #[cfg(feature = "dtls")]
            dtls: opening.handshake.map(crate::dtls::Association::new),
            suite: None,
            failed: None,
            #[cfg(feature = "ice")]
            pathless: None,
            regained: None,
            news_told: false,
        })
    }

    /// The stream is the call's from now on. An encoder that already runs, for another call or
    /// before, is mid-stream, and is asked for a keyframe.
    pub(crate) fn start(&mut self, now: Instant) {
        #[cfg(all(feature = "dtls", feature = "ice"))]
        if let Some(dtls) = self.dtls.as_mut() {
            dtls.run_over(self.ice.as_ref());
        }
        self.ask_encoder(now);
    }

    /// Whether a re-negotiation that settled on this can be followed, rather than a stream opened
    /// anew: one cannot move between keyed and plain, nor to another DTLS association, which
    /// another certificate or the other role asks for (RFC 8842 §3.1).
    pub(crate) fn follows(&self, settled: &Settled) -> bool {
        let (was, now) = (
            self.settled.plan.keying.as_ref(),
            settled.plan.keying.as_ref(),
        );
        #[cfg(feature = "dtls")]
        if let (
            Some(Keying::Dtls {
                fingerprints: had, ..
            }),
            Some(Keying::Dtls { fingerprints, .. }),
        ) = (was, now)
        {
            let running = self.dtls.as_ref().map(crate::dtls::Association::role);
            return crate::dtls::same_fingerprints(had, fingerprints)
                && (settled.role.is_none() || settled.role == running);
        }
        Shape::of(was) == Shape::of(now)
    }

    /// Follow what a re-negotiation settled on, keeping the stream's numbers and keys' history.
    /// `local` is the socket it runs on now.
    ///
    /// # Errors
    ///
    /// [`MediaError::KeyingChanged`] when it cannot be followed ([`VideoStream::follows`]), and
    /// [`MediaError::UnusableKeying`]; the stream is then as it was.
    pub(crate) fn adopt(
        &mut self,
        settled: Settled,
        local: SocketAddr,
        now: Instant,
    ) -> Result<(), MediaError> {
        if !self.follows(&settled) {
            return Err(MediaError::KeyingChanged);
        }
        let was = &self.settled.plan;
        let agreed = settled.first().ok_or(MediaError::StreamRefused)?;
        let (fresh_local, fresh_remote) = match (&was.keying, &settled.plan.keying) {
            (
                Some(Keying::Sdes {
                    local: was_local,
                    remote: was_remote,
                }),
                Some(Keying::Sdes { local, remote }),
            ) => (
                Rekey::between(was_local, local)?,
                Rekey::between(was_remote, remote)?,
            ),
            _ => (None, None),
        };
        self.session.reformat(
            format_of(&agreed.codec),
            agreed.payload,
            settled.accepted(),
            now,
        );
        // where an agent runs, a description's address is its default candidate and no more
        #[cfg(feature = "ice")]
        let signalled = self.ice.is_none();
        #[cfg(not(feature = "ice"))]
        let signalled = true;
        if signalled && was.remote != settled.plan.remote {
            self.session.relocate(settled.plan.remote);
            #[cfg(feature = "dtls")]
            if let Some(dtls) = self.dtls.as_mut() {
                dtls.forget_peer();
            }
        }
        self.session
            .set_rtcp(settled.rtcp(), settled.feedback, now, self.draws.unit());
        if let Some(Rekey {
            policy,
            master,
            what,
        }) = fresh_local
        {
            self.session.rekey_local(policy, master, what);
        }
        if let Some(Rekey {
            policy,
            master,
            what,
        }) = fresh_remote
        {
            self.session.rekey_remote(policy, master, what);
        }
        self.session.set_receiving(settled.receives());
        self.local = local;
        let sent = self.is_sending();
        self.settled = settled;
        self.sending_changed(sent, now);
        Ok(())
    }

    /// Whether this end holds the call.
    pub(crate) fn set_holding(&mut self, holding: bool, now: Instant) {
        let sent = self.is_sending();
        self.holding = holding;
        self.sending_changed(sent, now);
    }

    fn sending_changed(&mut self, sent: bool, now: Instant) {
        match (sent, self.is_sending()) {
            (true, false) => self.session.drop_queued(),
            // the far end's decoder has seen nothing since: it needs a picture that stands alone
            (false, true) => self.ask_encoder(now),
            _ => {}
        }
    }

    /// Ask the encoder for a keyframe, if its frames can leave: one that waits for keys or a path
    /// is asked when they are there, for a picture that is new then.
    fn ask_encoder(&mut self, now: Instant) {
        if self.is_sending() && !self.is_awaiting_keys() && !self.is_awaiting_path() {
            self.session.keyframe_requested(now);
        }
    }

    /// Whether frames are being taken for sending: agreed, and the call not held here.
    #[must_use]
    pub fn is_sending(&self) -> bool {
        self.settled.sends() && !self.holding
    }

    /// What the two ends agreed on the codec this end sends: VP8's limits, or H.264's
    /// configuration and the level the far end takes.
    #[must_use]
    pub fn codec(&self) -> Option<&VideoAgreement> {
        self.settled.first().map(|agreed| &agreed.codec)
    }

    /// Which way pictures may flow now, as seen from here.
    #[must_use]
    pub const fn direction(&self) -> Direction {
        self.settled.plan.direction
    }

    /// The feedback both ends agreed.
    #[must_use]
    pub const fn feedback(&self) -> PictureFeedbackSupport {
        self.settled.feedback
    }

    /// Whether the stream is encrypted.
    #[must_use]
    pub const fn is_encrypted(&self) -> bool {
        self.session.is_protected()
    }

    /// Whether the two ends agreed to encryption and the handshake has not ended yet. No picture
    /// flows meanwhile: [`VideoStream::send_frame`] refuses one, and
    /// [`VideoEvent::KeyframeRequested`] says when to start.
    #[must_use]
    pub const fn is_awaiting_keys(&self) -> bool {
        self.settled.plan.keying.is_some() && !self.session.is_protected()
    }

    /// Whether the video runs over ICE and there is no path to send on: none found yet, or the one
    /// it had is lost. No picture flows meanwhile, as while it waits for keys.
    #[must_use]
    pub const fn is_awaiting_path(&self) -> bool {
        self.session.is_suspended()
    }

    /// The SRTP suite the pictures go under: `None` for video in the clear, and until a handshake
    /// has agreed one.
    #[must_use]
    pub fn suite(&self) -> Option<Suite> {
        match self.keying()? {
            Keying::Sdes { local, .. } => Some(keying::transform(local.suite)),
            Keying::Dtls { .. } => self.suite,
        }
    }

    /// What the stream has counted since it opened.
    #[must_use]
    pub fn statistics(&self) -> VideoStatistics {
        self.session.statistics()
    }

    /// The round-trip time the far end's last report gave (RFC 3550 §6.4.1).
    #[must_use]
    pub const fn round_trip_time(&self) -> Option<Duration> {
        self.session.round_trip_time()
    }

    /// Send one encoded frame, captured at `captured`: the instant on the same clock every other
    /// call here is given, and what lines the picture up with the audio. How many packets it made.
    ///
    /// The first frame of a call, and the first after a hold or a lost path, has to be a keyframe;
    /// the stream asks for it with [`VideoEvent::KeyframeRequested`].
    ///
    /// # Errors
    ///
    /// [`VideoFrameRefused::NotSending`] while held or `recvonly`, and what the stream refuses:
    /// everything until it has its keys and ICE has found it a path, a full queue, which says
    /// the encoder writes faster than the rate set with [`VideoStream::set_bit_rate`], and, after
    /// that, everything up to the keyframe the stream asks for.
    pub fn send_frame(
        &mut self,
        frame: &[u8],
        captured: Instant,
    ) -> Result<usize, VideoFrameRefused> {
        if !self.is_sending() {
            self.session.pass_over(frame);
            return Err(VideoFrameRefused::NotSending);
        }
        self.session
            .send_frame(frame, captured)
            .map_err(VideoFrameRefused::Stream)
    }

    /// The bit rate the encoder was set to, in bits per second, whatever the way to the far end
    /// carries. Packets leave at two and a half times it.
    pub fn set_bit_rate(&mut self, bits_per_second: u32, now: Instant) {
        self.session.set_bit_rate(bits_per_second, now);
    }

    /// Let the far end's reports settle the encoder's bit rate, up to `most`:
    /// [`VideoEvent::BitRate`] says what to aim for, now and whenever it moves. It starts at
    /// 300 kbit/s, or at `most` if that is less, and stays there for a far end that sends no
    /// reports.
    pub fn adapt_bit_rate(&mut self, most: u32, now: Instant) {
        self.session.adapt_bit_rate(most, now);
    }

    /// When to show the frame at `timestamp`, which arrived at `arrived`: with the audio of the
    /// same moment, as the far end's reports on both streams tie them together, or as long after
    /// it arrived as audio waits to be heard. The audio is never held back for the picture.
    #[must_use]
    pub fn shown_at(&self, timestamp: u32, arrived: Instant) -> Instant {
        let heard = *self.heard.lock().unwrap_or_else(PoisonError::into_inner);
        shown_at(timestamp, arrived, self.session.sender_clock(), heard)
    }

    /// Follow what the audio session beside this stream says is heard.
    pub(crate) fn listen_beside(&mut self, heard: HeardSlot) {
        self.heard = heard;
    }

    /// Take a datagram that arrived on the video socket, or on the RTCP port after it. `false` when
    /// it was not this stream's.
    pub fn receive(&mut self, datagram: &[u8], from: SocketAddr, now: Instant) -> bool {
        #[cfg(feature = "ice")]
        let datagram = match self.receive_check(datagram, from, now) {
            Ok(payload) => payload,
            Err(ours) => return ours,
        };
        self.receive_payload(datagram, from, now)
    }

    /// The rest of [`VideoStream::receive`], once the agent has dealt with what is its own.
    fn receive_payload(&mut self, datagram: &[u8], from: SocketAddr, now: Instant) -> bool {
        #[cfg(feature = "dtls")]
        if sipral_nat::classify(datagram) == sipral_nat::Demux::Dtls {
            return self.receive_record(datagram, from, now);
        }
        // RFC 5761 §4 tells the two apart whichever socket they came to
        if is_rtcp(datagram) {
            let ntp = self.clock.at(now);
            matches!(
                self.session.receive_rtcp(datagram, from, now, ntp),
                VideoRtcpReceived::Read
            )
        } else {
            !matches!(
                self.session.receive(datagram, from, now),
                VideoReceived::Dropped(_)
            )
        }
    }

    /// The next datagram due out: an ICE check, a handshake record, a packet the pacer lets go, or
    /// an RTCP report. Loop until `None`, after every [`VideoStream::receive`] too, or the checks
    /// and the handshake stand still.
    pub fn poll_transmit(&mut self, now: Instant) -> Option<VideoDatagram> {
        #[cfg(feature = "ice")]
        if let Some(check) = self.poll_check() {
            return Some(check);
        }
        #[cfg(feature = "dtls")]
        if let Some(record) = self.poll_record(now) {
            return Some(record);
        }
        if let Some(packet) = self.session.poll_transmit(now) {
            let packet = VideoDatagram::new(self.local, packet.to, packet.datagram);
            return self.on_path(packet, now);
        }
        let unit = self.draws.unit();
        let report = self.session.poll_rtcp(now, self.clock.at(now), unit)?;
        self.on_path(self.control(report), now)
    }

    /// Send a datagram of the stream's own the way ICE chose, where an agent runs, telling it that
    /// the path is in use.
    #[cfg(feature = "ice")]
    fn on_path(&mut self, datagram: VideoDatagram, now: Instant) -> Option<VideoDatagram> {
        let Some(ice) = self.ice.as_mut() else {
            return Some(datagram);
        };
        ice.top_up();
        let (destination, transport, payload) = ice.send(&datagram.payload, now).ok()?;
        Some(VideoDatagram {
            destination,
            payload: payload.to_vec(),
            transport,
            ..datagram
        })
    }

    #[cfg(not(feature = "ice"))]
    #[allow(clippy::unused_self, clippy::unnecessary_wraps)]
    const fn on_path(&self, datagram: VideoDatagram, _now: Instant) -> Option<VideoDatagram> {
        Some(datagram)
    }

    /// What the stream ends with: its RTCP BYE (RFC 3550 §6.6), and the handshake's `close_notify`
    /// (RFC 6347 §4.2.8).
    pub(crate) fn goodbye(&mut self, now: Instant) -> Vec<VideoDatagram> {
        let bye = self
            .session
            .goodbye(now, self.clock.at(now))
            .and_then(|bye| self.on_path(self.control(bye), now));
        #[cfg_attr(not(feature = "dtls"), allow(unused_mut))]
        let mut said: Vec<VideoDatagram> = bye.into_iter().collect();
        #[cfg(feature = "dtls")]
        {
            if let Some(dtls) = self.dtls.as_mut() {
                dtls.close();
            }
            said.extend(core::iter::from_fn(|| self.poll_record(now)));
        }
        said
    }

    /// Why the stream cannot go on, once.
    pub(crate) fn take_failure(&mut self) -> Option<MediaError> {
        self.news_told = false;
        self.failed.take().map(|(error, _)| error)
    }

    /// Whether the stream found a path again after it had lost one, once.
    #[cfg(feature = "ice")]
    pub(crate) fn take_regained(&mut self) -> bool {
        self.regained.take().is_some()
    }

    fn control(&self, packet: VideoTransmit) -> VideoDatagram {
        let from_next_port = matches!(self.settled.plan.rtcp, RtcpPlan::SeparatePort { .. });
        let port = self.local.port();
        let port = port.saturating_add(u16::from(from_next_port));
        VideoDatagram {
            from_next_port,
            ..VideoDatagram::new(
                SocketAddr::new(self.local.ip(), port),
                packet.to,
                packet.datagram,
            )
        }
    }

    /// The next thing the stream has to say: a frame to decode, or a keyframe the far end needs.
    ///
    /// Never [`VideoEvent::KeyframeNeeded`]: where the two ends agreed no RTCP message to ask with,
    /// the engine asks by SIP INFO (RFC 5168) the next time its events are drained.
    pub fn poll_event(&mut self) -> Option<VideoEvent> {
        loop {
            match self.session.poll_event()? {
                VideoEvent::KeyframeNeeded => self.ask_by_info = true,
                event => return Some(event),
            }
        }
    }

    /// Give back what [`VideoStream::poll_event`] just gave, for it to give again first.
    pub fn put_back(&mut self, event: VideoEvent) {
        self.session.put_back(event);
    }

    /// Whether [`VideoStream::poll_event`] has something to give: not all of it comes with a
    /// datagram, so whoever drives the stream's timers asks here.
    #[must_use]
    pub fn has_events(&self) -> bool {
        self.session.has_events()
    }

    /// Whether the engine has something new to do for this stream, a keyframe to ask for by SIP
    /// INFO, a failure to report or a path found again: said once, for the thread that drives the stream to wake the
    /// one that polls the engine.
    pub fn take_engine_call(&mut self) -> bool {
        let fresh = self.session.take_keyframe_needed();
        self.ask_by_info |= fresh;
        let news = self.failed.is_some() || self.regained.is_some();
        let untold = news && !std::mem::replace(&mut self.news_told, true);
        fresh || untold
    }

    /// When the engine is to ask for a keyframe by SIP INFO, if it is.
    fn picture_deadline(&self) -> Option<Instant> {
        (self.ask_by_info || self.session.needs_keyframe()).then_some(self.ask_after)
    }

    /// Whether to ask now. The next is held back a second, since the far end's answer takes a
    /// round trip and the pictures until then are all missing it.
    pub(crate) fn take_picture_request(&mut self, now: Instant) -> bool {
        self.ask_by_info |= self.session.take_keyframe_needed();
        let due = self.picture_deadline().is_some_and(|at| at <= now);
        if due {
            self.ask_by_info = false;
            self.ask_after = now + ASK_SPACING;
        }
        due
    }

    /// Ask once more, a second after the last: that one still waits for its answer, or failed.
    pub(crate) const fn ask_again(&mut self) {
        self.ask_by_info = true;
    }

    /// The far end asked for a keyframe by SIP INFO.
    pub(crate) fn keyframe_requested(&mut self, now: Instant) {
        self.session.keyframe_requested(now);
    }

    /// The application's decoder cannot go on without a keyframe: ask the far end for one.
    pub fn request_keyframe(&mut self, now: Instant) {
        self.session.request_keyframe(now);
    }

    /// When to call [`VideoStream::handle_timeout`] and [`VideoStream::poll_transmit`], if nothing
    /// arrives first.
    #[must_use]
    pub fn poll_timeout(&self) -> Option<Instant> {
        #[cfg(feature = "dtls")]
        let handshake = self
            .dtls
            .as_ref()
            .and_then(crate::dtls::Association::poll_timeout);
        #[cfg(not(feature = "dtls"))]
        let handshake = None;
        #[cfg(feature = "ice")]
        let check = self.ice.as_ref().and_then(crate::ice::Ice::deadline);
        #[cfg(not(feature = "ice"))]
        let check = None;
        [self.session.poll_timeout(), handshake, check]
            .into_iter()
            .flatten()
            .min()
    }

    /// Act on the time.
    pub fn handle_timeout(&mut self, now: Instant) {
        #[cfg(feature = "ice")]
        self.check_timeout(now);
        #[cfg(feature = "dtls")]
        self.handshake_timeout(now);
        self.session.handle_timeout(now);
    }

    /// When the engine has something to do for the stream beside what [`VideoStream::poll_timeout`]
    /// says: a failure or a path found again to report, or a keyframe to ask for by SIP INFO.
    pub(crate) fn engine_deadline(&self) -> Option<Instant> {
        let failed = self.failed.as_ref().map(|(_, since)| *since);
        [failed, self.regained, self.picture_deadline()]
            .into_iter()
            .flatten()
            .min()
    }

    /// How near `datagram` from `from` is to this stream, for the streams that share a socket: the
    /// nearest takes it, and at zero it is this one's, or an answer from the TURN server that any
    /// holder of the relay takes for all. Where ICE runs that is the agent's to say; otherwise the address this one sends to, then its host, on which a stream
    /// that has heard its far end stands behind one that has not.
    #[cfg_attr(not(feature = "ice"), allow(unused_variables))]
    pub(crate) fn distance_of(&self, from: SocketAddr, datagram: &[u8]) -> u8 {
        #[cfg(feature = "ice")]
        if let Some(claimed) = self.claims(from, datagram) {
            return if claimed == Claim::Not { 4 } else { 0 };
        }
        let to = self.session.destination();
        let control = match self.settled.plan.rtcp {
            RtcpPlan::SeparatePort { remote, .. } => Some(remote),
            RtcpPlan::Muxed | RtcpPlan::Off => None,
        };
        #[cfg(feature = "dtls")]
        let shaken = self.dtls.as_ref().and_then(crate::dtls::Association::peer);
        #[cfg(not(feature = "dtls"))]
        let shaken = None;
        if to == from || control == Some(from) || shaken == Some(from) {
            0
        } else if to.ip() != from.ip() {
            3
        } else {
            1 + u8::from(self.session.has_latched() || shaken.is_some())
        }
    }

    /// The call's video has another socket.
    pub(crate) const fn set_local(&mut self, local: SocketAddr) {
        self.local = local;
    }

    /// Whether the stream already runs as `settled`, on the socket at `local`.
    pub(crate) fn is_on(&self, settled: &Settled, local: SocketAddr) -> bool {
        self.settled == *settled && self.local == local
    }

    /// What keys the stream, for the answer to a re-offer.
    pub(crate) const fn keying(&self) -> Option<&Keying> {
        self.settled.plan.keying.as_ref()
    }

    /// The association that keys the stream, for the answer to a re-offer: this end's role, and the
    /// far end's fingerprints.
    #[cfg(feature = "dtls")]
    pub(crate) fn association(&self) -> Option<(sipral_dtls::Role, Vec<String>)> {
        let Some(Keying::Dtls { fingerprints, .. }) = self.keying() else {
            return None;
        };
        Some((self.dtls.as_ref()?.role(), fingerprints.clone()))
    }
}

/// A stream, and whether its call still has it.
#[derive(Debug)]
pub(crate) struct Slot {
    pub(crate) stream: VideoStream,
    ended: bool,
    /// What the stream had counted when it ended, for the shares that outlive it.
    last: Arc<OnceLock<VideoStatistics>>,
}

impl Slot {
    /// The call has the stream no longer. Under the lock, so that a waiting share sends nothing
    /// after the BYE.
    pub(crate) fn end(&mut self) {
        self.ended = true;
        self.last.get_or_init(|| self.stream.statistics());
    }
}

/// The engine's own reference to one call's video: the strong one.
pub(crate) type Held = Arc<Mutex<Slot>>;

pub(crate) fn hold(stream: VideoStream) -> Held {
    Arc::new(Mutex::new(Slot {
        stream,
        ended: false,
        last: Arc::default(),
    }))
}

/// Take a stream's lock, poisoned or not, as [`crate::share::lock`] does and for its reason.
pub(crate) fn lock(held: &Held) -> MutexGuard<'_, Slot> {
    held.lock().unwrap_or_else(PoisonError::into_inner)
}

/// Access to one call's video from any thread, from
/// [`MediaEngine::video`](crate::MediaEngine::video).
///
/// It keeps nothing alive: the stream belongs to the engine and is gone when the call ends or its
/// video is removed, shares or not. The audio's lock is another one.
#[derive(Clone, Debug)]
pub struct VideoShare {
    slot: Weak<Mutex<Slot>>,
    last: Arc<OnceLock<VideoStatistics>>,
}

impl VideoShare {
    pub(crate) fn of(held: &Held) -> Self {
        Self {
            slot: Arc::downgrade(held),
            last: Arc::clone(&lock(held).last),
        }
    }

    /// What the stream has counted since it opened, or had when it ended.
    #[must_use]
    pub fn statistics(&self) -> VideoStatistics {
        self.with(|stream| stream.statistics())
            .unwrap_or_else(|_| self.last.get().copied().unwrap_or_default())
    }

    /// Run `act` on the stream once it is free. It must not reach this share again.
    ///
    /// # Errors
    ///
    /// [`SessionUnavailable::Ended`] once the call's video ended or the engine is gone.
    pub fn with<R>(
        &self,
        act: impl FnOnce(&mut VideoStream) -> R,
    ) -> Result<R, SessionUnavailable> {
        let held = self.slot.upgrade().ok_or(SessionUnavailable::Ended)?;
        let mut slot = lock(&held);
        if slot.ended {
            return Err(SessionUnavailable::Ended);
        }
        Ok(act(&mut slot.stream))
    }
}
