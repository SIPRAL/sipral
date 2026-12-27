// SPDX-License-Identifier: AGPL-3.0-only OR LicenseRef-Sipral-Commercial
// Copyright (c) 2026 Sipral

//! Video in a call, between two stacks with no network under either, as in `crate::tests`: whole
//! frames one way and the other, keys, holds, and a stream that joins, moves and leaves a call.

use std::net::SocketAddr;
use std::time::{Duration, Instant};

use sipral_core::endpoint::EndpointConfig;
use sipral_core::sdp::{MediaDescription, SessionDescription, parse};
use sipral_rtp::avpf::PictureFeedbackSupport;
use sipral_rtp::srtp::Suite;

use crate::codec::CodecCatalog;
use crate::error::MediaError;
use crate::event::{Event, MediaEvent};
use crate::keying::SrtpPolicy;
use crate::share::SessionUnavailable;
use crate::tests::{Pair, Stack, callee_media, callee_sip, caller_media, caller_sip, uri};
use crate::{
    CallHandle, CallMedia, CallVideo, Direction, H264Format, MediaConfig, MediaEngine,
    OutgoingCall, PacketizationMode, ProfileLevelId, TransportId, UaEvent, UserAgent, VideoCodec,
    VideoDatagram, VideoEvent, VideoFormat, VideoFrameRefused, Vp8Format,
};

#[cfg(feature = "dtls")]
mod dtls_tests;
#[cfg(feature = "ice")]
mod ice_tests;
#[cfg(all(feature = "dtls", feature = "ice"))]
mod lifecycle_tests;
#[cfg(feature = "ice")]
mod move_tests;
#[cfg(feature = "ice")]
mod relay_tests;
#[cfg(all(feature = "dtls", feature = "ice"))]
mod size_tests;

const UDP: TransportId = TransportId(1);

fn caller_video() -> SocketAddr {
    "192.0.2.1:42000".parse().expect("an address")
}

fn callee_video() -> SocketAddr {
    "192.0.2.2:42002".parse().expect("an address")
}

fn pcmu() -> CodecCatalog {
    CodecCatalog::with_order(&["PCMU"]).expect("an order")
}

fn vp8(payload: u8) -> VideoFormat {
    VideoFormat::new(payload, VideoCodec::Vp8(Vp8Format::default()))
}

fn h264(payload: u8) -> VideoFormat {
    VideoFormat::new(
        payload,
        VideoCodec::H264(H264Format::new(
            ProfileLevelId::DEFAULT,
            PacketizationMode::NonInterleaved,
        )),
    )
}

fn callers() -> CallVideo {
    CallVideo::new(caller_video(), vec![vp8(96)])
}

fn callees() -> CallVideo {
    CallVideo::new(callee_video(), vec![vp8(96)])
}

/// A VP8 frame of `len` octets: only its first bit says what it is.
fn picture(len: usize, key: bool) -> Vec<u8> {
    let mut frame: Vec<u8> = (0..len)
        .map(|at| u8::try_from(at % 251).expect("under 256"))
        .collect();
    frame[0] = u8::from(!key);
    frame
}

/// Two stacks, and what each gives the calls it places and answers.
struct Call {
    pair: Pair,
    placing: Option<CallVideo>,
    answering: Option<CallVideo>,
    /// Every SIP message sent, for what a description said.
    wire: Vec<Vec<u8>>,
}

/// A stack on a path that carries an INVITE with every key and candidate in one datagram.
fn stack(
    seed: u8,
    local: SocketAddr,
    media: SocketAddr,
    catalog: CodecCatalog,
    now: Instant,
) -> Stack {
    let mut config = EndpointConfig::default();
    config.datagram_limit.path_mtu = Some(9_000);
    config.datagram_limit.max_datagram_bytes = 8_000;
    Stack::configured(seed, local, media, catalog, config, now)
}

fn between(placing: CodecCatalog, answering: CodecCatalog) -> Pair {
    let now = Instant::now();
    Pair {
        caller: stack(11, caller_sip(), caller_media(), placing, now),
        callee: stack(22, callee_sip(), callee_media(), answering, now),
        now,
    }
}

fn media(stack: &Stack, video: Option<CallVideo>) -> CallMedia {
    let media = CallMedia::new(stack.engine.catalog().clone(), MediaConfig::default());
    match video {
        Some(video) => media.video(video),
        None => media,
    }
}

impl Call {
    fn new(
        catalog: CodecCatalog,
        placing: Option<CallVideo>,
        answering: Option<CallVideo>,
    ) -> Self {
        Self {
            pair: between(catalog.clone(), catalog),
            placing,
            answering,
            wire: Vec::new(),
        }
    }

    /// Place it, answer it, and return both handles.
    fn connect(&mut self) -> (CallHandle, CallHandle) {
        let caller = &mut self.pair.caller;
        let account = caller.account("alice", callee_sip());
        let _ = self.pair.callee.account("bob", caller_sip());
        let given = media(caller, self.placing.take());
        let call = caller
            .engine
            .place_with(
                &mut caller.agent,
                account,
                OutgoingCall::new(uri("sip:bob@example.com")).to_address(UDP, callee_sip()),
                caller_media(),
                given,
                self.pair.now,
            )
            .expect("the INVITE goes");
        self.settle();
        let remote = self.pair.callee.call().expect("the callee's call");
        (call, remote)
    }

    /// Carry signalling until neither end has any, answering what rings.
    fn settle(&mut self) {
        let now = self.pair.now;
        for _ in 0..16 {
            let Pair { caller, callee, .. } = &mut self.pair;
            caller.drain(now, false);
            let before = callee.heard.len();
            callee.drain(now, false);
            let ringing = callee.heard[before..].iter().find_map(|event| match event {
                Event::Signalling(UaEvent::IncomingCall { call, .. }) => Some(*call),
                _ => None,
            });
            if let Some(call) = ringing {
                let given = media(callee, self.answering.take());
                callee
                    .engine
                    .answer_with(&mut callee.agent, call, callee_media(), given, now)
                    .expect("the answer goes");
            }
            let (dialled, answered) = (caller.outbound(), callee.outbound());
            if dialled.is_empty() && answered.is_empty() {
                return;
            }
            for datagram in &dialled {
                callee.deliver(datagram, caller_sip(), now);
            }
            for datagram in &answered {
                caller.deliver(datagram, callee_sip(), now);
            }
            self.wire.extend(dialled);
            self.wire.extend(answered);
        }
    }

    /// Carry both ends' video for `span`, every five milliseconds, and return all of it.
    fn carry(&mut self, span: Duration) -> Vec<VideoDatagram> {
        let mut crossed = Vec::new();
        let end = self.pair.now + span;
        while self.pair.now < end {
            let now = self.pair.now;
            let Pair { caller, callee, .. } = &mut self.pair;
            pass(caller, callee, now, &mut crossed);
            pass(callee, caller, now, &mut crossed);
            self.pair.now += Duration::from_millis(5);
        }
        crossed
    }

    /// The last two descriptions that crossed: an offer and its answer.
    fn last_exchange(&self) -> (SessionDescription, SessionDescription) {
        let mut described = described(&self.wire);
        let answer = described.next().expect("an answer");
        (described.next().expect("an offer"), answer)
    }
}

/// The descriptions in these messages, the last first.
fn described(wire: &[Vec<u8>]) -> impl Iterator<Item = SessionDescription> {
    wire.iter().rev().filter_map(|message| {
        let body = message.windows(4).position(|at| at == b"\r\n\r\n")? + 4;
        parse(&message[body..]).ok()
    })
}

/// Everything `from`'s video has to send at `now`, delivered to `to`.
fn pass(from: &mut Stack, to: &mut Stack, now: Instant, crossed: &mut Vec<VideoDatagram>) {
    from.engine.handle_timeout(now);
    while let Some((_, sent)) = from.engine.poll_video(now) {
        to.engine
            .receive_video(sent.destination, sent.local, &sent.payload, now);
        crossed.push(sent);
    }
}

/// The frames one call's video has to show, and the rest of what it says.
fn heard(stack: &Stack, call: CallHandle) -> (Vec<Vec<u8>>, Vec<VideoEvent>) {
    let share = stack.engine.video(call).expect("the call has video");
    let mut frames = Vec::new();
    let mut rest = Vec::new();
    share
        .with(|stream| {
            while let Some(event) = stream.poll_event() {
                match event {
                    VideoEvent::Frame { frame, .. } => frames.push(frame.data),
                    other => rest.push(other),
                }
            }
        })
        .expect("a running stream");
    (frames, rest)
}

fn send(stack: &Stack, call: CallHandle, frame: &[u8], now: Instant) -> usize {
    stack
        .engine
        .video(call)
        .expect("the call has video")
        .with(|stream| stream.send_frame(frame, now))
        .expect("a running stream")
        .expect("the frame is taken")
}

fn video_events(stack: &Stack) -> Vec<MediaEvent> {
    stack
        .media_events()
        .into_iter()
        .filter(|event| {
            matches!(
                event,
                MediaEvent::VideoStarted { .. }
                    | MediaEvent::VideoChanged { .. }
                    | MediaEvent::VideoEnded
                    | MediaEvent::VideoRefused
                    | MediaEvent::VideoOffered
                    | MediaEvent::VideoKeyframeRequested
                    | MediaEvent::VideoPathFound
                    | MediaEvent::VideoFailed(_)
            )
        })
        .cloned()
        .collect()
}

fn started() -> MediaEvent {
    MediaEvent::VideoStarted {
        direction: Direction::SendRecv,
    }
}

fn changed(direction: Direction) -> MediaEvent {
    MediaEvent::VideoChanged { direction }
}

fn video_line(description: &SessionDescription) -> &MediaDescription {
    description
        .media
        .iter()
        .find(|stream| stream.media == "video")
        .expect("a video line")
}

/// Send a keyframe each way and check that both arrive whole.
fn assert_pictures_cross(call: &mut Call, ends: (CallHandle, CallHandle)) {
    let (one, other) = (picture(6000, true), picture(4000, true));
    let now = call.pair.now;
    send(&call.pair.caller, ends.0, &one, now);
    send(&call.pair.callee, ends.1, &other, now);
    call.carry(Duration::from_millis(400));
    let (there, _) = heard(&call.pair.callee, ends.1);
    let (here, _) = heard(&call.pair.caller, ends.0);
    assert_eq!(there.last(), Some(&one), "the caller's picture");
    assert_eq!(here.last(), Some(&other), "the callee's picture");
}

/// A call under `placing` and `answering`, connected, with nothing of its video crossed yet.
#[cfg(any(feature = "dtls", feature = "ice"))]
fn connected(placing: CodecCatalog, answering: CodecCatalog) -> (Call, (CallHandle, CallHandle)) {
    let mut call = Call::new(placing.clone(), Some(callers()), Some(callees()));
    call.pair = between(placing, answering);
    let ends = call.connect();
    (call, ends)
}

/// The answer the callee gives an INVITE whose body `change` rewrote on its way.
#[cfg(any(feature = "dtls", feature = "ice"))]
fn answer_to(
    catalog: &CodecCatalog,
    change: impl FnOnce(&str) -> String,
) -> (Call, SessionDescription) {
    let mut call = Call::new(catalog.clone(), Some(callers()), Some(callees()));
    let account = call.pair.caller.account("alice", callee_sip());
    let _ = call.pair.callee.account("bob", caller_sip());
    let given = media(&call.pair.caller, call.placing.take());
    let now = call.pair.now;
    let (engine, agent) = halves(&mut call.pair.caller);
    let to = OutgoingCall::new(uri("sip:bob@example.com")).to_address(UDP, callee_sip());
    engine
        .place_with(agent, account, to, caller_media(), given, now)
        .expect("the INVITE goes");
    call.pair.caller.drain(now, false);
    let invite = call.pair.caller.outbound().pop().expect("an INVITE");
    let changed = rewritten(&invite, change);
    call.pair.callee.deliver(&changed, caller_sip(), now);
    call.settle();
    let answer = described(&call.wire).next().expect("an answer");
    (call, answer)
}

/// `body` with only the video line's own lines through `change`.
#[cfg(any(feature = "dtls", feature = "ice"))]
fn on_the_video(body: &str, change: impl Fn(&str) -> Option<String>) -> String {
    let (audio, video) = body.split_once("m=video").expect("a video line");
    let video: String = format!("m=video{video}")
        .split_inclusive("\r\n")
        .filter_map(change)
        .collect();
    format!("{audio}{video}")
}

#[cfg(any(feature = "dtls", feature = "ice"))]
fn value(stream: &MediaDescription, name: &str) -> Option<String> {
    stream.attribute(name).and_then(|line| line.value.clone())
}

/// The two halves of a stack, for a call that wants both.
fn halves(stack: &mut Stack) -> (&mut MediaEngine, &mut UserAgent) {
    (&mut stack.engine, &mut stack.agent)
}

#[test]
fn a_call_given_video_at_both_ends_carries_whole_frames_each_way_beside_its_audio() {
    let mut call = Call::new(pcmu(), Some(callers()), Some(callees()));
    let ends = call.connect();
    assert_eq!(video_events(&call.pair.caller), [started()]);
    assert_eq!(video_events(&call.pair.callee), [started()]);
    let (offer, answer) = call.last_exchange();
    let named: Vec<&str> = offer.media.iter().map(|m| m.media.as_str()).collect();
    assert_eq!(named, ["audio", "video"], "the audio comes first");
    let line = video_line(&offer);
    assert_eq!(line.proto, "RTP/AVP", "a PBX refuses the feedback profile");
    assert_eq!(line.port, caller_video().port());
    assert_eq!(video_line(&answer).port, callee_video().port());
    assert_pictures_cross(&mut call, ends);

    let agreed = call
        .pair
        .caller
        .engine
        .video(ends.0)
        .expect("video")
        .with(|stream| (stream.feedback(), stream.is_encrypted()))
        .expect("running");
    assert_eq!(agreed, (PictureFeedbackSupport::ALL, false));

    // the audio is the one the call would have had without it
    let mut phase = 0;
    let mut loudest = 0;
    for _ in 0..20 {
        let mut frame = [0_i16; 160];
        crate::tests::tone(&mut frame, 8000, &mut phase);
        let played = call.pair.exchange(ends.0, ends.1, &frame);
        loudest = loudest.max(crate::tests::loudness(&played));
        call.pair.advance();
    }
    assert!(loudest > 4000, "the tone is heard: {loudest}");
}

#[test]
fn h264_crosses_as_the_encoder_wrote_it() {
    let formats = vec![h264(97), vp8(96)];
    let mut call = Call::new(
        pcmu(),
        Some(CallVideo::new(caller_video(), formats)),
        Some(CallVideo::new(callee_video(), vec![h264(108)])),
    );
    let ends = call.connect();
    let mut frame = vec![
        0, 0, 0, 1, 0x67, 0x42, 0xe0, 0x1f, 0, 0, 0, 1, 0x68, 0xce, 0x06,
    ];
    frame.extend([0, 0, 0, 1, 0x65]);
    frame.extend(std::iter::repeat_n(0x55, 5000));
    send(&call.pair.caller, ends.0, &frame, call.pair.now);
    call.carry(Duration::from_millis(400));
    assert_eq!(heard(&call.pair.callee, ends.1).0, [frame]);
}

#[test]
fn a_call_that_keys_its_audio_keys_its_video_with_a_key_of_its_own() {
    let mut call = Call::new(
        pcmu().with_srtp(SrtpPolicy::Required),
        Some(callers()),
        Some(callees()),
    );
    let ends = call.connect();
    assert_pictures_cross(&mut call, ends);

    let report = call.pair.caller.engine.encryption(ends.0).expect("media");
    let said: Vec<_> = report
        .iter()
        .map(|stream| (stream.media, stream.encrypted, stream.suite))
        .collect();
    let suite = Some(Suite::AeadAes256Gcm);
    assert_eq!(said, [("audio", true, suite), ("video", true, suite)]);

    let (offer, answer) = call.last_exchange();
    for description in [offer, answer] {
        let mut keys: Vec<String> = description
            .media
            .iter()
            .flat_map(|stream| &stream.attributes)
            .filter(|attribute| attribute.name == "crypto")
            .filter_map(|attribute| attribute.value.clone())
            .filter_map(|line| line.split("inline:").nth(1).map(str::to_owned))
            .collect();
        let written = keys.len();
        assert!(written >= 2, "both streams are keyed");
        keys.sort();
        keys.dedup();
        assert_eq!(keys.len(), written, "no key is on two lines");
    }

    // nothing of a picture leaves in the clear
    let mark = [0xAB_u8; 64];
    let mut frame = picture(600, true);
    frame.extend(mark);
    send(&call.pair.caller, ends.0, &frame, call.pair.now);
    let crossed = call.carry(Duration::from_millis(100));
    assert!(!crossed.is_empty());
    for datagram in &crossed {
        assert!(!datagram.payload.windows(16).any(|at| at == &mark[..16]));
    }
}

/// A far end that wrote keys for the audio and none for the video does not get a picture in the
/// clear beside an encrypted conversation.
#[test]
fn a_plain_video_line_beside_keyed_audio_is_refused_and_the_call_goes_on() {
    let mut call = Call::new(
        pcmu().with_srtp(SrtpPolicy::Required),
        Some(callers()),
        Some(callees()),
    );
    let account = call.pair.caller.account("alice", callee_sip());
    let _ = call.pair.callee.account("bob", caller_sip());
    let given = media(&call.pair.caller, call.placing.take());
    let caller = &mut call.pair.caller;
    caller
        .engine
        .place_with(
            &mut caller.agent,
            account,
            OutgoingCall::new(uri("sip:bob@example.com")).to_address(UDP, callee_sip()),
            caller_media(),
            given,
            call.pair.now,
        )
        .expect("the INVITE goes");
    caller.drain(call.pair.now, false);
    for invite in caller.outbound() {
        let plain = with_plain_video(&invite);
        call.pair
            .callee
            .deliver(&plain, caller_sip(), call.pair.now);
    }
    call.settle();
    assert_eq!(video_events(&call.pair.callee), []);
    assert_eq!(video_events(&call.pair.caller), [MediaEvent::VideoRefused]);
    let remote = call.pair.callee.call().expect("a call");
    let report = call.pair.callee.engine.encryption(remote).expect("audio");
    assert_eq!(report.len(), 1);
    assert!(report[0].encrypted);
}

/// An INVITE with the video line's keys and secure profile taken off.
fn with_plain_video(invite: &[u8]) -> Vec<u8> {
    rewritten(invite, |body| {
        let (audio, video) = body.split_once("m=video").expect("a video line");
        let video: String = video
            .replace("RTP/SAVP", "RTP/AVP")
            .split_inclusive("\r\n")
            .filter(|line| !line.starts_with("a=crypto"))
            .collect();
        format!("{audio}m=video{video}")
    })
}

/// A message with another body.
fn rewritten(message: &[u8], change: impl FnOnce(&str) -> String) -> Vec<u8> {
    let text = String::from_utf8(message.to_vec()).expect("text");
    let (head, body) = text.split_once("\r\n\r\n").expect("a body");
    let body = change(body);
    let head: Vec<String> = head
        .split("\r\n")
        .map(|line| {
            if line.to_ascii_lowercase().starts_with("content-length") {
                format!("Content-Length: {}", body.len())
            } else {
                line.to_owned()
            }
        })
        .collect();
    format!("{}\r\n\r\n{body}", head.join("\r\n")).into_bytes()
}

#[test]
fn a_far_end_without_video_refuses_it_and_the_next_offer_does_not_ask_again() {
    let mut call = Call::new(pcmu(), Some(callers()), None);
    let ends = call.connect();
    assert_eq!(video_events(&call.pair.caller), [MediaEvent::VideoRefused]);
    assert_eq!(video_events(&call.pair.callee), []);
    assert!(call.pair.caller.engine.video(ends.0).is_none());
    assert!(call.pair.callee.engine.far_end_offers_video(ends.1));
    assert!(call.pair.caller.engine.session(ends.0).is_some());

    let now = call.pair.now;
    call.pair.caller.agent.hold(ends.0, now).expect("a hold");
    call.settle();
    let (offer, answer) = call.last_exchange();
    assert!(video_line(&offer).is_rejected(), "{:?}", video_line(&offer));
    assert!(video_line(&answer).is_rejected());
    assert_eq!(video_events(&call.pair.caller), [MediaEvent::VideoRefused]);
    assert_eq!(video_events(&call.pair.callee), []);

    // asked for again only when the user asks
    call.pair.caller.agent.resume(ends.0, now).expect("resumed");
    call.settle();
    let (engine, agent) = halves(&mut call.pair.caller);
    engine
        .add_video(agent, ends.0, callers(), now)
        .expect("the offer goes");
    call.settle();
    assert_eq!(video_events(&call.pair.callee), [MediaEvent::VideoOffered]);
    assert_eq!(video_events(&call.pair.caller).len(), 2);
}

/// The caller turns its camera on during the call; the callee's user is asked, and says yes a
/// moment later with an offer of its own, which the caller's stack takes without asking anybody.
#[test]
fn video_joins_a_running_call_when_the_other_side_says_yes() {
    let mut call = Call::new(pcmu(), None, None);
    let ends = call.connect();
    let now = call.pair.now;
    let (engine, agent) = halves(&mut call.pair.caller);
    engine
        .add_video(agent, ends.0, callers(), now)
        .expect("the offer goes");
    call.settle();
    assert_eq!(video_events(&call.pair.caller), [MediaEvent::VideoRefused]);
    assert_eq!(video_events(&call.pair.callee), [MediaEvent::VideoOffered]);

    let (engine, agent) = halves(&mut call.pair.callee);
    engine
        .add_video(agent, ends.1, callees(), now)
        .expect("the offer goes");
    call.settle();
    assert_eq!(video_events(&call.pair.caller).last(), Some(&started()));
    assert_eq!(video_events(&call.pair.callee).last(), Some(&started()));
    let (offer, _) = call.last_exchange();
    assert_eq!(offer.media.len(), 2, "the refused slot is used again");
    assert_pictures_cross(&mut call, ends);

    let (engine, agent) = halves(&mut call.pair.caller);
    assert!(matches!(
        engine.add_video(agent, ends.0, callers(), now),
        Err(MediaError::VideoRunning)
    ));
}

#[test]
fn video_added_to_a_call_keyed_by_the_far_ends_offer_is_keyed_too() {
    // the callee offers no keys of its own and answers with them
    let mut call = Call::new(pcmu(), None, None);
    call.pair = between(pcmu().with_srtp(SrtpPolicy::Required), pcmu());
    let ends = call.connect();
    let now = call.pair.now;
    let (engine, agent) = halves(&mut call.pair.callee);
    engine
        .add_video(agent, ends.1, callees(), now)
        .expect("the offer goes");
    call.settle();
    let (offer, _) = call.last_exchange();
    assert_eq!(video_line(&offer).proto, "RTP/SAVP");
    let (engine, agent) = halves(&mut call.pair.caller);
    engine
        .add_video(agent, ends.0, callers(), now)
        .expect("the offer goes");
    call.settle();
    assert_eq!(video_events(&call.pair.caller).last(), Some(&started()));
    assert_pictures_cross(&mut call, ends);
}

#[test]
fn a_hold_stops_the_camera_and_the_resume_starts_with_a_keyframe() {
    let mut call = Call::new(pcmu(), Some(callers()), Some(callees()));
    let ends = call.connect();
    assert_pictures_cross(&mut call, ends);
    let now = call.pair.now;
    call.pair.caller.agent.hold(ends.0, now).expect("a hold");
    call.settle();
    let held = call.pair.caller.engine.video(ends.0).expect("video");
    let refused = held.with(|stream| stream.send_frame(&picture(100, true), now));
    assert_eq!(refused, Ok(Err(VideoFrameRefused::NotSending)));
    assert_eq!(
        video_events(&call.pair.caller),
        [started(), changed(Direction::SendOnly)]
    );
    assert_eq!(
        video_events(&call.pair.callee),
        [started(), changed(Direction::RecvOnly)]
    );

    call.pair.now += Duration::from_secs(5);
    let now = call.pair.now;
    call.pair.caller.agent.resume(ends.0, now).expect("resumed");
    call.settle();
    for (stack, handle) in [(&call.pair.caller, ends.0), (&call.pair.callee, ends.1)] {
        let (_, said) = heard(stack, handle);
        assert!(
            said.contains(&VideoEvent::KeyframeRequested),
            "the encoder is asked for a picture that stands alone: {said:?}"
        );
    }
    assert_pictures_cross(&mut call, ends);
}

#[test]
fn a_far_end_with_no_rtcp_to_ask_with_is_asked_for_a_keyframe_by_info() {
    let silent = callees().with_feedback(PictureFeedbackSupport::default());
    let mut call = Call::new(pcmu(), Some(callers()), Some(silent));
    let ends = call.connect();
    assert_pictures_cross(&mut call, ends);
    let infos = |call: &Call| {
        call.wire
            .iter()
            .filter(|message| message.starts_with(b"INFO "))
            .count()
    };
    let ask = |call: &mut Call| {
        let now = call.pair.now;
        call.pair
            .caller
            .engine
            .video(ends.0)
            .expect("video")
            .with(|stream| {
                stream.request_keyframe(now);
                assert!(stream.take_engine_call(), "the engine is wanted");
                assert!(!stream.take_engine_call(), "and said so once");
                assert_eq!(stream.poll_event(), None, "the engine asks");
            })
            .expect("a running stream");
        let due = call.pair.caller.engine.poll_timeout();
        assert!(due.is_some_and(|at| at <= now), "the loop is woken for it");
        call.settle();
    };
    ask(&mut call);
    assert_eq!(infos(&call), 1);
    let (_, said) = heard(&call.pair.callee, ends.1);
    assert_eq!(said, [VideoEvent::KeyframeRequested]);
    assert_eq!(
        video_events(&call.pair.callee).last(),
        Some(&MediaEvent::VideoKeyframeRequested),
        "for whoever drives the video, which got no datagram"
    );

    // a second picture lost at once waits for its second; nobody read the stream's events
    let now = call.pair.now;
    call.pair
        .caller
        .engine
        .video(ends.0)
        .expect("video")
        .with(|stream| stream.request_keyframe(now))
        .expect("a running stream");
    call.settle();
    assert_eq!(infos(&call), 1);
    call.pair.now += Duration::from_secs(1);
    call.settle();
    assert_eq!(infos(&call), 2);
}

#[test]
fn a_call_that_ends_gives_the_port_of_its_video_back() {
    let mut call = Call::new(pcmu(), Some(callers()), Some(callees()));
    let ports = [caller_media().port(), caller_video().port()];
    let range = crate::RtpPorts::new(ports[0], ports[1] + 1).expect("a range");
    let engine = &mut call.pair.caller.engine;
    engine.set_rtp_ports(Some(range));
    while let Some(Ok(port)) = engine.reserve_rtp_port() {
        if port == ports[1] {
            break;
        }
    }
    let (caller, _) = call.connect();
    // what the application lets go of once the call has it is not handed out again
    let engine = &mut call.pair.caller.engine;
    engine.release_rtp_port(ports[1]);
    assert!(!matches!(engine.reserve_rtp_port(), Some(Ok(port)) if port == ports[1]));

    let now = call.pair.now;
    call.pair.caller.agent.hangup(caller, now).expect("the BYE");
    call.settle();
    let engine = &mut call.pair.caller.engine;
    let mut free = Vec::new();
    while let Some(Ok(port)) = engine.reserve_rtp_port() {
        free.push(port);
    }
    assert!(free.contains(&ports[1]), "{free:?}");
}

#[test]
fn a_call_rung_without_video_is_not_answered_with_it() {
    let mut call = Call::new(pcmu(), Some(callers()), None);
    let caller = &mut call.pair.caller;
    let account = caller.account("alice", callee_sip());
    let _ = call.pair.callee.account("bob", caller_sip());
    let given = media(&call.pair.caller, call.placing.take());
    let now = call.pair.now;
    let caller = &mut call.pair.caller;
    caller
        .engine
        .place_with(
            &mut caller.agent,
            account,
            OutgoingCall::new(uri("sip:bob@example.com")).to_address(UDP, callee_sip()),
            caller_media(),
            given,
            now,
        )
        .expect("the INVITE goes");
    caller.drain(now, false);
    for invite in caller.outbound() {
        call.pair.callee.deliver(&invite, caller_sip(), now);
    }
    call.pair.callee.drain(now, false);
    let ringing = call.pair.callee.call().expect("a call");
    let [plain, again] = [(); 2].map(|()| media(&call.pair.callee, None));
    let filmed = media(&call.pair.callee, Some(callees()));
    let (engine, agent) = halves(&mut call.pair.callee);
    engine
        .ring_with(agent, ringing, callee_media(), plain, now)
        .expect("the 183 goes");
    let refused = engine.answer_with(agent, ringing, callee_media(), filmed, now);
    assert!(
        matches!(refused, Err(MediaError::Signalling(_))),
        "{refused:?}"
    );
    engine
        .answer_with(agent, ringing, callee_media(), again, now)
        .expect("the call still rings");
}

#[test]
fn a_picture_is_shown_as_long_after_it_arrived_as_audio_is_heard() {
    let mut call = Call::new(pcmu(), Some(callers()), Some(callees()));
    let ends = call.connect();
    let shown_after = |call: &Call| {
        let now = call.pair.now;
        let share = call.pair.callee.engine.video(ends.1).expect("video");
        let shown = share.with(|stream| stream.shown_at(0, now));
        shown.expect("a running stream") - now
    };
    assert_eq!(shown_after(&call), Duration::ZERO, "nothing is heard yet");
    for _ in 0..25 {
        call.pair.exchange(ends.0, ends.1, &[0_i16; 160]);
        call.pair.advance();
    }
    let session = call.pair.callee.engine.session(ends.1);
    let audio = session.expect("audio").statistics(call.pair.now);
    let waits = audio.quality.delay;
    let after = shown_after(&call);
    assert!(after > Duration::ZERO, "audio waits {waits:?}");
    let off = after.abs_diff(waits);
    assert!(off <= Duration::from_millis(20), "{after:?}, {waits:?}");
}

#[test]
fn a_camera_turned_off_keeps_the_far_ends_picture() {
    let mut call = Call::new(pcmu(), Some(callers()), Some(callees()));
    let ends = call.connect();
    let now = call.pair.now;
    let caller = &mut call.pair.caller;
    caller
        .engine
        .direct_video(&mut caller.agent, ends.0, Direction::RecvOnly, now)
        .expect("the offer goes");
    call.settle();
    assert_eq!(
        video_events(&call.pair.caller),
        [started(), changed(Direction::RecvOnly)]
    );
    assert_eq!(
        video_events(&call.pair.callee),
        [started(), changed(Direction::SendOnly)]
    );
    assert_eq!(
        call.pair
            .caller
            .agent
            .hold_state(ends.0)
            .map(|hold| hold.local),
        Some(false),
        "a camera turned off is not a hold"
    );
    let frame = picture(3000, true);
    send(&call.pair.callee, ends.1, &frame, now);
    call.carry(Duration::from_millis(300));
    assert_eq!(heard(&call.pair.caller, ends.0).0, [frame]);
}

#[test]
fn video_taken_out_of_a_call_says_goodbye_and_does_not_come_back_by_itself() {
    let mut call = Call::new(pcmu(), Some(callers()), Some(callees()));
    let ends = call.connect();
    assert_pictures_cross(&mut call, ends);
    let share = call.pair.callee.engine.video(ends.1).expect("video");
    let now = call.pair.now;
    let caller = &mut call.pair.caller;
    caller
        .engine
        .remove_video(&mut caller.agent, ends.0, now)
        .expect("the offer goes");
    call.settle();
    for stack in [&call.pair.caller, &call.pair.callee] {
        assert_eq!(video_events(stack), [started(), MediaEvent::VideoEnded]);
    }
    assert_eq!(
        share.with(|stream| stream.is_sending()),
        Err(SessionUnavailable::Ended)
    );
    let said = call.carry(Duration::from_millis(50));
    assert_eq!(said.len(), 2, "one RTCP goodbye from each end");
    assert!(call.pair.caller.engine.session(ends.0).is_some());

    let now = call.pair.now;
    let (engine, agent) = halves(&mut call.pair.caller);
    engine
        .add_video(agent, ends.0, callers(), now)
        .expect("the offer goes");
    call.settle();
    assert_eq!(
        video_events(&call.pair.callee).last(),
        Some(&MediaEvent::VideoOffered),
        "the callee's camera waits for its user"
    );
}

#[test]
fn a_call_that_ends_ends_its_video_with_a_goodbye_and_no_event_of_its_own() {
    let mut call = Call::new(pcmu(), Some(callers()), Some(callees()));
    let ends = call.connect();
    assert_pictures_cross(&mut call, ends);
    let now = call.pair.now;
    call.pair.caller.agent.hangup(ends.0, now).expect("a BYE");
    call.settle();
    assert_eq!(video_events(&call.pair.caller), [started()]);
    assert_eq!(video_events(&call.pair.callee), [started()]);
    let (from, _) = call.pair.caller.engine.poll_video(now).expect("a goodbye");
    assert_eq!(from, ends.0);
    assert!(call.pair.caller.engine.poll_video(now).is_none());
}

/// The caller's network changes: the re-INVITE names the video's new socket and not the audio's,
/// and the picture goes on under the same numbers.
#[test]
fn a_call_that_moves_takes_its_video_with_it() {
    let mut call = Call::new(
        pcmu().with_srtp(SrtpPolicy::Required),
        Some(callers()),
        Some(callees()),
    );
    let ends = call.connect();
    assert_pictures_cross(&mut call, ends);
    let audio: SocketAddr = "198.51.100.7:41000".parse().expect("an address");
    let video: SocketAddr = "198.51.100.7:43000".parse().expect("an address");
    let now = call.pair.now;
    let caller = &mut call.pair.caller;
    caller
        .engine
        .move_video(ends.0, video, None)
        .expect("a call with video");
    caller
        .engine
        .readdress(&mut caller.agent, ends.0, audio, None, now)
        .expect("the offer goes");
    call.settle();
    let (offer, _) = call.last_exchange();
    assert_eq!(offer.media[0].port, audio.port());
    assert_eq!(video_line(&offer).port, video.port());
    let sent = picture(3000, true);
    send(&call.pair.caller, ends.0, &sent, call.pair.now);
    let crossed = call.carry(Duration::from_millis(300));
    assert!(crossed.iter().any(|datagram| datagram.local == video));
    assert!(
        crossed
            .iter()
            .all(|datagram| datagram.local != caller_video())
    );
    assert_pictures_cross(&mut call, ends);
}

/// The far end refuses the move, and the old socket is gone all the same.
#[test]
fn a_video_given_another_socket_leaves_from_it_at_once() {
    let mut call = Call::new(pcmu(), Some(callers()), Some(callees()));
    let ends = call.connect();
    assert_pictures_cross(&mut call, ends);
    let moved: SocketAddr = "198.51.100.7:43000".parse().expect("an address");
    call.pair
        .caller
        .engine
        .move_video(ends.0, moved, None)
        .expect("a call with video");
    send(
        &call.pair.caller,
        ends.0,
        &picture(500, true),
        call.pair.now,
    );
    let (_, sent) = call
        .pair
        .caller
        .engine
        .poll_video(call.pair.now)
        .expect("a packet");
    assert_eq!(sent.local, moved);
}

/// RFC 4568 §7.1.4, for a video that moves alone: the audio's key stays.
#[test]
fn a_video_that_moves_alone_gets_a_key_of_its_own_and_the_audio_keeps_its() {
    let mut call = Call::new(
        pcmu().with_srtp(SrtpPolicy::Required),
        Some(callers()),
        Some(callees()),
    );
    let ends = call.connect();
    let keys = |description: &SessionDescription| {
        let lines = description.media.iter();
        lines
            .map(|stream| {
                stream
                    .attribute("crypto")
                    .and_then(|line| line.value.clone())
            })
            .collect::<Vec<_>>()
    };
    let (offered, _) = call.last_exchange();
    let moved: SocketAddr = "192.0.2.1:43000".parse().expect("an address");
    let now = call.pair.now;
    let (engine, agent) = halves(&mut call.pair.caller);
    engine.move_video(ends.0, moved, None).expect("video");
    engine
        .readdress(agent, ends.0, caller_media(), None, now)
        .expect("the offer goes");
    call.settle();
    let (offer, _) = call.last_exchange();
    let (before, after) = (keys(&offered), keys(&offer));
    let secret = |line: &Option<String>| {
        let line = line.as_deref().expect("a key");
        line.split("inline:").nth(1).expect("inline").to_owned()
    };
    assert_eq!(secret(&before[0]), secret(&after[0]), "the audio stays");
    assert_ne!(secret(&before[1]), secret(&after[1]));
    assert_pictures_cross(&mut call, ends);
}

/// An encoder that runs already, for another call or before the video was added, is in the middle
/// of its stream when this one starts.
#[test]
fn a_stream_that_starts_asks_its_encoder_for_a_keyframe() {
    let mut call = Call::new(pcmu(), Some(callers()), Some(callees()));
    let ends = call.connect();
    for (stack, handle) in [(&call.pair.caller, ends.0), (&call.pair.callee, ends.1)] {
        assert_eq!(heard(stack, handle).1, [VideoEvent::KeyframeRequested]);
    }
}

/// The caller shows the far end's picture with its camera off, and turns it on later: the callee
/// allowed both ways from the start, though its first answer could not say so.
#[test]
fn a_camera_off_when_the_call_starts_can_be_turned_on_later() {
    let off = callers().with_direction(Direction::RecvOnly);
    let mut call = Call::new(pcmu(), Some(off), Some(callees()));
    let ends = call.connect();
    let now = call.pair.now;
    let (engine, agent) = halves(&mut call.pair.caller);
    engine
        .direct_video(agent, ends.0, Direction::SendRecv, now)
        .expect("the offer goes");
    call.settle();
    for stack in [&call.pair.caller, &call.pair.callee] {
        assert_eq!(
            video_events(stack).last(),
            Some(&changed(Direction::SendRecv))
        );
    }
    assert_pictures_cross(&mut call, ends);
}

#[test]
fn video_that_joins_a_held_call_resumes_with_the_camera_as_it_was_given() {
    let off = callers().with_direction(Direction::RecvOnly);
    let mut call = Call::new(pcmu(), Some(off), None);
    let ends = call.connect();
    let now = call.pair.now;
    call.pair.caller.agent.hold(ends.0, now).expect("a hold");
    call.settle();
    let (engine, agent) = halves(&mut call.pair.callee);
    engine
        .add_video(agent, ends.1, callees(), now)
        .expect("the offer goes");
    call.settle();
    call.pair.caller.agent.resume(ends.0, now).expect("resumed");
    call.settle();
    assert_eq!(
        video_events(&call.pair.caller).last(),
        Some(&changed(Direction::RecvOnly))
    );
    let sending = call
        .pair
        .caller
        .engine
        .video(ends.0)
        .expect("video")
        .with(|stream| stream.is_sending());
    assert_eq!(sending, Ok(false));
}

/// Both ends change the call at once (RFC 3261 §14.1's 491), the far end's change goes through
/// first and this end's is reported failed: it does not take effect at some later offer.
#[test]
fn a_camera_change_reported_failed_stays_failed() {
    let off = callers().with_direction(Direction::RecvOnly);
    let mut call = Call::new(pcmu(), Some(off), Some(callees()));
    let ends = call.connect();
    let now = call.pair.now;
    let (engine, agent) = halves(&mut call.pair.caller);
    engine
        .direct_video(agent, ends.0, Direction::SendRecv, now)
        .expect("the offer goes");
    call.pair.callee.agent.hold(ends.1, now).expect("a hold");
    let failed = |call: &Call| {
        call.pair.caller.heard.iter().any(|event| {
            matches!(
                event,
                Event::Signalling(UaEvent::SessionChangeFailed { retry_in: None, .. })
            )
        })
    };
    for _ in 0..100 {
        call.settle();
        call.pair.now += Duration::from_millis(50);
        let now = call.pair.now;
        call.pair.caller.agent.handle_timeout(now);
        call.pair.callee.agent.handle_timeout(now);
    }
    assert!(failed(&call), "overtaken by the hold");
    let now = call.pair.now;
    call.pair.callee.agent.resume(ends.1, now).expect("resumed");
    call.settle();
    let (engine, agent) = halves(&mut call.pair.callee);
    let changed_codecs = engine.change_codecs(agent, ends.1, &["PCMU", "PCMA"], now);
    changed_codecs.expect("the offer goes");
    call.settle();
    let share = call.pair.caller.engine.video(ends.0).expect("video");
    assert_eq!(share.with(|stream| stream.is_sending()), Ok(false));
}

#[test]
fn a_video_offered_and_not_answered_yet_is_a_change_in_progress() {
    let mut call = Call::new(pcmu(), None, None);
    let ends = call.connect();
    let now = call.pair.now;
    let (engine, agent) = halves(&mut call.pair.caller);
    engine
        .add_video(agent, ends.0, callers(), now)
        .expect("the offer goes");
    let busy = |result: Result<(), MediaError>| {
        matches!(
            result,
            Err(MediaError::Signalling(crate::UaError::ChangeInProgress))
        )
    };
    assert!(busy(engine.remove_video(agent, ends.0, now)));
    let way = Direction::RecvOnly;
    assert!(busy(engine.direct_video(agent, ends.0, way, now)));
}

/// The far end takes seconds to answer an INFO, and another picture is lost meanwhile.
#[test]
fn a_picture_lost_while_the_last_info_waits_is_asked_for_when_it_is_answered() {
    let silent = callees().with_feedback(PictureFeedbackSupport::default());
    let mut call = Call::new(pcmu(), Some(callers()), Some(silent));
    let ends = call.connect();
    let caller = &mut call.pair.caller;
    let share = caller.engine.video(ends.0).expect("video");
    let ask = |caller: &mut Stack, now: Instant| {
        share
            .with(|stream| {
                stream.request_keyframe(now);
                while stream.poll_event().is_some() {}
            })
            .expect("a running stream");
        caller.drain(now, false);
        caller.outbound()
    };
    let t0 = call.pair.now;
    let first = ask(caller, t0);
    assert_eq!(first.len(), 1);
    let later = t0 + Duration::from_millis(1100);
    assert!(ask(caller, later).is_empty(), "one is out");

    call.pair.now = later;
    call.pair.callee.deliver(&first[0], caller_sip(), later);
    call.settle();
    call.pair.now += Duration::from_secs(1);
    call.settle();
    let infos = call
        .wire
        .iter()
        .filter(|message| message.starts_with(b"INFO "));
    assert_eq!(infos.count(), 1, "asked again once the first is over");
}

/// The far end writes its video twice, keyed and plain, for whoever takes which (RFC 5939's older
/// way): the plain call takes the second line and leaves the first refused.
#[test]
fn of_two_video_lines_the_one_this_end_can_take_is_taken() {
    let mut call = Call::new(pcmu(), Some(callers()), Some(callees()));
    let account = call.pair.caller.account("alice", callee_sip());
    let _ = call.pair.callee.account("bob", caller_sip());
    let given = media(&call.pair.caller, call.placing.take());
    let now = call.pair.now;
    let (engine, agent) = halves(&mut call.pair.caller);
    let to = OutgoingCall::new(uri("sip:bob@example.com")).to_address(UDP, callee_sip());
    engine
        .place_with(agent, account, to, caller_media(), given, now)
        .expect("the INVITE goes");
    call.pair.caller.drain(now, false);
    let invite = call.pair.caller.outbound().pop().expect("an INVITE");
    let twice = rewritten(&invite, |body| {
        body.replace(
            "m=video",
            "m=video 42000 RTP/SAVPF 97\r\na=rtpmap:97 VP8/90000\r\nm=video",
        )
    });
    call.pair.callee.deliver(&twice, caller_sip(), now);
    call.pair.callee.drain(now, false);
    let incoming = call.pair.callee.call().expect("a call");
    let given = media(&call.pair.callee, call.answering.take());
    let (engine, agent) = halves(&mut call.pair.callee);
    engine
        .answer_with(agent, incoming, callee_media(), given, now)
        .expect("the answer goes");
    // the caller acknowledges, which is all this test needs of it
    call.settle();
    assert_eq!(video_events(&call.pair.callee), [started()]);
    let answer = described(&call.wire).next().expect("an answer");
    let ports: Vec<u16> = answer.media.iter().map(|stream| stream.port).collect();
    assert_eq!(ports, [callee_media().port(), 0, callee_video().port()]);
}

/// A far end that moves the video alone to SRTP: another stream, and the old one's shares say so.
#[test]
fn a_stream_replaced_by_a_keyed_one_ends_and_another_starts() {
    let mut call = Call::new(pcmu(), Some(callers()), Some(callees()));
    let ends = call.connect();
    let share = call.pair.caller.engine.video(ends.0).expect("video");
    let mut offer = described(&call.wire).next().expect("the callee's answer");
    offer.origin.version += 1;
    let line = offer.media.last_mut().expect("the video");
    line.proto = "RTP/SAVP".to_owned();
    line.attributes
        .push(sipral_core::sdp::Attribute::with_value(
            "crypto",
            "1 AES_CM_128_HMAC_SHA1_80 inline:MTIzNDU2Nzg5MDEyMzQ1Njc4OTAxMjM0NTY3ODkw",
        ));
    let now = call.pair.now;
    call.pair
        .callee
        .agent
        .reoffer(ends.1, &offer.to_bytes(), now)
        .expect("the offer goes");
    call.settle();
    assert_eq!(
        video_events(&call.pair.caller),
        [started(), MediaEvent::VideoEnded, started()]
    );
    assert_eq!(
        share.with(|stream| stream.is_sending()),
        Err(SessionUnavailable::Ended)
    );
}

/// The caller of one INVITE that a proxy sent to two phones, and its branch for each. Each phone
/// answers with the status and the video it is given.
struct Forked {
    caller: Stack,
    phones: Vec<Stack>,
    branches: [CallHandle; 2],
    now: Instant,
}

fn forked(catalog: &CodecCatalog, phones: [(&str, Option<CallVideo>); 2]) -> Forked {
    forked_with(catalog, phones, |caller, _| media(caller, Some(callers())))
}

/// The same, for a caller that gives its call what `given` says.
fn forked_with(
    catalog: &CodecCatalog,
    phones: [(&str, Option<CallVideo>); 2],
    given: impl FnOnce(&mut Stack, Instant) -> CallMedia,
) -> Forked {
    let now = Instant::now();
    let mut caller = stack(11, caller_sip(), caller_media(), catalog.clone(), now);
    let account = caller.account("alice", callee_sip());
    let given = given(&mut caller, now);
    let to = OutgoingCall::new(uri("sip:bob@example.com"))
        .to_address(UDP, callee_sip())
        .forks(crate::ForkPolicy::KeepAll);
    let (engine, agent) = halves(&mut caller);
    let root = engine
        .place_with(agent, account, to, caller_media(), given, now)
        .expect("the INVITE goes");
    caller.drain(now, false);
    let invite = caller.outbound().pop().expect("an INVITE");
    let mut ringing = Vec::new();
    for (seed, (status, video)) in (22..).zip(phones) {
        let mut phone = stack(seed, callee_sip(), callee_media(), catalog.clone(), now);
        let _ = phone.account("bob", caller_sip());
        phone.deliver(&invite, caller_sip(), now);
        phone.drain(now, false);
        let call = phone.call().expect("the INVITE");
        let given = media(&phone, video);
        let (engine, agent) = halves(&mut phone);
        match status {
            // it only rings, and has still to answer
            "180" => agent.ring(call, None, now).map_err(MediaError::Signalling),
            "183" => engine.ring_with(agent, call, callee_media(), given, now),
            _ => engine.answer_with(agent, call, callee_media(), given, now),
        }
        .expect("the answer goes");
        for answer in phone.outbound() {
            if answer.starts_with(format!("SIP/2.0 {status}").as_bytes()) {
                caller.deliver(&answer, callee_sip(), now);
            }
        }
        caller.drain(now, false);
        for acknowledgement in caller.outbound() {
            phone.deliver(&acknowledgement, caller_sip(), now);
        }
        phone.drain(now, false);
        ringing.push(phone);
    }
    let sibling = caller.heard.iter().find_map(|event| match event {
        Event::Signalling(UaEvent::CallForked { sibling, .. }) => Some(*sibling),
        _ => None,
    });
    Forked {
        branches: [root, sibling.expect("a second branch")],
        caller,
        phones: ringing,
        now,
    }
}

/// Where each of two phones behind one address sends its picture from.
fn phone_ports() -> [SocketAddr; 2] {
    [callee_video(), "192.0.2.2:42012".parse().expect("one")]
}

/// A forked call to two such phones, each with video.
fn forked_to_two(catalog: &CodecCatalog) -> Forked {
    let [one, other] = phone_ports().map(|port| Some(CallVideo::new(port, vec![vp8(96)])));
    forked(catalog, [("200", one), ("200", other)])
}

impl Forked {
    /// Carry every end's video for `span`.
    fn carry(&mut self, span: Duration) {
        let end = self.now + span;
        while self.now < end {
            let now = self.now;
            self.caller.engine.handle_timeout(now);
            while let Some((_, sent)) = self.caller.engine.poll_video(now) {
                let to = phone_ports().iter().position(|at| *at == sent.destination);
                let phone = &mut self.phones[to.expect("one of the phones")].engine;
                phone.receive_video(sent.destination, sent.local, &sent.payload, now);
            }
            for phone in &mut self.phones {
                phone.engine.handle_timeout(now);
                while let Some((_, sent)) = phone.engine.poll_video(now) {
                    let engine = &mut self.caller.engine;
                    engine.receive_video(caller_video(), sent.local, &sent.payload, now);
                }
            }
            self.now += Duration::from_millis(5);
        }
    }

    /// Send a picture from each phone and check that each reaches its own branch.
    fn assert_each_branch_has_its_picture(&mut self) {
        let frames = [picture(3000, true), picture(5000, true)];
        for (phone, frame) in self.phones.iter().zip(&frames) {
            send(phone, phone.call().expect("a call"), frame, self.now);
        }
        self.carry(Duration::from_millis(400));
        for (branch, frame) in self.branches.into_iter().zip(&frames) {
            assert_eq!(&heard(&self.caller, branch).0, std::slice::from_ref(frame));
        }
    }

    fn heard_on(&self, branch: usize) -> Vec<&MediaEvent> {
        let call = self.branches[branch];
        self.caller
            .heard
            .iter()
            .filter_map(|event| match event {
                Event::Media { call: on, event } if *on == call => Some(event),
                _ => None,
            })
            .filter(|event| {
                matches!(
                    event,
                    MediaEvent::VideoStarted { .. }
                        | MediaEvent::VideoRefused
                        | MediaEvent::VideoFailed(_)
                )
            })
            .collect()
    }
}

/// What became of the first phone's video is the first phone's: the second answers the INVITE's
/// offer, and hears so.
#[test]
fn each_branch_of_a_forked_call_settles_the_video_the_invite_offered() {
    let first = forked(&pcmu(), [("183", None), ("200", None)]);
    assert_eq!(first.heard_on(0), [&MediaEvent::VideoRefused]);
    assert_eq!(first.heard_on(1), [&MediaEvent::VideoRefused]);

    let first = forked(&pcmu(), [("183", None), ("200", Some(callees()))]);
    assert_eq!(first.heard_on(1), [&started()]);

    let first = forked(&pcmu(), [("183", Some(callees())), ("200", None)]);
    assert_eq!(first.heard_on(0), [&started()]);
    assert_eq!(first.heard_on(1), [&MediaEvent::VideoRefused]);
}

/// Two phones behind one server send from one address and two ports, to the one socket the INVITE
/// named: each picture goes to its own branch, whichever is heard first.
#[test]
fn two_branches_behind_one_address_each_get_their_own_picture() {
    forked_to_two(&pcmu()).assert_each_branch_has_its_picture();
    for order in [[0, 1], [1, 0]] {
        let ports = phone_ports();
        let phone = |at: usize| Some(CallVideo::new(ports[at], vec![vp8(96)]));
        let mut fork = forked_to_two(&pcmu());
        let frames = [picture(3000, true), picture(5000, true)];
        for at in order {
            let mut sending = Call::new(pcmu(), Some(callers()), phone(at));
            let ends = sending.connect();
            send(&sending.pair.callee, ends.1, &frames[at], sending.pair.now);
            for packet in sending.carry(Duration::from_millis(200)) {
                if packet.local == ports[at] {
                    let engine = &mut fork.caller.engine;
                    engine.receive_video(caller_video(), ports[at], &packet.payload, fork.now);
                }
            }
        }
        for (branch, frame) in fork.branches.into_iter().zip(&frames) {
            assert_eq!(&heard(&fork.caller, branch).0, std::slice::from_ref(frame));
        }
    }
}
