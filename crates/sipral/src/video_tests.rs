// SPDX-License-Identifier: AGPL-3.0-only OR LicenseRef-Sipral-Commercial
// Copyright (c) 2026 Sipral

//! Video in a call, between two stacks with no network under either, as in `crate::tests`: whole
//! frames one way and the other, keys, holds, and a stream that joins, moves and leaves a call.

use std::net::SocketAddr;
use std::time::{Duration, Instant};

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
            pair: Pair::new(catalog),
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
        let mut described = self.wire.iter().rev().filter_map(|message| {
            let body = message.windows(4).position(|at| at == b"\r\n\r\n")? + 4;
            parse(&message[body..]).ok()
        });
        let answer = described.next().expect("an answer");
        (described.next().expect("an offer"), answer)
    }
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
    let text = String::from_utf8(invite.to_vec()).expect("text");
    let (head, body) = text.split_once("\r\n\r\n").expect("a body");
    let (audio, video) = body.split_once("m=video").expect("a video line");
    let video: String = video
        .replace("RTP/SAVP", "RTP/AVP")
        .split_inclusive("\r\n")
        .filter(|line| !line.starts_with("a=crypto"))
        .collect();
    let body = format!("{audio}m=video{video}");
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
    call.pair = Pair::asymmetric(pcmu().with_srtp(SrtpPolicy::Required), pcmu());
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
            .with(|stream| stream.request_keyframe(now))
            .expect("a running stream");
        let (_, said) = heard(&call.pair.caller, ends.0);
        assert_eq!(said, [], "the engine asks, not the application");
        let due = call.pair.caller.engine.poll_timeout();
        assert!(due.is_some_and(|at| at <= now), "the loop is woken for it");
        call.settle();
    };
    ask(&mut call);
    assert_eq!(infos(&call), 1);
    let (_, said) = heard(&call.pair.callee, ends.1);
    assert_eq!(said, [VideoEvent::KeyframeRequested]);

    // a second picture lost at once waits for its second
    let now = call.pair.now;
    call.pair
        .caller
        .engine
        .video(ends.0)
        .expect("video")
        .with(|stream| {
            stream.request_keyframe(now);
            assert_eq!(stream.poll_event(), None);
        })
        .expect("a running stream");
    call.settle();
    assert_eq!(infos(&call), 1);
    call.pair.now += Duration::from_secs(1);
    call.settle();
    assert_eq!(infos(&call), 2);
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

#[test]
fn a_catalogue_with_ice_or_dtls_leaves_the_video_out() {
    #[cfg(feature = "dtls")]
    {
        let mut call = Call::new(
            pcmu().with_srtp(SrtpPolicy::DtlsRequired),
            Some(callers()),
            Some(callees()),
        );
        let ends = call.connect();
        let (offer, _) = call.last_exchange();
        assert_eq!(offer.media.len(), 1);
        let now = call.pair.now;
        let caller = &mut call.pair.caller;
        assert!(matches!(
            caller
                .engine
                .add_video(&mut caller.agent, ends.0, callers(), now),
            Err(MediaError::NoVideo)
        ));
    }
}
