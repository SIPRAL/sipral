// SPDX-License-Identifier: AGPL-3.0-only OR LicenseRef-Sipral-Commercial
// Copyright (c) 2026 Sipral

//! Video over a path its own ICE agent finds, beside an audio with another.

use sipral_core::sdp::Connection;
use sipral_nat::ice::IceError;

use super::*;
use crate::{IcePolicy, IceTrickle, VideoSendError};

/// Enough for the checks of one candidate each, and for the pair to be chosen.
const CHECKED: Duration = Duration::from_secs(2);

/// Past the thirty seconds a silent path keeps its consent (RFC 7675 §5.1).
const SILENCE: Duration = Duration::from_secs(45);

fn ice(policy: IcePolicy) -> CodecCatalog {
    pcmu().with_ice(policy)
}

fn offered() -> CodecCatalog {
    ice(IcePolicy::Offered)
}

fn required() -> CodecCatalog {
    ice(IcePolicy::Required)
}

fn no_path() -> VideoFrameRefused {
    VideoFrameRefused::Stream(VideoSendError::NoPath)
}

fn is_check(datagram: &VideoDatagram) -> bool {
    datagram.payload[0] < 4
}

fn path_of(stack: &Stack, call: CallHandle) -> Option<(SocketAddr, SocketAddr)> {
    let share = stack.engine.video(call).expect("the call has video");
    share.with(|stream| stream.ice_path()).expect("running")
}

/// A call under `catalog` whose video has found its path.
fn checked_call(catalog: &CodecCatalog) -> (Call, (CallHandle, CallHandle)) {
    let (mut call, ends) = connected(catalog.clone(), catalog.clone());
    call.pair.check_paths(ends.0, ends.1);
    call.carry(CHECKED);
    assert_eq!(
        path_of(&call.pair.caller, ends.0),
        Some((caller_video(), callee_video()))
    );
    assert_pictures_cross(&mut call, ends);
    (call, ends)
}

/// Run both ends' audio and video for `span`, and lose the video's datagrams on the way.
fn silence_the_video(call: &mut Call, span: Duration) {
    fn audio(from: &mut Stack, at: SocketAddr, to: &mut Stack, now: Instant) {
        while let Some((_, destination, datagram)) = from.engine.poll_transmit(now) {
            to.engine.receive_early(destination, at, &datagram, now);
        }
        while from.engine.poll_video(now).is_some() {}
    }
    let end = call.pair.now + span;
    while call.pair.now < end {
        call.pair.now += Duration::from_millis(50);
        let now = call.pair.now;
        let Pair { caller, callee, .. } = &mut call.pair;
        caller.engine.handle_timeout(now);
        callee.engine.handle_timeout(now);
        audio(caller, caller_media(), callee, now);
        audio(callee, callee_media(), caller, now);
    }
    call.settle();
}

/// A call under `catalog` whose answer `change` rewrote on its way to the caller.
fn answered_with(
    catalog: &CodecCatalog,
    change: impl Fn(&str) -> String,
) -> (Call, (CallHandle, CallHandle)) {
    let mut call = Call::new(catalog.clone(), Some(callers()), None);
    let account = call.pair.caller.account("alice", callee_sip());
    let _ = call.pair.callee.account("bob", caller_sip());
    let now = call.pair.now;
    let given = media(&call.pair.caller, call.placing.take());
    let (engine, agent) = halves(&mut call.pair.caller);
    let to = OutgoingCall::new(uri("sip:bob@example.com")).to_address(UDP, callee_sip());
    let dialled = engine
        .place_with(agent, account, to, caller_media(), given, now)
        .expect("the INVITE goes");
    let answered = answer(&mut call);
    for message in call.pair.callee.outbound() {
        let message = if message.starts_with(b"SIP/2.0 200") {
            rewritten(&message, &change)
        } else {
            message
        };
        call.pair.caller.deliver(&message, callee_sip(), now);
    }
    call.settle();
    (call, (dialled, answered))
}

/// Carry the INVITE and have the callee answer it, its answer still to go.
fn answer(call: &mut Call) -> CallHandle {
    let now = call.pair.now;
    call.pair.caller.drain(now, false);
    for invite in call.pair.caller.outbound() {
        call.pair.callee.deliver(&invite, caller_sip(), now);
    }
    call.pair.callee.drain(now, false);
    let answered = call.pair.callee.call().expect("the INVITE");
    let given = media(&call.pair.callee, Some(callees()));
    let (engine, agent) = halves(&mut call.pair.callee);
    engine
        .answer_with(agent, answered, callee_media(), given, now)
        .expect("the answer goes");
    call.pair.callee.drain(now, false);
    answered
}

/// `body` without the ICE lines of its video.
fn without_ice(body: &str) -> String {
    on_the_video(body, |line| {
        let ours = line.starts_with("a=ice-") || line.starts_with("a=candidate");
        (!ours).then(|| line.to_owned())
    })
}

/// The handshake is the far end's, which a signed check says is there: nobody else's records count.
#[cfg(feature = "dtls")]
#[test]
fn a_stranger_cannot_fail_the_videos_handshake_before_its_path_is_chosen() {
    let both = offered().with_srtp(SrtpPolicy::DtlsRequired);
    let (mut call, ends) = connected(both.clone(), both);
    let now = call.pair.now;
    let stranger = "203.0.113.66:6666".parse().expect("an address");
    for (stack, at) in [
        (&mut call.pair.caller, caller_video()),
        (&mut call.pair.callee, callee_video()),
    ] {
        for record in crate::tests::forged_records() {
            stack.engine.receive_video(at, stranger, &record, now);
        }
    }
    call.settle();
    call.pair.check_paths(ends.0, ends.1);
    call.carry(CHECKED);
    assert_eq!(video_events(&call.pair.caller), [started()]);
    assert_eq!(video_events(&call.pair.callee), [started()]);
    assert_pictures_cross(&mut call, ends);
}

/// A path found late, after a restart: the handshake is given its time from then.
#[cfg(feature = "dtls")]
#[test]
fn a_video_whose_path_comes_with_a_restart_is_keyed_over_it() {
    let both = offered().with_srtp(SrtpPolicy::DtlsRequired);
    let (mut call, ends) = connected(both.clone(), both);
    let end = call.pair.now + Duration::from_secs(130);
    while call.pair.now < end {
        call.pair.now += Duration::from_millis(50);
        let now = call.pair.now;
        for stack in [&mut call.pair.caller, &mut call.pair.callee] {
            stack.engine.handle_timeout(now);
            while stack.engine.poll_video(now).is_some() {}
        }
    }
    call.settle();
    let now = call.pair.now;
    let (engine, agent) = halves(&mut call.pair.caller);
    engine
        .restart_ice(agent, ends.0, now)
        .expect("the offer goes");
    call.settle();
    call.carry(CHECKED);
    let events = video_events(&call.pair.caller);
    assert!(
        call.pair.caller.engine.video(ends.0).is_some(),
        "{events:?}"
    );
    assert_pictures_cross(&mut call, ends);
}

#[test]
fn a_video_finds_a_path_of_its_own_and_sends_nothing_before() {
    let (mut call, ends) = connected(offered(), offered());
    let (offer, answer) = call.last_exchange();
    for (description, at) in [(&offer, caller_video()), (&answer, callee_video())] {
        let (audio, video) = (&description.media[0], video_line(description));
        for name in ["ice-ufrag", "ice-pwd"] {
            assert!(value(video, name).is_some());
            assert_ne!(value(video, name), value(audio, name), "its own {name}");
        }
        let candidate = value(video, "candidate").expect("a candidate");
        assert!(candidate.contains(&format!("{} {} typ host", at.ip(), at.port())));
        assert!(video.has_rtcp_mux(), "one component");
        assert_eq!(video.mid(), None, "nothing here trickles or bundles");
    }

    for (stack, handle) in [(&call.pair.caller, ends.0), (&call.pair.callee, ends.1)] {
        assert_eq!(path_of(stack, handle), None);
        let share = stack.engine.video(handle).expect("video");
        let refused = share.with(|stream| stream.send_frame(&picture(100, true), call.pair.now));
        assert_eq!(refused, Ok(Err(no_path())));
        assert_eq!(heard(stack, handle).1, [], "no picture is asked for yet");
    }
    // the audio's agent is another: it has its path, and the video none
    call.pair.check_paths(ends.0, ends.1);
    let audio = call.pair.caller.engine.session(ends.0).expect("audio");
    assert!(audio.ice_path().is_some());
    drop(audio);
    assert_eq!(path_of(&call.pair.caller, ends.0), None);
    let crossed = call.carry(CHECKED);
    assert!(is_check(&crossed[0]));
    let first = crossed.iter().position(|datagram| !is_check(datagram));
    assert!(first.is_none_or(|at| at >= 4), "a check each way, answered");
    for (stack, handle, ours, theirs) in [
        (&call.pair.caller, ends.0, caller_video(), callee_video()),
        (&call.pair.callee, ends.1, callee_video(), caller_video()),
    ] {
        assert_eq!(path_of(stack, handle), Some((ours, theirs)));
        assert_eq!(heard(stack, handle).1, [VideoEvent::KeyframeRequested]);
        assert_eq!(video_events(stack), [started()]);
    }
    assert_pictures_cross(&mut call, ends);
}

#[cfg(feature = "dtls")]
#[test]
fn a_handshake_waits_for_the_path_and_goes_over_it() {
    let is_record = |datagram: &VideoDatagram| (20..=63).contains(&datagram.payload[0]);
    for srtp in [SrtpPolicy::DtlsRequired, SrtpPolicy::DtlsOrSdes] {
        let catalog = offered().with_srtp(srtp);
        let (mut call, ends) = connected(catalog.clone(), catalog);
        // a pair that answered may carry it, before one is chosen (RFC 8445 §12.1)
        let crossed = call.carry(CHECKED);
        let first = crossed.iter().position(is_record).expect("a handshake");
        let success = |datagram: &VideoDatagram| datagram.payload.starts_with(&[1, 1]);
        assert!(crossed[..first].iter().all(is_check));
        assert!(crossed[..first].iter().any(success));
        for (stack, handle) in [(&call.pair.caller, ends.0), (&call.pair.callee, ends.1)] {
            let report = stack.engine.encryption(handle).expect("media");
            assert!(report[1].encrypted && report[1].authenticated);
            assert_eq!(heard(stack, handle).1, [VideoEvent::KeyframeRequested]);
        }
        assert_pictures_cross(&mut call, ends);
    }
}

/// The two streams of a WebRTC line: the audio alone in its group, the video outside it and in the
/// same media stream.
#[cfg(feature = "dtls")]
#[test]
fn a_webrtc_line_has_its_video_outside_the_group() {
    let catalog = offered()
        .with_srtp(SrtpPolicy::DtlsRequired)
        .with_webrtc(true);
    let (mut call, ends) = connected(catalog.clone(), catalog);
    let (offer, answer) = call.last_exchange();
    for description in [&offer, &answer] {
        assert_eq!(description.bundle_group(), Some(vec!["0"]));
        let (audio, video) = (&description.media[0], video_line(description));
        assert_eq!(video.proto, "UDP/TLS/RTP/SAVPF");
        assert_eq!(video.mid(), Some("1"));
        assert!(video.has_rtcp_mux_only());
        let stream =
            |line| value(line, "msid").and_then(|id| id.split(' ').next().map(str::to_owned));
        assert!(stream(audio).is_some());
        assert_eq!(stream(video), stream(audio));
    }
    call.carry(CHECKED);
    assert!(path_of(&call.pair.caller, ends.0).is_some());
    assert_pictures_cross(&mut call, ends);
}

#[test]
fn a_public_address_is_a_candidate_too() {
    let public: SocketAddr = "203.0.113.1:50042".parse().expect("an address");
    let mut call = Call::new(
        offered(),
        Some(callers().with_public_address(public)),
        Some(callees()),
    );
    let ends = call.connect();
    let (offer, _) = call.last_exchange();
    let line = video_line(&offer);
    assert_eq!(line.port, public.port());
    let candidates: Vec<&str> = line
        .attributes
        .iter()
        .filter(|attribute| attribute.name == "candidate")
        .filter_map(|attribute| attribute.value.as_deref())
        .collect();
    assert_eq!(candidates.len(), 2);
    assert!(candidates[0].contains("192.0.2.1 42000 typ host"));
    assert!(candidates[1].contains("203.0.113.1 50042 typ srflx raddr 192.0.2.1 rport 42000"));

    // behind a NAT, it is the one that works
    carry_through_a_nat(&mut call, public, CHECKED);
    assert_eq!(
        path_of(&call.pair.callee, ends.1),
        Some((callee_video(), public))
    );
}

/// Carry both ends' video for `span`, the caller behind a NAT that shows it at `public`.
fn carry_through_a_nat(call: &mut Call, public: SocketAddr, span: Duration) {
    let end = call.pair.now + span;
    while call.pair.now < end {
        let now = call.pair.now;
        let Pair { caller, callee, .. } = &mut call.pair;
        caller.engine.handle_timeout(now);
        callee.engine.handle_timeout(now);
        while let Some((_, sent)) = caller.engine.poll_video(now) {
            let engine = &mut callee.engine;
            engine.receive_video(sent.destination, public, &sent.payload, now);
        }
        while let Some((_, sent)) = callee.engine.poll_video(now) {
            if sent.destination == public {
                let engine = &mut caller.engine;
                engine.receive_video(caller_video(), sent.local, &sent.payload, now);
            }
        }
        call.pair.now += Duration::from_millis(5);
    }
}

/// The far end moves to another network and restarts: the stream that heard it at one address
/// hears it at the next.
#[test]
fn a_restart_takes_the_picture_to_another_path() {
    let public: SocketAddr = "203.0.113.1:50042".parse().expect("an address");
    let mut call = Call::new(
        offered(),
        Some(callers().with_public_address(public)),
        Some(callees()),
    );
    let ends = call.connect();
    call.carry(CHECKED);
    call.pair.check_paths(ends.0, ends.1);
    assert_eq!(
        path_of(&call.pair.callee, ends.1),
        Some((callee_video(), caller_video()))
    );
    assert_pictures_cross(&mut call, ends);

    let now = call.pair.now;
    let (engine, agent) = halves(&mut call.pair.caller);
    engine
        .restart_ice(agent, ends.0, now)
        .expect("the offer goes");
    call.settle();
    carry_through_a_nat(&mut call, public, CHECKED);
    assert_eq!(
        path_of(&call.pair.callee, ends.1),
        Some((callee_video(), public))
    );
    let (one, other) = (picture(3000, true), picture(5000, true));
    send(&call.pair.caller, ends.0, &one, call.pair.now);
    send(&call.pair.callee, ends.1, &other, call.pair.now);
    carry_through_a_nat(&mut call, public, Duration::from_millis(400));
    assert_eq!(heard(&call.pair.callee, ends.1).0, [one]);
    assert_eq!(heard(&call.pair.caller, ends.0).0, [other]);
}

/// The answerer of a restart may check before the offerer has its answer (RFC 8839 §4.4.1).
#[test]
fn a_check_that_overtakes_the_answer_to_a_restart_is_kept() {
    let (mut call, ends) = checked_call(&offered());
    let now = call.pair.now;
    let (engine, agent) = halves(&mut call.pair.caller);
    engine
        .restart_ice(agent, ends.0, now)
        .expect("the offer goes");
    call.pair.caller.drain(now, false);
    for offer in call.pair.caller.outbound() {
        call.pair.callee.deliver(&offer, caller_sip(), now);
    }
    call.pair.callee.drain(now, false);
    call.pair.now += Duration::from_millis(100);
    let now = call.pair.now;
    call.pair.callee.engine.handle_timeout(now);
    let engine = &mut call.pair.callee.engine;
    let (_, check) = core::iter::from_fn(|| engine.poll_video(now))
        .find(|(_, sent)| sent.payload.starts_with(&[0, 1]))
        .expect("a check");
    let engine = &mut call.pair.caller.engine;
    engine.receive_video(caller_video(), check.local, &check.payload, now);
    assert!(
        core::iter::from_fn(|| engine.poll_video(now)).all(|(_, sent)| !answers(&sent, &check))
    );
    call.settle();
    let engine = &mut call.pair.caller.engine;
    let mut sent = core::iter::from_fn(|| engine.poll_video(now));
    assert!(sent.any(|(_, sent)| answers(&sent, &check)));
}

#[test]
fn a_far_end_without_ice_on_its_video_is_taken_unless_ice_is_required() {
    // none at all, on either stream
    for (placing, answering) in [(offered(), pcmu()), (pcmu(), offered())] {
        let (mut call, ends) = connected(placing, answering);
        let (_, answer) = call.last_exchange();
        assert_eq!(value(video_line(&answer), "ice-ufrag"), None);
        assert_eq!(path_of(&call.pair.caller, ends.0), None);
        assert_pictures_cross(&mut call, ends);
    }

    // on the audio alone, in the offer
    let (_, answer) = answer_to(&offered(), without_ice);
    assert!(value(&answer.media[0], "ice-ufrag").is_some());
    let line = video_line(&answer);
    assert!(!line.is_rejected());
    assert_eq!(value(line, "ice-ufrag"), None, "RFC 8839 §4.3.2");
    let (call, answer) = answer_to(&required(), without_ice);
    assert!(!answer.media[0].is_rejected());
    assert!(video_line(&answer).is_rejected());
    assert_eq!(video_events(&call.pair.caller), [MediaEvent::VideoRefused]);

    // and in the answer
    let (mut call, ends) = answered_with(&offered(), without_ice);
    assert_eq!(video_events(&call.pair.caller), [started()]);
    let sent = picture(3000, true);
    send(&call.pair.caller, ends.0, &sent, call.pair.now);
    let crossed = call.carry(Duration::from_millis(100));
    assert!(crossed.iter().any(|datagram| !is_check(datagram)));
    let (mut call, ends) = answered_with(&required(), without_ice);
    let failed = MediaEvent::VideoFailed(MediaError::IceRequired);
    assert_eq!(video_events(&call.pair.caller), [failed]);
    assert!(call.pair.caller.engine.video(ends.0).is_none());
    assert!(call.pair.caller.engine.session(ends.0).is_some());
}

/// RFC 8839 §4.2.5: something on the way moved the line's address and left its candidates.
#[test]
fn a_video_line_that_contradicts_its_candidates_runs_without_ice_and_says_so() {
    let moved = |body: &str| body.replace("m=video 42000", "m=video 42998");
    let (mut call, answer) = answer_to(&offered(), moved);
    let line = video_line(&answer);
    assert!(line.has_flag("ice-mismatch"));
    assert_eq!(value(line, "ice-ufrag"), None);
    assert!(value(&answer.media[0], "ice-ufrag").is_some());
    // symmetric RTP finds the caller behind the address its line has now
    let ends = (
        call.pair.caller.call().expect("a call"),
        call.pair.callee.call().expect("a call"),
    );
    let first = picture(3000, true);
    send(&call.pair.caller, ends.0, &first, call.pair.now);
    call.carry(Duration::from_millis(100));
    assert_eq!(heard(&call.pair.callee, ends.1).0, [first]);
    assert_pictures_cross(&mut call, ends);

    let (_, answer) = answer_to(&required(), moved);
    assert!(video_line(&answer).is_rejected());
}

/// The agent here has one component, so the line runs without ICE, as the audio's does, and is
/// refused only where ICE is required.
#[test]
fn a_video_line_with_ice_and_two_ports_runs_without_ice() {
    let split = |body: &str| {
        on_the_video(body, |line| match line {
            "a=rtcp-mux\r\n" => None,
            // RTCP on the next port, a component of its own (RFC 8839 §5.1)
            line if line.starts_with("a=candidate") => {
                let control = line
                    .replace(" 1 UDP ", " 2 UDP ")
                    .replace(" 42000 ", " 42001 ")
                    .replace(" 42002 ", " 42003 ");
                Some(format!("{line}{control}"))
            }
            line => Some(line.to_owned()),
        })
    };
    let (_, answer) = answer_to(&offered(), split);
    let line = video_line(&answer);
    assert!(!line.is_rejected());
    assert_eq!(value(line, "ice-ufrag"), None);
    assert!(!line.has_flag("ice-mismatch"));
    assert!(value(&answer.media[0], "ice-ufrag").is_some());
    let (mut call, ends) = answered_with(&offered(), split);
    let started = video_events(&call.pair.caller);
    assert!(matches!(started[..], [MediaEvent::VideoStarted { .. }]));
    let sent = picture(3000, true);
    send(&call.pair.caller, ends.0, &sent, call.pair.now);
    let crossed = call.carry(Duration::from_millis(100));
    assert!(crossed.iter().any(|datagram| !is_check(datagram)));

    let (_, answer) = answer_to(&required(), split);
    assert!(!answer.media[0].is_rejected());
    assert!(video_line(&answer).is_rejected());
    let (call, _) = answered_with(&required(), split);
    let failed = MediaEvent::VideoFailed(MediaError::IceNeedsRtcpMux);
    assert_eq!(video_events(&call.pair.caller), [failed]);
}

#[cfg(any(feature = "ice-lite", feature = "headless"))]
#[test]
fn a_lite_end_answers_the_checks_on_its_video_and_makes_none() {
    let public: SocketAddr = "203.0.113.2:42002".parse().expect("an address");
    for lite_places in [false, true] {
        let lite = ice(IcePolicy::Lite);
        let (placing, answering) = if lite_places {
            (lite, offered())
        } else {
            (offered(), lite)
        };
        let (mut call, ends) = connected(placing, answering);
        let (offer, answer) = call.last_exchange();
        let described = if lite_places { &offer } else { &answer };
        let lines = described.attributes.iter();
        assert_eq!(lines.filter(|line| line.name == "ice-lite").count(), 1);
        let crossed = call.carry(CHECKED);
        let lite_at = if lite_places {
            caller_video()
        } else {
            callee_video()
        };
        let requests = |datagram: &&VideoDatagram| datagram.payload.starts_with(&[0, 1]);
        assert!(crossed.iter().filter(requests).count() > 0);
        let of_lite = crossed.iter().filter(|sent| sent.local == lite_at);
        assert_eq!(of_lite.filter(requests).count(), 0);
        assert_eq!(
            path_of(&call.pair.caller, ends.0),
            Some((caller_video(), callee_video()))
        );
        assert_pictures_cross(&mut call, ends);
    }

    // its one candidate is where it is reached from outside
    let mut call = Call::new(
        ice(IcePolicy::Lite),
        Some(callers().with_public_address(public)),
        Some(callees()),
    );
    call.connect();
    let (offer, _) = call.last_exchange();
    let candidate = value(video_line(&offer), "candidate").expect("one");
    assert!(candidate.contains("203.0.113.2 42002 typ host"));

    // two lite ends have nobody to check, and go where the descriptions say
    let (mut call, ends) = connected(ice(IcePolicy::Lite), ice(IcePolicy::Lite));
    let (_, answer) = call.last_exchange();
    assert!(value(video_line(&answer), "ice-ufrag").is_some());
    assert_pictures_cross(&mut call, ends);
}

#[test]
fn a_restart_gives_both_streams_new_credentials_and_keeps_the_picture() {
    for from_caller in [true, false] {
        let (mut call, ends) = checked_call(&offered());
        let (was, _) = call.last_exchange();
        let now = call.pair.now;
        let (stack, handle) = if from_caller {
            (&mut call.pair.caller, ends.0)
        } else {
            (&mut call.pair.callee, ends.1)
        };
        let (engine, agent) = halves(stack);
        engine
            .restart_ice(agent, handle, now)
            .expect("the offer goes");
        call.settle();
        let (offer, answer) = call.last_exchange();
        let every: Vec<_> = [&was, &offer, &answer]
            .into_iter()
            .flat_map(|description| &description.media)
            .map(|line| value(line, "ice-ufrag").expect("a fragment"))
            .collect();
        let mut different = every.clone();
        different.sort();
        different.dedup();
        assert_eq!(different.len(), every.len());

        // on the old pair, before one check of the new ones
        let frame = picture(1000, true);
        send(&call.pair.caller, ends.0, &frame, call.pair.now);
        let crossed = call.carry(Duration::from_millis(20));
        assert!(crossed.iter().any(|datagram| !is_check(datagram)));
        assert_eq!(heard(&call.pair.callee, ends.1).0, [frame]);
        call.carry(CHECKED);
        assert!(path_of(&call.pair.caller, ends.0).is_some());
        assert_pictures_cross(&mut call, ends);
        for stack in [&call.pair.caller, &call.pair.callee] {
            assert_eq!(video_events(stack), [started()], "the same stream");
        }

        // and the next description repeats what is in force
        let now = call.pair.now;
        call.pair.caller.agent.hold(ends.0, now).expect("a hold");
        call.settle();
        let (held, _) = call.last_exchange();
        let ours = if from_caller { &offer } else { &answer };
        assert_eq!(
            value(video_line(&held), "ice-ufrag"),
            value(video_line(ours), "ice-ufrag")
        );
    }
}

/// RFC 8839 §4.4: an offer that was refused changes nothing.
#[test]
fn a_restart_the_far_end_refuses_leaves_the_video_as_it_was() {
    let (mut call, ends) = checked_call(&offered());
    let was = value(video_line(&call.last_exchange().0), "ice-ufrag");
    let now = call.pair.now;
    let (engine, agent) = halves(&mut call.pair.caller);
    engine
        .restart_ice(agent, ends.0, now)
        .expect("the offer goes");
    call.pair.caller.drain(now, false);
    let invite = call.pair.caller.outbound().pop().expect("a re-INVITE");
    let text = String::from_utf8(invite).expect("text");
    let echoed: Vec<&str> = text
        .split("\r\n")
        .filter(|line| {
            ["Via:", "From:", "To:", "Call-ID:", "CSeq:"]
                .iter()
                .any(|name| line.starts_with(name))
        })
        .collect();
    let refusal = format!(
        "SIP/2.0 488 Not Acceptable Here\r\n{}\r\nContent-Length: 0\r\n\r\n",
        echoed.join("\r\n")
    );
    call.pair
        .caller
        .deliver(refusal.as_bytes(), callee_sip(), now);
    call.pair.caller.drain(now, false);
    call.pair.caller.outbound();
    assert_pictures_cross(&mut call, ends);
    call.pair.caller.agent.hold(ends.0, now).expect("a hold");
    call.settle();
    let (offer, _) = call.last_exchange();
    assert_eq!(value(video_line(&offer), "ice-ufrag"), was);
}

/// RFC 7675 §5.1: nobody answers on the video's path, so nothing more is sent there. The audio has
/// a path of its own, and a restart finds the video another.
#[test]
fn a_video_that_loses_its_path_stops_alone_and_comes_back_with_a_restart() {
    let (mut call, ends) = checked_call(&offered());
    heard(&call.pair.caller, ends.0);
    silence_the_video(&mut call, SILENCE);
    let lost = MediaEvent::VideoFailed(MediaError::IcePathLost);
    let Pair { caller, callee, .. } = &mut call.pair;
    for (stack, handle) in [(caller, ends.0), (callee, ends.1)] {
        assert_eq!(video_events(stack), [started(), lost.clone()]);
        let failed = |event: &&MediaEvent| matches!(event, MediaEvent::Failed(_));
        assert_eq!(stack.media_events().into_iter().find(failed), None);
        let session = stack.engine.session(handle).expect("audio");
        assert!(session.ice_path().is_some());
    }
    let share = call.pair.caller.engine.video(ends.0).expect("still there");
    let now = call.pair.now;
    let refused = share.with(|stream| stream.send_frame(&picture(100, true), now));
    assert_eq!(refused, Ok(Err(no_path())));
    let quiet = call.carry(Duration::from_secs(1));
    assert!(quiet.iter().all(is_check));

    let now = call.pair.now;
    let (engine, agent) = halves(&mut call.pair.caller);
    engine
        .restart_ice(agent, ends.0, now)
        .expect("the offer goes");
    call.settle();
    call.carry(CHECKED);
    let (_, said) = heard(&call.pair.caller, ends.0);
    assert_eq!(said, [VideoEvent::KeyframeRequested]);
    assert_pictures_cross(&mut call, ends);
    call.settle();
    for stack in [&call.pair.caller, &call.pair.callee] {
        let all = [started(), lost.clone(), MediaEvent::VideoPathFound];
        assert_eq!(video_events(stack), all);
    }
}

#[test]
fn a_hold_keeps_the_path_and_repeats_the_credentials() {
    let (mut call, ends) = checked_call(&offered());
    let (offer, answer) = call.last_exchange();
    let said = |description: &SessionDescription| {
        let line = video_line(description);
        (value(line, "ice-ufrag"), value(line, "candidate"))
    };
    let (ours, theirs) = (said(&offer), said(&answer));
    let now = call.pair.now;
    call.pair.caller.agent.hold(ends.0, now).expect("a hold");
    call.settle();
    let (offer, answer) = call.last_exchange();
    assert_eq!(
        (said(&offer), said(&answer)),
        (ours.clone(), theirs.clone())
    );
    call.pair.caller.agent.resume(ends.0, now).expect("resumed");
    call.settle();
    call.pair.callee.agent.hold(ends.1, now).expect("a hold");
    call.settle();
    let (offer, answer) = call.last_exchange();
    assert_eq!((said(&answer), said(&offer)), (ours, theirs));
    call.pair.callee.agent.resume(ends.1, now).expect("resumed");
    call.settle();
    assert!(path_of(&call.pair.caller, ends.0).is_some());
    assert_pictures_cross(&mut call, ends);
}

/// An answer that refuses the audio leaves nothing for the video to run beside, whatever it says of
/// that one.
#[test]
fn a_video_whose_audio_is_refused_is_refused_with_it() {
    let (call, ends) = answered_with(&offered(), |body| {
        let port = format!("m=audio {} ", callee_media().port());
        assert!(body.contains(&port), "{body}");
        body.replace(&port, "m=audio 0 ")
    });
    let events = video_events(&call.pair.caller);
    assert_eq!(events, [MediaEvent::VideoRefused]);
    assert!(call.pair.caller.engine.video(ends.0).is_none());
}

/// The far end describes both streams at a new address and without ICE, as a B2BUA that puts
/// somebody else on the call does: the pictures go there, found or lost as their path was, and a
/// call that requires ICE goes on without its video.
#[test]
fn a_video_moved_to_a_far_end_without_ice_goes_where_it_says() {
    for (policy, lost) in [
        (IcePolicy::Offered, false),
        (IcePolicy::Offered, true),
        (IcePolicy::Required, false),
    ] {
        let (mut call, ends) = checked_call(&ice(policy));
        if lost {
            silence_the_video(&mut call, SILENCE);
        }
        let (_, mut offer) = call.last_exchange();
        offer.origin.version += 1;
        let plain = policy == IcePolicy::Offered;
        for line in &mut offer.media {
            if plain || line.media == "video" {
                line.connection = Some(Connection::new("192.0.2.77".parse().expect("an address")));
                let says_ice = |name: &str| name.starts_with("ice-") || name == "candidate";
                line.attributes.retain(|line| !says_ice(&line.name));
            }
        }
        let elsewhere = SocketAddr::new(
            "192.0.2.77".parse().expect("an address"),
            video_line(&offer).port,
        );
        let now = call.pair.now;
        let agent = &mut call.pair.callee.agent;
        agent
            .reoffer(ends.1, &offer.to_bytes(), now)
            .expect("the offer goes");
        call.settle();
        let (_, answer) = call.last_exchange();
        assert_eq!(value(video_line(&answer), "ice-ufrag"), None);
        let events = video_events(&call.pair.caller);
        if !plain {
            assert_eq!(
                events.last(),
                Some(&MediaEvent::VideoFailed(MediaError::IceRequired))
            );
            assert!(call.pair.caller.engine.video(ends.0).is_none());
            continue;
        }
        assert_eq!(
            events.contains(&MediaEvent::VideoPathFound),
            lost,
            "{events:?}"
        );
        let share = call.pair.caller.engine.video(ends.0).expect("video");
        let sent = share.with(|stream| stream.send_frame(&picture(100, true), now));
        assert!(matches!(sent, Ok(Ok(_))), "{sent:?}");
        let engine = &mut call.pair.caller.engine;
        let mut went = std::iter::from_fn(|| engine.poll_video(now)).peekable();
        assert!(went.peek().is_some());
        assert!(went.all(|(_, sent)| sent.destination == elsewhere));
    }
}

/// Offered and not taken up, it is withdrawn from both lines.
#[test]
fn a_call_whose_far_end_took_up_no_ice_moves_without_it() {
    let audio: SocketAddr = "198.51.100.7:41000".parse().expect("an address");
    let video: SocketAddr = "198.51.100.7:43000".parse().expect("an address");
    let (mut call, ends) = connected(offered(), pcmu());
    let now = call.pair.now;
    let (engine, agent) = halves(&mut call.pair.caller);
    engine.move_video(ends.0, video, None).expect("video");
    engine
        .readdress(agent, ends.0, audio, None, now)
        .expect("the offer goes");
    call.settle();
    let (offer, _) = call.last_exchange();
    assert_eq!(video_line(&offer).port, video.port());
    for line in &offer.media {
        assert_eq!(value(line, "ice-ufrag"), None);
        assert_eq!(value(line, "candidate"), None);
    }
    assert_pictures_cross(&mut call, ends);
}

/// RFC 8839 §7.3: every branch checks under the credentials the INVITE offered, and each finds the
/// path to its own phone.
#[test]
fn each_branch_of_a_forked_call_has_an_agent_of_its_own() {
    let mut fork = forked_to_two(&offered());
    fork.carry(CHECKED);
    for (branch, port) in fork.branches.into_iter().zip(phone_ports()) {
        assert_eq!(path_of(&fork.caller, branch), Some((caller_video(), port)));
    }
    fork.assert_each_branch_has_its_picture();
}

/// The first branch runs on the socket already, and a phone that has only rung checks on it: the
/// check waits for that phone's answer, and the running branch does not take it.
#[test]
fn a_check_of_a_branch_still_to_answer_waits_for_it() {
    let mut twin = forked_to_two(&offered());
    twin.now += Duration::from_millis(100);
    let phone = &mut twin.phones[1].engine;
    phone.handle_timeout(twin.now);
    let (_, check) = phone.poll_video(twin.now).expect("a check");
    assert!(check.payload.starts_with(&[0, 1]));

    let [one, other] = phone_ports().map(|port| Some(CallVideo::new(port, vec![vp8(96)])));
    let mut fork = forked(&offered(), [("183", one), ("180", None)]);
    let now = fork.now;
    let engine = &mut fork.caller.engine;
    assert!(engine.video(fork.branches[1]).is_none());
    assert!(engine.receive_video(caller_video(), check.local, &check.payload, now));
    assert!(
        core::iter::from_fn(|| engine.poll_video(now)).all(|(_, sent)| !answers(&sent, &check))
    );

    let phone = &mut fork.phones[1];
    let given = media(phone, other);
    let ringing = phone.call().expect("a call");
    let (engine, agent) = halves(phone);
    engine
        .answer_with(agent, ringing, callee_media(), given, now)
        .expect("the answer goes");
    for message in phone.outbound() {
        fork.caller.deliver(&message, callee_sip(), now);
    }
    fork.caller.drain(now, false);
    let engine = &mut fork.caller.engine;
    let mut sent = core::iter::from_fn(|| engine.poll_video(now));
    let answered = sent.find(|(_, sent)| answers(sent, &check));
    assert_eq!(answered.map(|(call, _)| call), Some(fork.branches[1]));
}

/// Whether `sent` is the Binding success for `check`.
fn answers(sent: &VideoDatagram, check: &VideoDatagram) -> bool {
    sent.payload.starts_with(&[1, 1]) && sent.payload[8..20] == check.payload[8..20]
}

/// A far end may check as soon as its answer is out, and a check overtake it.
#[test]
fn a_check_that_overtakes_the_answer_is_kept_and_answered() {
    // the same call on the same seeds has the same credentials: its callee checks for this one's
    let mut twin = Call::new(offered(), Some(callers()), Some(callees()));
    twin.connect();
    let crossed = twin.carry(Duration::from_millis(100));
    let of_callee =
        |sent: &&VideoDatagram| sent.local == callee_video() && sent.payload.starts_with(&[0, 1]);
    let check = crossed.iter().find(of_callee).expect("a check");

    let mut call = Call::new(offered(), Some(callers()), None);
    let account = call.pair.caller.account("alice", callee_sip());
    let _ = call.pair.callee.account("bob", caller_sip());
    let now = call.pair.now;
    let given = media(&call.pair.caller, call.placing.take());
    let (engine, agent) = halves(&mut call.pair.caller);
    let to = OutgoingCall::new(uri("sip:bob@example.com")).to_address(UDP, callee_sip());
    engine
        .place_with(agent, account, to, caller_media(), given, now)
        .expect("the INVITE goes");
    answer(&mut call);
    let engine = &mut call.pair.caller.engine;
    assert!(engine.receive_video(caller_video(), check.local, &check.payload, now));
    let stranger = [
        0_u8, 1, 0, 0, 0x21, 0x12, 0xA4, 0x42, 1, 2, 3, 4, 5, 6, 7, 8, 9, 10, 11, 12,
    ];
    assert!(!engine.receive_video(caller_video(), check.local, &stranger, now));
    call.settle();
    let engine = &mut call.pair.caller.engine;
    let mut sent = core::iter::from_fn(|| engine.poll_video(now));
    assert!(sent.any(|(_, sent)| answers(&sent, check)));
}

#[test]
fn a_video_joins_a_call_that_runs_ice_with_an_agent_of_its_own() {
    let mut call = Call::new(offered(), None, None);
    let ends = call.connect();
    call.pair.check_paths(ends.0, ends.1);
    let now = call.pair.now;
    for (from_caller, video) in [(true, callers()), (false, callees())] {
        let (stack, handle) = if from_caller {
            (&mut call.pair.caller, ends.0)
        } else {
            (&mut call.pair.callee, ends.1)
        };
        let (engine, agent) = halves(stack);
        engine
            .add_video(agent, handle, video, now)
            .expect("the offer goes");
        call.settle();
    }
    call.carry(CHECKED);
    assert!(path_of(&call.pair.caller, ends.0).is_some());
    assert_pictures_cross(&mut call, ends);

    // a socket ICE has no candidate for is the application's mistake, told at once
    let nowhere = CallVideo::new("0.0.0.0:42000".parse().expect("one"), vec![vp8(96)]);
    let mut call = Call::new(offered(), None, None);
    let ends = call.connect();
    let now = call.pair.now;
    let (engine, agent) = halves(&mut call.pair.caller);
    assert_eq!(
        engine.add_video(agent, ends.0, nowhere, now),
        Err(MediaError::Ice(IceError::NoUsableHost))
    );
}

/// Another DTLS association is another stream, and the path under it is the one ICE found: nothing
/// in the descriptions restarted it.
#[cfg(feature = "dtls")]
#[test]
fn a_new_association_goes_over_the_path_in_use() {
    let (mut call, ends) = checked_call(&offered().with_srtp(SrtpPolicy::DtlsRequired));
    offer_another_association(&mut call, ends.1, str::to_owned);
    for (stack, handle) in [(&call.pair.caller, ends.0), (&call.pair.callee, ends.1)] {
        let expected = [started(), MediaEvent::VideoEnded, started()];
        assert_eq!(video_events(stack), expected);
        assert!(path_of(stack, handle).is_some());
    }
    call.carry(Duration::from_millis(50));
    assert_pictures_cross(&mut call, ends);
}

/// A video that runs without ICE goes on without it: the answer to a later offer has none, so the
/// stream that takes its place waits for no path either.
#[cfg(feature = "dtls")]
#[test]
fn a_new_association_of_a_video_without_ice_runs_none() {
    let dtls = SrtpPolicy::DtlsRequired;
    let (mut call, ends) = connected(offered().with_srtp(dtls), pcmu().with_srtp(dtls));
    call.carry(Duration::from_millis(50));
    assert_pictures_cross(&mut call, ends);
    offer_another_association(&mut call, ends.1, |body| {
        format!(
            "{body}a=ice-ufrag:abcd\r\na=ice-pwd:abcdefghijklmnopqrstuv\r\n\
             a=candidate:1 1 UDP 2130706431 192.0.2.2 42002 typ host\r\n"
        )
    });
    let (_, answer) = call.last_exchange();
    assert_eq!(value(video_line(&answer), "ice-ufrag"), None);
    let expected = [started(), MediaEvent::VideoEnded, started()];
    assert_eq!(video_events(&call.pair.caller), expected);
    call.carry(Duration::from_millis(50));
    assert_pictures_cross(&mut call, ends);
}

/// Have the callee offer what it answered, `change`d, with the video's handshake its caller's to
/// start.
#[cfg(feature = "dtls")]
fn offer_another_association(call: &mut Call, callee: CallHandle, change: impl Fn(&str) -> String) {
    let mut offer = described(&call.wire).next().expect("the callee's answer");
    offer.origin.version += 1;
    for line in &mut offer.media {
        let role = if line.media == "video" {
            "passive"
        } else {
            "actpass"
        };
        for attribute in &mut line.attributes {
            if attribute.name == "setup" {
                attribute.value = Some(role.to_owned());
            }
        }
    }
    let now = call.pair.now;
    let body = change(&String::from_utf8(offer.to_bytes()).expect("text"));
    let agent = &mut call.pair.callee.agent;
    let offered = agent.reoffer(callee, body.as_bytes(), now);
    offered.expect("the offer goes");
    call.settle();
}

fn trickling(trickle: IceTrickle) -> CodecCatalog {
    offered().with_ice_trickle(trickle)
}

/// A call under `placing` whose INVITE `change` rewrote, both ends taking trickled candidates.
fn trickled_call(
    trickle: IceTrickle,
    change: impl Fn(&str) -> String,
) -> (Call, (CallHandle, CallHandle)) {
    let catalog = trickling(trickle);
    let mut call = Call::new(catalog, Some(callers()), Some(callees()));
    call.pair.caller.agent.accept_trickle_ice(true);
    call.pair.callee.agent.accept_trickle_ice(true);
    let account = call.pair.caller.account("alice", callee_sip());
    let _ = call.pair.callee.account("bob", caller_sip());
    let now = call.pair.now;
    let given = media(&call.pair.caller, call.placing.take());
    let (engine, agent) = halves(&mut call.pair.caller);
    let to = OutgoingCall::new(uri("sip:bob@example.com")).to_address(UDP, callee_sip());
    let dialled = engine
        .place_with(agent, account, to, caller_media(), given, now)
        .expect("the INVITE goes");
    call.pair.caller.drain(now, false);
    for invite in call.pair.caller.outbound() {
        let changed = rewritten(&invite, &change);
        call.pair.callee.deliver(&changed, caller_sip(), now);
        call.wire.push(changed);
    }
    call.settle();
    let answered = call.pair.callee.call().expect("the INVITE");
    (call, (dialled, answered))
}

/// RFC 8838 §3: a description says `trickle` on every stream or on none. The video's candidates are
/// all there, so its line ends them, whatever the audio's still waits for.
#[test]
fn the_video_line_of_a_call_that_trickles_is_tagged_and_whole() {
    for trickle in [IceTrickle::Half, IceTrickle::Full] {
        let (mut call, ends) = trickled_call(trickle, str::to_owned);
        let (offer, answer) = call.last_exchange();
        for description in [&offer, &answer] {
            let line = video_line(description);
            assert_eq!(value(line, "ice-options").as_deref(), Some("trickle ice2"));
            assert_eq!(line.mid(), Some("1"));
            assert!(line.has_flag("end-of-candidates"));
            assert_eq!(description.media[0].mid(), Some("0"));
        }
        assert_eq!(
            offer.media[0].has_flag("end-of-candidates"),
            trickle == IceTrickle::Half
        );
        call.carry(CHECKED);
        assert_pictures_cross(&mut call, ends);
    }
}

/// `body` as a far end writes it that has no candidate for its video yet (RFC 8840 §4.1.1).
fn no_candidate_yet(body: &str) -> String {
    on_the_video(body, |line| {
        if line.starts_with("a=candidate") || line.starts_with("a=end-of-candidates") {
            return None;
        }
        Some(match line {
            line if line.starts_with("m=video") => {
                format!(
                    "{}c=IN IP4 0.0.0.0\r\n",
                    line.replacen("m=video 42000", "m=video 9", 1)
                )
            }
            line => line.to_owned(),
        })
    })
}

/// Where the callee's video sends its checks now.
fn checks_of_the_callee(call: &mut Call) -> Vec<SocketAddr> {
    let mut sent = Vec::new();
    for _ in 0..10 {
        call.pair.now += Duration::from_millis(50);
        let now = call.pair.now;
        let engine = &mut call.pair.callee.engine;
        engine.handle_timeout(now);
        sent.extend(
            core::iter::from_fn(|| engine.poll_video(now)).map(|(_, sent)| sent.destination),
        );
    }
    sent
}

#[test]
fn a_candidate_the_far_end_trickles_for_its_video_reaches_that_agent_alone() {
    let (mut call, ends) = trickled_call(IceTrickle::Half, no_candidate_yet);
    let (offer, answer) = call.last_exchange();
    assert!(!video_line(&answer).is_rejected());
    assert_eq!(video_events(&call.pair.callee), [started()]);
    assert_eq!(checks_of_the_callee(&mut call), []);

    let credentials = |line: &MediaDescription| {
        let read = |name| value(line, name).expect("credentials");
        format!(
            "a=ice-ufrag:{}\r\na=ice-pwd:{}\r\n",
            read("ice-ufrag"),
            read("ice-pwd")
        )
    };
    let candidate = "a=candidate:1 1 UDP 2130706431 192.0.2.1 42000 typ host\r\n";
    let tell = |call: &mut Call, body: &str| {
        let now = call.pair.now;
        let agent = &mut call.pair.caller.agent;
        agent
            .trickle_ice(ends.0, body.as_bytes().into(), now)
            .expect("the INFO goes");
        call.settle();
    };
    let video = credentials(video_line(&offer));
    let audio = credentials(&offer.media[0]);
    for elsewhere in [
        // the audio's section, one with no tag, and another generation
        format!("m=audio 9 RTP/AVP 0\r\na=mid:0\r\n{audio}{candidate}"),
        format!("m=audio 9 RTP/AVP 0\r\n{video}{candidate}"),
        format!("m=audio 9 RTP/AVP 0\r\na=mid:1\r\n{audio}{candidate}"),
    ] {
        tell(&mut call, &elsewhere);
        assert_eq!(checks_of_the_callee(&mut call), [], "{elsewhere}");
    }
    tell(
        &mut call,
        &format!("m=audio 9 RTP/AVP 0\r\na=mid:1\r\n{video}{candidate}"),
    );
    let checked = checks_of_the_callee(&mut call);
    assert!(!checked.is_empty());
    assert!(checked.iter().all(|to| *to == caller_video()));
    call.carry(CHECKED);
    assert_eq!(
        path_of(&call.pair.callee, ends.1),
        Some((callee_video(), caller_video()))
    );
    assert_pictures_cross(&mut call, ends);
}

/// The far end ends its candidates for the one stream or for every one, and nothing after that is
/// a candidate of the video (RFC 8838 §13).
#[test]
fn the_end_of_the_videos_candidates_reaches_its_agent() {
    for whole in [false, true] {
        let (mut call, ends) = trickled_call(IceTrickle::Half, no_candidate_yet);
        let (offer, _) = call.last_exchange();
        let read = |name| value(video_line(&offer), name).expect("credentials");
        let credentials = format!(
            "a=ice-ufrag:{}\r\na=ice-pwd:{}\r\n",
            read("ice-ufrag"),
            read("ice-pwd")
        );
        let end = if whole {
            format!("{credentials}a=end-of-candidates\r\nm=audio 9 RTP/AVP 0\r\na=mid:0\r\n")
        } else {
            format!("m=audio 9 RTP/AVP 0\r\na=mid:1\r\n{credentials}a=end-of-candidates\r\n")
        };
        let late = format!(
            "m=audio 9 RTP/AVP 0\r\na=mid:1\r\n{credentials}\
             a=candidate:1 1 UDP 2130706431 192.0.2.1 42000 typ host\r\n"
        );
        for body in [end, late] {
            let now = call.pair.now;
            let agent = &mut call.pair.caller.agent;
            agent
                .trickle_ice(ends.0, body.as_bytes().into(), now)
                .expect("the INFO goes");
            call.settle();
            assert_eq!(checks_of_the_callee(&mut call), []);
        }
        silence_the_video(&mut call, SILENCE);
        let lost = MediaEvent::VideoFailed(MediaError::IcePathLost);
        assert_eq!(video_events(&call.pair.callee), [started(), lost]);
    }
}
