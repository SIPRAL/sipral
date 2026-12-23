// SPDX-License-Identifier: AGPL-3.0-only OR LicenseRef-Sipral-Commercial
// Copyright (c) 2026 Sipral

//! Video keyed by a handshake on its own socket, beside an audio keyed by another.

use super::*;
use crate::{SrtpKeying, VideoSendError};

/// Far past what a handshake is given ([`crate::dtls`]).
const GIVEN_UP: Duration = Duration::from_secs(300);

fn keyed_by_handshake() -> CodecCatalog {
    pcmu().with_srtp(SrtpPolicy::DtlsRequired)
}

/// A call under `placing` and `answering`, connected and not keyed yet.
fn connected(placing: CodecCatalog, answering: CodecCatalog) -> (Call, (CallHandle, CallHandle)) {
    let mut call = Call::new(placing.clone(), Some(callers()), Some(callees()));
    call.pair = between(placing, answering);
    let ends = call.connect();
    (call, ends)
}

/// The same between two ends that key by the handshake alone, the video keyed.
fn keyed_call() -> (Call, (CallHandle, CallHandle)) {
    let (mut call, ends) = connected(keyed_by_handshake(), keyed_by_handshake());
    call.carry(Duration::from_millis(50));
    assert_pictures_cross(&mut call, ends);
    (call, ends)
}

fn value(stream: &MediaDescription, name: &str) -> Option<String> {
    stream.attribute(name).and_then(|line| line.value.clone())
}

/// How the call's video is protected, as the encryption report has it.
fn protection(stack: &Stack, call: CallHandle) -> (bool, Option<SrtpKeying>, bool, bool) {
    let report = stack.engine.encryption(call).expect("media");
    let video = report.last().expect("two streams");
    assert_eq!(video.media, "video");
    assert_eq!(video.suite.is_some(), video.encrypted);
    (
        video.encrypted,
        video.key_exchange,
        video.authenticated,
        video.awaiting_keys,
    )
}

fn is_record(datagram: &VideoDatagram) -> bool {
    (20..=63).contains(&datagram.payload[0])
}

/// The answer the callee gives an INVITE whose body `change` rewrote on its way.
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
fn on_the_video(body: &str, change: impl Fn(&str) -> Option<String>) -> String {
    let (audio, video) = body.split_once("m=video").expect("a video line");
    let video: String = format!("m=video{video}")
        .split_inclusive("\r\n")
        .filter_map(change)
        .collect();
    format!("{audio}{video}")
}

#[test]
fn a_video_is_keyed_by_a_handshake_of_its_own_and_sends_nothing_before() {
    let (mut call, ends) = connected(keyed_by_handshake(), keyed_by_handshake());
    let (offer, answer) = call.last_exchange();
    for (description, setup) in [(&offer, "actpass"), (&answer, "active")] {
        let line = video_line(description);
        assert_eq!(line.proto, "UDP/TLS/RTP/SAVP");
        assert_eq!(value(line, "setup").as_deref(), Some(setup));
        assert_eq!(
            value(line, "fingerprint"),
            value(&description.media[0], "fingerprint"),
            "one certificate for the call"
        );
        assert!(line.has_rtcp_mux(), "one association keys RTP and RTCP");
        assert!(line.attribute("crypto").is_none());
    }

    let awaiting = (false, Some(SrtpKeying::Dtls), false, true);
    for (stack, handle) in [(&call.pair.caller, ends.0), (&call.pair.callee, ends.1)] {
        assert_eq!(protection(stack, handle), awaiting);
        let video = stack.engine.video(handle).expect("video");
        let refused = video.with(|stream| stream.send_frame(&picture(100, true), call.pair.now));
        assert_eq!(
            refused,
            Ok(Err(VideoFrameRefused::Stream(VideoSendError::NotKeyed)))
        );
        assert_eq!(
            heard(stack, handle).1,
            [],
            "no picture is asked for that cannot leave"
        );
    }
    let crossed = call.carry(Duration::from_millis(50));
    assert!(is_record(&crossed[0]), "the handshake comes first");
    let keyed = (true, Some(SrtpKeying::Dtls), true, false);
    for (stack, handle) in [(&call.pair.caller, ends.0), (&call.pair.callee, ends.1)] {
        assert_eq!(protection(stack, handle), keyed);
        assert_eq!(heard(stack, handle).1, [VideoEvent::KeyframeRequested]);
    }
    assert_pictures_cross(&mut call, ends);

    // the audio's association is another, and still to run
    let audio = |stack: &Stack, call| stack.engine.encryption(call).expect("media")[0];
    assert!(!audio(&call.pair.caller, ends.0).encrypted);
    call.pair.shake_hands(ends.0, ends.1);
    assert!(audio(&call.pair.caller, ends.0).encrypted);
    assert!(audio(&call.pair.callee, ends.1).encrypted);
    assert_eq!(video_events(&call.pair.caller), [started()]);

    let mark = [0xAB_u8; 64];
    let mut frame = picture(600, true);
    frame.extend(mark);
    send(&call.pair.caller, ends.0, &frame, call.pair.now);
    for datagram in &call.carry(Duration::from_millis(100)) {
        assert!(!datagram.payload.windows(16).any(|at| at == &mark[..16]));
    }
}

#[test]
fn a_call_that_takes_either_way_keys_its_video_as_the_far_end_can() {
    let either = pcmu().with_srtp(SrtpPolicy::DtlsOrSdes);
    for (answering, expected) in [
        (either.clone(), SrtpKeying::Dtls),
        (pcmu().with_srtp(SrtpPolicy::Required), SrtpKeying::Sdes),
    ] {
        let (mut call, ends) = connected(either.clone(), answering);
        let (offer, _) = call.last_exchange();
        let line = video_line(&offer);
        assert_eq!(line.proto, "RTP/SAVP");
        assert!(line.attribute("crypto").is_some() && line.attribute("fingerprint").is_some());
        call.carry(Duration::from_millis(50));
        assert_pictures_cross(&mut call, ends);
        let report = protection(&call.pair.caller, ends.0);
        assert_eq!((report.0, report.1), (true, Some(expected)));
    }
}

/// Keys in the signalling beside an audio keyed by the handshake are less, and only a policy that
/// takes either for the audio takes them for the video.
#[test]
fn a_video_line_with_less_protection_than_the_audio_is_refused() {
    let without_certificate = |body: &str| {
        on_the_video(body, |line| {
            let ours = line.starts_with("a=fingerprint") || line.starts_with("a=setup");
            (!ours).then(|| line.to_owned())
        })
    };
    let either = pcmu().with_srtp(SrtpPolicy::DtlsOrSdes);
    let (_, answer) = answer_to(&either, without_certificate);
    assert!(answer.media[0].attribute("fingerprint").is_some());
    assert!(video_line(&answer).attribute("crypto").is_some());

    let sdes = "a=crypto:1 AES_CM_128_HMAC_SHA1_80 \
                inline:MTIzNDU2Nzg5MDEyMzQ1Njc4OTAxMjM0NTY3ODkw\r\n";
    for policy in [SrtpPolicy::DtlsOffered, SrtpPolicy::DtlsRequired] {
        let (call, answer) = answer_to(&pcmu().with_srtp(policy), |body| {
            on_the_video(&without_certificate(body), |line| {
                Some(match line {
                    "a=rtcp-mux\r\n" => format!("{line}{sdes}"),
                    other => other.replace("UDP/TLS/RTP/SAVP", "RTP/SAVP"),
                })
            })
        });
        assert!(!answer.media[0].is_rejected());
        assert!(video_line(&answer).is_rejected(), "{policy:?}");
        assert_eq!(video_events(&call.pair.caller), [MediaEvent::VideoRefused]);

        let plain = |body: &str| {
            without_certificate(body).replace("video 42000 UDP/TLS/RTP/SAVP", "video 42000 RTP/AVP")
        };
        let (_, answer) = answer_to(&pcmu().with_srtp(policy), plain);
        assert!(video_line(&answer).is_rejected(), "{policy:?}");
    }
}

#[test]
fn a_hold_and_a_move_keep_the_association() {
    let (mut call, ends) = keyed_call();
    call.pair.shake_hands(ends.0, ends.1);
    let share = call.pair.callee.engine.video(ends.1).expect("video");
    let now = call.pair.now;
    call.pair.caller.agent.hold(ends.0, now).expect("a hold");
    call.settle();
    let (offer, answer) = call.last_exchange();
    assert_eq!(
        value(video_line(&offer), "setup").as_deref(),
        Some("actpass")
    );
    assert_eq!(
        value(video_line(&answer), "setup").as_deref(),
        Some("active")
    );
    assert_eq!(
        value(video_line(&answer), "fingerprint"),
        value(&answer.media[0], "fingerprint")
    );
    call.pair.caller.agent.resume(ends.0, now).expect("resumed");
    call.settle();
    // held from the other side: the end that was offered is the one that offers
    call.pair.callee.agent.hold(ends.1, now).expect("a hold");
    call.settle();
    let (_, answer) = call.last_exchange();
    assert_eq!(
        value(video_line(&answer), "setup").as_deref(),
        Some("passive")
    );
    call.pair.callee.agent.resume(ends.1, now).expect("resumed");
    call.settle();

    let audio: SocketAddr = "198.51.100.7:41000".parse().expect("an address");
    let video: SocketAddr = "198.51.100.7:43000".parse().expect("an address");
    let (engine, agent) = halves(&mut call.pair.caller);
    engine.move_video(ends.0, video, None).expect("video");
    engine
        .readdress(agent, ends.0, audio, None, now)
        .expect("the offer goes");
    call.settle();
    let frame = picture(3000, true);
    send(&call.pair.caller, ends.0, &frame, call.pair.now);
    let crossed = call.carry(Duration::from_millis(300));
    assert!(crossed.iter().all(|datagram| !is_record(datagram)));
    assert_eq!(heard(&call.pair.callee, ends.1).0, [frame]);
    assert_eq!(share.with(|stream| stream.is_sending()), Ok(true));
    let ended = MediaEvent::VideoEnded;
    assert!(!video_events(&call.pair.caller).contains(&ended));
}

/// RFC 6347 §4.2.8: a client that starts over keeps the picture going on the old keys until the new
/// ones are there.
#[test]
fn a_new_client_hello_from_the_far_end_keys_the_running_stream_again() {
    let (mut call, ends) = keyed_call();
    let now = call.pair.now;
    let client = call.pair.callee.engine.video(ends.1).expect("video");
    assert_eq!(
        client.with(|stream| stream.start_the_handshake_over(now)),
        Ok(true)
    );
    let frame = picture(3000, false);
    send(&call.pair.caller, ends.0, &frame, now);
    let crossed = call.carry(Duration::from_millis(300));
    assert!(crossed.iter().filter(|sent| is_record(sent)).count() >= 4);
    assert_eq!(heard(&call.pair.callee, ends.1).0, [frame]);
    assert_pictures_cross(&mut call, ends);
    assert_eq!(video_events(&call.pair.caller), [started()]);
    assert!(protection(&call.pair.caller, ends.0).0);
}

/// An offer that leaves this end only the other role asks for a new association (RFC 8842 §3.1):
/// another stream, keyed again.
#[test]
fn the_other_role_on_the_video_line_is_another_association() {
    let (mut call, ends) = keyed_call();
    let mut offer = described(&call.wire).next().expect("the callee's answer");
    offer.origin.version += 1;
    for line in &mut offer.media {
        let role = if line.media == "video" {
            "passive"
        } else {
            "actpass"
        };
        for attribute in line
            .attributes
            .iter_mut()
            .filter(|line| line.name == "setup")
        {
            attribute.value = Some(role.to_owned());
        }
    }
    let now = call.pair.now;
    let bytes = offer.to_bytes();
    let agent = &mut call.pair.callee.agent;
    agent.reoffer(ends.1, &bytes, now).expect("the offer goes");
    call.settle();
    let (_, answer) = call.last_exchange();
    assert_eq!(
        value(video_line(&answer), "setup").as_deref(),
        Some("active")
    );
    for stack in [&call.pair.caller, &call.pair.callee] {
        let expected = [started(), MediaEvent::VideoEnded, started()];
        assert_eq!(video_events(stack), expected);
    }
    call.carry(Duration::from_millis(50));
    assert_pictures_cross(&mut call, ends);
    assert!(call.pair.caller.engine.session(ends.0).is_some());
}

/// The certificate the signalling named is not the one presented: the video ends, and the audio is
/// as it was.
#[test]
fn a_certificate_the_video_line_did_not_name_fails_the_video_alone() {
    let (mut call, ends) = keyed_call();
    call.pair.shake_hands(ends.0, ends.1);
    let mut offer = described(&call.wire).next().expect("the callee's answer");
    offer.origin.version += 1;
    let other = (0..32)
        .map(|byte| format!("{byte:02X}"))
        .collect::<Vec<_>>()
        .join(":");
    for line in &mut offer.media {
        line.offer_roles_again();
        if line.media == "video" {
            for attribute in &mut line.attributes {
                if attribute.name == "fingerprint" {
                    attribute.value = Some(format!("sha-256 {other}"));
                }
            }
        }
    }
    let now = call.pair.now;
    let bytes = offer.to_bytes();
    let agent = &mut call.pair.callee.agent;
    agent.reoffer(ends.1, &bytes, now).expect("the offer goes");
    call.settle();
    call.carry(Duration::from_millis(100));
    call.settle();
    let failed = MediaEvent::VideoFailed(MediaError::DtlsHandshake);
    let events = video_events(&call.pair.caller);
    assert_eq!(
        events,
        [started(), MediaEvent::VideoEnded, started(), failed]
    );
    assert!(call.pair.caller.engine.video(ends.0).is_none());
    let report = call.pair.caller.engine.encryption(ends.0).expect("audio");
    assert_eq!(report.len(), 1);
    assert!(report[0].encrypted, "the audio is as it was");

    // and it does not come back by itself
    let now = call.pair.now;
    call.pair.callee.agent.hold(ends.1, now).expect("a hold");
    call.settle();
    let (_, answer) = call.last_exchange();
    assert!(video_line(&answer).is_rejected());
    assert!(call.pair.caller.engine.video(ends.0).is_none());
}

/// Nobody answers the handshake, and the video is driven by a thread of its own: the engine hears of
/// the failure and wakes for it.
#[test]
fn a_handshake_nobody_answers_ends_the_video_and_wakes_the_engine() {
    let (mut call, ends) = connected(keyed_by_handshake(), keyed_by_handshake());
    call.pair.shake_hands(ends.0, ends.1);
    let share = call.pair.callee.engine.video(ends.1).expect("video");
    let late = call.pair.now + GIVEN_UP;
    let deadline = share.with(|stream| stream.poll_timeout()).expect("running");
    assert!(deadline.is_some_and(|at| at < late));
    share
        .with(|stream| stream.handle_timeout(late))
        .expect("running");
    let due = call.pair.callee.engine.poll_timeout();
    assert!(due.is_some_and(|at| at <= late));
    call.pair.callee.drain(late, false);
    let failed = MediaEvent::VideoFailed(MediaError::DtlsHandshake);
    assert_eq!(video_events(&call.pair.callee), [started(), failed]);
    let ended = share.with(|stream| stream.is_sending());
    assert_eq!(ended, Err(SessionUnavailable::Ended));
    assert!(call.pair.callee.engine.encryption(ends.1).expect("audio")[0].encrypted);
}

#[test]
fn a_video_that_ends_closes_its_association_after_its_goodbye() {
    let (mut call, ends) = keyed_call();
    let now = call.pair.now;
    let (engine, agent) = halves(&mut call.pair.caller);
    engine
        .remove_video(agent, ends.0, now)
        .expect("the offer goes");
    call.settle();
    let said = call.carry(Duration::from_millis(20));
    let from_caller: Vec<u8> = said
        .iter()
        .filter(|datagram| datagram.local == caller_video())
        .map(|datagram| datagram.payload[0])
        .collect();
    assert_eq!(from_caller.len(), 2);
    assert_eq!(from_caller[1], 21, "a DTLS alert, after the RTCP goodbye");
    assert!(from_caller[0] >= 0x80);
}

#[test]
fn a_video_added_to_a_call_keyed_by_a_handshake_names_the_calls_certificate() {
    let mut call = Call::new(keyed_by_handshake(), None, None);
    let ends = call.connect();
    call.pair.shake_hands(ends.0, ends.1);
    let now = call.pair.now;
    let (engine, agent) = halves(&mut call.pair.caller);
    engine
        .add_video(agent, ends.0, callers(), now)
        .expect("the offer goes");
    call.settle();
    let (engine, agent) = halves(&mut call.pair.callee);
    engine
        .add_video(agent, ends.1, callees(), now)
        .expect("the offer goes");
    call.settle();
    let (offer, answer) = call.last_exchange();
    for description in [&offer, &answer] {
        assert_eq!(
            value(video_line(description), "fingerprint"),
            value(&description.media[0], "fingerprint")
        );
    }
    call.carry(Duration::from_millis(50));
    assert_pictures_cross(&mut call, ends);
}

/// RFC 9143 §7.3.2: a video with an address of its own is taken outside the group, and one that has
/// none to run on is refused.
#[test]
fn a_bundled_video_is_answered_outside_the_group_or_refused() {
    let bundled = |body: &str| {
        let body = body
            .replacen("t=0 0\r\n", "t=0 0\r\na=group:BUNDLE 0 1\r\n", 1)
            .replacen("a=rtpmap", "a=mid:0\r\na=rtpmap", 1);
        on_the_video(&body, |line| {
            Some(match line {
                "a=rtcp-mux\r\n" => format!("a=mid:1\r\n{line}a=rtcp-mux-only\r\n"),
                other => other.to_owned(),
            })
        })
    };
    let (mut call, answer) = answer_to(&keyed_by_handshake(), bundled);
    assert_eq!(answer.bundle_group(), Some(vec!["0"]));
    let line = video_line(&answer);
    assert_eq!(line.port, callee_video().port());
    assert_eq!(line.mid(), Some("1"));
    assert!(line.has_rtcp_mux() && line.has_rtcp_mux_only());
    call.carry(Duration::from_millis(50));
    let ends = (
        call.pair.caller.call().expect("a call"),
        call.pair.callee.call().expect("a call"),
    );
    assert_pictures_cross(&mut call, ends);

    let shared = |body: &str| bundled(body).replace("m=video 42000", "m=video 40000");
    let only = |body: &str| bundled(body).replace("a=mid:1\r\n", "a=mid:1\r\na=bundle-only\r\n");
    assert_eq!(caller_media().port(), 40000);
    for refused in [
        answer_to(&keyed_by_handshake(), shared).1,
        answer_to(&keyed_by_handshake(), only).1,
    ] {
        assert!(!refused.media[0].is_rejected());
        assert!(video_line(&refused).is_rejected());
        assert_eq!(refused.bundle_group(), Some(vec!["0"]));
    }
}

#[test]
fn each_branch_of_a_forked_call_has_an_association_of_its_own() {
    let mut fork = forked_to_two(&keyed_by_handshake());
    fork.carry(Duration::from_millis(50));
    for branch in fork.branches {
        assert!(protection(&fork.caller, branch).0);
    }
    fork.assert_each_branch_has_its_picture();
}

/// A far end that takes the handshake and not the multiplexing would need a second association.
#[test]
fn a_video_answered_without_multiplexing_does_not_run() {
    let (_, answer) = answer_to(&keyed_by_handshake(), |body| {
        on_the_video(body, |line| {
            (line != "a=rtcp-mux\r\n").then(|| line.to_owned())
        })
    });
    assert!(!answer.media[0].is_rejected());
    assert!(video_line(&answer).is_rejected());
}
