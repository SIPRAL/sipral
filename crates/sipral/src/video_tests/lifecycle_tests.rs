// SPDX-License-Identifier: AGPL-3.0-only OR LicenseRef-Sipral-Commercial
// Copyright (c) 2026 Sipral

//! A video that fails, is taken back, is keyed again, or waits for a path that never comes, in a
//! call that gives it a handshake, a path and a relay of its own.

use super::relay_tests::{Turn, given_back, relay_for, relayed_call};
use super::*;
use crate::{IcePolicy, TurnTransport};

const CHECKED: Duration = Duration::from_secs(2);

fn both() -> CodecCatalog {
    pcmu()
        .with_ice(IcePolicy::Offered)
        .with_srtp(SrtpPolicy::DtlsRequired)
}

/// Nobody either description names.
fn stranger() -> SocketAddr {
    "203.0.113.66:6666".parse().expect("an address")
}

/// A plaintext DTLS 1.2 record of the first epoch.
fn record(kind: u8, body: &[u8]) -> Vec<u8> {
    let mut out = vec![kind, 254, 253, 0, 0, 0, 0, 0, 0, 0, 9];
    out.extend(u16::try_from(body.len()).expect("short").to_be_bytes());
    out.extend(body);
    out
}

/// One octet that says "handshake".
fn forged() -> Vec<u8> {
    record(22, &[0])
}

fn failed(stack: &Stack) -> bool {
    video_events(stack)
        .iter()
        .any(|event| matches!(event, MediaEvent::VideoFailed(_)))
}

fn another_association(call: &mut Call, callee: CallHandle) {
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
    let agent = &mut call.pair.callee.agent;
    let offered = agent.reoffer(callee, &offer.to_bytes(), now);
    offered.expect("the offer goes");
    call.settle();
}

/// The control: nobody interferes.
#[test]
fn a_new_association_on_a_chosen_path_is_keyed() {
    let (mut call, ends) = connected(both(), both());
    call.carry(CHECKED);
    another_association(&mut call, ends.1);
    call.carry(CHECKED);
    assert_pictures_cross(&mut call, ends);
}

/// One datagram from a stranger, on a path ICE chose long ago.
#[test]
fn a_stranger_cannot_take_the_new_association_of_a_chosen_path() {
    let (mut call, ends) = connected(both(), both());
    call.carry(CHECKED);
    assert_pictures_cross(&mut call, ends);
    another_association(&mut call, ends.1);
    let now = call.pair.now;
    let engine = &mut call.pair.caller.engine;
    engine.receive_video(caller_video(), stranger(), &forged(), now);
    let share = call.pair.caller.engine.video(ends.0).expect("video");
    let path = share.with(|stream| stream.ice_path()).expect("running");
    assert_eq!(path, Some((caller_video(), callee_video())));
    call.carry(Duration::from_secs(20));
    let report = call.pair.caller.engine.encryption(ends.0).expect("media");
    assert!(report[1].encrypted, "a stranger holds the association");
    assert_pictures_cross(&mut call, ends);
}

/// The application takes the video back while its 200 is on its way.
#[test]
fn a_video_taken_back_before_the_ack_is_taken_out_and_gives_its_relay_back() {
    let offered = pcmu().with_ice(IcePolicy::Offered);
    let mut call = Call::new(offered, Some(callees()), None);
    let now = call.pair.now;
    let over = TurnTransport::Udp;
    let relay = relay_for(&mut call.pair.caller, caller_video(), over, now);
    let account = call.pair.callee.account("bob", caller_sip());
    let _ = call.pair.caller.account("alice", callee_sip());
    let given = media(&call.pair.callee, call.placing.take());
    let to = OutgoingCall::new(uri("sip:alice@example.com")).to_address(UDP, caller_sip());
    let (engine, agent) = halves(&mut call.pair.callee);
    let placed = engine
        .place_with(agent, account, to, callee_media(), given, now)
        .expect("the INVITE goes");
    call.settle();
    let rung = call.pair.caller.call().expect("the INVITE");
    let given = media(&call.pair.caller, Some(callers())).video_relay(relay);
    let (engine, agent) = halves(&mut call.pair.caller);
    engine
        .answer_with(agent, rung, caller_media(), given, now)
        .expect("the answer goes");
    let removed = engine.remove_video(agent, rung, now);
    call.settle();
    assert_eq!(removed, Ok(()), "said to be done");
    let mut turn = Turn::new(over);
    let back = given_back(&mut call, &mut turn);
    let there = call.pair.callee.engine.video(placed).is_some();
    assert_eq!(
        (there, back),
        (false, vec![0]),
        "the far end still has the video, and the relay's release"
    );
}

/// The key this end offers is said again with every hold, and the far end takes it, not, and again.
#[test]
fn a_video_keyed_again_under_the_offered_key_does_not_repeat_its_keystream() {
    let catalog = pcmu().with_srtp(SrtpPolicy::BestEffort);
    let mut call = Call::new(catalog, Some(callers()), Some(callees()));
    let without = |body: &str| -> String {
        body.split_inclusive("\r\n")
            .filter(|line| !line.starts_with("a=crypto"))
            .collect()
    };
    // the audio in the clear, the video keyed
    let audio_plain = |body: &str| {
        let (audio, video) = body.split_once("m=video").expect("video");
        format!("{}m=video{video}", without(audio))
    };
    let account = call.pair.caller.account("alice", callee_sip());
    let _ = call.pair.callee.account("bob", caller_sip());
    let now = call.pair.now;
    let given = media(&call.pair.caller, call.placing.take());
    let (engine, agent) = halves(&mut call.pair.caller);
    let to = OutgoingCall::new(uri("sip:bob@example.com")).to_address(UDP, callee_sip());
    let placed = engine
        .place_with(agent, account, to, caller_media(), given, now)
        .expect("the INVITE goes");
    let mut first = Vec::new();
    let frame = picture(400, true);
    // carry one exchange, the caller's offer changed on its way
    let mut exchange = |call: &mut Call, change: &dyn Fn(&str) -> String| {
        let now = call.pair.now;
        call.pair.caller.drain(now, false);
        for message in call.pair.caller.outbound() {
            let message = if message.starts_with(b"INVITE") {
                rewritten(&message, change)
            } else {
                message
            };
            call.pair.callee.deliver(&message, caller_sip(), now);
        }
        call.settle();
        let engine = &mut call.pair.caller.engine;
        while engine.poll_video(now).is_some() {}
        send(&call.pair.caller, placed, &frame, now);
        let engine = &mut call.pair.caller.engine;
        let packet = core::iter::from_fn(|| engine.poll_video(now))
            .map(|(_, sent)| sent.payload)
            .find(|payload| payload[0] >= 0x80 && !(192..224).contains(&payload[1]))
            .expect("a packet");
        let report = call.pair.caller.engine.encryption(placed).expect("media");
        first.push((report[1].encrypted, packet));
        call.pair.now += Duration::from_secs(1);
    };
    exchange(&mut call, &audio_plain);
    let now = call.pair.now;
    let (engine, agent) = halves(&mut call.pair.caller);
    engine
        .direct_video(agent, placed, Direction::SendOnly, now)
        .expect("the offer goes");
    exchange(&mut call, &without);
    let now = call.pair.now;
    let (engine, agent) = halves(&mut call.pair.caller);
    engine
        .direct_video(agent, placed, Direction::SendRecv, now)
        .expect("the offer goes");
    exchange(&mut call, &audio_plain);
    let said: Vec<bool> = first.iter().map(|(keyed, _)| *keyed).collect();
    assert_eq!(said, [true, false, true], "keyed, in the clear, keyed");
    let header = |packet: &[u8]| (packet[2..4].to_vec(), packet[8..12].to_vec());
    assert_ne!(
        first[0].1[16..60],
        first[2].1[16..60],
        "two packets under one keystream"
    );
    assert_ne!(
        header(&first[0].1),
        header(&first[2].1),
        "one key, one SSRC and one index for two packets"
    );
}

/// A video whose handshake failed is out of what this end describes next.
#[test]
fn a_video_that_failed_is_not_offered_again_by_a_hold() {
    let dtls = pcmu().with_srtp(SrtpPolicy::DtlsRequired);
    let (mut call, ends) = connected(dtls.clone(), dtls);
    call.pair.shake_hands(ends.0, ends.1);
    let late = call.pair.now + Duration::from_secs(300);
    let share = call.pair.callee.engine.video(ends.1).expect("video");
    share
        .with(|stream| stream.handle_timeout(late))
        .expect("one");
    call.pair.now = late;
    call.pair.callee.drain(late, false);
    assert!(failed(&call.pair.callee));
    assert!(call.pair.callee.engine.video(ends.1).is_none());
    call.settle();
    assert!(
        call.pair.caller.engine.video(ends.0).is_none(),
        "the far end still sends a video nobody takes"
    );
    call.pair.callee.agent.hold(ends.1, late).expect("a hold");
    call.settle();
    let (offer, _) = call.last_exchange();
    let (engine, agent) = halves(&mut call.pair.callee);
    let again = engine.add_video(agent, ends.1, callees(), late);
    assert_eq!(
        (video_line(&offer).is_rejected(), again),
        (true, Ok(())),
        "a dead video is offered, and a new one is refused"
    );
}

/// Let `span` pass with both ends' signalling running.
fn signal_for(call: &mut Call, span: Duration) {
    let end = call.pair.now + span;
    while call.pair.now < end {
        call.pair.now += Duration::from_millis(100);
        let now = call.pair.now;
        for stack in [&mut call.pair.caller, &mut call.pair.callee] {
            stack.agent.handle_timeout(now);
        }
        call.settle();
    }
}

/// End the video of `stack` as a handshake that came to nothing does.
fn fail(stack: &mut Stack, call: CallHandle, now: Instant) {
    let share = stack.engine.video(call).expect("video");
    share
        .with(|stream| stream.handle_timeout(now))
        .expect("a stream");
}

fn change_failures(stack: &Stack) -> usize {
    stack
        .heard
        .iter()
        .filter(|event| {
            matches!(
                event,
                Event::Signalling(UaEvent::SessionChangeFailed { retry_in: None, .. })
            )
        })
        .count()
}

/// The far end holds the call in the moment this end takes its failed video out, and comes first
/// after the two 491s.
#[test]
fn a_failed_video_is_taken_out_though_the_far_end_holds_at_the_same_moment() {
    let dtls = pcmu().with_srtp(SrtpPolicy::DtlsRequired);
    let (mut call, ends) = connected(dtls.clone(), dtls);
    call.pair.shake_hands(ends.0, ends.1);
    call.pair.now += Duration::from_secs(300);
    let now = call.pair.now;
    fail(&mut call.pair.caller, ends.0, now);
    call.pair.callee.agent.hold(ends.1, now).expect("a hold");
    call.settle();
    assert!(failed(&call.pair.caller));
    signal_for(&mut call, Duration::from_secs(60));
    assert!(call.pair.caller.engine.video(ends.0).is_none());
    assert_eq!(
        (
            call.pair.callee.engine.video(ends.1).is_none(),
            change_failures(&call.pair.caller)
        ),
        (true, 0),
        "(the far end was told, changes reported failed that nobody asked for)"
    );
}

/// A handshake that comes to nothing does so at both ends at once.
#[test]
fn a_video_that_fails_at_both_ends_at_once_leaves_the_call_as_it_was() {
    let dtls = pcmu().with_srtp(SrtpPolicy::DtlsRequired);
    let (mut call, ends) = connected(dtls.clone(), dtls);
    call.pair.shake_hands(ends.0, ends.1);
    call.pair.now += Duration::from_secs(300);
    let now = call.pair.now;
    fail(&mut call.pair.caller, ends.0, now);
    fail(&mut call.pair.callee, ends.1, now);
    signal_for(&mut call, Duration::from_secs(60));
    let ended = |stack: &Stack| {
        stack
            .heard
            .iter()
            .any(|event| matches!(event, Event::Signalling(UaEvent::CallEnded { .. })))
    };
    assert!(!ended(&call.pair.caller) && !ended(&call.pair.callee));
    let (offer, answer) = call.last_exchange();
    assert!(video_line(&offer).is_rejected() && video_line(&answer).is_rejected());
    let now = call.pair.now;
    let (engine, agent) = halves(&mut call.pair.caller);
    assert_eq!(engine.add_video(agent, ends.0, callers(), now), Ok(()));
    assert_eq!(
        (
            change_failures(&call.pair.caller),
            change_failures(&call.pair.callee)
        ),
        (0, 0),
        "changes reported failed that nobody asked for"
    );
}

/// A held call loses its video and is resumed.
#[test]
fn a_held_call_that_loses_its_video_resumes_its_audio_both_ways() {
    let dtls = pcmu().with_srtp(SrtpPolicy::DtlsRequired);
    for loser_holds in [true, false] {
        let (mut call, ends) = connected(dtls.clone(), dtls.clone());
        call.pair.shake_hands(ends.0, ends.1);
        let now = call.pair.now;
        let holds = if loser_holds {
            call.pair.caller.agent.hold(ends.0, now)
        } else {
            call.pair.callee.agent.hold(ends.1, now)
        };
        holds.expect("a hold");
        call.settle();
        call.pair.now += Duration::from_secs(300);
        let now = call.pair.now;
        fail(&mut call.pair.caller, ends.0, now);
        signal_for(&mut call, Duration::from_secs(5));
        let (offer, answer) = call.last_exchange();
        assert!(video_line(&offer).is_rejected(), "{offer}");
        let said = [&offer, &answer].map(|sdp| sdp.direction_of(&sdp.media[0]));
        let expected = if loser_holds {
            [Direction::SendOnly, Direction::RecvOnly]
        } else {
            // offered what this end would have, and narrowed by the end that holds
            [Direction::SendRecv, Direction::SendOnly]
        };
        assert_eq!(said, expected, "still held");
        let now = call.pair.now;
        let resumes = if loser_holds {
            call.pair.caller.agent.resume(ends.0, now)
        } else {
            call.pair.callee.agent.resume(ends.1, now)
        };
        resumes.expect("the resume");
        signal_for(&mut call, Duration::from_secs(5));
        let (offer, answer) = call.last_exchange();
        let said = [&offer, &answer].map(|sdp| sdp.direction_of(&sdp.media[0]));
        assert_eq!(said, [Direction::SendRecv; 2], "{loser_holds}: {answer}");
    }
}

/// A check that nominates its pair: USE-CANDIDATE, which has no value.
fn nominates(datagram: &[u8]) -> bool {
    datagram.starts_with(&[0, 1]) && datagram.windows(4).any(|at| at == [0, 0x25, 0, 0])
}

/// Run a call whose far end never says which pair it chose, and return how often the callee is
/// woken in the ten seconds that follow the first minute, up to a hundred thousand times.
fn wakes_without_a_nomination(video: bool) -> usize {
    let catalog = pcmu().with_ice(IcePolicy::Offered);
    let mut call = Call::new(catalog, video.then(callers), video.then(callees));
    call.connect();
    let minute = call.pair.now + Duration::from_secs(60);
    let Pair {
        caller,
        callee,
        now,
    } = &mut call.pair;
    while *now < minute {
        *now += Duration::from_millis(10);
        let now = *now;
        caller.engine.handle_timeout(now);
        callee.engine.handle_timeout(now);
        while let Some((_, sent)) = caller.engine.poll_video(now) {
            if !nominates(&sent.payload) {
                let engine = &mut callee.engine;
                engine.receive_video(sent.destination, sent.local, &sent.payload, now);
            }
        }
        while let Some((_, sent)) = callee.engine.poll_video(now) {
            let engine = &mut caller.engine;
            engine.receive_video(sent.destination, sent.local, &sent.payload, now);
        }
        while let Some((_, to, datagram)) = caller.engine.poll_transmit(now) {
            // with a video the audio nominates as it should, and only the video is left waiting
            if video || !nominates(&datagram) {
                callee
                    .engine
                    .receive_early(to, caller_media(), &datagram, now);
            }
        }
        while let Some((_, to, datagram)) = callee.engine.poll_transmit(now) {
            caller
                .engine
                .receive_early(to, callee_media(), &datagram, now);
        }
        callee.drain(now, false);
    }
    let mut at = *now;
    let end = at + Duration::from_secs(10);
    let mut woken = 0;
    while let Some(next) = callee.engine.poll_timeout().filter(|next| *next < end) {
        at = at.max(next);
        callee.engine.handle_timeout(at);
        while callee.engine.poll_video(at).is_some() {}
        while callee.engine.poll_transmit(at).is_some() {}
        while callee.engine.poll_rtcp(at).is_some() {}
        callee.drain(at, false);
        woken += 1;
        if woken >= 100_000 {
            break;
        }
    }
    woken
}

#[test]
fn a_far_end_that_never_nominates_its_videos_pair_does_not_spin_the_timer() {
    let woken = wakes_without_a_nomination(true);
    assert!(woken < 10_000, "woken {woken} times in ten seconds");
}

#[test]
fn a_far_end_that_never_nominates_its_audios_pair_does_not_spin_the_timer() {
    let woken = wakes_without_a_nomination(false);
    assert!(woken < 10_000, "woken {woken} times in ten seconds");
}

/// Nothing is answered at all: the last checks outlive the patience by their pacing.
#[test]
fn a_far_end_that_answers_nothing_does_not_spin_the_timer() {
    let mut call = Call::new(both(), Some(callers()), Some(callees()));
    relayed_call(&mut call, TurnTransport::Udp);
    let end = call.pair.now + Duration::from_secs(900);
    for stack in [&mut call.pair.caller, &mut call.pair.callee] {
        let mut now = call.pair.now;
        let mut same = 0;
        while let Some(next) = stack.engine.poll_timeout().filter(|at| *at < end) {
            same = if next > now { 0 } else { same + 1 };
            now = now.max(next);
            assert!(same < 100, "woken 100 times at {:?}", end - now);
            stack.engine.handle_timeout(now);
            while stack.engine.poll_video(now).is_some() {}
            while stack.engine.poll_transmit(now).is_some() {}
            while stack.engine.poll_rtcp(now).is_some() {}
            stack.drain(now, false);
        }
    }
}

/// Whether the caller of a forked INVITE under `policy` offers a new key once a phone took it, where
/// every phone reads the INVITE as `change` leaves it.
fn offers_a_new_key(policy: SrtpPolicy, change: impl Fn(&str) -> String) -> bool {
    let catalog = pcmu().with_srtp(policy);
    let now = Instant::now();
    let mut caller = stack(11, caller_sip(), caller_media(), catalog.clone(), now);
    let account = caller.account("alice", callee_sip());
    let given = media(&caller, Some(callers()));
    let to = OutgoingCall::new(uri("sip:bob@example.com"))
        .to_address(UDP, callee_sip())
        .forks(crate::ForkPolicy::KeepAll);
    let (engine, agent) = halves(&mut caller);
    engine
        .place_with(agent, account, to, caller_media(), given, now)
        .expect("the INVITE goes");
    caller.drain(now, false);
    let invite = caller.outbound().pop().expect("an INVITE");
    let invite = rewritten(&invite, change);
    let mut asked = false;
    for (seed, port) in (22..).zip(phone_ports()) {
        let mut phone = stack(seed, callee_sip(), callee_media(), catalog.clone(), now);
        let _ = phone.account("bob", caller_sip());
        phone.deliver(&invite, caller_sip(), now);
        phone.drain(now, false);
        let call = phone.call().expect("the INVITE");
        let given = media(&phone, Some(CallVideo::new(port, vec![vp8(96)])));
        let (engine, agent) = halves(&mut phone);
        engine
            .answer_with(agent, call, callee_media(), given, now)
            .expect("the answer goes");
        for answer in phone.outbound() {
            if answer.starts_with(b"SIP/2.0 200") {
                let answered = described(std::slice::from_ref(&answer)).next();
                let answered = answered.expect("an answer");
                let line = video_line(&answered);
                assert!(
                    line.attribute("crypto").is_some(),
                    "the video takes the key"
                );
                caller.deliver(&answer, callee_sip(), now);
            }
        }
        caller.drain(now, false);
        asked |= caller
            .outbound()
            .iter()
            .any(|message| message.starts_with(b"INVITE"));
    }
    asked
}

/// RFC 4568 §7.3: every phone the INVITE reached holds the key it offered.
#[test]
fn a_video_that_took_the_key_of_a_forked_offer_is_given_another() {
    assert!(offers_a_new_key(SrtpPolicy::Required, str::to_owned));
    // the same, beside an audio keyed by the handshake
    let sdes_video = |body: &str| {
        on_the_video(body, |line| {
            let ours = line.starts_with("a=fingerprint") || line.starts_with("a=setup");
            (!ours).then(|| line.to_owned())
        })
    };
    assert!(offers_a_new_key(SrtpPolicy::DtlsOrSdes, sdes_video));
}
