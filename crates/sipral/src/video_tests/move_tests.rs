// SPDX-License-Identifier: AGPL-3.0-only OR LicenseRef-Sipral-Commercial
// Copyright (c) 2026 Sipral

//! A video that runs ICE in a call that changes networks: a socket and an agent of its own, in the
//! one re-INVITE that moves the call.

use sipral_nat::stun::{Class, Message};
use sipral_nat::turn::method;

use super::relay_tests::{Turn, relay_for};
use super::*;
use crate::{IcePolicy, TurnTransport};

/// Enough for the checks of a candidate or two each, and for the pair to be chosen.
const CHECKED: Duration = Duration::from_secs(3);

fn at(text: &str) -> SocketAddr {
    text.parse().expect("an address")
}

/// Where the caller's audio and its video go.
fn moved_to() -> (SocketAddr, SocketAddr) {
    (at("198.51.100.7:41000"), at("198.51.100.7:43000"))
}

fn offered() -> CodecCatalog {
    pcmu().with_ice(IcePolicy::Offered)
}

fn path_of(stack: &Stack, call: CallHandle) -> Option<(SocketAddr, SocketAddr)> {
    let share = stack.engine.video(call).expect("the call has video");
    share.with(|stream| stream.ice_path()).expect("running")
}

fn audio_path(stack: &mut Stack, call: CallHandle) -> Option<(SocketAddr, SocketAddr)> {
    stack.engine.session(call).expect("audio").ice_path()
}

/// Carry both streams of both ends for `span`, the caller's audio on `audio` and its video on
/// `video`. What is sent to any other socket of the caller's is lost.
fn carry(call: &mut Call, (audio, video): (SocketAddr, SocketAddr), span: Duration) {
    let end = call.pair.now + span;
    while call.pair.now < end {
        let now = call.pair.now;
        let Pair { caller, callee, .. } = &mut call.pair;
        caller.engine.handle_timeout(now);
        callee.engine.handle_timeout(now);
        while let Some((_, to, datagram)) = caller.engine.poll_transmit(now) {
            if to == callee_media() {
                callee.engine.receive_early(to, audio, &datagram, now);
            }
        }
        while let Some((_, to, datagram)) = callee.engine.poll_transmit(now) {
            if to == audio {
                caller
                    .engine
                    .receive_early(to, callee_media(), &datagram, now);
            }
        }
        while let Some((_, sent)) = caller.engine.poll_video(now) {
            assert_eq!(sent.local, video, "a socket that is gone");
            callee
                .engine
                .receive_video(sent.destination, sent.local, &sent.payload, now);
        }
        while let Some((_, sent)) = callee.engine.poll_video(now) {
            if sent.destination == video {
                caller
                    .engine
                    .receive_video(video, sent.local, &sent.payload, now);
            }
        }
        call.pair.now += Duration::from_millis(5);
    }
    call.settle();
}

/// A call under `catalog` whose two streams have found their paths.
fn on_its_paths(catalog: &CodecCatalog) -> (Call, (CallHandle, CallHandle)) {
    let (mut call, ends) = connected(catalog.clone(), catalog.clone());
    carry(&mut call, (caller_media(), caller_video()), CHECKED);
    assert!(audio_path(&mut call.pair.caller, ends.0).is_some());
    assert!(path_of(&call.pair.caller, ends.0).is_some());
    assert_pictures_cross(&mut call, ends);
    (call, ends)
}

/// Give the caller's video the socket at `video` and move its call to `audio`.
fn change(call: &mut Call, placed: CallHandle, (audio, video): (SocketAddr, SocketAddr)) {
    let now = call.pair.now;
    let (engine, agent) = halves(&mut call.pair.caller);
    engine.move_video(placed, video, None).expect("video");
    engine
        .readdress(agent, placed, audio, None, now)
        .expect("the offer goes");
}

/// Have the far end refuse the caller's offer.
fn refuse(call: &mut Call) {
    let now = call.pair.now;
    let caller = &mut call.pair.caller;
    caller.drain(now, false);
    let sent = caller.outbound();
    let invite = sent.iter().find(|sent| sent.starts_with(b"INVITE "));
    let refusal = crate::moves_tests::refusal(invite.expect("a re-INVITE"));
    caller.deliver(refusal.as_bytes(), callee_sip(), now);
    caller.drain(now, false);
    // its ACK
    caller.outbound();
}

fn credentials(description: &SessionDescription) -> [Option<String>; 2] {
    [&description.media[0], video_line(description)].map(|line| value(line, "ice-ufrag"))
}

#[test]
fn a_call_that_moves_takes_its_video_with_it_in_one_offer() {
    for catalog in [
        offered(),
        offered().with_srtp(SrtpPolicy::Required),
        #[cfg(feature = "dtls")]
        offered().with_srtp(SrtpPolicy::DtlsRequired),
    ] {
        let (mut call, ends) = on_its_paths(&catalog);
        let (first, _) = call.last_exchange();
        call.wire.clear();
        change(&mut call, ends.0, moved_to());
        call.settle();
        let invites = call.wire.iter();
        let invites = invites.filter(|sent| sent.starts_with(b"INVITE ")).count();
        assert_eq!(invites, 1);
        let (offer, _) = call.last_exchange();
        assert_eq!(offer.media[0].port, moved_to().0.port());
        let line = video_line(&offer);
        assert_eq!(line.port, moved_to().1.port());
        let candidate = value(line, "candidate").expect("a candidate");
        assert!(candidate.contains("198.51.100.7 43000 typ host"));
        let [audio, video] = credentials(&offer);
        let [was_audio, was_video] = credentials(&first);
        assert!(audio.is_some() && audio != was_audio);
        assert!(video.is_some() && video != was_video && video != audio);
        if value(line, "crypto").is_some() {
            assert_ne!(value(line, "crypto"), value(video_line(&first), "crypto"));
        }

        carry(&mut call, moved_to(), CHECKED);
        let (audio, video) = moved_to();
        assert_eq!(
            audio_path(&mut call.pair.caller, ends.0),
            Some((audio, callee_media()))
        );
        for (stack, end, path) in [
            (&call.pair.caller, ends.0, (video, callee_video())),
            (&call.pair.callee, ends.1, (callee_video(), video)),
        ] {
            assert_eq!(path_of(stack, end), Some(path));
            assert_eq!(video_events(stack)[0], started());
            let failed = |event: &MediaEvent| matches!(event, MediaEvent::VideoFailed(_));
            assert!(!video_events(stack).iter().any(failed));
        }
        assert_pictures_cross(&mut call, ends);
    }
}

/// RFC 8839 §4.4.1.1.1 restarts stream by stream: the one that stays keeps its path.
#[test]
fn a_stream_that_stays_keeps_its_credentials_and_its_path() {
    let (audio, video) = moved_to();
    let stays = (caller_media(), caller_video());
    for (goes, alone) in [((stays.0, video), 1), ((audio, stays.1), 0)] {
        let (mut call, ends) = on_its_paths(&offered());
        let (first, _) = call.last_exchange();
        let now = call.pair.now;
        let (engine, agent) = halves(&mut call.pair.caller);
        if goes.1 != stays.1 {
            engine.move_video(ends.0, goes.1, None).expect("video");
        }
        engine
            .readdress(agent, ends.0, goes.0, None, now)
            .expect("the offer goes");
        call.settle();
        let (offer, answer) = call.last_exchange();
        let (was, is) = (credentials(&first), credentials(&offer));
        assert_ne!(was[alone], is[alone]);
        assert_eq!(was[1 - alone], is[1 - alone]);
        assert!(credentials(&answer).iter().all(Option::is_some));
        // the one that stays was never without a path
        let kept = if alone == 1 {
            audio_path(&mut call.pair.caller, ends.0)
        } else {
            path_of(&call.pair.caller, ends.0)
        };
        assert!(kept.is_some());
        carry(&mut call, goes, CHECKED);
        assert_eq!(
            audio_path(&mut call.pair.caller, ends.0),
            Some((goes.0, callee_media()))
        );
        assert_eq!(
            path_of(&call.pair.caller, ends.0),
            Some((goes.1, callee_video()))
        );
        assert_pictures_cross(&mut call, ends);
    }
}

/// Given another socket, the video stays on the one it has until the call's offer goes: one that
/// cannot go changes nothing.
#[test]
fn a_video_waits_on_its_path_for_the_offer_that_moves_it() {
    let (mut call, ends) = on_its_paths(&offered());
    let now = call.pair.now;
    let relay = relay_for(&mut call.pair.caller, moved_to().1, TurnTransport::Udp, now);
    let (engine, agent) = halves(&mut call.pair.caller);
    engine
        .move_video_with_relay(ends.0, (moved_to().1, None), relay)
        .expect("video");
    agent.hold(ends.0, now).expect("the hold goes");
    let busy = engine.readdress(agent, ends.0, moved_to().0, None, now);
    assert_eq!(
        busy,
        Err(MediaError::Signalling(crate::UaError::ChangeInProgress))
    );
    assert!(engine.poll_returned_relay().is_none(), "it waits as well");
    call.settle();
    assert_eq!(
        path_of(&call.pair.caller, ends.0),
        Some((caller_video(), callee_video()))
    );
    let (offer, _) = call.last_exchange();
    assert_eq!(video_line(&offer).port, caller_video().port());
    call.pair.caller.agent.resume(ends.0, now).expect("resumed");
    call.settle();
    assert_pictures_cross(&mut call, ends);

    // another one in its place gives its relay back
    let (engine, agent) = halves(&mut call.pair.caller);
    engine
        .move_video(ends.0, moved_to().1, None)
        .expect("video");
    let unused = engine.poll_returned_relay();
    assert_eq!(unused.map(|relay| relay.local()), Some(moved_to().1));
    engine
        .readdress(agent, ends.0, moved_to().0, None, now)
        .expect("the offer goes");
    call.settle();
    carry(&mut call, moved_to(), CHECKED);
    assert_pictures_cross(&mut call, ends);
}

#[test]
fn a_video_whose_move_was_refused_moves_again() {
    let third = (at("203.0.113.20:45000"), at("203.0.113.20:47000"));
    for (next, anew) in [(moved_to(), false), (third, true)] {
        let (mut call, ends) = on_its_paths(&offered().with_srtp(SrtpPolicy::Required));
        let (first, _) = call.last_exchange();
        change(&mut call, ends.0, moved_to());
        refuse(&mut call);
        assert_eq!(path_of(&call.pair.caller, ends.0), None);
        let now = call.pair.now;
        if anew {
            change(&mut call, ends.0, next);
        } else {
            let (engine, agent) = halves(&mut call.pair.caller);
            engine
                .restart_ice(agent, ends.0, now)
                .expect("the offer goes");
        }
        call.settle();
        let (offer, _) = call.last_exchange();
        let line = video_line(&offer);
        assert_eq!(line.port, next.1.port());
        assert_ne!(value(line, "crypto"), value(video_line(&first), "crypto"));
        carry(&mut call, next, CHECKED);
        assert_eq!(
            path_of(&call.pair.caller, ends.0),
            Some((next.1, callee_video()))
        );
        assert_pictures_cross(&mut call, ends);
    }
}

/// The far end refused the move and offers a hold: the answer has the address and the candidates it
/// knows of the video, and those of the new socket when it restarts.
#[test]
fn a_far_end_that_refused_the_move_is_answered_in_its_own_terms() {
    let (mut call, ends) = on_its_paths(&offered().with_srtp(SrtpPolicy::Required));
    let (first, _) = call.last_exchange();
    change(&mut call, ends.0, moved_to());
    refuse(&mut call);
    let now = call.pair.now;
    call.pair.callee.agent.hold(ends.1, now).expect("a hold");
    call.settle();
    let (_, answer) = call.last_exchange();
    assert_eq!(video_line(&answer).port, caller_video().port());
    assert_eq!(credentials(&answer), credentials(&first));
    call.pair.callee.agent.resume(ends.1, now).expect("resumed");
    call.settle();

    let (engine, agent) = halves(&mut call.pair.callee);
    engine
        .restart_ice(agent, ends.1, now)
        .expect("the offer goes");
    call.settle();
    let (_, answer) = call.last_exchange();
    assert_eq!(video_line(&answer).port, moved_to().1.port());
    carry(&mut call, moved_to(), CHECKED);
    assert_eq!(
        path_of(&call.pair.caller, ends.0),
        Some((moved_to().1, callee_video()))
    );
    assert_pictures_cross(&mut call, ends);
}

/// The relay of the video's next socket is a candidate, and the one it had is given back from the
/// socket it was on.
#[test]
fn a_video_that_moves_names_the_relay_of_its_new_socket_and_leaves_its_old_one() {
    let mut call = Call::new(offered(), Some(callers()), Some(callees()));
    let ends = super::relay_tests::relayed_call(&mut call, TurnTransport::Udp);
    Turn::new(TurnTransport::Udp).carry(&mut call, CHECKED);
    assert!(path_of(&call.pair.caller, ends.0).is_some());
    let now = call.pair.now;
    let (audio, video) = moved_to();
    let relay = relay_for(&mut call.pair.caller, video, TurnTransport::Udp, now);
    let (engine, agent) = halves(&mut call.pair.caller);
    engine
        .move_video_with_relay(ends.0, (video, None), relay)
        .expect("video");
    engine
        .readdress(agent, ends.0, audio, None, now)
        .expect("the offer goes");
    let left = engine.poll_releasing_relay().expect("the old relay");
    assert_eq!(left.local(), caller_video());
    assert!(engine.poll_returned_relay().is_none());
    let mut leaving = engine.relays(at(crate::relay::tests::SERVER), "alice", "correct horse");
    leaving.see_off(left);
    let deletion = leaving.poll_transmit().expect("its deletion");
    assert_eq!(deletion.local, caller_video());
    assert_eq!(
        crate::relay::tests::refresh_lifetime(&deletion.payload),
        Some(0)
    );
    call.settle();
    let (offer, _) = call.last_exchange();
    let candidates = video_line(&offer).attributes.iter();
    let relayed = candidates
        .filter(|line| line.name == "candidate")
        .filter_map(|line| line.value.as_deref())
        .find(|line| line.contains("typ relay"));
    assert!(
        relayed.is_some_and(|line| line.contains("rport")),
        "{relayed:?}"
    );
}

/// The relay of the socket a video is to move to is refreshed until the offer goes, however long
/// that takes, and the offer names it.
#[test]
fn the_relay_a_video_is_to_move_to_is_kept_until_the_offer_goes() {
    let server = at(crate::relay::tests::SERVER);
    for (over, by_share) in [
        (TurnTransport::Udp, false),
        (TurnTransport::Udp, true),
        (TurnTransport::Tcp, false),
    ] {
        let (mut call, ends) = on_its_paths(&offered());
        let (audio, video) = moved_to();
        let mut now = call.pair.now;
        let relay = relay_for(&mut call.pair.caller, video, over, now);
        let (engine, agent) = halves(&mut call.pair.caller);
        if by_share {
            engine.drive_video_by_share();
        }
        engine
            .move_video_with_relay(ends.0, (video, None), relay)
            .expect("video");
        let end = now + Duration::from_secs(1300);
        let (mut refreshed, mut kept) = (0, 0);
        while let Some(next) = engine.poll_timeout().filter(|due| *due < end) {
            now = now.max(next) + Duration::from_millis(1);
            engine.handle_timeout(now);
            while engine.poll_transmit(now).is_some() {}
            let mut sent = Vec::new();
            while let Some((_, datagram)) = engine.poll_video(now) {
                sent.push((datagram.local, datagram.transport, datagram.payload));
            }
            while let Some((_, datagram)) = engine.poll_waiting_transmit() {
                sent.push((datagram.local, datagram.transport, datagram.payload));
            }
            for (_, way, payload) in sent.into_iter().filter(|(local, ..)| *local == video) {
                assert_eq!(way, over);
                kept += 1;
                let message = Message::parse(&payload).expect("STUN");
                if message.class() == Class::Indication {
                    continue;
                }
                assert_eq!(message.method(), method::REFRESH);
                refreshed += 1;
                let reply = crate::relay::tests::answer(&payload).expect("an answer");
                if over.is_stream() {
                    assert_eq!(engine.receive_stream(video, &reply, now), Ok(true));
                } else if by_share {
                    assert!(engine.receive_waiting(video, server, &reply, now));
                } else {
                    assert!(engine.receive_video(video, server, &reply, now));
                }
            }
        }
        assert_eq!(refreshed, 2, "{over:?}, by share: {by_share}");
        assert!(kept > 40, "the NAT binding, every half a minute: {kept}");
        engine
            .readdress(agent, ends.0, audio, None, now)
            .expect("the offer goes");
        assert!(engine.poll_returned_relay().is_none(), "it went with it");
    }
}

/// One that ends on its way gives back what it was to move with.
#[test]
fn a_video_that_ends_before_it_moves_gives_the_relay_back() {
    let (mut call, ends) = on_its_paths(&offered());
    let now = call.pair.now;
    let video = moved_to().1;
    let relay = relay_for(&mut call.pair.caller, video, TurnTransport::Udp, now);
    let engine = &mut call.pair.caller.engine;
    engine
        .move_video_with_relay(ends.0, (video, None), relay)
        .expect("video");
    call.pair.caller.agent.hangup(ends.0, now).expect("a BYE");
    call.settle();
    let unused = call.pair.caller.engine.poll_returned_relay();
    assert_eq!(unused.map(|relay| relay.local()), Some(video));
}
