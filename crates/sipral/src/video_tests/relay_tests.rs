// SPDX-License-Identifier: AGPL-3.0-only OR LicenseRef-Sipral-Commercial
// Copyright (c) 2026 Sipral

//! Video over a TURN relay of its own, between ends that reach each other in no other way.

use sipral_nat::stun::{AttributeType, Class, Message, MessageBuilder, Method, TransactionId};
use sipral_nat::turn::{ChannelData, ChannelNumber, StreamFraming, method};

use super::*;
use crate::relay::tests::{MAPPED, RELAYED, SERVER, answer, refresh_lifetime};
use crate::tests::xor_v4;
use crate::{IcePolicy, Relay, TurnTransport};

/// Enough for the checks through the relay, and for the pair to be chosen.
const CHECKED: Duration = Duration::from_secs(4);

fn at(text: &str) -> SocketAddr {
    text.parse().expect("an address")
}

fn offered() -> CodecCatalog {
    pcmu().with_ice(IcePolicy::Offered)
}

/// A relay for `local`, a socket of the stack's.
pub(super) fn relay_for(
    stack: &mut Stack,
    local: SocketAddr,
    over: TurnTransport,
    now: Instant,
) -> Relay {
    let engine = &mut stack.engine;
    let mut relays = engine
        .relays(at(SERVER), "alice", "correct horse")
        .over(over);
    relays.allocate(local, now);
    while let Some(request) = relays.poll_transmit() {
        let reply = answer(&request.payload).expect("an answer");
        if over.is_stream() {
            assert_eq!(relays.receive_stream(local, &reply, now), Ok(true));
        } else {
            assert!(relays.receive(local, request.destination, &reply, now));
        }
    }
    relays.take(local).expect("the relay")
}

/// The TURN server in front of the caller's video socket, over UDP or over a connection. Nothing
/// else of either end's reaches the other.
pub(super) struct Turn {
    over: TurnTransport,
    framing: StreamFraming,
    channels: Vec<(ChannelNumber, SocketAddr)>,
    /// What goes back to the caller, message by message.
    pub(super) back: Vec<Vec<u8>>,
    /// What it sends from the relayed address, and to whom.
    pub(super) out: Vec<(SocketAddr, Vec<u8>)>,
    /// The lifetime of every Refresh it was asked for, its own ten minutes where one names none.
    refreshed: Vec<u32>,
    /// How many DTLS records of the caller's it relayed.
    records: usize,
}

impl Turn {
    pub(super) fn new(over: TurnTransport) -> Self {
        Self {
            over,
            framing: StreamFraming::default(),
            channels: Vec::new(),
            back: Vec::new(),
            out: Vec::new(),
            refreshed: Vec::new(),
            records: 0,
        }
    }

    /// Take a datagram of the caller's video. Anything not for the server is lost.
    fn take(&mut self, sent: &VideoDatagram) {
        assert_eq!(sent.local, caller_video(), "the socket it was allocated on");
        if sent.destination != at(SERVER) {
            assert_eq!(sent.transport, TurnTransport::Udp);
            return;
        }
        assert_eq!(sent.transport, self.over);
        if !self.over.is_stream() {
            self.message(&sent.payload);
            return;
        }
        self.framing.push(&sent.payload);
        let mut frames = Vec::new();
        while let Some(frame) = self.framing.next_frame().expect("a well-formed stream") {
            frames.push(frame.to_vec());
        }
        for frame in frames {
            self.message(&frame);
        }
    }

    pub(super) fn message(&mut self, bytes: &[u8]) {
        if let Ok(data) = ChannelData::parse_frame(bytes) {
            let bound = self.channels.iter().find(|(at, _)| *at == data.channel());
            let (_, peer) = bound.expect("a channel bound before it is used");
            self.out.push((*peer, data.data().to_vec()));
            return;
        }
        let message = Message::parse(bytes).expect("STUN");
        let peer = message.find(AttributeType::XOR_PEER_ADDRESS).map(xor_v4);
        match (message.class(), message.method()) {
            (Class::Indication, method::SEND) => {
                let data = message.find(AttributeType::DATA).expect("data");
                self.out.push((peer.expect("a peer"), data.to_vec()));
            }
            // the NAT binding kept open
            (Class::Indication, Method::BINDING) => {}
            (Class::Request, asked) => {
                if asked == method::CHANNEL_BIND {
                    let number = message.find(AttributeType::CHANNEL_NUMBER).expect("one");
                    let number = u16::from_be_bytes([number[0], number[1]]);
                    let number = ChannelNumber::new(number).expect("in range");
                    self.channels.push((number, peer.expect("a peer")));
                }
                if asked == method::REFRESH {
                    self.refreshed.push(refresh_lifetime(bytes).unwrap_or(600));
                }
                self.back.push(answer(bytes).expect("an answer"));
            }
            other => panic!("sent to a TURN server: {other:?}"),
        }
    }

    /// Relay what `peer` sent to the relayed address.
    pub(super) fn relay(&mut self, peer: SocketAddr, data: &[u8]) {
        let mut wrapped = Vec::new();
        if let Some((number, _)) = self.channels.iter().find(|(_, to)| *to == peer) {
            ChannelData::encode(*number, data, self.over, &mut wrapped).expect("fits");
        } else {
            let id = TransactionId::new([7; 12]);
            let mut builder = MessageBuilder::new(Class::Indication, method::DATA, id);
            builder
                .add_xor_address(AttributeType::XOR_PEER_ADDRESS, peer)
                .expect("fits");
            builder.add(AttributeType::DATA, data).expect("fits");
            wrapped = builder.finish();
        }
        self.back.push(wrapped);
    }

    /// Hand the caller what the server has for it.
    fn answer(&mut self, caller: &mut MediaEngine, now: Instant) {
        if !self.over.is_stream() {
            for message in self.back.drain(..) {
                caller.receive_video(caller_video(), at(SERVER), &message, now);
            }
            return;
        }
        // cut where no message ends, as a read off a socket may be
        let bytes = self.back.drain(..).flatten().collect::<Vec<u8>>();
        for piece in bytes.chunks(701) {
            assert_eq!(caller.receive_stream(caller_video(), piece, now), Ok(true));
        }
    }

    /// Carry what the caller and its `peers` have to send at `now`.
    fn pass(&mut self, caller: &mut Stack, peers: &mut [&mut Stack], now: Instant) {
        caller.engine.handle_timeout(now);
        while let Some((_, sent)) = caller.engine.poll_video(now) {
            self.take(&sent);
        }
        for (peer, data) in self.out.drain(..) {
            self.records += usize::from((20..=63).contains(&data[0]));
            for stack in &mut *peers {
                stack.engine.receive_video(peer, at(RELAYED), &data, now);
            }
        }
        for stack in peers {
            stack.engine.handle_timeout(now);
            while let Some((_, sent)) = stack.engine.poll_video(now) {
                if sent.destination == at(RELAYED) {
                    self.relay(sent.local, &sent.payload);
                }
            }
        }
        self.answer(&mut caller.engine, now);
    }

    pub(super) fn carry(&mut self, call: &mut Call, span: Duration) {
        let end = call.pair.now + span;
        while call.pair.now < end {
            let Pair {
                caller,
                callee,
                now,
            } = &mut call.pair;
            self.pass(caller, &mut [callee], *now);
            *now += Duration::from_millis(5);
        }
    }
}

/// Place a call with a relay for its video, and give back both handles once it is answered.
pub(super) fn relayed_call(call: &mut Call, over: TurnTransport) -> (CallHandle, CallHandle) {
    let now = call.pair.now;
    let account = call.pair.caller.account("alice", callee_sip());
    let _ = call.pair.callee.account("bob", caller_sip());
    let relay = relay_for(&mut call.pair.caller, caller_video(), over, now);
    let given = media(&call.pair.caller, call.placing.take()).video_relay(relay);
    let to = OutgoingCall::new(uri("sip:bob@example.com")).to_address(UDP, callee_sip());
    let (engine, agent) = halves(&mut call.pair.caller);
    let placed = engine
        .place_with(agent, account, to, caller_media(), given, now)
        .expect("the INVITE goes");
    call.settle();
    (placed, call.pair.callee.call().expect("the callee's call"))
}

/// What the caller's video says after its call ended or left it: every relay given back with it,
/// from the socket it was allocated on.
pub(super) fn given_back(call: &mut Call, turn: &mut Turn) -> Vec<u32> {
    turn.refreshed.clear();
    let now = call.pair.now;
    while let Some((_, sent)) = call.pair.caller.engine.poll_video(now) {
        turn.take(&sent);
    }
    core::mem::take(&mut turn.refreshed)
}

fn path_of(stack: &Stack, call: CallHandle) -> Option<(SocketAddr, SocketAddr)> {
    let share = stack.engine.video(call).expect("the call has video");
    share.with(|stream| stream.ice_path()).expect("running")
}

fn assert_pictures_cross_the_relay(
    turn: &mut Turn,
    call: &mut Call,
    ends: (CallHandle, CallHandle),
) {
    let (one, other) = (picture(6000, true), picture(4000, true));
    send(&call.pair.caller, ends.0, &one, call.pair.now);
    send(&call.pair.callee, ends.1, &other, call.pair.now);
    turn.carry(call, Duration::from_millis(400));
    assert_eq!(heard(&call.pair.callee, ends.1).0, [one]);
    assert_eq!(heard(&call.pair.caller, ends.0).0, [other]);
}

#[test]
fn a_video_with_no_other_path_runs_over_its_relay_and_gives_it_back() {
    let catalogs = [
        offered(),
        #[cfg(feature = "dtls")]
        offered().with_srtp(SrtpPolicy::DtlsRequired),
    ];
    for catalog in catalogs {
        for over in [TurnTransport::Udp, TurnTransport::Tcp] {
            let mut call = Call::new(catalog.clone(), Some(callers()), Some(callees()));
            let ends = relayed_call(&mut call, over);
            let (offer, _) = call.last_exchange();
            let line = video_line(&offer);
            let relayed = |line: &MediaDescription| {
                line.attributes
                    .iter()
                    .filter(|attribute| attribute.name == "candidate")
                    .filter_map(|attribute| attribute.value.clone())
                    .find(|candidate| candidate.contains("typ relay"))
            };
            let candidate = relayed(line).expect("a relayed candidate");
            assert!(candidate.contains("198.51.100.9 50000 typ relay"));
            assert_eq!(relayed(&offer.media[0]), None, "the audio was given none");
            // over a connection the server saw no address of the socket's datagrams
            let seen = if over.is_stream() {
                caller_video()
            } else {
                at(MAPPED)
            };
            assert_eq!(line.port, seen.port());

            let mut turn = Turn::new(over);
            turn.carry(&mut call, CHECKED);
            assert_eq!(
                path_of(&call.pair.caller, ends.0),
                Some((at(RELAYED), callee_video()))
            );
            assert_eq!(
                path_of(&call.pair.callee, ends.1),
                Some((callee_video(), at(RELAYED)))
            );
            assert_eq!(
                heard(&call.pair.caller, ends.0).1,
                [VideoEvent::KeyframeRequested]
            );
            heard(&call.pair.callee, ends.1);
            assert_pictures_cross_the_relay(&mut turn, &mut call, ends);
            assert!(call.pair.caller.engine.describes(caller_video()));

            let now = call.pair.now;
            call.pair.caller.agent.hangup(ends.0, now).expect("a BYE");
            call.settle();
            assert!(!call.pair.caller.engine.describes(caller_video()));
            assert_eq!(given_back(&mut call, &mut turn), [0]);
            // and it waits for the server's answer to that
            let leaving = call.pair.caller.engine.poll_releasing_relay();
            assert_eq!(leaving.map(|relay| relay.local()), Some(caller_video()));
        }
    }
}

/// On a relayed path the far end's records come from the TURN server's address, those of a renewal
/// after the path was chosen too.
#[cfg(feature = "dtls")]
#[test]
fn a_handshake_started_over_goes_through_the_relay() {
    let catalog = offered().with_srtp(SrtpPolicy::DtlsRequired);
    let mut call = Call::new(catalog, Some(callers()), Some(callees()));
    let ends = relayed_call(&mut call, TurnTransport::Udp);
    let mut turn = Turn::new(TurnTransport::Udp);
    turn.carry(&mut call, CHECKED);
    assert!(path_of(&call.pair.caller, ends.0).is_some());
    let before = turn.records;
    let now = call.pair.now;
    let client = call.pair.callee.engine.video(ends.1).expect("video");
    let started = client.with(|stream| stream.start_the_handshake_over(now));
    assert_eq!(started, Ok(true));
    turn.carry(&mut call, Duration::from_millis(300));
    assert!(turn.records >= before + 2, "both flights of the server's");
    heard(&call.pair.caller, ends.0);
    heard(&call.pair.callee, ends.1);
    assert_pictures_cross_the_relay(&mut turn, &mut call, ends);
}

/// Carry a call's audio for `span`, its caller behind a TURN server and reached in no other way.
/// The far end's DTLS records are lost on the way until the caller has chosen its path.
#[cfg(feature = "dtls")]
fn carry_audio_over(turn: &mut Turn, call: &mut Call, placed: CallHandle, span: Duration) {
    let end = call.pair.now + span;
    while call.pair.now < end {
        let Pair {
            caller,
            callee,
            now,
        } = &mut call.pair;
        let at_now = *now;
        caller.engine.handle_timeout(at_now);
        callee.engine.handle_timeout(at_now);
        while let Some((_, to, datagram)) = caller.engine.poll_transmit(at_now) {
            if to == at(SERVER) {
                turn.message(&datagram);
            }
        }
        for (peer, data) in turn.out.drain(..) {
            callee
                .engine
                .receive_early(peer, at(RELAYED), &data, at_now);
        }
        while let Some((_, to, datagram)) = callee.engine.poll_transmit(at_now) {
            let mut chosen = || {
                let session = caller.engine.session(placed).expect("audio");
                session.ice_path().is_some()
            };
            if to == at(RELAYED) && (!(20..=63).contains(&datagram[0]) || chosen()) {
                turn.relay(callee_media(), &datagram);
            }
        }
        for message in turn.back.drain(..) {
            caller
                .engine
                .receive_early(caller_media(), at(SERVER), &message, at_now);
        }
        *now += Duration::from_millis(5);
    }
}

/// The audio's records come from the TURN server too, whatever pair was chosen.
#[cfg(feature = "dtls")]
#[test]
fn an_audio_on_a_relayed_path_takes_the_far_ends_records_from_the_server() {
    let both = offered().with_srtp(SrtpPolicy::DtlsRequired);
    let mut call = Call::new(both, None, None);
    let now = call.pair.now;
    let over = TurnTransport::Udp;
    let relay = relay_for(&mut call.pair.caller, caller_media(), over, now);
    let account = call.pair.caller.account("alice", callee_sip());
    let _ = call.pair.callee.account("bob", caller_sip());
    let given = media(&call.pair.caller, None).relay(relay);
    let to = OutgoingCall::new(uri("sip:bob@example.com")).to_address(UDP, callee_sip());
    let (engine, agent) = halves(&mut call.pair.caller);
    let placed = engine
        .place_with(agent, account, to, caller_media(), given, now)
        .expect("the INVITE goes");
    call.settle();
    let mut turn = Turn::new(over);
    // the server passes on what any port of the far end's host sends: not all of it is the far end's
    carry_audio_over(&mut turn, &mut call, placed, Duration::from_millis(60));
    let mut session = call.pair.caller.engine.session(placed).expect("audio");
    assert_eq!(session.ice_path(), None);
    let beside_it = SocketAddr::new(callee_media().ip(), 6666);
    let [record, _] = crate::tests::forged_records();
    for (peer, arrival) in [
        (
            beside_it,
            crate::Arrival::Dropped(crate::Discard::ForeignAddress),
        ),
        (callee_media(), crate::Arrival::Handshake),
    ] {
        turn.relay(peer, &record);
        let mut message = turn.back.pop().expect("relayed");
        assert_eq!(
            session.receive(&mut message, at(SERVER), call.pair.now),
            arrival,
            "{peer}"
        );
    }
    drop(session);
    carry_audio_over(&mut turn, &mut call, placed, Duration::from_secs(20));
    let session = call.pair.caller.engine.session(placed).expect("audio");
    assert_eq!(session.ice_path(), Some((at(RELAYED), callee_media())));
    drop(session);
    let report = call.pair.caller.engine.encryption(placed).expect("media");
    assert!(report[0].encrypted, "the handshake never ends");
}

/// The far end that has the relay is the one called, and its answer names it.
#[test]
fn a_relay_of_the_answering_end_carries_its_video_too() {
    let mut call = Call::new(offered(), Some(callees()), None);
    // the ends trade places, so that the socket behind the server is still the caller's
    let now = call.pair.now;
    let relay = relay_for(
        &mut call.pair.caller,
        caller_video(),
        TurnTransport::Udp,
        now,
    );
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
    call.settle();
    let mut turn = Turn::new(TurnTransport::Udp);
    turn.carry(&mut call, CHECKED);
    assert_eq!(
        path_of(&call.pair.caller, rung),
        Some((at(RELAYED), callee_video()))
    );
    heard(&call.pair.caller, rung);
    heard(&call.pair.callee, placed);
    assert_pictures_cross_the_relay(&mut turn, &mut call, (rung, placed));
}

/// Where a cheaper pair works, the relay goes back while the video runs (RFC 8445 §8.3.1).
#[test]
fn a_relay_the_video_does_not_need_goes_back_while_it_runs() {
    let mut call = Call::new(offered(), Some(callers()), Some(callees()));
    let ends = relayed_call(&mut call, TurnTransport::Udp);
    let crossed = call.carry(Duration::from_secs(8));
    assert_eq!(
        path_of(&call.pair.caller, ends.0),
        Some((caller_video(), callee_video()))
    );
    let released = crossed
        .iter()
        .filter(|sent| sent.destination == at(SERVER))
        .filter(|sent| refresh_lifetime(&sent.payload) == Some(0));
    assert!(released.count() > 0);
}

/// A video line that says nothing of the relay leaves it to its owner, live.
#[test]
fn a_relay_no_line_names_comes_back_as_it_was_given() {
    // no ICE to offer it with
    let mut call = Call::new(pcmu(), Some(callers()), Some(callees()));
    relayed_call(&mut call, TurnTransport::Udp);
    let line = video_line(&call.last_exchange().0).clone();
    assert_eq!(line.port, at(MAPPED).port(), "and what it learned is used");
    let engine = &mut call.pair.caller.engine;
    let back = engine.poll_returned_relay().expect("the relay");
    assert_eq!(back.local(), caller_video());

    // no video in the offer it answers
    let mut call = Call::new(offered(), None, None);
    let now = call.pair.now;
    let relay = relay_for(
        &mut call.pair.callee,
        callee_video(),
        TurnTransport::Udp,
        now,
    );
    let account = call.pair.caller.account("alice", callee_sip());
    let _ = call.pair.callee.account("bob", caller_sip());
    let to = OutgoingCall::new(uri("sip:bob@example.com")).to_address(UDP, callee_sip());
    let (engine, agent) = halves(&mut call.pair.caller);
    engine
        .place(agent, account, to, caller_media(), now)
        .expect("the INVITE goes");
    call.pair.caller.drain(now, false);
    for invite in call.pair.caller.outbound() {
        call.pair.callee.deliver(&invite, caller_sip(), now);
    }
    call.pair.callee.drain(now, false);
    let rung = call.pair.callee.call().expect("the INVITE");
    let given = media(&call.pair.callee, Some(callees())).video_relay(relay);
    let (engine, agent) = halves(&mut call.pair.callee);
    engine
        .answer_with(agent, rung, callee_media(), given, now)
        .expect("the answer goes");
    let back = engine.poll_returned_relay().expect("the relay");
    assert_eq!(back.local(), callee_video());

    // a call that is refused before it says anything
    let mut call = Call::new(offered(), Some(callers()), None);
    let relay = relay_for(
        &mut call.pair.caller,
        caller_video(),
        TurnTransport::Udp,
        now,
    );
    let account = call.pair.caller.account("alice", callee_sip());
    let given = media(&call.pair.caller, Some(callers())).video_relay(relay);
    let to = OutgoingCall::new(uri("sip:bob@example.com"));
    let (engine, agent) = halves(&mut call.pair.caller);
    let nowhere = to.to_address(TransportId(9), callee_sip());
    let refused = engine.place_with(agent, account, nowhere, caller_media(), given, now);
    assert!(refused.is_err());
    assert!(engine.poll_returned_relay().is_some());
}

/// The far end takes the call without its video, or its video without ICE.
#[test]
fn a_relay_the_far_end_has_no_use_for_goes_back_to_its_server() {
    let mut without = Call::new(offered(), Some(callers()), None);
    let mut plain = Call::new(offered(), Some(callers()), Some(callees()));
    plain.pair = between(offered(), pcmu());
    for call in [&mut without, &mut plain] {
        relayed_call(call, TurnTransport::Udp);
        let mut turn = Turn::new(TurnTransport::Udp);
        assert_eq!(given_back(call, &mut turn), [0]);
        let engine = &mut call.pair.caller.engine;
        assert!(engine.poll_releasing_relay().is_some());
        assert_eq!(
            engine.poll_returned_relay().map(|relay| relay.local()),
            None
        );
    }
}

/// A call that rings for longer than its allocation lasts, driven here or by whoever holds the
/// stream's share.
#[test]
fn a_relay_is_kept_alive_while_its_call_rings() {
    for by_share in [false, true] {
        let mut call = Call::new(offered(), Some(callers()), None);
        let now = call.pair.now;
        let relay = relay_for(
            &mut call.pair.caller,
            caller_video(),
            TurnTransport::Udp,
            now,
        );
        let account = call.pair.caller.account("alice", callee_sip());
        let given = media(&call.pair.caller, Some(callers())).video_relay(relay);
        let to = OutgoingCall::new(uri("sip:bob@example.com")).to_address(UDP, callee_sip());
        let (engine, agent) = halves(&mut call.pair.caller);
        if by_share {
            engine.drive_video_by_share();
        }
        engine
            .place_with(agent, account, to, caller_media(), given, now)
            .expect("the INVITE goes");

        let mut turn = Turn::new(TurnTransport::Udp);
        let mut kept = 0;
        let mut now = now;
        let end = now + Duration::from_secs(1300);
        while let Some(next) = engine.poll_timeout().filter(|at| *at < end) {
            now = now.max(next) + Duration::from_millis(1);
            engine.handle_timeout(now);
            assert_eq!(
                engine.poll_transmit(now),
                None,
                "none from the audio's socket"
            );
            if by_share {
                assert_eq!(engine.poll_video(now), None);
                while let Some((_, sent)) = engine.poll_waiting_transmit() {
                    let way = (sent.destination, sent.transport);
                    turn.take(&VideoDatagram::over(sent.local, way, sent.payload));
                    kept += 1;
                }
            } else {
                while let Some((_, sent)) = engine.poll_video(now) {
                    turn.take(&sent);
                    kept += 1;
                }
            }
            turn.answer(engine, now);
        }
        assert!(kept > 40, "the NAT binding, every half a minute: {kept}");
        assert_eq!(turn.refreshed, [600, 600]);
    }
}

/// Both phones a proxy sent the INVITE to answer over the one relay it named, and the allocation
/// goes back with the last of them.
#[test]
fn branches_of_a_fork_share_the_relay_the_offer_named() {
    let phones = phone_ports().map(|port| Some(CallVideo::new(port, vec![vp8(96)])));
    let [one, other] = phones;
    let mut turn = Turn::new(TurnTransport::Udp);
    let mut call = forked_with(&offered(), [("200", one), ("200", other)], |caller, now| {
        let relay = relay_for(caller, caller_video(), TurnTransport::Udp, now);
        media(caller, Some(callers())).video_relay(relay)
    });
    let carry = |call: &mut Forked, turn: &mut Turn, span: Duration| {
        let end = call.now + span;
        while call.now < end {
            let mut phones: Vec<&mut Stack> = call.phones.iter_mut().collect();
            turn.pass(&mut call.caller, &mut phones, call.now);
            call.now += Duration::from_millis(5);
        }
    };
    carry(&mut call, &mut turn, CHECKED);
    let frames = [picture(3000, true), picture(5000, true)];
    for (at, branch) in call.branches.into_iter().enumerate() {
        assert_eq!(
            path_of(&call.caller, branch),
            Some((self::at(RELAYED), phone_ports()[at]))
        );
        let phone = &call.phones[at];
        send(phone, phone.call().expect("a call"), &frames[at], call.now);
    }
    carry(&mut call, &mut turn, Duration::from_millis(400));
    for (branch, frame) in call.branches.into_iter().zip(&frames) {
        assert_eq!(&heard(&call.caller, branch).0, std::slice::from_ref(frame));
    }

    for (at, branch) in call.branches.into_iter().enumerate() {
        turn.refreshed.clear();
        let now = call.now;
        call.caller.agent.hangup(branch, now).expect("a BYE");
        call.caller.drain(now, false);
        while let Some((_, sent)) = call.caller.engine.poll_video(now) {
            turn.take(&sent);
        }
        let last = at == 1;
        assert_eq!(turn.refreshed, if last { vec![0] } else { vec![] });
        let leaving = call.caller.engine.poll_releasing_relay();
        assert_eq!(leaving.is_some(), last);
    }
}

/// One branch moves to another network while the other phone still talks over the relay both have:
/// the allocation is the other's until that one ends.
#[test]
fn a_branch_that_moves_leaves_the_forks_relay_to_the_other() {
    let phones = phone_ports().map(|port| Some(CallVideo::new(port, vec![vp8(96)])));
    let [one, other] = phones;
    let mut turn = Turn::new(TurnTransport::Udp);
    let mut call = forked_with(&offered(), [("200", one), ("200", other)], |caller, now| {
        let relay = relay_for(caller, caller_video(), TurnTransport::Udp, now);
        media(caller, Some(callers())).video_relay(relay)
    });
    let end = call.now + CHECKED;
    while call.now < end {
        let mut phones: Vec<&mut Stack> = call.phones.iter_mut().collect();
        turn.pass(&mut call.caller, &mut phones, call.now);
        call.now += Duration::from_millis(5);
    }
    let [moves, stays] = call.branches;
    let now = call.now;
    let (engine, agent) = halves(&mut call.caller);
    engine
        .move_video(moves, at("198.51.100.7:43000"), None)
        .expect("video");
    engine
        .readdress(agent, moves, at("198.51.100.7:41000"), None, now)
        .expect("the offer goes");
    assert!(engine.poll_releasing_relay().is_none());
    assert_eq!(path_of(&call.caller, moves), None);
    assert!(path_of(&call.caller, stays).is_some());

    call.caller.agent.hangup(stays, now).expect("a BYE");
    call.caller.drain(now, false);
    let left = call.caller.engine.poll_releasing_relay();
    assert_eq!(left.map(|relay| relay.local()), Some(caller_video()));
}

#[test]
fn a_video_that_joins_a_call_brings_its_relay() {
    let mut call = Call::new(offered(), None, None);
    let ends = call.connect();
    let add = |call: &mut Call| {
        let now = call.pair.now;
        let relay = relay_for(
            &mut call.pair.caller,
            caller_video(),
            TurnTransport::Udp,
            now,
        );
        let (engine, agent) = halves(&mut call.pair.caller);
        engine
            .add_video_with_relay(agent, ends.0, callers(), relay, now)
            .expect("the offer goes");
        call.settle();
    };
    // the callee was given no video, and refuses the line
    add(&mut call);
    let mut turn = Turn::new(TurnTransport::Udp);
    assert_eq!(given_back(&mut call, &mut turn), [0]);
    assert!(call.pair.caller.engine.poll_releasing_relay().is_some());

    let now = call.pair.now;
    let (engine, agent) = halves(&mut call.pair.caller);
    engine.remove_video(agent, ends.0, now).expect("taken back");
    let (engine, agent) = halves(&mut call.pair.callee);
    engine
        .add_video(agent, ends.1, callees(), now)
        .expect("the offer goes");
    call.settle();
    add(&mut call);
    assert_eq!(video_events(&call.pair.caller).last(), Some(&started()));
    let mut turn = Turn::new(TurnTransport::Udp);
    turn.carry(&mut call, CHECKED);
    assert_eq!(
        path_of(&call.pair.caller, ends.0),
        Some((at(RELAYED), callee_video()))
    );

    // one it already has is not taken twice
    let now = call.pair.now;
    let relay = relay_for(
        &mut call.pair.caller,
        caller_video(),
        TurnTransport::Udp,
        now,
    );
    let (engine, agent) = halves(&mut call.pair.caller);
    let again = engine.add_video_with_relay(agent, ends.0, callers(), relay, now);
    assert_eq!(again, Err(MediaError::VideoRunning));
    assert!(engine.poll_returned_relay().is_some());

    // and it goes back when the video leaves the call
    engine
        .remove_video(agent, ends.0, now)
        .expect("the offer goes");
    call.settle();
    assert_eq!(given_back(&mut call, &mut turn), [0]);
}

#[test]
fn a_connection_that_closes_takes_the_videos_path_and_not_the_call() {
    let mut call = Call::new(offered(), Some(callers()), Some(callees()));
    let ends = relayed_call(&mut call, TurnTransport::Tcp);
    let mut turn = Turn::new(TurnTransport::Tcp);
    turn.carry(&mut call, CHECKED);
    assert!(path_of(&call.pair.caller, ends.0).is_some());
    let now = call.pair.now;
    call.pair.caller.engine.stream_closed(caller_video(), now);
    call.settle();
    let share = call.pair.caller.engine.video(ends.0).expect("video");
    let sent = share.with(|stream| {
        stream.send_frame(&picture(100, true), now).ok();
        core::iter::from_fn(|| stream.poll_transmit(now)).count()
    });
    assert_eq!(sent, Ok(0), "nothing leaves on a connection that is gone");
    // bytes for it find nobody
    let taken = call
        .pair
        .caller
        .engine
        .receive_stream(caller_video(), &[0x40, 0, 0, 4], now);
    assert_eq!(taken, Ok(false));
    assert!(call.pair.caller.engine.session(ends.0).is_some());
}
