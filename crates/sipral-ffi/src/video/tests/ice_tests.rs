// SPDX-License-Identifier: AGPL-3.0-only OR LicenseRef-Sipral-Commercial
// Copyright (c) 2026 Sipral

//! A call's video over ICE through the C ABI, between two stacks of it.

use super::*;
use crate::call::sipral_call_answer_with;
use crate::call::tests::{PEER_MEDIA, readdress};
use crate::media::SipralIce;
#[cfg(feature = "dtls")]
use crate::media::SipralSrtp;
use crate::nat::sipral_stack_receive_stun;
use crate::stack::tests::BIND;
use crate::transport::{
    SIPRAL_TRANSPORT_MAIN, sipral_stack_receive_stream, sipral_stack_transport_bind,
};

/// Enough for the checks, and for a pair to be chosen.
const CHECKED: u64 = 4_000;

const ENTROPY: [u8; 32] = [81; 32];
const MEDIA_SEED: [u8; 32] = [82; 32];

/// A stack that is the far end of the others, at [`PEER_VIDEO`].
fn far_end(observed: &mut Observed) -> SipralHandle {
    let (stack, _) = media_line(observed, |config| {
        config.entropy = ENTROPY.as_ptr();
        config.media_seed = MEDIA_SEED.as_ptr();
    });
    stack
}

/// A stack that signals over TCP: an INVITE with ICE and a fingerprint on two lines does not fit a
/// datagram (RFC 3261 §18.1.1).
fn connected(observed: &mut Observed) -> (SipralHandle, SipralHandle) {
    let (stack, account) = media_line(observed, |config| {
        config.transport = SipralTransport::Tcp as u32;
    });
    let ((local, local_len), (remote, remote_len)) = (as_text(BIND), as_text("203.0.113.5:5060"));
    let status = unsafe {
        sipral_stack_transport_bind(
            stack,
            SIPRAL_TRANSPORT_MAIN,
            0,
            local,
            local_len,
            remote,
            remote_len,
            900,
            ptr::null_mut(),
        )
    };
    assert_eq!(status, SipralStatus::Ok, "{}", last_error_text());
    (stack, account)
}

fn at_the_far_end() -> SipralVideoConfig {
    let (address, address_len) = as_text(PEER_VIDEO);
    SipralVideoConfig {
        address,
        address_len,
        ..video_config()
    }
}

fn over_ice(config: SipralCallConfig, srtp: u32) -> SipralCallConfig {
    SipralCallConfig {
        ice: SipralIce::Offered as u32,
        srtp,
        ..config
    }
}

/// Have the far end's stack take `invite`, with video if it has any and keyed as `srtp` says, and
/// give back its call and the response this end's stack gets.
fn answered(
    (stack, observed): (SipralHandle, &mut Observed),
    invite: &[u8],
    (video, srtp): (Option<&SipralVideoConfig>, u32),
    now_ms: u64,
) -> (SipralHandle, Vec<u8>) {
    deliver(stack, &invitation_offering(&body(invite)), now_ms);
    poll(stack, now_ms);
    let _ = sent(stack);
    let call = called(observed);
    let (media_address, media_address_len) = as_text(PEER_MEDIA);
    let config = SipralCallConfig {
        media_address,
        media_address_len,
        ..over_ice(ring_media_config(), srtp)
    };
    let status = unsafe {
        match video {
            Some(video) => {
                sipral_call_answer_with_video(stack, call, &raw const config, video, now_ms)
            }
            None => sipral_call_answer_with(stack, call, &raw const config, now_ms),
        }
    };
    assert_eq!(status, SipralStatus::Ok, "{}", last_error_text());
    let response = one(stack);
    deliver(stack, &acknowledged(&response), now_ms);
    poll(stack, now_ms);
    (call, accepted(invite, &body(&response), true))
}

/// Everything `video` has to send at `now_ms`.
fn due(video: SipralHandle, now_ms: u64) -> Vec<(Sent, u32)> {
    let one = || polled_marked(|out| unsafe { sipral_video_poll_transmit(video, now_ms, out) });
    std::iter::from_fn(|| one().ok()).collect()
}

/// What arrives on the video socket of a stack that has given no handle on the video yet.
fn early(stack: SipralHandle, datagram: &[u8], from: &str, now_ms: u64) -> SipralStatus {
    let (from, from_len) = as_text(from);
    let (to, to_len) = as_text(VIDEO_ADDRESS);
    unsafe {
        sipral_stack_receive_stun(
            stack,
            datagram.as_ptr(),
            datagram.len(),
            from,
            from_len,
            to,
            to_len,
            now_ms,
        )
    }
}

/// `sipral_call_move_video` with no public address.
fn move_video(stack: SipralHandle, call: SipralHandle, local: &str) -> SipralStatus {
    let (local, len) = as_text(local);
    unsafe { sipral_call_move_video(stack, call, local, len, ptr::null(), 0) }
}

/// The frames a handle has, and how often it asked for a keyframe.
fn read(video: SipralHandle) -> (Vec<Vec<u8>>, usize) {
    let (mut frames, mut asked) = (Vec::new(), 0);
    loop {
        let (status, said, data) = next(video, 100_000);
        assert_eq!(status, SipralStatus::Ok, "{}", last_error_text());
        match said.kind {
            kind if kind == SipralVideoNews::None as u32 => return (frames, asked),
            kind if kind == SipralVideoNews::Frame as u32 => frames.push(data),
            kind => {
                assert_eq!(kind, SipralVideoNews::KeyframeRequested as u32);
                asked += 1;
            }
        }
    }
}

/// Carry both videos' packets to each other for `span` milliseconds.
fn cross(video: SipralHandle, theirs: SipralHandle, from: u64, span: u64) {
    for now in (from..from + span).step_by(5) {
        for (from, address, to) in [(video, VIDEO_ADDRESS, theirs), (theirs, PEER_VIDEO, video)] {
            for ((packet, _, control), _) in due(from, now) {
                assert!(!control, "ICE shares the port");
                assert_eq!(receive(to, &packet, address, now).0, SipralStatus::Ok);
            }
        }
    }
}

#[test]
fn a_video_over_ice_waits_for_its_path_and_its_keys() {
    let policies = [
        0,
        #[cfg(feature = "dtls")]
        {
            SipralSrtp::DtlsRequired as u32
        },
    ];
    for srtp in policies {
        let (mut observed, mut far) = (Observed::default(), Observed::default());
        let (stack, account) = connected(&mut observed);
        let peer = far_end(&mut far);
        let config = over_ice(managed_config(), srtp);
        let (status, call) = place(stack, account, &config, &video_config());
        assert_eq!(status, SipralStatus::Ok, "{}", last_error_text());
        let invite = one(stack);
        let given = (Some(&at_the_far_end()), srtp);
        let (theirs, response) = answered((peer, &mut far), &invite, given, 1_100);
        let their_video = video_of(peer, theirs);

        // the far end's checks are here before its answer is
        let checks = due(their_video, 1_100);
        assert!(!checks.is_empty(), "the checks start with the answer");
        for ((check, to, _), _) in &checks {
            assert_eq!(to, VIDEO_ADDRESS);
            let status = early(stack, check, PEER_VIDEO, 1_110);
            assert_eq!(status, SipralStatus::Ok, "{}", last_error_text());
        }
        let stray = early(stack, &[0x80; 40], PEER_VIDEO, 1_110);
        assert_ne!(stray, SipralStatus::Ok);

        let (data, len) = (response.as_ptr(), response.len());
        let status =
            unsafe { sipral_stack_receive_stream(stack, SIPRAL_TRANSPORT_MAIN, data, len, 1_120) };
        assert_eq!(status, SipralStatus::Ok, "{}", last_error_text());
        poll(stack, 1_120);
        let _ = sent(stack);
        assert_eq!(changes(stack), [(call, SipralVideoChange::Started as u32)]);
        let video = video_of(stack, call);
        assert_eq!(info(video).sending, 0);
        assert_eq!(read(video), (vec![], 0));
        assert_eq!(
            send(video, &keyframe(10), 1_120).0,
            SipralStatus::WrongState
        );
        let first = due(video, 1_120);
        for ((check, ..), _) in &checks {
            // the same transaction, answered (RFC 8489 §6.3)
            assert!(
                first
                    .iter()
                    .any(|((sent, ..), _)| sent[..2] == [1, 1] && sent[8..20] == check[8..20])
            );
        }

        for ((packet, ..), _) in first {
            let _ = receive(their_video, &packet, VIDEO_ADDRESS, 1_120);
        }
        cross(video, their_video, 1_120, CHECKED);
        let runs = info(video);
        assert_eq!((runs.sending, runs.encrypted), (1, u32::from(srtp != 0)));
        assert_eq!(read(video), (vec![], 1), "the encoder is asked to start");

        // the parameter sets of the frame refused above go with this one, which has none
        let picture = keyframe(3_000);
        let (status, _) = send(video, &picture[16..], 6_000);
        assert_eq!(status, SipralStatus::Ok, "{}", last_error_text());
        cross(video, their_video, 6_000, 100);
        assert_eq!(read(their_video).0, [picture]);

        let status = move_video(stack, call, "198.51.100.7:40044");
        assert_eq!(status, SipralStatus::Ok, "{}", last_error_text());
        let status = readdress(stack, call, "198.51.100.7:42000", 6_200);
        assert_eq!(status, SipralStatus::Ok, "{}", last_error_text());
        let offers = (body(&invite), body(&one(stack)));
        let offers = [offers.0, offers.1].map(|sdp| String::from_utf8(sdp).expect("UTF-8"));
        assert!(offers[1].contains("m=audio 42000 "), "{}", offers[1]);
        let line = &offers[1][offers[1].find("m=video 40044 ").expect("its new port")..];
        assert!(line.contains(" 198.51.100.7 40044 typ host"), "{line}");
        for fragment in line.lines().filter(|line| line.starts_with("a=ice-ufrag:")) {
            assert!(!offers[0].contains(fragment), "the old credentials");
        }
        for stack in [stack, peer] {
            assert_eq!(unsafe { sipral_stack_destroy(stack) }, SipralStatus::Ok);
        }
    }
}

#[cfg(feature = "stun")]
mod relay {
    use sipral_nat::stun::{AttributeType, Class, Message, MessageBuilder, Method, TransactionId};
    use sipral_nat::turn::{ChannelData, ChannelNumber, StreamFraming, Transport, method};

    use super::*;
    use crate::call::{sipral_call_hangup, sipral_call_hold, sipral_call_place};
    use crate::nat::tests::{
        RELAYED_AT, SERVER, answer, relaying_over, streams, stun_out_marked, turn_answer,
    };
    use crate::nat::{
        SipralTurnStream, sipral_stack_nat_held, sipral_stack_nat_map, sipral_stack_nat_unmap,
        sipral_stack_turn_connected, sipral_stack_turn_receive,
    };
    use crate::stack::tests::create;

    const VIDEO_PUBLIC: &str = "203.0.113.7:41004";
    const UDP: u32 = SipralTransport::Udp as u32;
    const TCP: u32 = SipralTransport::Tcp as u32;

    /// One codec, for an INVITE that fits a datagram with the relay's candidate in it.
    fn h264() -> SipralVideoConfig {
        let (codecs, codecs_len) = as_text("H264");
        SipralVideoConfig {
            codecs,
            codecs_len,
            ..video_config()
        }
    }

    fn map(stack: SipralHandle, now_ms: u64) {
        let (local, len) = as_text(VIDEO_ADDRESS);
        let status = unsafe { sipral_stack_nat_map(stack, local, len, now_ms) };
        assert_eq!(status, SipralStatus::Ok, "{}", last_error_text());
    }

    fn held(stack: SipralHandle) -> bool {
        let (local, len) = as_text(VIDEO_ADDRESS);
        let mut held = u32::MAX;
        let status = unsafe { sipral_stack_nat_held(stack, local, len, &raw mut held) };
        assert_eq!(status, SipralStatus::Ok, "{}", last_error_text());
        held == 1
    }

    /// Bytes the server wrote to the video socket, or to its connection.
    fn from_server(stack: SipralHandle, bytes: &[u8], over: u32, now_ms: u64) {
        let (local, local_len) = as_text(VIDEO_ADDRESS);
        let status = if over == UDP {
            early(stack, bytes, SERVER, now_ms)
        } else {
            let (data, len) = (bytes.as_ptr(), bytes.len());
            unsafe { sipral_stack_turn_receive(stack, local, local_len, data, len, now_ms) }
        };
        assert_eq!(status, SipralStatus::Ok, "{}", last_error_text());
    }

    /// Answer what the stack asks about the video socket until it has a relay, with `meanwhile`
    /// after each step that leaves something unanswered.
    fn relay_on(stack: SipralHandle, over: u32, meanwhile: impl Fn()) {
        map(stack, 1_000);
        meanwhile();
        let mut asked = stun_out_marked(stack);
        let (binding, ..) = asked.remove(0);
        assert_eq!(
            early(stack, &answer(&binding, VIDEO_PUBLIC), SERVER, 1_000),
            SipralStatus::Ok
        );
        meanwhile();
        if over == TCP {
            let (local, len) = as_text(VIDEO_ADDRESS);
            let status = unsafe { sipral_stack_turn_connected(stack, local, len, 1_000) };
            assert_eq!(status, SipralStatus::Ok, "{}", last_error_text());
            asked = stun_out_marked(stack);
            meanwhile();
        }
        let (allocate, _, from, protocol) = asked.remove(0);
        assert_eq!((from.as_str(), protocol), (VIDEO_ADDRESS, over));
        let granted = turn_answer(&allocate, RELAYED_AT, VIDEO_PUBLIC);
        from_server(stack, &granted, over, 1_000);
        poll(stack, 1_000);
        assert!(held(stack));
    }

    fn relaying(observed: &mut Observed, over: u32) -> (SipralHandle, SipralHandle) {
        let _ = streams();
        let (status, stack) = create(&relaying_over(observed, over));
        assert_eq!(status, SipralStatus::Ok, "{}", last_error_text());
        let account = crate::call::tests::account_on(stack);
        let _ = sent(stack);
        poll(stack, 5);
        let _ = stun_out_marked(stack);
        (stack, account)
    }

    /// The server in front of the video socket, which nothing else reaches.
    struct Turn {
        over: u32,
        framing: StreamFraming,
        channel: Option<ChannelNumber>,
        /// Whether a Refresh asked for no more time.
        given_back: bool,
    }

    impl Turn {
        fn new(over: u32) -> Self {
            Self {
                over,
                framing: StreamFraming::default(),
                channel: None,
                given_back: false,
            }
        }

        /// What the server makes of a packet of the video's: what it answers, and what it relays.
        fn take(&mut self, ((packet, to, _), protocol): &(Sent, u32)) -> (Vec<u8>, Vec<Vec<u8>>) {
            let (mut back, mut out) = (Vec::new(), Vec::new());
            if to != SERVER {
                assert_eq!(*protocol, UDP);
                return (back, out);
            }
            assert_eq!(*protocol, self.over);
            let mut messages = vec![packet.clone()];
            if self.over == TCP {
                self.framing.push(packet);
                messages.clear();
                while let Some(whole) = self.framing.next_frame().expect("a well-formed stream") {
                    messages.push(whole.to_vec());
                }
            }
            for bytes in messages {
                if let Ok(data) = ChannelData::parse_frame(&bytes) {
                    out.push(data.data().to_vec());
                    continue;
                }
                let message = Message::parse(&bytes).expect("STUN");
                match (message.class(), message.method()) {
                    (Class::Indication, method::SEND) => {
                        out.push(message.find(AttributeType::DATA).expect("data").to_vec());
                    }
                    (Class::Indication, Method::BINDING) => {}
                    (Class::Request, asked) => {
                        if asked == method::CHANNEL_BIND {
                            let number = message
                                .find(AttributeType::CHANNEL_NUMBER)
                                .expect("a number");
                            let number = u16::from_be_bytes([number[0], number[1]]);
                            self.channel = ChannelNumber::new(number);
                        }
                        let lifetime = message.find(AttributeType::LIFETIME);
                        self.given_back |= lifetime == Some(&[0; 4]);
                        back.extend(turn_answer(&bytes, RELAYED_AT, VIDEO_PUBLIC));
                    }
                    other => panic!("sent to a TURN server: {other:?}"),
                }
            }
            (back, out)
        }

        /// What the server writes for a packet the far end sent to the relayed address.
        fn wrapped(&self, packet: &[u8]) -> Vec<u8> {
            if let Some(number) = self.channel {
                let over = if self.over == TCP {
                    Transport::Tcp
                } else {
                    Transport::Udp
                };
                let mut wrapped = Vec::new();
                ChannelData::encode(number, packet, over, &mut wrapped).expect("fits");
                return wrapped;
            }
            let id = TransactionId::new([7; 12]);
            let mut builder = MessageBuilder::new(Class::Indication, method::DATA, id);
            let peer = PEER_VIDEO.parse().expect("an address");
            builder
                .add_xor_address(AttributeType::XOR_PEER_ADDRESS, peer)
                .expect("fits");
            builder.add(AttributeType::DATA, packet).expect("fits");
            builder.finish()
        }
    }

    /// Carry both videos through the server for `span` milliseconds.
    fn carry(
        turn: &mut Turn,
        (stack, video): (SipralHandle, SipralHandle),
        theirs: SipralHandle,
        from: u64,
        span: u64,
    ) {
        for now in (from..from + span).step_by(5) {
            for sent in due(video, now) {
                let (back, relayed) = turn.take(&sent);
                for packet in relayed {
                    let (status, _) = receive(theirs, &packet, RELAYED_AT, now);
                    assert_eq!(status, SipralStatus::Ok, "{}", last_error_text());
                }
                if back.is_empty() {
                    continue;
                }
                if turn.over == TCP {
                    from_server(stack, &back, TCP, now);
                } else {
                    assert_eq!(receive(video, &back, SERVER, now), (SipralStatus::Ok, 1));
                }
            }
            for ((packet, to, _), _) in due(theirs, now) {
                if to != RELAYED_AT {
                    continue;
                }
                let wrapped = turn.wrapped(&packet);
                if turn.over == TCP {
                    from_server(stack, &wrapped, TCP, now);
                } else {
                    assert_eq!(receive(video, &wrapped, SERVER, now).0, SipralStatus::Ok);
                }
            }
        }
    }

    /// The last packets of the videos that ended.
    fn farewells(stack: SipralHandle) -> Vec<(Sent, u32)> {
        let mut call = SIPRAL_HANDLE_NONE;
        std::iter::from_fn(|| {
            let said = |out| unsafe { sipral_stack_poll_video_farewell(stack, &raw mut call, out) };
            polled_marked(said).ok()
        })
        .collect()
    }

    #[test]
    fn a_video_with_no_other_path_runs_over_the_relay_of_its_socket() {
        for over in [UDP, TCP] {
            let (mut observed, mut far) = (Observed::default(), Observed::default());
            let (stack, account) = relaying(&mut observed, over);
            let peer = far_end(&mut far);
            let config = over_ice(managed_config(), 0);
            relay_on(stack, over, || {
                // not before the line can name every candidate
                let (status, _) = place(stack, account, &config, &h264());
                assert_eq!(status, SipralStatus::WrongState);
            });
            let (status, call) = place(stack, account, &config, &h264());
            assert_eq!(status, SipralStatus::Ok, "{}", last_error_text());
            let invite = one(stack);
            let offer = String::from_utf8(body(&invite)).expect("UTF-8");
            let line = &offer[offer.find("m=video 41004 ").expect("its public port")..];
            assert!(line.contains(" 198.51.100.1 50000 typ relay"), "{line}");
            assert!(!held(stack), "the call has it");

            // the call rings, and the relay is kept by the stack
            poll(stack, 17_000);
            let kept = stun_out_marked(stack);
            assert!(!kept.is_empty(), "the NAT binding of the relay's socket");
            for (_, to, from, protocol) in kept {
                assert_eq!((to.as_str(), from.as_str()), (SERVER, VIDEO_ADDRESS));
                assert_eq!(protocol, over);
            }

            let (theirs, response) = answered(
                (peer, &mut far),
                &invite,
                (Some(&at_the_far_end()), 0),
                17_000,
            );
            deliver(stack, &response, 17_000);
            poll(stack, 17_000);
            let _ = sent(stack);
            let videos = (video_of(stack, call), video_of(peer, theirs));
            let mut turn = Turn::new(over);
            let ours = (stack, videos.0);
            carry(&mut turn, ours, videos.1, 17_000, CHECKED);
            assert_eq!(info(videos.0).sending, 1);
            assert_eq!((read(videos.0).1, read(videos.1).1), (1, 1));
            let frames = (keyframe(6_000), keyframe(3_000));
            assert_eq!(send(videos.0, &frames.0, 21_000).0, SipralStatus::Ok);
            assert_eq!(send(videos.1, &frames.1, 21_000).0, SipralStatus::Ok);
            carry(&mut turn, ours, videos.1, 21_000, 1_000);
            assert_eq!(read(videos.1).0, [frames.0]);
            assert_eq!(read(videos.0).0, [frames.1]);

            // the allocation goes back with the call, and the connection after it
            assert!(!turn.given_back);
            let _ = streams();
            let status = unsafe { sipral_call_hangup(stack, call, 22_000) };
            assert_eq!(status, SipralStatus::Ok, "{}", last_error_text());
            poll(stack, 22_000);
            let backs: Vec<u8> = farewells(stack)
                .iter()
                .flat_map(|sent| turn.take(sent).0)
                .collect();
            assert!(turn.given_back);
            assert!(held(stack), "until the server has answered");
            assert_eq!(streams(), []);
            from_server(stack, &backs, over, 22_010);
            assert!(!held(stack));
            poll(stack, 22_010);
            let closed: Vec<(u32, String)> = streams()
                .into_iter()
                .map(|said| (said.state, said.local))
                .collect();
            let close = (SipralTurnStream::Close as u32, VIDEO_ADDRESS.to_owned());
            assert_eq!(closed, if over == TCP { vec![close] } else { vec![] });
            for stack in [stack, peer] {
                assert_eq!(unsafe { sipral_stack_destroy(stack) }, SipralStatus::Ok);
            }
        }
    }

    /// Where the video goes: its socket, that socket from outside, and its relay.
    const NEXT: (&str, &str, &str) = (
        "198.51.100.7:40044",
        "203.0.113.8:41044",
        "198.51.100.1:50006",
    );

    fn needs(stack: SipralHandle, local: &str) -> bool {
        let ((local, len), mut held) = (as_text(local), u32::MAX);
        let status = unsafe { sipral_stack_nat_held(stack, local, len, &raw mut held) };
        assert_eq!(status, SipralStatus::Ok, "{}", last_error_text());
        held == 1
    }

    /// The Refresh that gives a relay back, among what the stack asks from `local`.
    fn deletion(stack: SipralHandle, local: &str) -> Option<Vec<u8>> {
        stun_out_marked(stack)
            .into_iter()
            .filter(|(_, to, from, _)| (to.as_str(), from.as_str()) == (SERVER, local))
            .map(|(request, ..)| request)
            .find(|request| {
                let message = Message::parse(request).expect("STUN");
                message.find(AttributeType::LIFETIME) == Some(&[0; 4])
            })
    }

    #[test]
    fn a_video_that_moves_takes_the_relay_of_its_new_socket_and_gives_the_old_one_back() {
        let (mut observed, mut far) = (Observed::default(), Observed::default());
        let (stack, account) = relaying(&mut observed, UDP);
        let peer = far_end(&mut far);
        relay_on(stack, UDP, || ());
        let (status, call) = place(stack, account, &over_ice(managed_config(), 0), &h264());
        assert_eq!(status, SipralStatus::Ok, "{}", last_error_text());
        let invite = one(stack);
        let given = (Some(&at_the_far_end()), 0);
        let (_, response) = answered((peer, &mut far), &invite, given, 1_100);
        deliver(stack, &response, 1_100);
        poll(stack, 1_100);
        let _ = sent(stack);

        crate::nat::tests::moves::relay_on(stack, NEXT, 2_000, |waits| {
            assert_eq!(move_video(stack, call, NEXT.0), SipralStatus::WrongState);
            assert!(last_error_text().contains(waits), "{}", last_error_text());
        });
        let status = move_video(stack, call, NEXT.0);
        assert_eq!(status, SipralStatus::Ok, "{}", last_error_text());
        // the video is on its old relay until the offer has gone
        assert!(!needs(stack, NEXT.0) && !held(stack));
        assert_eq!(deletion(stack, VIDEO_ADDRESS), None);

        let status = readdress(stack, call, "198.51.100.7:42000", 2_010);
        assert_eq!(status, SipralStatus::Ok, "{}", last_error_text());
        let offer = String::from_utf8(body(&one(stack))).expect("UTF-8");
        let line = &offer[offer.find("m=video 41044 ").expect("its public port")..];
        assert!(line.contains(" 198.51.100.1 50006 typ relay"), "{line}");
        assert!(held(stack) && !needs(stack, NEXT.0));
        assert_eq!(farewells(stack), []);
        let gone = deletion(stack, VIDEO_ADDRESS).expect("from the socket it was made on");
        from_server(
            stack,
            &turn_answer(&gone, RELAYED_AT, VIDEO_PUBLIC),
            UDP,
            2_020,
        );
        assert!(!held(stack));

        // both sockets are the call's now, and the stack asks nobody about them
        poll(stack, 40_000);
        let after = stun_out_marked(stack);
        assert!(after.iter().all(|(_, _, from, _)| from != NEXT.0));
        for stack in [stack, peer] {
            assert_eq!(unsafe { sipral_stack_destroy(stack) }, SipralStatus::Ok);
        }
    }

    /// The call ends before the offer that would have moved its video: its new socket's relay is
    /// given back by the unmapping of a socket that carries no call.
    #[test]
    fn a_video_that_ends_before_its_move_leaves_the_relay_to_be_unmapped() {
        let (mut observed, mut far) = (Observed::default(), Observed::default());
        let (stack, account) = relaying(&mut observed, UDP);
        let peer = far_end(&mut far);
        let (status, call) = place(stack, account, &over_ice(managed_config(), 0), &h264());
        assert_eq!(status, SipralStatus::Ok, "{}", last_error_text());
        let invite = one(stack);
        let given = (Some(&at_the_far_end()), 0);
        let (_, response) = answered((peer, &mut far), &invite, given, 1_100);
        deliver(stack, &response, 1_100);
        poll(stack, 1_100);
        crate::nat::tests::moves::relay_on(stack, NEXT, 2_000, |_waits| ());
        let status = move_video(stack, call, NEXT.0);
        assert_eq!(status, SipralStatus::Ok, "{}", last_error_text());
        let status = unsafe { sipral_call_hangup(stack, call, 2_010) };
        assert_eq!(status, SipralStatus::Ok, "{}", last_error_text());
        poll(stack, 2_010);

        let (local, len) = as_text(NEXT.0);
        let status = unsafe { sipral_stack_nat_unmap(stack, local, len, 2_020) };
        assert_eq!(status, SipralStatus::Ok, "{}", last_error_text());
        assert!(needs(stack, NEXT.0));
        assert!(deletion(stack, NEXT.0).is_some());
        for stack in [stack, peer] {
            assert_eq!(unsafe { sipral_stack_destroy(stack) }, SipralStatus::Ok);
        }
    }

    /// The far end leaves ICE between the two halves of a move, and the relay is of no use.
    #[test]
    fn a_video_whose_ice_is_gone_when_it_moves_gives_the_new_relay_back() {
        let (mut observed, mut far) = (Observed::default(), Observed::default());
        let (stack, account) = relaying(&mut observed, UDP);
        let peer = far_end(&mut far);
        let (status, call) = place(stack, account, &over_ice(managed_config(), 0), &h264());
        assert_eq!(status, SipralStatus::Ok, "{}", last_error_text());
        let invite = one(stack);
        let given = (Some(&at_the_far_end()), 0);
        let (_, response) = answered((peer, &mut far), &invite, given, 1_100);
        deliver(stack, &response, 1_100);
        poll(stack, 1_100);
        let _ = sent(stack);
        crate::nat::tests::moves::relay_on(stack, NEXT, 2_000, |_waits| ());
        let status = move_video(stack, call, NEXT.0);
        assert_eq!(status, SipralStatus::Ok, "{}", last_error_text());

        let status = unsafe { sipral_call_hold(stack, call, 2_010) };
        assert_eq!(status, SipralStatus::Ok, "{}", last_error_text());
        let answer = description(&h264_line(""));
        deliver(stack, &accepted(&one(stack), &answer, false), 2_020);
        poll(stack, 2_020);
        let _ = sent(stack);
        let status = readdress(stack, call, "198.51.100.7:42000", 2_030);
        assert_eq!(status, SipralStatus::Ok, "{}", last_error_text());
        let offer = String::from_utf8(body(&one(stack))).expect("UTF-8");
        assert!(offer.contains("m=video 41044 "), "{offer}");
        assert!(!offer.contains("a=candidate:"), "{offer}");
        assert!(needs(stack, NEXT.0), "until the server has answered");
        assert!(deletion(stack, NEXT.0).is_some());
        for stack in [stack, peer] {
            assert_eq!(unsafe { sipral_stack_destroy(stack) }, SipralStatus::Ok);
        }
    }

    #[test]
    fn a_video_without_ice_moves_onto_the_mapping_and_the_relay_goes_back() {
        let mut observed = Observed::default();
        let (stack, account) = relaying(&mut observed, UDP);
        let (status, call) = place(stack, account, &managed_config(), &h264());
        assert_eq!(status, SipralStatus::Ok, "{}", last_error_text());
        let answer = description(&h264_line(""));
        deliver(stack, &accepted(&one(stack), &answer, true), 1_100);
        poll(stack, 1_100);
        let _ = sent(stack);
        crate::nat::tests::moves::relay_on(stack, NEXT, 2_000, |_waits| ());
        let status = move_video(stack, call, NEXT.0);
        assert_eq!(status, SipralStatus::Ok, "{}", last_error_text());
        assert!(needs(stack, NEXT.0), "until the server has answered");
        assert!(deletion(stack, NEXT.0).is_some());
        let status = readdress(stack, call, "198.51.100.7:42000", 2_010);
        assert_eq!(status, SipralStatus::Ok, "{}", last_error_text());
        let offer = String::from_utf8(body(&one(stack))).expect("UTF-8");
        assert!(offer.contains("m=video 41044 "), "{offer}");
        assert_eq!(unsafe { sipral_stack_destroy(stack) }, SipralStatus::Ok);
    }

    #[test]
    fn a_video_added_to_a_call_brings_the_relay_of_its_socket() {
        let (mut observed, mut far) = (Observed::default(), Observed::default());
        let (stack, account) = relaying(&mut observed, UDP);
        let peer = far_end(&mut far);
        let config = over_ice(managed_config(), 0);
        let mut call = SIPRAL_HANDLE_NONE;
        let status =
            unsafe { sipral_call_place(stack, account, &raw const config, &raw mut call, 1_000) };
        assert_eq!(status, SipralStatus::Ok, "{}", last_error_text());
        let invite = one(stack);
        let video = video_config();
        let add = |now_ms| unsafe { sipral_call_add_video(stack, call, &raw const video, now_ms) };

        // refused while the call has yet to be answered, and the relay stays on its socket
        relay_on(stack, UDP, || {
            assert_eq!(add(1_010), SipralStatus::WrongState);
        });
        assert_ne!(add(1_020), SipralStatus::Ok);
        assert!(held(stack));
        assert!(farewells(stack).is_empty() && stun_out_marked(stack).is_empty());

        let (_, response) = answered((peer, &mut far), &invite, (None, 0), 1_100);
        deliver(stack, &response, 1_100);
        poll(stack, 1_100);
        let _ = sent(stack);
        assert_eq!(add(1_200), SipralStatus::Ok, "{}", last_error_text());
        assert!(!held(stack));
        let offer = String::from_utf8(body(&one(stack))).expect("UTF-8");
        let line = &offer[offer.find("m=video 41004 ").expect("its public port")..];
        assert!(line.contains(" 198.51.100.1 50000 typ relay"), "{line}");
        for stack in [stack, peer] {
            assert_eq!(unsafe { sipral_stack_destroy(stack) }, SipralStatus::Ok);
        }
    }
}
