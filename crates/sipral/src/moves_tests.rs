// SPDX-License-Identifier: AGPL-3.0-only OR LicenseRef-Sipral-Commercial
// Copyright (c) 2026 Sipral

//! A call that runs ICE and changes networks: [`MediaEngine::readdress`] with the call's path found
//! again from the new socket.
//!
//! The two stacks are `crate::tests`'s. Between them is a network that routes every datagram by its
//! addresses, with a TURN server in it. A socket left behind is dead: nothing sent from it arrives,
//! and nothing sent to it.

use std::net::SocketAddr;
use std::time::{Duration, Instant};

use sipral_core::sdp::{Direction, SessionDescription, parse};
use sipral_nat::stun::{AttributeType, Class, Message, MessageBuilder, TransactionId};
use sipral_nat::turn::{ChannelData, ChannelNumber, Transport, method};

use crate::relay::tests::{SERVER, answer, refresh_lifetime};
use crate::tests::{
    Pair, Stack, callee_media, callee_sip, caller_media, caller_sip, loudness, one_stream, tone,
    uri, with_body, xor_v4,
};
use crate::{
    CallHandle, CallMedia, CodecCatalog, Event, ForkPolicy, IcePolicy, IceTrickle, MediaConfig,
    MediaEngine, MediaError, MediaEvent, OutgoingCall, Relay, Relays, SrtpPolicy, TransportId,
    UaError, UaEvent, UserAgent,
};

mod early;

fn at(text: &str) -> SocketAddr {
    text.parse().expect("an address")
}

/// Where a call that moved has its media.
fn second() -> SocketAddr {
    at("198.51.100.77:41000")
}

/// And where it goes when it moves once more.
fn third() -> SocketAddr {
    at("198.18.0.7:42000")
}

fn catalog() -> CodecCatalog {
    CodecCatalog::with_order(&["PCMU"])
        .expect("an order")
        .with_ice(IcePolicy::Offered)
}

/// A datagram, with where from and where to.
type Sent = (SocketAddr, SocketAddr, Vec<u8>);

/// One end of the call.
struct End {
    stack: Stack,
    call: Option<CallHandle>,
    /// The socket its media is on.
    socket: SocketAddr,
    /// What allocates its relays, and sees off the ones its call left.
    relays: Relays,
    phase: u32,
    /// How loud what it last played was.
    heard: i64,
}

/// One allocation of the TURN server's.
struct Allocation {
    client: SocketAddr,
    relayed: SocketAddr,
    channels: Vec<(ChannelNumber, SocketAddr)>,
    /// Given back by its client.
    deleted: bool,
}

/// Two ends of a call and what is between them.
struct Net {
    ends: [End; 2],
    now: Instant,
    /// Sockets whose network is gone.
    dead: Vec<SocketAddr>,
    /// Whether the two reach each other without the TURN server.
    direct: bool,
    allocations: Vec<Allocation>,
    /// Every datagram an end sent in the last [`Net::carry`].
    sent: Vec<Sent>,
}

const CALLER: usize = 0;
const CALLEE: usize = 1;

impl Net {
    fn between(pair: Pair) -> Self {
        Self {
            now: pair.now,
            ends: [
                End::new(pair.caller, caller_media()),
                End::new(pair.callee, callee_media()),
            ],
            dead: Vec::new(),
            direct: true,
            allocations: Vec::new(),
            sent: Vec::new(),
        }
    }

    /// A call under these two catalogues, answered, its path not looked for yet; each end that
    /// `relayed` names has a relay for its first socket.
    fn connected(placing: &CodecCatalog, answering: &CodecCatalog, relayed: [bool; 2]) -> Self {
        let mut net = Self::between(Pair::asymmetric(placing.clone(), answering.clone()));
        let relays = [CALLER, CALLEE].map(|end| {
            let socket = net.ends[end].socket;
            relayed[end].then(|| net.allocate(end, socket))
        });
        let [ours, theirs] = relays;
        net.place(ours);
        net.answer(theirs);
        net
    }

    fn place(&mut self, relay: Option<Relay>) {
        self.place_with(relay, ForkPolicy::default());
    }

    fn place_with(&mut self, relay: Option<Relay>, forks: ForkPolicy) {
        let caller = &mut self.ends[CALLER];
        let account = caller.stack.account("alice", callee_sip());
        let to = OutgoingCall::new(uri("sip:bob@example.com"))
            .to_address(TransportId(1), callee_sip())
            .forks(forks);
        let media = caller.media(relay);
        let Stack { engine, agent, .. } = &mut caller.stack;
        let placed = engine.place_with(agent, account, to, caller_media(), media, self.now);
        caller.call = Some(placed.expect("the INVITE goes"));
    }

    fn answer(&mut self, relay: Option<Relay>) {
        let now = self.now;
        let [placing, callee] = &mut self.ends;
        let _ = callee.stack.account("bob", caller_sip());
        placing.stack.drain(now, false);
        for invite in placing.stack.outbound() {
            callee.stack.deliver(&invite, caller_sip(), now);
        }
        callee.stack.drain(now, false);
        callee.call = callee.stack.call();
        let media = callee.media(relay);
        let (engine, agent, call) = callee.parts();
        engine
            .answer_with(agent, call, callee_media(), media, now)
            .expect("the answer goes");
        self.signal();
    }

    /// A relay for `end`, on `socket`.
    fn allocate(&mut self, end: usize, socket: SocketAddr) -> Relay {
        let now = self.now;
        self.ends[end].relays.allocate(socket, now);
        while let Some(request) = self.ends[end].relays.poll_transmit() {
            let reply = self
                .at_the_server(request.local, &request.payload)
                .expect("an answer");
            let relays = &mut self.ends[end].relays;
            assert!(relays.receive(request.local, request.destination, &reply, now));
        }
        self.ends[end].relays.take(socket).expect("the relay")
    }

    /// Carry signalling until neither end has any.
    fn signal(&mut self) {
        self.signal_through(<[u8]>::to_vec);
    }

    /// The same, each message through `edit` on its way.
    fn signal_through(&mut self, edit: impl Fn(&[u8]) -> Vec<u8>) {
        let now = self.now;
        for _ in 0..16 {
            let mut quiet = true;
            for (from, source) in [(CALLER, caller_sip()), (CALLEE, callee_sip())] {
                self.ends[from].stack.drain(now, false);
                for message in self.ends[from].stack.outbound() {
                    quiet = false;
                    let to = &mut self.ends[1 - from].stack;
                    to.deliver(&edit(&message), source, now);
                }
            }
            if quiet {
                return;
            }
        }
    }

    fn allocation(&mut self, client: SocketAddr) -> Option<&mut Allocation> {
        self.allocations
            .iter_mut()
            .find(|held| held.client == client && !held.deleted)
    }

    /// What the TURN server does with a datagram of `client`'s, and its answer.
    fn at_the_server(&mut self, client: SocketAddr, data: &[u8]) -> Option<Vec<u8>> {
        if let Ok(frame) = ChannelData::parse_frame(data) {
            let held = self.allocation(client)?;
            let bound = held.channels.iter();
            let (_, peer) = *bound
                .into_iter()
                .find(|(number, _)| *number == frame.channel())?;
            let relayed = held.relayed;
            self.deliver(relayed, peer, frame.data());
            return None;
        }
        let message = Message::parse(data).ok()?;
        let peer = message.find(AttributeType::XOR_PEER_ADDRESS).map(xor_v4);
        if message.class() == Class::Indication {
            if let (Some(peer), Some(data)) = (peer, message.find(AttributeType::DATA)) {
                let relayed = self.allocation(client)?.relayed;
                self.deliver(relayed, peer, data);
            }
            return None;
        }
        if message.method() == method::ALLOCATE {
            return Some(self.allocated(client, &message));
        }
        let held = self.allocation(client)?;
        if message.method() == method::CHANNEL_BIND {
            let number = message.find(AttributeType::CHANNEL_NUMBER)?;
            let number = ChannelNumber::new(u16::from_be_bytes([number[0], number[1]]))?;
            held.channels.push((number, peer?));
        }
        if refresh_lifetime(data) == Some(0) {
            held.deleted = true;
        }
        answer(data)
    }

    /// An allocation of its own for `client`: the next port of the server's.
    fn allocated(&mut self, client: SocketAddr, request: &Message<'_>) -> Vec<u8> {
        let port = 50_000 + u16::try_from(self.allocations.len()).expect("a few");
        let relayed = SocketAddr::new(at(SERVER).ip(), port);
        self.allocations.push(Allocation {
            client,
            relayed,
            channels: Vec::new(),
            deleted: false,
        });
        let mut reply =
            MessageBuilder::new(Class::Success, request.method(), request.transaction_id());
        for (name, address) in [
            (AttributeType::XOR_RELAYED_ADDRESS, relayed),
            (AttributeType::XOR_MAPPED_ADDRESS, client),
        ] {
            reply.add_xor_address(name, address).expect("fits");
        }
        reply.add_u32(AttributeType::LIFETIME, 600).expect("fits");
        reply.add_fingerprint().expect("fits");
        reply.finish()
    }

    /// Hand a datagram over, unless one of its two sockets is gone.
    fn deliver(&mut self, from: SocketAddr, to: SocketAddr, data: &[u8]) {
        if self.dead.contains(&from) || self.dead.contains(&to) {
            return;
        }
        if to == at(SERVER) {
            if let Some(reply) = self.at_the_server(from, data) {
                self.deliver(to, from, &reply);
            }
            return;
        }
        let relayed = self.allocations.iter();
        if let Some(held) = relayed
            .into_iter()
            .find(|held| held.relayed == to && !held.deleted)
        {
            let client = held.client;
            let wrapped = held.wrapped(from, data);
            self.deliver(at(SERVER), client, &wrapped);
            return;
        }
        let reached = self.direct || from.ip() == at(SERVER).ip();
        let now = self.now;
        for end in &mut self.ends {
            if end.relays.holds(to) && end.relays.receive(to, from, data, now) {
                return;
            }
            if end.socket == to && reached {
                end.stack.engine.receive_early(to, from, data, now);
            }
        }
    }

    /// Run both ends for `span`, each speaking and playing what it hears.
    fn carry(&mut self, span: Duration) {
        self.sent.clear();
        let until = self.now + span;
        while self.now < until {
            let mut sent = Vec::new();
            for end in &mut self.ends {
                end.run(self.now, &mut sent);
            }
            for (from, to, data) in &sent {
                self.deliver(*from, *to, data);
            }
            self.sent.extend(sent);
            for end in &mut self.ends {
                end.play();
            }
            self.now += Duration::from_millis(20);
        }
    }

    /// Both ends hear each other, once there has been time to look for a path.
    fn assert_heard(&mut self) {
        self.carry(Duration::from_secs(3));
        self.assert_heard_now();
    }

    fn assert_heard_now(&mut self) {
        self.carry(Duration::from_millis(600));
        let heard = [CALLER, CALLEE].map(|end| self.ends[end].heard);
        let paths = [CALLER, CALLEE].map(|end| self.path(end));
        assert!(
            heard.iter().all(|level| *level > 4_000),
            "heard {heard:?} over {paths:?}: {:?}",
            self.failures()
        );
    }

    fn path(&mut self, end: usize) -> Option<(SocketAddr, SocketAddr)> {
        let (engine, _, call) = self.ends[end].parts();
        engine.session(call).expect("media").ice_path()
    }

    /// The network of `end`'s socket goes, and the application moves the call to `socket`.
    fn change(
        &mut self,
        end: usize,
        socket: SocketAddr,
        public: Option<SocketAddr>,
        relay: Option<Relay>,
    ) -> Result<(), MediaError> {
        let now = self.now;
        let (engine, agent, call) = self.ends[end].parts();
        match relay {
            Some(relay) => {
                engine.readdress_with_relay(agent, call, (socket, public), relay, now)?;
            }
            None => engine.readdress(agent, call, socket, public, now)?,
        }
        if self.ends[end].socket != socket {
            self.dead.push(self.ends[end].socket);
            self.ends[end].socket = socket;
        }
        Ok(())
    }

    /// Move `end` and carry the offer and its answer.
    fn moved(&mut self, end: usize, socket: SocketAddr) {
        self.change(end, socket, None, None)
            .expect("the offer goes");
        self.signal();
    }

    /// Both ends offered at once (RFC 3261 §14.1): carry what they say for as long as either may
    /// wait before it offers again.
    fn wait_out_the_crossing(&mut self) {
        for _ in 0..50 {
            self.signal();
            self.carry(Duration::from_millis(200));
            for end in &mut self.ends {
                end.stack.agent.handle_timeout(self.now);
            }
        }
    }

    /// Whether `end` was told that a change of its own was not made and will not be tried again.
    fn gave_up(&self, end: usize) -> bool {
        self.ends[end].stack.heard.iter().any(|event| {
            matches!(
                event,
                Event::Signalling(UaEvent::SessionChangeFailed { retry_in: None, .. })
            )
        })
    }

    fn hold(&mut self, end: usize) {
        let now = self.now;
        let (_, agent, call) = self.ends[end].parts();
        agent.hold(call, now).expect("a hold");
    }

    fn resume(&mut self, end: usize) {
        let now = self.now;
        let (_, agent, call) = self.ends[end].parts();
        agent.resume(call, now).expect("resumed");
    }

    fn restart(&mut self, end: usize) {
        let now = self.now;
        let (engine, agent, call) = self.ends[end].parts();
        engine
            .restart_ice(agent, call, now)
            .expect("the offer goes");
    }

    /// Refuse the offer waiting to leave `end`, which the far end never sees.
    fn refuse(&mut self, end: usize) {
        let now = self.now;
        let from = [callee_sip(), caller_sip()][end];
        let stack = &mut self.ends[end].stack;
        stack.drain(now, false);
        let offers = stack.outbound();
        let mut invites = offers.iter().filter(|sent| sent.starts_with(b"INVITE "));
        let refusal = refusal(invites.next().expect("a re-INVITE"));
        stack.deliver(refusal.as_bytes(), from, now);
        stack.drain(now, false);
        // its ACK
        stack.outbound();
    }

    /// The last change `end` made or answered: its own description and the far end's.
    fn described(&self, end: usize) -> (SessionDescription, SessionDescription) {
        let mut heard = self.ends[end].stack.heard.iter().rev();
        heard
            .find_map(|event| match event {
                Event::Signalling(UaEvent::SessionChanged {
                    local: Some(local),
                    remote: Some(remote),
                    ..
                }) => Some((parse(local).ok()?, parse(remote).ok()?)),
                _ => None,
            })
            .expect("a change")
    }

    /// The offer the call was placed with.
    fn first_offer(&self) -> SessionDescription {
        let callee = &self.ends[CALLEE].stack;
        callee.offer_received().expect("the first offer")
    }

    /// The `o=` version of the last description `end` wrote.
    fn version(&self, end: usize) -> u64 {
        let end = &self.ends[end];
        let call = end.call.expect("a call");
        end.stack.agent.session_version(call).expect("a call")
    }

    /// Whether `end` agreed on a description it numbered `version`.
    fn agreed_under(&self, end: usize, version: u64) -> bool {
        self.ends[end].stack.heard.iter().any(|event| {
            matches!(
                event,
                Event::Signalling(UaEvent::SessionChanged { local: Some(local), .. })
                    if parse(local).is_ok_and(|local| local.origin.version == version)
            )
        })
    }

    fn failures(&self) -> Vec<MediaError> {
        let events = self.ends.iter().flat_map(|end| end.stack.media_events());
        events
            .filter_map(|event| match event {
                MediaEvent::Failed(error) => Some(error.clone()),
                _ => None,
            })
            .collect()
    }
}

impl Allocation {
    /// What the server hands its client for a datagram `peer` sent to the relayed address.
    fn wrapped(&self, peer: SocketAddr, data: &[u8]) -> Vec<u8> {
        if let Some((number, _)) = self.channels.iter().find(|(_, bound)| *bound == peer) {
            let mut frame = Vec::new();
            ChannelData::encode(*number, data, Transport::Udp, &mut frame).expect("fits");
            return frame;
        }
        let id = TransactionId::new([7; 12]);
        let mut wrapped = MessageBuilder::new(Class::Indication, method::DATA, id);
        wrapped
            .add_xor_address(AttributeType::XOR_PEER_ADDRESS, peer)
            .expect("fits");
        wrapped.add(AttributeType::DATA, data).expect("fits");
        wrapped.finish()
    }
}

impl End {
    fn new(mut stack: Stack, socket: SocketAddr) -> Self {
        stack.agent.accept_trickle_ice(true);
        let relays = stack.engine.relays(at(SERVER), "alice", "correct horse");
        Self {
            stack,
            call: None,
            socket,
            relays,
            phase: 0,
            heard: 0,
        }
    }

    fn parts(&mut self) -> (&mut MediaEngine, &mut UserAgent, CallHandle) {
        let call = self.call.expect("a call");
        (&mut self.stack.engine, &mut self.stack.agent, call)
    }

    fn media(&self, relay: Option<Relay>) -> CallMedia {
        let catalog = self.stack.engine.catalog().clone();
        let media = CallMedia::new(catalog, MediaConfig::default());
        match relay {
            Some(relay) => media.relay(relay),
            None => media,
        }
    }

    /// Add what it has to send at `now`, and from which socket.
    fn run(&mut self, now: Instant, sent: &mut Vec<Sent>) {
        let call = self.call.expect("a call");
        let engine = &mut self.stack.engine;
        engine.handle_timeout(now);
        while let Some((_, to, data)) = engine.poll_transmit(now) {
            sent.push((self.socket, to, data));
        }
        if let Some(mut session) = engine.session(call) {
            let mut frame = vec![0_i16; session.frame_samples()];
            tone(&mut frame, session.sample_rate(), &mut self.phase);
            if let Some(datagram) = session.capture(&frame, now).expect("the frame encodes") {
                let (to, data) = (datagram.destination, datagram.payload.to_vec());
                sent.push((self.socket, to, data));
            }
        }
        while let Some(relay) = engine.poll_releasing_relay() {
            self.relays.see_off(relay);
        }
        self.relays.handle_timeout(now);
        while let Some(datagram) = self.relays.poll_transmit() {
            sent.push((datagram.local, datagram.destination, datagram.payload));
        }
        self.stack.drain(now, false);
    }

    fn play(&mut self) {
        let (engine, _, call) = self.parts();
        let mut session = engine.session(call).expect("media");
        let mut played = vec![0_i16; session.frame_samples()];
        session.playback(&mut played);
        drop(session);
        self.heard = loudness(&played);
    }
}

/// A 488 to `request`.
pub(crate) fn refusal(request: &[u8]) -> String {
    let text = String::from_utf8(request.to_vec()).expect("text");
    let echoed: Vec<&str> = text
        .split("\r\n")
        .filter(|line| {
            ["Via:", "From:", "To:", "Call-ID:", "CSeq:"]
                .iter()
                .any(|name| line.starts_with(name))
        })
        .collect();
    format!(
        "SIP/2.0 488 Not Acceptable Here\r\n{}\r\nContent-Length: 0\r\n\r\n",
        echoed.join("\r\n")
    )
}

/// `message` without the ICE of the description it carries.
fn without_ice(message: &[u8]) -> Vec<u8> {
    let body = message.windows(4).position(|end| end == b"\r\n\r\n");
    let body = body.map_or(&[][..], |end| &message[end + 4..]);
    if !body.starts_with(b"v=0") {
        return message.to_vec();
    }
    let kept: String = String::from_utf8_lossy(body)
        .split_inclusive("\r\n")
        .filter(|line| !line.starts_with("a=ice-") && !line.starts_with("a=candidate"))
        .collect();
    with_body(message, "application/sdp", &kept)
}

fn value(description: &SessionDescription, name: &str) -> Option<String> {
    let stream = one_stream(description);
    stream.attribute(name).and_then(|line| line.value.clone())
}

fn candidates(description: &SessionDescription) -> Vec<String> {
    let lines = one_stream(description).attributes.into_iter();
    lines
        .filter(|line| line.name == "candidate")
        .filter_map(|line| line.value)
        .collect()
}

/// Where a description says its audio is reached.
fn address(description: &SessionDescription) -> SocketAddr {
    let stream = one_stream(description);
    let connection = description.connection_of(&stream).expect("a connection");
    SocketAddr::new(connection.ip().expect("an address"), stream.port)
}

/// Whether `data` is a DTLS record.
#[cfg(feature = "dtls")]
fn is_record(data: &[u8]) -> bool {
    (20..=63).contains(&data[0])
}

/// A call without a relay at either end, on its path.
fn on_its_path(catalog: &CodecCatalog) -> Net {
    let mut net = Net::connected(catalog, catalog, [false; 2]);
    net.assert_heard();
    net
}

#[test]
fn a_call_that_runs_ice_follows_either_end_to_another_network() {
    for (end, other) in [(CALLER, callee_media()), (CALLEE, caller_media())] {
        let mut net = on_its_path(&catalog());
        let old = net.ends[end].socket;
        assert_eq!(net.path(end), Some((old, other)));

        net.change(end, second(), None, None)
            .expect("the offer goes");
        // nothing leaves for anyone before the far end has agreed to be checked (RFC 8445 §12.1)
        net.carry(Duration::from_secs(1));
        assert!(net.sent.iter().all(|(from, _, _)| *from != second()));
        net.signal();

        let (offer, answer) = net.described(end);
        assert_eq!(address(&offer), second());
        let named = candidates(&offer);
        assert_eq!(named.len(), 1, "{named:?}");
        assert!(named[0].contains("198.51.100.77 41000 typ host"));
        for description in [&offer, &answer] {
            assert!(value(description, "ice-ufrag").is_some());
        }

        net.assert_heard();
        assert_eq!(net.path(end), Some((second(), other)));
        assert_eq!(net.path(1 - end), Some((other, second())));
        assert_eq!(net.failures(), []);

        // and a hold afterwards repeats what is in force
        net.hold(end);
        net.signal();
        let (held, _) = net.described(end);
        assert_eq!(value(&held, "ice-ufrag"), value(&offer, "ice-ufrag"));
        assert_eq!(address(&held), second());
    }
}

/// RFC 8839 §4.4.1.1.1: a restart changes the fragment and the password, both.
#[test]
fn a_call_that_moves_draws_new_credentials() {
    let mut net = on_its_path(&catalog());
    let first = net.first_offer();
    net.moved(CALLER, second());
    let (offer, _) = net.described(CALLER);
    for name in ["ice-ufrag", "ice-pwd"] {
        assert_ne!(value(&offer, name), value(&first, name), "{name}");
    }
}

/// RFC 4568 §7.1.4: a stream described at another address starts under another master key.
#[test]
fn an_sdes_call_that_runs_ice_moves_under_a_new_key() {
    let mut net = on_its_path(&catalog().with_srtp(SrtpPolicy::Required));
    let first = net.first_offer();
    net.moved(CALLER, second());
    let (offer, _) = net.described(CALLER);
    let key = |description| {
        let line = value(description, "crypto").expect("a key");
        line.split("inline:").nth(1).expect("inline").to_owned()
    };
    assert_ne!(key(&offer), key(&first));
    net.assert_heard();
}

/// The checks have proved where the far end is, which is what a HelloVerifyRequest would ask for, so
/// a server under ICE answers the first ClientHello with its own flight (RFC 6347 §4.2.1).
#[cfg(feature = "dtls")]
#[test]
fn a_handshake_under_ice_asks_for_no_cookie() {
    const CLIENT_HELLO: u8 = 1;
    const HELLO_VERIFY_REQUEST: u8 = 3;
    let both = catalog().with_srtp(SrtpPolicy::DtlsRequired);
    let mut net = Net::connected(&both, &both, [false; 2]);
    let mut written = Vec::new();
    for _ in 0..50 {
        net.carry(Duration::from_millis(20));
        let records = net.sent.iter().filter(|(_, _, data)| is_record(data));
        // the type of a plaintext record's first handshake message
        let handshake = records.filter(|(_, _, data)| data[0] == 22 && data[3..5] == [0, 0]);
        written.extend(handshake.map(|(_, _, data)| data[13]));
    }
    net.assert_heard();
    written.retain(|kind| [CLIENT_HELLO, HELLO_VERIFY_REQUEST].contains(kind));
    assert_eq!(written, [CLIENT_HELLO]);
}

/// RFC 8842 §3.2: the association outlives the path it was made over.
#[cfg(feature = "dtls")]
#[test]
fn a_dtls_call_that_moves_keeps_its_association() {
    for end in [CALLER, CALLEE] {
        let mut net = on_its_path(&catalog().with_srtp(SrtpPolicy::DtlsRequired));
        let first = net.first_offer();
        net.moved(end, second());
        let (offer, _) = net.described(end);
        assert_eq!(value(&offer, "setup").as_deref(), Some("actpass"));
        if end == CALLER {
            assert_eq!(value(&offer, "fingerprint"), value(&first, "fingerprint"));
        }
        net.carry(Duration::from_secs(3));
        assert!(
            net.sent.iter().all(|(_, _, data)| !is_record(data)),
            "a second handshake"
        );
        net.assert_heard_now();
    }
}

/// A move in the middle of the handshake, which is finished over the new path.
#[cfg(feature = "dtls")]
#[test]
fn a_handshake_a_move_interrupts_is_finished_on_the_new_path() {
    let both = catalog().with_srtp(SrtpPolicy::DtlsRequired);
    let mut net = Net::connected(&both, &both, [false; 2]);
    let started = (0..200).any(|_| {
        net.carry(Duration::from_millis(20));
        net.sent.iter().any(|(_, _, data)| is_record(data))
    });
    assert!(started);
    net.moved(CALLER, second());
    net.assert_heard();
    assert_eq!(net.failures(), []);
}

/// No check has said where the far end is, so nothing that comes to the new socket is its record.
#[cfg(feature = "dtls")]
#[test]
fn a_strangers_records_are_nobodys_while_a_call_moves() {
    let mut net = on_its_path(&catalog().with_srtp(SrtpPolicy::DtlsRequired));
    net.change(CALLER, second(), None, None)
        .expect("the offer goes");
    let now = net.now;
    let (engine, _, _) = net.ends[CALLER].parts();
    for record in crate::tests::forged_records() {
        assert!(!engine.receive_early(second(), at("203.0.113.66:6666"), &record, now));
    }
    net.signal();
    net.assert_heard();
}

#[test]
fn a_call_that_moves_names_its_public_address_and_its_new_relay() {
    let mut net = Net::connected(&catalog(), &catalog(), [true, false]);
    net.assert_heard();
    let relay = net.allocate(CALLER, second());
    let public = at("203.0.113.9:61000");
    net.change(CALLER, second(), Some(public), Some(relay))
        .expect("the offer goes");
    net.signal();
    let (offer, _) = net.described(CALLER);
    assert_eq!(address(&offer), public);
    let named = candidates(&offer);
    for wanted in [
        "198.51.100.77 41000 typ host",
        "203.0.113.9 61000 typ srflx raddr 198.51.100.77 rport 41000",
        "198.51.100.9 50001 typ relay",
    ] {
        assert!(named.iter().any(|line| line.contains(wanted)), "{named:?}");
    }
    assert_eq!(named.len(), 3, "{named:?}");
    net.assert_heard();
}

/// The only path is through a relay of this end's, before the move and after it. The one left
/// behind is asked for back from its own socket, which reaches nothing any more, and is let go.
#[test]
fn a_call_behind_its_relay_moves_to_the_relay_of_its_new_socket() {
    let mut net = Net::connected(&catalog(), &catalog(), [true, false]);
    net.direct = false;
    net.assert_heard();
    let was = net.allocations[0].relayed;
    assert_eq!(net.path(CALLER), Some((was, callee_media())));

    let relay = net.allocate(CALLER, second());
    let relayed = net.allocations[1].relayed;
    net.change(CALLER, second(), None, Some(relay))
        .expect("the offer goes");
    net.signal();
    net.carry(Duration::from_millis(20));
    let asked =
        |(from, _, data): &Sent| *from == caller_media() && refresh_lifetime(data) == Some(0);
    assert!(net.sent.iter().any(asked));
    net.assert_heard();
    assert_eq!(net.path(CALLER), Some((relayed, callee_media())));
    assert_eq!(net.path(CALLEE), Some((callee_media(), relayed)));
    assert!(!net.allocations[1].deleted);

    // no answer can come, and nothing waits for one longer than a request lives
    assert!(net.ends[CALLER].relays.holds(caller_media()));
    net.carry(Duration::from_secs(40));
    assert!(!net.ends[CALLER].relays.holds(caller_media()));
    net.assert_heard_now();
}

/// A phone that keeps both networks for a moment gives the old relay back at once.
#[test]
fn a_relay_left_behind_goes_back_from_the_socket_it_is_on() {
    let mut net = Net::connected(&catalog(), &catalog(), [true, false]);
    net.direct = false;
    net.assert_heard();
    let relay = net.allocate(CALLER, second());
    net.change(CALLER, second(), None, Some(relay))
        .expect("the offer goes");
    net.dead.clear();
    net.signal();
    net.assert_heard();
    assert!(net.allocations[0].deleted);
    assert!(!net.allocations[1].deleted);
    assert!(!net.ends[CALLER].relays.holds(caller_media()));
}

/// The socket stays and its relay is on another server: the one left on the first server goes back.
/// On the same server the new allocation has the 5-tuple of the old one, and the deletion would be
/// taken for its own.
#[test]
fn a_call_given_a_relay_on_another_server_gives_the_first_one_back() {
    for (server, goes_back) in [("198.51.100.20:3478", true), (SERVER, false)] {
        // before ICE lets go of a relay it has no use for
        let mut net = Net::connected(&catalog(), &catalog(), [true, false]);
        net.carry(Duration::from_secs(1));
        let now = net.now;
        let engine = &mut net.ends[CALLER].stack.engine;
        let mut relays = engine.relays(at(server), "alice", "correct horse");
        relays.allocate(caller_media(), now);
        while let Some(request) = relays.poll_transmit() {
            let reply = answer(&request.payload).expect("an answer");
            assert!(relays.receive(caller_media(), request.destination, &reply, now));
        }
        let relay = relays.take(caller_media()).expect("the relay");
        net.change(CALLER, caller_media(), None, Some(relay))
            .expect("the offer goes");
        let left = net.ends[CALLER].stack.engine.poll_releasing_relay();
        assert_eq!(
            left.map(|relay| (relay.local(), relay.server())),
            goes_back.then(|| (caller_media(), at(SERVER))),
            "with its next one on {server}"
        );
    }
}

/// The far end is reached through its relay alone, from whichever socket the caller has.
#[test]
fn a_call_to_a_far_end_behind_its_relay_moves() {
    let mut net = Net::connected(&catalog(), &catalog(), [false, true]);
    net.direct = false;
    net.assert_heard();
    let relayed = net.allocations[0].relayed;
    assert_eq!(net.path(CALLER), Some((caller_media(), relayed)));
    net.moved(CALLER, second());
    net.assert_heard();
    assert_eq!(net.path(CALLER), Some((second(), relayed)));
    assert!(!net.allocations[0].deleted);
}

#[test]
fn a_refused_move_leaves_the_call_to_be_moved_again() {
    for policy in [SrtpPolicy::NotOffered, SrtpPolicy::Required] {
        let mut net = on_its_path(&catalog().with_srtp(policy));
        let first = net.first_offer();
        net.change(CALLER, second(), None, None)
            .expect("the offer goes");
        net.refuse(CALLER);
        net.carry(Duration::from_secs(1));

        // RFC 8839 §4.4: ICE is as the last answer left it, in whatever is described next
        net.hold(CALLER);
        net.signal();
        let (held, _) = net.described(CALLER);
        assert_eq!(value(&held, "ice-ufrag"), value(&first, "ice-ufrag"));
        net.resume(CALLER);
        net.signal();

        net.moved(CALLER, third());
        net.assert_heard();
        assert_eq!(net.path(CALLER), Some((third(), callee_media())));
        assert_eq!(net.failures(), []);
    }
}

/// Nobody has agreed to the socket yet, so it is offered again, by a move to it or by a restart.
#[test]
fn a_refused_move_is_offered_again_on_the_same_socket() {
    let keyed = catalog().with_srtp(SrtpPolicy::Required);
    for by_restart in [false, true] {
        let mut net = Net::connected(&keyed, &keyed, [true, false]);
        net.direct = false;
        net.assert_heard();
        let first = net.first_offer();
        let relay = net.allocate(CALLER, second());
        net.change(CALLER, second(), None, Some(relay))
            .expect("the offer goes");
        net.refuse(CALLER);
        net.carry(Duration::from_secs(1));

        if by_restart {
            net.restart(CALLER);
        } else {
            net.change(CALLER, second(), None, None)
                .expect("the offer goes");
        }
        net.signal();
        let (offer, _) = net.described(CALLER);
        assert_eq!(address(&offer), second());
        assert_ne!(value(&offer, "crypto"), value(&first, "crypto"));
        let named = candidates(&offer);
        let relayed = |line: &String| line.contains("50001 typ relay");
        assert!(named.iter().any(relayed), "{named:?}");
        net.assert_heard();
        assert!(!net.allocations[1].deleted);
    }
}

/// One offer at a time: the second move waits for the first one's answer, and its relay comes back
/// live for it.
#[test]
fn a_second_move_before_the_first_is_answered_goes_after_it() {
    let mut net = Net::connected(&catalog(), &catalog(), [true, false]);
    net.direct = false;
    net.assert_heard();
    let relay = net.allocate(CALLER, second());
    net.change(CALLER, second(), None, Some(relay))
        .expect("the offer goes");
    let relay = net.allocate(CALLER, third());
    let refused = net.change(CALLER, third(), None, Some(relay));
    assert_eq!(
        refused,
        Err(MediaError::Signalling(UaError::ChangeInProgress))
    );
    let (engine, _, _) = net.ends[CALLER].parts();
    let relay = engine.poll_returned_relay().expect("the relay comes back");
    assert_eq!(relay.local(), third());

    // the first is dead already when it is answered
    net.dead.push(second());
    net.signal();
    net.carry(Duration::from_secs(1));
    net.change(CALLER, third(), None, Some(relay))
        .expect("the offer goes");
    net.signal();
    net.assert_heard();
    let relayed = net.allocations[2].relayed;
    assert_eq!(net.path(CALLER), Some((relayed, callee_media())));
    assert!(!net.allocations[2].deleted);
}

/// RFC 3261 §14.1: both ends change the session at once. The offer goes again by itself, or, where
/// the far end's was agreed in between, comes back for the application to make anew.
#[test]
fn a_move_that_meets_the_far_ends_own_change_is_made_in_the_end() {
    let mut net = on_its_path(&catalog());
    net.change(CALLER, second(), None, None)
        .expect("the offer goes");
    net.hold(CALLEE);
    net.wait_out_the_crossing();
    if net.gave_up(CALLER) {
        net.moved(CALLER, second());
    }
    net.carry(Duration::from_secs(3));
    assert_eq!(net.path(CALLER), Some((second(), callee_media())));
    net.resume(CALLEE);
    net.signal();
    net.assert_heard();
}

/// The far end's change is a restart of its own, as an end makes that has lost the path this end
/// just left. Its offer is the one agreed, and this end's answer to it names the new socket: the
/// call is on its new path before this end's own offer has gone again, so the application is not
/// told the move was not made.
#[test]
fn a_move_that_meets_the_far_ends_restart_is_made_by_the_answer_to_it() {
    let mut net = on_its_path(&catalog());
    net.change(CALLER, second(), None, None)
        .expect("the offer goes");
    net.restart(CALLEE);
    net.wait_out_the_crossing();
    assert_eq!(net.path(CALLER), Some((second(), callee_media())));
    assert_eq!(net.path(CALLEE), Some((callee_media(), second())));
    net.assert_heard_now();
    // made, so neither offered again nor reported as not made
    assert!(!net.gave_up(CALLER));
    let (_, last) = net.described(CALLEE);
    assert_eq!(address(&last), second());
    net.assert_heard();
    assert_eq!(net.path(CALLER), Some((second(), callee_media())));
    assert_eq!(net.failures(), []);
}

/// RFC 3264 §8: a version stands for one description. The far end refused this end's offer and has
/// seen its version, so the answer to the far end's own goes under a higher one.
#[test]
fn an_answer_does_not_take_the_version_of_an_offer_that_was_refused() {
    let mut moved = on_its_path(&catalog());
    moved
        .change(CALLER, second(), None, None)
        .expect("the offer goes");
    let mut held = on_its_path(&catalog());
    held.hold(CALLER);
    for net in [&mut moved, &mut held] {
        let offered = net.version(CALLER);
        net.restart(CALLEE);
        net.wait_out_the_crossing();
        assert!(!net.agreed_under(CALLER, offered));
        assert!(net.version(CALLER) > offered);
    }
}

/// The move is over once it is agreed. A change of codecs that later meets the far end's restart is
/// not made by the answer to it, though that names the same socket: the application is told.
#[test]
fn a_change_after_a_move_is_not_taken_for_the_move() {
    let mut net = on_its_path(&catalog());
    net.moved(CALLER, second());
    net.assert_heard();
    let now = net.now;
    let (engine, agent, call) = net.ends[CALLER].parts();
    engine
        .change_codecs(agent, call, &["PCMU"], now)
        .expect("the offer goes");
    net.restart(CALLEE);
    net.wait_out_the_crossing();
    let (_, last) = net.described(CALLEE);
    assert_eq!(address(&last), second());
    assert!(
        net.gave_up(CALLER) || net.described(CALLER).0.media[0].formats == ["0"],
        "the change was neither made nor reported"
    );
    net.assert_heard();
}

/// The far end offers a change of its own after refusing this end's move. It is answered by the
/// address and the credentials it knows, and a restart by the new ones.
#[test]
fn an_offer_of_the_far_ends_after_a_refused_move_is_answered_in_its_own_terms() {
    let mut net = on_its_path(&catalog().with_srtp(SrtpPolicy::Required));
    let first = net.first_offer();
    net.change(CALLER, second(), None, None)
        .expect("the offer goes");
    net.refuse(CALLER);
    let now = net.now;
    let (engine, agent, call) = net.ends[CALLEE].parts();
    engine
        .change_codecs(agent, call, &["PCMU"], now)
        .expect("the offer goes");
    net.signal();
    let (_, answer) = net.described(CALLEE);
    assert_eq!(address(&answer), caller_media());
    assert_eq!(value(&answer, "ice-ufrag"), value(&first, "ice-ufrag"));

    net.restart(CALLEE);
    net.signal();
    let (_, answer) = net.described(CALLEE);
    assert_eq!(address(&answer), second());
    assert_ne!(value(&answer, "ice-ufrag"), value(&first, "ice-ufrag"));
    net.assert_heard();
    assert_eq!(net.path(CALLER), Some((second(), callee_media())));
}

#[test]
fn a_held_call_moves_and_stays_held() {
    let mut net = on_its_path(&catalog());
    net.hold(CALLER);
    net.signal();
    net.moved(CALLER, second());
    let (offer, _) = net.described(CALLER);
    assert_eq!(one_stream(&offer).direction(), Some(Direction::SendOnly));
    net.carry(Duration::from_secs(2));
    assert_eq!(net.path(CALLER), Some((second(), callee_media())));
    net.resume(CALLER);
    net.signal();
    net.assert_heard();
}

/// The offer of a call that trickles lists every candidate of the new socket, and says that no more
/// come (RFC 8838 §13).
#[test]
fn a_call_that_trickles_moves_with_all_its_candidates_at_once() {
    for trickle in [IceTrickle::Half, IceTrickle::Full] {
        let mut net = on_its_path(&catalog().with_ice_trickle(trickle));
        net.moved(CALLER, second());
        let (offer, _) = net.described(CALLER);
        let options = value(&offer, "ice-options").expect("options");
        assert!(options.contains("trickle"), "{options}");
        assert!(one_stream(&offer).has_flag("end-of-candidates"));
        assert_eq!(value(&offer, "mid").as_deref(), Some("0"));
        let now = net.now;
        let (engine, agent, call) = net.ends[CALLER].parts();
        assert_eq!(
            engine.trickle_public_address(agent, call, at("203.0.113.9:61000"), now),
            Err(MediaError::NotTrickling)
        );
        net.assert_heard();
    }
}

#[cfg(any(feature = "ice-lite", feature = "headless"))]
#[test]
fn a_lite_end_moves_and_so_does_a_call_to_one() {
    let lite = catalog().with_ice(IcePolicy::Lite);
    for (end, other) in [(CALLEE, caller_media()), (CALLER, callee_media())] {
        let mut net = Net::connected(&catalog(), &lite, [false; 2]);
        net.assert_heard();
        net.moved(end, second());
        if end == CALLEE {
            let (offer, _) = net.described(CALLEE);
            assert!(offer.attributes.iter().any(|line| line.name == "ice-lite"));
            let named = candidates(&offer);
            assert_eq!(named.len(), 1, "RFC 8445 §5.2: {named:?}");
            assert!(named[0].contains("198.51.100.77 41000 typ host"));
        }
        net.assert_heard();
        assert_eq!(net.path(1 - end), Some((other, second())));
    }
}

/// A far end that answers the move with no ICE it can use: the call goes on by the two
/// descriptions, unless it requires ICE.
#[test]
fn a_move_answered_without_ice_goes_by_the_descriptions_unless_ice_is_required() {
    for policy in [IcePolicy::Offered, IcePolicy::Required] {
        let mut net = Net::connected(&catalog().with_ice(policy), &catalog(), [true, false]);
        net.assert_heard();
        let relay = net.allocate(CALLER, second());
        net.change(CALLER, second(), None, Some(relay))
            .expect("the offer goes");
        net.signal_through(|message| {
            if message.starts_with(b"SIP/2.0 200") {
                without_ice(message)
            } else {
                message.to_vec()
            }
        });
        net.carry(Duration::from_secs(1));
        let media = net.sent.iter().any(|(from, to, data)| {
            (*from, *to) == (second(), callee_media()) && data[0] & 0xc0 == 0x80
        });
        if policy == IcePolicy::Offered {
            assert_eq!(net.failures(), []);
            assert!(media, "to where the answer says");
            assert_eq!(net.path(CALLER), None);
        } else {
            assert_eq!(net.failures(), [MediaError::IceRequired]);
            assert!(!media, "nobody agreed to it");
            net.moved(CALLER, third());
            net.assert_heard();
        }
    }
}

/// `message` with RTCP on the port after the media's in the description it carries, a component of
/// its own with candidates of its own, as an Asterisk endpoint with ICE and without `rtcp_mux`
/// writes one.
fn without_mux(message: &[u8]) -> Vec<u8> {
    let body = message.windows(4).position(|end| end == b"\r\n\r\n");
    let body = body.map_or(&[][..], |end| &message[end + 4..]);
    if !body.starts_with(b"v=0") {
        return message.to_vec();
    }
    let kept: String = String::from_utf8_lossy(body)
        .split_inclusive("\r\n")
        .filter(|line| !line.starts_with("a=rtcp-mux"))
        .flat_map(|line| [Some(line.to_owned()), second_component(line)])
        .flatten()
        .collect();
    with_body(message, "application/sdp", &kept)
}

/// The RTCP candidate beside the media's that `line` is, if it is one (RFC 8839 §5.1).
fn second_component(line: &str) -> Option<String> {
    let mut fields: Vec<String> = line
        .strip_prefix("a=candidate:")?
        .split(' ')
        .map(str::to_owned)
        .collect();
    "2".clone_into(&mut fields[1]);
    fields[5] = (fields[5].parse::<u16>().ok()? + 1).to_string();
    Some(format!("a=candidate:{}", fields.join(" ")))
}

/// A far end that uses ICE and keeps RTCP on a port of its own would need a second component. The
/// call it offers is answered without ICE and heard at both ends, unless it requires ICE.
#[test]
fn an_offer_with_ice_and_rtcp_on_its_own_port_is_answered_without_ice() {
    for policy in [IcePolicy::Offered, IcePolicy::Required] {
        let mut net = Net::between(Pair::asymmetric(catalog(), catalog().with_ice(policy)));
        net.place(None);
        let now = net.now;
        net.ends[CALLER].stack.drain(now, false);
        let _ = net.ends[CALLEE].stack.account("bob", caller_sip());
        for invite in net.ends[CALLER].stack.outbound() {
            let callee = &mut net.ends[CALLEE].stack;
            callee.deliver(&without_mux(&invite), caller_sip(), now);
        }
        let callee = &mut net.ends[CALLEE];
        callee.stack.drain(now, false);
        callee.call = callee.stack.call();
        let media = callee.media(None);
        let (engine, agent, call) = callee.parts();
        engine
            .answer_with(agent, call, callee_media(), media, now)
            .expect("the answer goes");
        net.signal();
        if policy == IcePolicy::Offered {
            net.assert_heard();
            assert_eq!(net.failures(), []);
        } else {
            assert_eq!(net.failures(), [MediaError::IceNeedsRtcpMux]);
        }
    }
}

/// The same far end answering: its answer has ICE and no `a=rtcp-mux`, and the audio goes where
/// the answer says without waiting for a pair.
#[test]
fn an_answer_with_ice_and_rtcp_on_its_own_port_gets_the_audio_without_ice() {
    for policy in [IcePolicy::Offered, IcePolicy::Required] {
        let mut net = Net::between(Pair::asymmetric(catalog().with_ice(policy), catalog()));
        net.place(None);
        let now = net.now;
        net.ends[CALLER].stack.drain(now, false);
        let _ = net.ends[CALLEE].stack.account("bob", caller_sip());
        for invite in net.ends[CALLER].stack.outbound() {
            net.ends[CALLEE].stack.deliver(&invite, caller_sip(), now);
        }
        let callee = &mut net.ends[CALLEE];
        callee.stack.drain(now, false);
        callee.call = callee.stack.call();
        let media = callee.media(None);
        let (engine, agent, call) = callee.parts();
        engine
            .answer_with(agent, call, callee_media(), media, now)
            .expect("the answer goes");
        net.signal_through(without_mux);
        if policy == IcePolicy::Required {
            assert_eq!(net.failures(), [MediaError::IceNeedsRtcpMux]);
            continue;
        }
        net.carry(Duration::from_secs(1));
        assert!(
            net.sent.iter().any(|(from, to, data)| {
                (*from, *to) == (caller_media(), callee_media()) && data[0] & 0xc0 == 0x80
            }),
            "to where the answer says"
        );
        assert_eq!(net.failures(), []);
        assert_eq!(net.path(CALLER), None);
    }
}

/// The far end's party changes for one that keeps RTCP on a port of its own, and its next offer has
/// ICE and no `a=rtcp-mux`. The answer says nothing of ICE, so the far end checks no pair and the
/// audio goes where the descriptions say; a call that requires ICE refuses the offer and stays on
/// the pair it has.
#[test]
fn an_offer_that_puts_rtcp_on_its_own_port_takes_a_running_call_off_ice() {
    for policy in [IcePolicy::Offered, IcePolicy::Required] {
        let mut net = on_its_path(&catalog().with_ice(policy));
        net.restart(CALLER);
        let now = net.now;
        for _ in 0..8 {
            for (from, source) in [(CALLER, caller_sip()), (CALLEE, callee_sip())] {
                net.ends[from].stack.drain(now, false);
                for message in net.ends[from].stack.outbound() {
                    let message = if message.starts_with(b"INVITE ") {
                        without_mux(&message)
                    } else {
                        message
                    };
                    net.ends[1 - from].stack.deliver(&message, source, now);
                }
            }
        }
        // longer than a pair lives without an answer (RFC 7675 §5.1)
        for _ in 0..60 {
            net.carry(Duration::from_secs(1));
        }
        if policy == IcePolicy::Offered {
            assert_eq!(net.failures(), []);
        } else {
            assert_eq!(net.failures(), [MediaError::IceNeedsRtcpMux]);
        }
        net.assert_heard();
    }
}

/// The move was refused, so the far end sent to the first socket until it restarted: the answer
/// is the first description to name the second one, and has a master key of its own (RFC 4568
/// §7.1.4).
#[test]
fn an_answer_that_first_names_the_new_socket_has_a_new_key() {
    let mut net = on_its_path(&catalog().with_srtp(SrtpPolicy::Required));
    let key = |described: &SessionDescription| value(described, "crypto");
    let first = net.first_offer();
    net.change(CALLER, second(), None, None)
        .expect("the offer goes");
    net.refuse(CALLER);
    net.restart(CALLEE);
    net.signal();
    let (moved, _) = net.described(CALLER);
    assert_eq!(address(&moved), second());
    assert_ne!(key(&moved), key(&first));
    net.assert_heard();

    // and keeps it while it stays there
    net.restart(CALLEE);
    net.signal();
    let (stayed, _) = net.described(CALLER);
    assert_eq!(key(&stayed), key(&moved));
    net.assert_heard();
}

#[test]
fn both_ends_move_one_after_the_other() {
    let mut net = on_its_path(&catalog());
    net.moved(CALLER, second());
    net.moved(CALLEE, third());
    net.assert_heard();
    assert_eq!(net.path(CALLER), Some((second(), third())));
}

/// A call that has no answer yet has described its first socket to every phone it rings.
#[test]
fn a_call_that_is_not_answered_yet_does_not_move() {
    let mut pair = Pair::new(catalog());
    let account = pair.caller.account("alice", callee_sip());
    let to = OutgoingCall::new(uri("sip:bob@example.com")).to_address(TransportId(1), callee_sip());
    let now = pair.now;
    let Stack { engine, agent, .. } = &mut pair.caller;
    let call = engine
        .place(agent, account, to, caller_media(), now)
        .expect("the INVITE goes");
    let refused = engine.readdress(agent, call, second(), None, now);
    assert_eq!(
        refused,
        Err(MediaError::Signalling(UaError::CannotRenegotiate))
    );
    assert!(engine.describes(caller_media()));
}
