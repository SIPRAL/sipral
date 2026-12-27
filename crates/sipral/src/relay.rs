// SPDX-License-Identifier: AGPL-3.0-only OR LicenseRef-Sipral-Commercial
// Copyright (c) 2026 Sipral

//! A relay on a TURN server (RFC 8656), allocated from a media socket before the call and handed to
//! it as its relayed ICE candidate.
//!
//! The last resort of `docs/06-nat.md`, for ends whose NATs or networks block everything but one
//! server. The call's full ICE agent uses it only when nothing cheaper answers (RFC 8445 §5.1.2.2
//! gives relayed candidates the lowest type preference).
//!
//! # Why the application allocates
//!
//! An Allocate takes two round trips (a bare request, then a 401 with realm and nonce, RFC 8489
//! §9.2). Doing it inside the call would make offers two-pass in both the Rust API and the C ABI.
//! So, like [`Mappings`](crate::Mappings): call [`Relays::allocate`] when the socket is bound, send
//! what [`Relays::poll_transmit`] returns, hand in what arrives, and give [`Relays::take`]'s result
//! to [`CallMedia::relay`](crate::CallMedia::relay).
//!
//! # Over TCP or TLS
//!
//! Where UDP is blocked, [`Relays::over`] reaches the server over TCP or TLS (RFC 8656 §3.1); the
//! relay still uses UDP toward the peer. The application opens one connection per media socket (the
//! server identifies the allocation by it, §3.2), and for TLS checks the certificate with the
//! platform stack as for SIP. Output is written on that connection in order
//! ([`RelayDatagram::transport`]), input goes to [`Relays::receive_stream`] in any chunking, and a
//! closed connection is [`Relays::stream_closed`], which loses the relay.
//!
//! Once taken, the allocation belongs to the call's agent: it installs permissions, binds a channel
//! (4 bytes of ChannelData against 36 for a Send indication), keeps the NAT binding alive,
//! refreshes the allocation, releases it 3 s after ICE picks a pair without it (RFC 8445 §8.3.1),
//! and releases it when the call ends with a zero-lifetime Refresh among the farewells
//! ([`MediaEngine::poll_farewell`](crate::MediaEngine::poll_farewell)). A peer without ICE never
//! uses it, and it is released the same way.
//!
//! # The credential
//!
//! TURN uses a long-term credential (RFC 8489 §9.2). The password never appears in `Debug`, and it
//! and its derived key are overwritten on drop, with the best effort `sipral-nat`'s `Password`
//! documents (a volatile write would need `unsafe`).

use std::collections::{BTreeMap, VecDeque};
use std::net::SocketAddr;
use std::time::{Duration, Instant};

use sipral_core::auth::KeySource;
use sipral_nat::stun::{
    Class, LongTermCredentials, Message, MessageBuilder, Method, TransactionId,
};
use sipral_nat::turn::{Event, FrameError, Input, Transport, TurnClient, TurnConfig, TurnError};

/// Binding indication interval for a socket holding an allocation while it waits for its call.
///
/// The allocation lasts ten minutes and is refreshed a minute early, but most home routers drop the
/// NAT binding after 30 s, and then the server answers 437 (RFC 8656 §7.4). 25 s, as in
/// [`Mappings`](crate::Mappings).
const KEEPALIVE: Duration = Duration::from_secs(25);

/// How many events wait for [`Relays::poll_event`] before the oldest is dropped. An application
/// that asks [`Relays::holds`] and [`Relays::take`] instead of reading them would otherwise keep
/// one for every allocation, a call's worth each, for the life of the process.
const EVENTS_KEPT: usize = 256;

/// How long a server has to answer each of an allocation's requests, as long as
/// [`Mappings`](crate::Mappings) gives a STUN server. RFC 8489 §6.2.1's 39.5 s would hold the call
/// that waits for the relay that long, for a server that is not there. A later answer still has its
/// allocation given back.
const ALLOCATE_WITHIN: Duration = Duration::from_millis(5_500);

/// Queue `event`, dropping the oldest past [`EVENTS_KEPT`].
fn queue_event(events: &mut VecDeque<RelayEvent>, event: RelayEvent) {
    if events.len() >= EVENTS_KEPT {
        events.pop_front();
    }
    events.push_back(event);
}

/// What [`Relays`] learned about a socket.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum RelayEvent {
    /// The server allocated a relay for `local`; get it with [`Relays::take`].
    Allocated {
        /// The socket, as the application named it.
        local: SocketAddr,
        /// Where the server relays from: the address the call's relayed
        /// candidate names.
        relayed: SocketAddr,
        /// Where the server saw the socket from (XOR-MAPPED-ADDRESS), if it said. Never over TCP or
        /// TLS, where it saw the connection.
        mapped: Option<SocketAddr>,
    },
    /// No relay for `local`: refused, unanswered, or taken back by the server. A call on the socket
    /// goes without, and ICE uses the other candidates.
    Failed {
        /// The socket, as the application named it.
        local: SocketAddr,
        /// Why.
        failure: TurnError,
    },
}

/// A request for the TURN server, for the application's socket to send.
#[derive(Clone, Debug, PartialEq, Eq)]
#[non_exhaustive]
pub struct RelayDatagram {
    /// The socket to send it from: the one the allocation is for.
    pub local: SocketAddr,
    /// The TURN server.
    pub destination: SocketAddr,
    /// The request.
    pub payload: Vec<u8>,
    /// How it goes: [`Transport::Udp`] is a datagram from `local`; [`Transport::Tcp`] or
    /// [`Transport::Tls`] is bytes to write, in order, on `local`'s connection to `destination`
    /// ([`Relays::over`]).
    pub transport: Transport,
}

/// One socket's allocation, while it waits for its call.
struct Pending {
    client: TurnClient,
    /// When the next Binding indication goes out, once allocated.
    keepalive_at: Option<Instant>,
    /// When the server's answer is waited for no longer, until it allocates.
    give_up_at: Option<Instant>,
}

impl Pending {
    /// `client` with its Allocate just sent, or wanted again.
    fn asking(client: TurnClient, now: Instant) -> Self {
        Self {
            client,
            keepalive_at: None,
            give_up_at: now.checked_add(ALLOCATE_WITHIN),
        }
    }

    /// The server answered, and has as long again for what is asked next.
    fn answered(&mut self, now: Instant) {
        self.give_up_at = self
            .give_up_at
            .filter(|_| !self.client.is_allocated())
            .and_then(|_| now.checked_add(ALLOCATE_WITHIN));
    }

    fn due(&self, now: Instant) -> bool {
        self.deadlines().into_iter().flatten().any(|at| at <= now)
    }

    fn deadlines(&self) -> [Option<Instant>; 3] {
        [self.client.deadline(), self.keepalive_at, self.give_up_at]
    }
}

/// A socket's allocation on its way out: an Allocate still in flight when the socket was released,
/// or a zero-lifetime Refresh waiting for its answer.
struct Leaving {
    /// The server it is on, which is [`Relays::server`] unless the credential or server changed
    /// while a call held it.
    server: SocketAddr,
    client: TurnClient,
    /// Whether a request of its Allocate may have been lost, or was not sent when it fell due: one
    /// wanted again is then sent again.
    unasked: bool,
}

/// The relays allocated on one TURN server, one per media socket, until each is handed to its call.
///
/// Sans-I/O: `now` is passed in, the application's sockets do the I/O, and nothing reads a clock or
/// OS randomness.
pub struct Relays {
    server: SocketAddr,
    transport: Transport,
    credentials: LongTermCredentials,
    keys: KeySource,
    sockets: BTreeMap<SocketAddr, Pending>,
    /// Sockets released while their Allocate was in flight, and allocations given back whose
    /// zero-lifetime Refresh has no answer yet. The server may still allocate, or answer the
    /// deletion with a 438 that has to be answered under the new nonce (RFC 8656 §8.3), so each
    /// client stays until it is done ([`Relays::release`], [`Relays::see_off`]).
    leaving: BTreeMap<SocketAddr, Leaving>,
    /// Sockets asked for again while their old allocation was still being given back: the server
    /// knows an allocation by its 5-tuple (RFC 8656 §2.2), so the new Allocate waits, until the
    /// instant beside it.
    wanted: BTreeMap<SocketAddr, Option<Instant>>,
    outbox: VecDeque<RelayDatagram>,
    events: VecDeque<RelayEvent>,
}

impl Relays {
    /// Relays on the TURN server at `server`, authenticated as `username`/`password`, with
    /// transaction ids from `seed`.
    ///
    /// `seed` must be 32 cryptographically random bytes used for nothing else: a guessable id lets
    /// an off-path attacker forge an Allocate response naming its own relay.
    /// [`MediaEngine::relays`](crate::MediaEngine::relays) uses the engine's generator instead.
    #[must_use]
    pub fn new(server: SocketAddr, username: &str, password: &str, seed: [u8; 32]) -> Self {
        Self {
            server,
            transport: Transport::Udp,
            credentials: LongTermCredentials::new(username, password),
            keys: KeySource::new(seed),
            sockets: BTreeMap::new(),
            leaving: BTreeMap::new(),
            wanted: BTreeMap::new(),
            outbox: VecDeque::new(),
            events: VecDeque::new(),
        }
    }

    /// Reach the server over `transport` instead of UDP: TCP where UDP is blocked, TLS where one
    /// port is open or the certificate should be checked (RFC 8656 §3.1). The relay still uses UDP
    /// toward the peer.
    ///
    /// Call [`Relays::allocate`] for a socket only once its connection to [`Relays::server`] is
    /// open, and for TLS once the application's platform TLS has verified the certificate.
    #[must_use]
    pub const fn over(mut self, transport: Transport) -> Self {
        self.transport = transport;
        self
    }

    /// Allocate every relay from now on as `username`/`password`, in place of the credential
    /// [`Relays::new`] was given.
    ///
    /// For a credential that expires, such as the time-limited ones a TURN REST service hands out
    /// (coturn's `use-auth-secret`, where the user name carries the expiry): once it has expired
    /// the server refuses a new Allocate with 401, so hand in the next one before then.
    ///
    /// Only new allocations take it. An Allocate already sent, a relay waiting for its call and a
    /// relay a call holds keep the credential they were made with, because every request on an
    /// allocation must carry the user name that created it and a server answers another with 441
    /// (RFC 8656 §5). Nor do they need a new one: the server keeps honouring the allocation it
    /// made, and coturn keeps the original password for as long as the allocation is refreshed.
    pub fn set_credentials(&mut self, username: &str, password: &str) {
        self.credentials = LongTermCredentials::new(username, password);
    }

    /// The server every relay is allocated on.
    #[must_use]
    pub const fn server(&self) -> SocketAddr {
        self.server
    }

    /// How every relay reaches [`Relays::server`].
    #[must_use]
    pub const fn transport(&self) -> Transport {
        self.transport
    }

    /// Allocate a relay for `local`.
    ///
    /// No-op if it has one or is getting one. A server of the other address family is never asked:
    /// the socket gets [`RelayEvent::Failed`] at once with
    /// [`TurnError::AddressFamilyNotSupported`]. Over TCP or TLS, call only once `local`'s
    /// connection is open ([`Relays::over`]). A socket whose last allocation is still being given
    /// back asks once the server has answered that.
    pub fn allocate(&mut self, local: SocketAddr, now: Instant) {
        if self.sockets.contains_key(&local) {
            return;
        }
        match self.leaving.get(&local) {
            // a second Allocate from the same 5-tuple before the deletion is answered would be
            // refused as a mismatch (RFC 8656 §7.2)
            Some(leaving) if leaving.client.is_deleting() => {
                self.wanted
                    .entry(local)
                    .or_insert_with(|| now.checked_add(ALLOCATE_WITHIN));
                return;
            }
            // released while the Allocate was in flight and wanted again: reuse that request, for
            // the same reason
            Some(_) => {
                if let Some(mut leaving) = self.leaving.remove(&local) {
                    if leaving.unasked {
                        leaving.client.allocate_again(now);
                    }
                    self.sockets
                        .insert(local, Pending::asking(leaving.client, now));
                    self.drain(local, now);
                }
                return;
            }
            None => {}
        }
        if local.is_ipv4() != self.server.is_ipv4() {
            queue_event(
                &mut self.events,
                RelayEvent::Failed {
                    local,
                    failure: TurnError::AddressFamilyNotSupported,
                },
            );
            return;
        }
        let mut client = TurnClient::new(TurnConfig {
            transport: self.transport,
            credentials: Some(self.credentials.clone()),
            ..TurnConfig::default()
        });
        top_up(&mut self.keys, &mut client);
        match client.allocate(now) {
            Ok(()) => {
                self.sockets.insert(local, Pending::asking(client, now));
                self.drain(local, now);
            }
            // a fresh client only refuses a request too big for a message, e.g. a huge user name
            Err(_) => queue_event(
                &mut self.events,
                RelayEvent::Failed {
                    local,
                    failure: TurnError::Oversized,
                },
            ),
        }
    }

    /// Feed a datagram that arrived on `local` from `from`, and say whether it was the TURN
    /// server's; if so, pass it nowhere else.
    ///
    /// Before a call there is no peer permission, so anything from the server answers our requests.
    /// Binding responses are left alone: they answer [`Mappings`](crate::Mappings) when one server
    /// does both STUN and TURN (typical for coturn). So hand datagrams here first, then to
    /// `Mappings`.
    ///
    /// Over TCP or TLS nothing arrives as a datagram; use [`Relays::receive_stream`].
    pub fn receive(
        &mut self,
        local: SocketAddr,
        from: SocketAddr,
        data: &[u8],
        now: Instant,
    ) -> bool {
        if Message::parse(data).is_ok_and(|message| message.method() == Method::BINDING) {
            return false;
        }
        if self.leaving.get(&local).is_some_and(|leaving| {
            leaving.server == from && !leaving.client.transport().is_stream()
        }) {
            return self.receive_leaving(local, from, data, now);
        }
        if from != self.server || self.transport.is_stream() {
            return false;
        }
        let Some(pending) = self.sockets.get_mut(&local) else {
            return false;
        };
        top_up(&mut self.keys, &mut pending.client);
        let input = pending.client.handle_input(data, now);
        if input == Input::Foreign {
            return false;
        }
        pending.answered(now);
        self.drain(local, now);
        true
    }

    /// Feed bytes read off `local`'s TCP or TLS connection to the server ([`Relays::over`]), in any
    /// chunking. Messages are reassembled (RFC 8656 §12.5) and handled like [`Relays::receive`].
    ///
    /// `Ok(false)` when no relay here uses that connection (never allocated, taken by a call, or
    /// lost).
    ///
    /// # Errors
    ///
    /// Something neither STUN nor a channel message, or a STUN length not in whole words. A stream
    /// cannot resync, so the relay is lost ([`RelayEvent::Failed`] with
    /// [`TurnError::ConnectionLost`]) and the application closes the connection.
    pub fn receive_stream(
        &mut self,
        local: SocketAddr,
        bytes: &[u8],
        now: Instant,
    ) -> Result<bool, FrameError> {
        if !self.transport.is_stream() {
            return Ok(false);
        }
        if let Some(pending) = self.sockets.get_mut(&local) {
            pending.client.push_stream(bytes);
            let mut frame = Vec::new();
            loop {
                let Some(pending) = self.sockets.get_mut(&local) else {
                    return Ok(true);
                };
                top_up(&mut self.keys, &mut pending.client);
                let taken = pending.client.poll_stream(&mut frame, now);
                if matches!(&taken, Ok(Some(input)) if *input != Input::Foreign) {
                    pending.answered(now);
                }
                self.drain(local, now);
                match taken {
                    Ok(Some(_)) => {}
                    Ok(None) => return Ok(true),
                    Err(error) => return Err(error),
                }
            }
        }
        let Some(leaving) = self
            .leaving
            .get_mut(&local)
            .filter(|leaving| leaving.client.transport().is_stream())
        else {
            return Ok(false);
        };
        leaving.client.push_stream(bytes);
        let mut frame = Vec::new();
        loop {
            let Some(leaving) = self.leaving.get_mut(&local) else {
                return Ok(true);
            };
            top_up(&mut self.keys, &mut leaving.client);
            match leaving.client.poll_stream(&mut frame, now) {
                Ok(Some(Input::Foreign)) => {}
                Ok(Some(_)) => {
                    self.settle_leaving(local, now);
                }
                Ok(None) => return Ok(true),
                Err(error) => {
                    self.leaving.remove(&local);
                    return Err(error);
                }
            }
        }
    }

    /// `local`'s TCP or TLS connection to the server closed, and its relay went with it (RFC 8656
    /// §3.2). A socket waiting for or holding one gets [`RelayEvent::Failed`] with
    /// [`TurnError::ConnectionLost`], and calls on it go without; [`Relays::allocate`] on a new
    /// connection asks again. No-op otherwise.
    pub fn stream_closed(&mut self, local: SocketAddr, now: Instant) {
        if !self.transport.is_stream() {
            return;
        }
        self.leaving.remove(&local);
        if self.wanted.remove(&local).is_some() {
            queue_event(
                &mut self.events,
                RelayEvent::Failed {
                    local,
                    failure: TurnError::ConnectionLost,
                },
            );
        }
        if let Some(pending) = self.sockets.get_mut(&local) {
            pending.client.stream_closed();
            self.drain(local, now);
        }
    }

    /// The next request to send, from the socket it names. Drain after every [`Relays::allocate`],
    /// every datagram handed in and every [`Relays::poll_timeout`] deadline.
    pub fn poll_transmit(&mut self) -> Option<RelayDatagram> {
        self.outbox.pop_front()
    }

    /// The next thing learned. At most 256 wait; past that the oldest is dropped, so an application
    /// that asks [`Relays::holds`] instead holds a bounded queue.
    pub fn poll_event(&mut self) -> Option<RelayEvent> {
        self.events.pop_front()
    }

    /// When something is next due: a retransmission, a timeout, a refresh or a keepalive.
    #[must_use]
    pub fn poll_timeout(&self) -> Option<Instant> {
        let waiting = self.sockets.values().flat_map(Pending::deadlines);
        let leaving = self
            .leaving
            .values()
            .map(|leaving| leaving.client.deadline());
        let wanted = self.wanted.values().copied();
        waiting.chain(leaving).chain(wanted).flatten().min()
    }

    /// Take the passing of time.
    pub fn handle_timeout(&mut self, now: Instant) {
        let due: Vec<SocketAddr> = self
            .sockets
            .iter()
            .filter(|(_, pending)| pending.due(now))
            .map(|(local, _)| *local)
            .collect();
        for local in due {
            let Some(pending) = self.sockets.get_mut(&local) else {
                continue;
            };
            if pending.give_up_at.is_some_and(|at| at <= now) {
                self.release(local, now);
                self.given_up(local);
                continue;
            }
            top_up(&mut self.keys, &mut pending.client);
            if pending.client.deadline().is_some_and(|at| at <= now) {
                pending.client.handle_timeout(now);
            }
            if pending.keepalive_at.is_some_and(|at| at <= now) {
                pending.keepalive_at = now.checked_add(KEEPALIVE);
                if let Some(payload) = binding_indication(&mut self.keys) {
                    self.outbox.push_back(RelayDatagram {
                        local,
                        destination: self.server,
                        payload,
                        transport: self.transport,
                    });
                }
            }
            self.drain(local, now);
        }
        let due: Vec<SocketAddr> = self
            .wanted
            .iter()
            .filter(|(_, until)| until.is_some_and(|at| at <= now))
            .map(|(local, _)| *local)
            .collect();
        for local in due {
            self.wanted.remove(&local);
            self.given_up(local);
        }
        let due: Vec<SocketAddr> = self
            .leaving
            .iter()
            .filter(|(_, leaving)| leaving.client.deadline().is_some_and(|at| at <= now))
            .map(|(local, _)| *local)
            .collect();
        for local in due {
            let Some(leaving) = self.leaving.get_mut(&local) else {
                continue;
            };
            top_up(&mut self.keys, &mut leaving.client);
            leaving.client.handle_timeout(now);
            if leaving.client.is_deleting() {
                // a deletion is retransmitted like any request
                self.send_leaving(local);
                continue;
            }
            // a released socket's Allocate is not retransmitted; its answer is awaited only as
            // long as the transaction would have waited
            while leaving.client.poll_transmit().is_some() {
                leaving.unasked = true;
            }
            let closed = std::iter::from_fn(|| leaving.client.poll_event())
                .any(|event| matches!(event, Event::Closed(_)));
            if closed || leaving.client.deadline().is_none() {
                self.left(local, now);
            }
        }
    }

    /// The server did not answer `local` in time. What is left of its request stays to give a late
    /// allocation back, except on a connection: that closes now, the allocation with it (RFC 8656
    /// §3.2), and the next one must carry a request of its own.
    fn given_up(&mut self, local: SocketAddr) {
        if self.transport.is_stream() {
            self.leaving.remove(&local);
        } else if let Some(leaving) = self.leaving.get_mut(&local) {
            leaving.unasked = true;
        }
        queue_event(
            &mut self.events,
            RelayEvent::Failed {
                local,
                failure: TurnError::TimedOut,
            },
        );
    }

    /// Handle what the server said to a socket on its way out, and say whether it was the
    /// server's: the answer to a released socket's in-flight Allocate, or to a deletion.
    fn receive_leaving(
        &mut self,
        local: SocketAddr,
        from: SocketAddr,
        data: &[u8],
        now: Instant,
    ) -> bool {
        let Some(leaving) = self
            .leaving
            .get_mut(&local)
            .filter(|leaving| leaving.server == from && !leaving.client.transport().is_stream())
        else {
            return false;
        };
        top_up(&mut self.keys, &mut leaving.client);
        if leaving.client.handle_input(data, now) == Input::Foreign {
            return false;
        }
        self.settle_leaving(local, now);
        true
    }

    /// The server answered a socket on its way out. An Allocate's answer ends that client either
    /// way, since a refusal (401 included) allocated nothing, and an allocation it reports goes
    /// straight back; the answer to an earlier copy of a request already challenged leaves the one
    /// in flight waiting. A deletion stays until it is answered, sending again what a 438 asks for.
    fn settle_leaving(&mut self, local: SocketAddr, now: Instant) {
        let Some(leaving) = self.leaving.get_mut(&local) else {
            return;
        };
        if !leaving.client.is_deleting() {
            // what a refused Allocate would send next is not sent
            let mut refused = false;
            while leaving.client.poll_transmit().is_some() {
                refused = true;
            }
            if !refused && !leaving.client.is_allocated() && leaving.client.deadline().is_some() {
                return;
            }
        }
        if leaving.client.is_allocated() && !leaving.client.is_deleting() {
            top_up(&mut self.keys, &mut leaving.client);
            let _unallocated = leaving.client.delete(now);
        }
        if leaving.client.is_deleting() {
            self.send_leaving(local);
        } else {
            self.left(local, now);
        }
    }

    /// Queue what a client on its way out sends, and drop what it reports: nobody holds its relay.
    fn send_leaving(&mut self, local: SocketAddr) {
        let Some(leaving) = self.leaving.get_mut(&local) else {
            return;
        };
        let transport = leaving.client.transport();
        while let Some(payload) = leaving.client.poll_transmit() {
            self.outbox.push_back(RelayDatagram {
                local,
                destination: leaving.server,
                payload,
                transport,
            });
        }
        while leaving.client.poll_event().is_some() {}
    }

    /// `local` has nothing more on its way out: forget it, and ask for the relay it was asked for
    /// again meanwhile.
    fn left(&mut self, local: SocketAddr, now: Instant) {
        self.leaving.remove(&local);
        if self.wanted.remove(&local).is_some() {
            self.allocate(local, now);
        }
    }

    /// Whether `local` asked for a relay and has no answer yet.
    ///
    /// A call described now would go without it; the answer is usually two round trips away, and a
    /// server that does not answer is given up after 5.5 s.
    #[must_use]
    pub fn pending(&self, local: SocketAddr) -> bool {
        self.wanted.contains_key(&local)
            || self
                .sockets
                .get(&local)
                .is_some_and(|pending| !pending.client.is_allocated())
    }

    /// Whether a relay is in progress or held for `local` here: requested, allocated and waiting,
    /// released or given up before its answer, or given back and waiting for the server to say so. `false`
    /// after [`Relays::take`] until the call gives it back, and for sockets that never had one.
    ///
    /// While this holds, keep the socket open and hand in what arrives on it: closed earlier, a
    /// 438 to the deletion leaves the allocation to lapse at the end of its lifetime, up to ten
    /// minutes, instead of going at once.
    #[must_use]
    pub fn holds(&self, local: SocketAddr) -> bool {
        self.sockets.contains_key(&local)
            || self.leaving.contains_key(&local)
            || self.wanted.contains_key(&local)
    }

    /// The relay for `local`, for the call about to be placed, rung or answered there; `None`
    /// before the answer or without a relay. Once taken it is the call's, and nothing here sends
    /// for that socket again.
    pub fn take(&mut self, local: SocketAddr) -> Option<Relay> {
        if !self
            .sockets
            .get(&local)
            .is_some_and(|pending| pending.client.is_allocated())
        {
            return None;
        }
        let mut pending = self.sockets.remove(&local)?;
        top_up(&mut self.keys, &mut pending.client);
        Some(Relay {
            local,
            server: self.server,
            client: pending.client,
        })
    }

    /// Take back a relay from [`Relays::take`] whose call was never placed, for example one
    /// returned by [`MediaEngine::poll_returned_relay`](crate::MediaEngine::poll_returned_relay).
    /// It is kept alive as before and handed to the next call on its socket. If the socket already
    /// has another relay, or the relay is on a different server, it is released instead (a
    /// zero-lifetime Refresh from [`Relays::poll_transmit`]).
    pub fn put_back(&mut self, relay: Relay, now: Instant) {
        let Relay {
            local,
            server,
            mut client,
        } = relay;
        top_up(&mut self.keys, &mut client);
        if server != self.server
            || client.transport() != self.transport
            || self.sockets.contains_key(&local)
            || !client.is_allocated()
        {
            let _unallocated = client.delete(now);
            self.see_off_client(local, server, client);
            return;
        }
        self.sockets.insert(
            local,
            Pending {
                client,
                keepalive_at: now.checked_add(KEEPALIVE),
                give_up_at: None,
            },
        );
        self.drain(local, now);
    }

    /// Release `local`'s relay because the socket will carry no call: a zero-lifetime Refresh from
    /// [`Relays::poll_transmit`], followed until the server answers it ([`Relays::holds`]). If the
    /// Allocate is still in flight nothing more is sent, but its answer (handed in through
    /// [`Relays::receive`]) still releases any allocation; [`Relays::allocate`] before then reuses
    /// that request.
    pub fn release(&mut self, local: SocketAddr, now: Instant) {
        self.wanted.remove(&local);
        let Some(mut pending) = self.sockets.remove(&local) else {
            return;
        };
        if !pending.client.is_allocated() {
            if pending.client.deadline().is_some() {
                self.leaving.insert(
                    local,
                    Leaving {
                        server: self.server,
                        client: pending.client,
                        unasked: false,
                    },
                );
            }
            return;
        }
        top_up(&mut self.keys, &mut pending.client);
        let _unallocated = pending.client.delete(now);
        self.see_off_client(local, self.server, pending.client);
    }

    /// Follow a relay a call gave back, from
    /// [`MediaEngine::poll_releasing_relay`](crate::MediaEngine::poll_releasing_relay), until the
    /// server answers its deletion.
    ///
    /// The zero-lifetime Refresh already went among the call's farewells. The server may answer it
    /// with a 438, a nonce gone stale since the call's last request, and then the Refresh has to
    /// go again under the new nonce (RFC 8656 §8.3): that leaves through [`Relays::poll_transmit`].
    /// Hand in what arrives on the socket through [`Relays::receive`] or
    /// [`Relays::receive_stream`] while [`Relays::holds`] says so; usually one round trip, at most
    /// the 39.5 s a request waits (RFC 8489 §6.2.1).
    pub fn see_off(&mut self, relay: Relay) {
        let Relay {
            local,
            server,
            mut client,
        } = relay;
        top_up(&mut self.keys, &mut client);
        self.see_off_client(local, server, client);
    }

    /// Send what a client being given back queued, and keep it until its deletion is answered;
    /// what it reported was its holder's. One per socket: a second one on the same socket is sent
    /// and not followed.
    fn see_off_client(&mut self, local: SocketAddr, server: SocketAddr, mut client: TurnClient) {
        let transport = client.transport();
        while let Some(payload) = client.poll_transmit() {
            self.outbox.push_back(RelayDatagram {
                local,
                destination: server,
                payload,
                transport,
            });
        }
        if client.is_deleting() && !self.leaving.contains_key(&local) {
            while client.poll_event().is_some() {}
            self.leaving.insert(
                local,
                Leaving {
                    server,
                    client,
                    unasked: false,
                },
            );
        }
    }

    /// Send what a client queued and report what it said.
    fn drain(&mut self, local: SocketAddr, now: Instant) {
        let Some(pending) = self.sockets.get_mut(&local) else {
            return;
        };
        while let Some(payload) = pending.client.poll_transmit() {
            self.outbox.push_back(RelayDatagram {
                local,
                destination: self.server,
                payload,
                transport: self.transport,
            });
        }
        let mut closed = None;
        while let Some(event) = pending.client.poll_event() {
            match event {
                Event::Allocated {
                    relayed, mapped, ..
                } => {
                    pending.keepalive_at = now.checked_add(KEEPALIVE);
                    queue_event(
                        &mut self.events,
                        RelayEvent::Allocated {
                            local,
                            relayed,
                            mapped: mapped.filter(|_| !self.transport.is_stream()),
                        },
                    );
                }
                Event::Closed(failure) => closed = Some(failure),
                Event::AlsoAllocated { .. }
                | Event::FamilyRefused { .. }
                | Event::Refreshed { .. }
                | Event::PermissionInstalled { .. }
                | Event::PermissionFailed { .. }
                | Event::ChannelBound { .. }
                | Event::ChannelFailed { .. }
                | Event::Deleted => {}
            }
        }
        if let Some(failure) = closed {
            self.sockets.remove(&local);
            queue_event(&mut self.events, RelayEvent::Failed { local, failure });
        }
    }
}

/// Written by hand: the user name may appear (the server logs it too), the password never.
impl core::fmt::Debug for Relays {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        f.debug_struct("Relays")
            .field("server", &self.server)
            .field("transport", &self.transport)
            .field("sockets", &self.sockets.keys().collect::<Vec<_>>())
            .finish_non_exhaustive()
    }
}

/// A TURN allocation made from one media socket, on its way to a call.
///
/// Not `Clone`: two calls cannot share one relay.
pub struct Relay {
    local: SocketAddr,
    server: SocketAddr,
    client: TurnClient,
}

impl Relay {
    /// The media socket it was allocated from, and the only one it relays for; the server knows the
    /// allocation by that socket's source address.
    #[must_use]
    pub const fn local(&self) -> SocketAddr {
        self.local
    }

    /// The TURN server it is on.
    #[must_use]
    pub const fn server(&self) -> SocketAddr {
        self.server
    }

    /// How it reaches [`Relay::server`]: UDP from [`Relay::local`], or the TCP or TLS connection it
    /// was allocated on.
    #[must_use]
    pub const fn transport(&self) -> Transport {
        self.client.transport()
    }

    /// The relayed candidate's address. `None` only for an address-less allocation, which
    /// [`Relays::take`] never returns.
    #[must_use]
    pub fn relayed(&self) -> Option<SocketAddr> {
        self.client.relayed_addresses().first().copied()
    }

    /// Where the server saw the socket from, if it said; the same as a STUN answer. `None` over TCP
    /// or TLS, where it saw the connection, not the socket's datagrams.
    #[must_use]
    pub fn mapped(&self) -> Option<SocketAddr> {
        self.client
            .mapped_address()
            .filter(|_| !self.client.transport().is_stream())
    }

    /// The server and client, for the agent that takes over the allocation.
    pub(crate) fn into_parts(self) -> (SocketAddr, TurnClient) {
        (self.server, self.client)
    }

    /// Rebuild a relay from an agent that will never run: `client` on `server`, allocated from
    /// `local`.
    pub(crate) const fn from_parts(
        local: SocketAddr,
        server: SocketAddr,
        client: TurnClient,
    ) -> Self {
        Self {
            local,
            server,
            client,
        }
    }

    /// Release the allocation for a call that will not use it: the zero-lifetime Refresh to send to
    /// [`Relay::server`] from its socket.
    ///
    /// The relay stays for [`Relays::see_off`] while [`Relay::is_releasing`].
    pub(crate) fn release(&mut self, now: Instant) -> Vec<Vec<u8>> {
        let _unallocated = self.client.delete(now);
        let mut out = Vec::new();
        while let Some(payload) = self.client.poll_transmit() {
            out.push(payload);
        }
        out
    }

    /// Release the allocation of a call that left its socket. The Refresh stays queued in the
    /// client for [`Relays::see_off`], which knows the socket it goes from.
    pub(crate) fn ask_back(&mut self, keys: &mut KeySource, now: Instant) {
        top_up(keys, &mut self.client);
        let _unallocated = self.client.delete(now);
    }

    /// Whether its deletion has gone and has no answer yet.
    pub(crate) fn is_releasing(&self) -> bool {
        self.client.is_deleting()
    }
}

/// A relay whose call has yet to use it: refreshed, and its way to the server kept open.
#[cfg(feature = "video")]
#[derive(Debug)]
pub(crate) struct Kept {
    local: SocketAddr,
    relays: Relays,
}

#[cfg(feature = "video")]
impl Kept {
    pub(crate) fn new(relay: Relay, keys: &mut KeySource) -> Self {
        let Relay {
            local,
            server,
            client,
        } = relay;
        // the credential is the allocation's own, and nothing else is allocated here
        let mut relays = Relays::new(server, "", "", keys.block()).over(client.transport());
        relays.sockets.insert(
            local,
            Pending {
                client,
                keepalive_at: None,
                give_up_at: None,
            },
        );
        Self { local, relays }
    }

    /// The relay, unless its server has ended it.
    pub(crate) fn take(mut self) -> Option<Relay> {
        self.relays.take(self.local)
    }

    pub(crate) fn deadline(&self) -> Option<Instant> {
        self.relays.poll_timeout()
    }

    pub(crate) fn handle_timeout(&mut self, now: Instant) {
        if let Some(pending) = self.relays.sockets.get_mut(&self.local)
            && pending.keepalive_at.is_none()
        {
            pending.keepalive_at = now.checked_add(KEEPALIVE);
        }
        self.relays.handle_timeout(now);
    }

    pub(crate) fn poll_transmit(&mut self) -> Option<RelayDatagram> {
        self.relays.poll_transmit()
    }

    pub(crate) fn receive(
        &mut self,
        local: SocketAddr,
        from: SocketAddr,
        data: &[u8],
        now: Instant,
    ) -> bool {
        self.relays.receive(local, from, data, now)
    }

    /// As [`Relays::receive_stream`].
    ///
    /// # Errors
    ///
    /// As [`Relays::receive_stream`].
    pub(crate) fn receive_stream(
        &mut self,
        local: SocketAddr,
        bytes: &[u8],
        now: Instant,
    ) -> Result<bool, FrameError> {
        self.relays.receive_stream(local, bytes, now)
    }

    pub(crate) fn stream_closed(&mut self, local: SocketAddr, now: Instant) {
        self.relays.stream_closed(local, now);
    }
}

/// The addresses, and nothing of the credential or the key.
impl core::fmt::Debug for Relay {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        f.debug_struct("Relay")
            .field("local", &self.local)
            .field("server", &self.server)
            .field("transport", &self.transport())
            .field("relayed", &self.relayed())
            .field("mapped", &self.mapped())
            .finish_non_exhaustive()
    }
}

/// Keep a client's transaction id pool full from a cryptographic stream: two 12-byte ids per
/// 32-byte block.
fn top_up(keys: &mut KeySource, client: &mut TurnClient) {
    let mut wanted = client.transaction_ids_wanted();
    while wanted > 0 {
        let block = keys.block();
        for chunk in block.as_chunks::<12>().0.iter().take(wanted.min(2)) {
            let mut id = [0_u8; 12];
            id.copy_from_slice(chunk);
            client.supply_transaction_id(TransactionId::new(id));
            wanted -= 1;
        }
    }
}

/// The NAT keepalive toward the server. A Binding indication "MUST NOT utilize any authentication
/// mechanism. It SHOULD contain the FINGERPRINT attribute" (RFC 8445 §11), and needs no answer.
fn binding_indication(keys: &mut KeySource) -> Option<Vec<u8>> {
    let block = keys.block();
    let mut id = [0_u8; 12];
    id.copy_from_slice(block.get(..12)?);
    let mut builder =
        MessageBuilder::new(Class::Indication, Method::BINDING, TransactionId::new(id));
    builder.add_fingerprint().ok()?;
    Some(builder.finish())
}

#[cfg(test)]
pub(crate) mod tests {
    use std::net::SocketAddr;
    use std::time::{Duration, Instant};

    use sipral_nat::stun::{AttributeType, Class, Message, MessageBuilder, Method};
    use sipral_nat::turn::{FrameError, Transport, TurnError, method};

    use super::{ALLOCATE_WITHIN, RelayDatagram, RelayEvent, Relays};

    pub(crate) const SERVER: &str = "198.51.100.9:3478";
    const MEDIA: &str = "192.168.1.10:40000";
    pub(crate) const RELAYED: &str = "198.51.100.9:50000";
    pub(crate) const MAPPED: &str = "203.0.113.7:41002";

    fn at(text: &str) -> SocketAddr {
        text.parse().expect("an address")
    }

    fn drain(relays: &mut Relays) -> Vec<RelayDatagram> {
        let mut all = Vec::new();
        while let Some(datagram) = relays.poll_transmit() {
            all.push(datagram);
        }
        all
    }

    fn events(relays: &mut Relays) -> Vec<RelayEvent> {
        let mut all = Vec::new();
        while let Some(event) = relays.poll_event() {
            all.push(event);
        }
        all
    }

    /// The lifetime a Refresh asks for, or `None` for a message that is not
    /// one.
    pub(crate) fn refresh_lifetime(datagram: &[u8]) -> Option<u32> {
        let message = Message::parse(datagram).ok()?;
        if message.class() != Class::Request || message.method() != method::REFRESH {
            return None;
        }
        let value = message.find(AttributeType::LIFETIME)?;
        Some(u32::from_be_bytes(value.try_into().ok()?))
    }

    /// A credential-less TURN server's reply to any request: success, plus relayed and mapped
    /// addresses and ten minutes for an Allocate. The long-term exchange is tested in `sipral-nat`
    /// and the lab; here only routing is.
    pub(crate) fn answer(request: &[u8]) -> Option<Vec<u8>> {
        let message = Message::parse(request).ok()?;
        if message.class() != Class::Request {
            return None;
        }
        let mut builder =
            MessageBuilder::new(Class::Success, message.method(), message.transaction_id());
        if message.method() == method::ALLOCATE {
            builder
                .add_xor_address(AttributeType::XOR_RELAYED_ADDRESS, at(RELAYED))
                .ok()?;
            builder
                .add_xor_address(AttributeType::XOR_MAPPED_ADDRESS, at(MAPPED))
                .ok()?;
            builder.add_u32(AttributeType::LIFETIME, 600).ok()?;
        }
        if message.method() == method::REFRESH {
            let lifetime = message
                .find(AttributeType::LIFETIME)
                .and_then(|value| value.try_into().ok())
                .map_or(600, u32::from_be_bytes);
            builder.add_u32(AttributeType::LIFETIME, lifetime).ok()?;
        }
        builder.add_fingerprint().ok()?;
        Some(builder.finish())
    }

    fn allocated(now: Instant) -> Relays {
        let mut relays = Relays::new(at(SERVER), "alice", "correct horse", [5; 32]);
        relays.allocate(at(MEDIA), now);
        let requests = drain(&mut relays);
        assert_eq!(requests.len(), 1, "one Allocate");
        assert_eq!(requests[0].local, at(MEDIA));
        assert_eq!(requests[0].destination, at(SERVER));
        let reply = answer(&requests[0].payload).expect("an answer");
        assert!(relays.receive(at(MEDIA), at(SERVER), &reply, now));
        relays
    }

    #[test]
    fn an_allocation_is_reported_and_handed_to_the_call_once() {
        let now = Instant::now();
        let mut relays = allocated(now);
        assert_eq!(
            events(&mut relays),
            vec![RelayEvent::Allocated {
                local: at(MEDIA),
                relayed: at(RELAYED),
                mapped: Some(at(MAPPED)),
            }]
        );
        let relay = relays.take(at(MEDIA)).expect("the relay");
        assert_eq!(relay.relayed(), Some(at(RELAYED)));
        assert_eq!(relay.mapped(), Some(at(MAPPED)));
        assert_eq!(relay.server(), at(SERVER));
        // the call owns it now; nothing here sends for it
        assert!(relays.take(at(MEDIA)).is_none());
        assert_eq!(relays.poll_timeout(), None);
    }

    #[test]
    fn an_application_that_takes_relays_without_reading_events_holds_a_bounded_queue() {
        let now = Instant::now();
        let mut relays = Relays::new(at(SERVER), "alice", "correct horse", [5; 32]);
        let calls = u16::try_from(super::EVENTS_KEPT).expect("a port count") + 44;
        for call in 0..calls {
            let local = SocketAddr::new(at(MEDIA).ip(), 40_000 + 2 * call);
            relays.allocate(local, now);
            let requests = drain(&mut relays);
            let reply = answer(&requests[0].payload).expect("an answer");
            assert!(relays.receive(local, at(SERVER), &reply, now));
            // what such an application asks, before the call takes the relay
            assert!(relays.holds(local));
            assert!(relays.take(local).is_some());
        }
        let kept = events(&mut relays);
        assert_eq!(kept.len(), super::EVENTS_KEPT);
        assert_eq!(
            kept.first(),
            Some(&RelayEvent::Allocated {
                local: SocketAddr::new(at(MEDIA).ip(), 40_000 + 2 * 44),
                relayed: at(RELAYED),
                mapped: Some(at(MAPPED)),
            }),
            "the oldest were dropped first"
        );
    }

    /// An Allocate over TCP, its answer handed in `chunk` octets at a time.
    fn allocated_over_tcp(now: Instant, chunk: usize) -> Relays {
        let mut relays =
            Relays::new(at(SERVER), "alice", "correct horse", [13; 32]).over(Transport::Tcp);
        relays.allocate(at(MEDIA), now);
        let requests = drain(&mut relays);
        assert_eq!(requests.len(), 1, "one Allocate");
        assert_eq!(requests[0].transport, Transport::Tcp);
        assert_eq!(requests[0].destination, at(SERVER));
        let reply = answer(&requests[0].payload).expect("an answer");
        for piece in reply.chunks(chunk) {
            assert_eq!(relays.receive_stream(at(MEDIA), piece, now), Ok(true));
        }
        relays
    }

    #[test]
    fn an_allocation_over_tcp_arrives_in_whatever_pieces_and_names_no_mapping() {
        let now = Instant::now();
        for chunk in [1, 5, 13, 4096] {
            let mut relays = allocated_over_tcp(now, chunk);
            // the server saw the connection's mapping, not the socket's
            assert_eq!(
                events(&mut relays),
                vec![RelayEvent::Allocated {
                    local: at(MEDIA),
                    relayed: at(RELAYED),
                    mapped: None,
                }],
                "{chunk}"
            );
            let relay = relays.take(at(MEDIA)).expect("the relay");
            assert_eq!(relay.transport(), Transport::Tcp);
            assert_eq!(relay.mapped(), None);
        }
    }

    #[test]
    fn a_relay_over_tcp_keeps_its_binding_and_goes_back_on_the_connection() {
        let now = Instant::now();
        let mut relays = allocated_over_tcp(now, 64);
        let _ = events(&mut relays);
        let due = relays.poll_timeout().expect("a keepalive is due");
        relays.handle_timeout(due);
        let kept = drain(&mut relays);
        assert_eq!(kept.len(), 1);
        assert_eq!(kept[0].transport, Transport::Tcp);
        relays.release(at(MEDIA), due);
        let sent = drain(&mut relays);
        assert_eq!(sent.len(), 1);
        assert_eq!(refresh_lifetime(&sent[0].payload), Some(0));
        assert_eq!(sent[0].transport, Transport::Tcp);
    }

    #[test]
    fn a_datagram_from_the_server_is_not_the_answer_over_tcp() {
        let now = Instant::now();
        let mut relays =
            Relays::new(at(SERVER), "alice", "correct horse", [14; 32]).over(Transport::Tcp);
        relays.allocate(at(MEDIA), now);
        let request = drain(&mut relays).remove(0);
        let reply = answer(&request.payload).expect("an answer");
        assert!(!relays.receive(at(MEDIA), at(SERVER), &reply, now));
        assert!(relays.pending(at(MEDIA)), "still waiting on the connection");
    }

    #[test]
    fn a_closed_connection_fails_its_socket_and_asks_nothing_more() {
        let now = Instant::now();
        let mut relays =
            Relays::new(at(SERVER), "alice", "correct horse", [15; 32]).over(Transport::Tcp);
        relays.allocate(at(MEDIA), now);
        let _ = drain(&mut relays);
        relays.stream_closed(at(MEDIA), now);
        assert_eq!(
            events(&mut relays),
            vec![RelayEvent::Failed {
                local: at(MEDIA),
                failure: TurnError::ConnectionLost,
            }]
        );
        assert!(!relays.pending(at(MEDIA)));
        assert!(relays.take(at(MEDIA)).is_none());
        assert_eq!(relays.poll_timeout(), None);
        assert!(drain(&mut relays).is_empty());
        assert_eq!(
            relays.receive_stream(at(MEDIA), &[1, 1, 0, 0], now),
            Ok(false)
        );
    }

    #[test]
    fn a_connection_that_stops_making_sense_fails_its_socket() {
        let now = Instant::now();
        let mut relays = allocated_over_tcp(now, 64);
        let _ = events(&mut relays);
        assert_eq!(
            relays.receive_stream(at(MEDIA), &[22, 0xfe, 0xfd, 0], now),
            Err(FrameError::NotTurn(22))
        );
        assert_eq!(
            events(&mut relays),
            vec![RelayEvent::Failed {
                local: at(MEDIA),
                failure: TurnError::ConnectionLost,
            }]
        );
        assert!(relays.take(at(MEDIA)).is_none());
    }

    #[test]
    fn a_socket_released_over_tcp_before_its_answer_gives_back_what_the_answer_allocated() {
        let now = Instant::now();
        let mut relays =
            Relays::new(at(SERVER), "alice", "correct horse", [16; 32]).over(Transport::Tcp);
        relays.allocate(at(MEDIA), now);
        let request = drain(&mut relays).remove(0);
        relays.release(at(MEDIA), now);
        let reply = answer(&request.payload).expect("an answer");
        let (first, second) = reply.split_at(9);
        assert_eq!(relays.receive_stream(at(MEDIA), first, now), Ok(true));
        assert_eq!(relays.receive_stream(at(MEDIA), second, now), Ok(true));
        let sent = drain(&mut relays);
        assert_eq!(sent.len(), 1, "{sent:?}");
        assert_eq!(refresh_lifetime(&sent[0].payload), Some(0));
        assert_eq!(sent[0].transport, Transport::Tcp);
    }

    /// What a server that knows its users answers a bare Allocate with: 401, its realm and a
    /// nonce (RFC 8489 §9.2.4).
    fn challenge(request: &[u8]) -> Vec<u8> {
        let message = Message::parse(request).expect("STUN");
        let mut builder =
            MessageBuilder::new(Class::Error, message.method(), message.transaction_id());
        builder
            .add_error_code(401, b"Unauthorized")
            .expect("a code");
        builder
            .add(AttributeType::REALM, b"lab.sipral.test")
            .expect("a realm");
        builder
            .add(AttributeType::NONCE, b"0123456789abcdef")
            .expect("a nonce");
        builder.finish()
    }

    /// The user name `relays` answers the challenge to `local`'s bare Allocate with.
    fn answered_as(relays: &mut Relays, local: SocketAddr, now: Instant) -> Vec<u8> {
        relays.allocate(local, now);
        let bare = drain(relays);
        assert_eq!(bare.len(), 1, "one bare Allocate");
        let unsigned = Message::parse(&bare[0].payload).expect("STUN");
        assert_eq!(
            unsigned.username(),
            None,
            "the first Allocate carries no credential"
        );
        assert!(relays.receive(local, at(SERVER), &challenge(&bare[0].payload), now));
        let signed = drain(relays);
        assert_eq!(signed.len(), 1, "the Allocate again, signed");
        let message = Message::parse(&signed[0].payload).expect("STUN");
        assert_eq!(message.method(), method::ALLOCATE);
        message.username().expect("a USERNAME").to_vec()
    }

    #[test]
    fn a_new_credential_signs_the_next_allocation_and_leaves_one_in_flight_alone() {
        let now = Instant::now();
        let first = at(MEDIA);
        let second = SocketAddr::new(first.ip(), 40_002);
        let mut relays = Relays::new(at(SERVER), "1765000000:alice", "first", [5; 32]);
        relays.allocate(first, now);
        let bare = drain(&mut relays);
        // the credential expires while the first socket's Allocate waits for its challenge
        relays.set_credentials("1765086400:alice", "second");
        assert!(relays.receive(first, at(SERVER), &challenge(&bare[0].payload), now));
        let signed = drain(&mut relays);
        let message = Message::parse(&signed[0].payload).expect("STUN");
        assert_eq!(
            message.username(),
            Some(&b"1765000000:alice"[..]),
            "an Allocate already sent keeps the user name it was started with (RFC 8656 §5)"
        );
        assert_eq!(answered_as(&mut relays, second, now), b"1765086400:alice");
        assert!(!format!("{relays:?}").contains("second"));
    }

    #[test]
    fn the_password_is_in_no_debug() {
        let now = Instant::now();
        let mut relays = allocated(now);
        assert!(!format!("{relays:?}").contains("correct horse"));
        let relay = relays.take(at(MEDIA)).expect("the relay");
        let printed = format!("{relay:?}");
        assert!(!printed.contains("correct horse"), "{printed}");
        assert!(printed.contains(RELAYED), "{printed}");
    }

    #[test]
    fn a_socket_waiting_for_its_call_keeps_the_binding_towards_the_server_alive() {
        let now = Instant::now();
        let mut relays = allocated(now);
        let _ = events(&mut relays);
        let due = relays.poll_timeout().expect("a keepalive is due");
        assert_eq!(due, now + Duration::from_secs(25));
        relays.handle_timeout(due);
        let sent = drain(&mut relays);
        assert_eq!(sent.len(), 1);
        let message = Message::parse(&sent[0].payload).expect("STUN");
        assert_eq!(message.class(), Class::Indication);
        assert_eq!(message.method(), Method::BINDING);
        assert_eq!(sent[0].destination, at(SERVER));
    }

    #[test]
    fn a_relay_that_will_not_be_used_is_given_back() {
        let now = Instant::now();
        let mut relays = allocated(now);
        relays.release(at(MEDIA), now);
        let sent = drain(&mut relays);
        assert_eq!(sent.len(), 1);
        assert_eq!(refresh_lifetime(&sent[0].payload), Some(0));
        assert!(relays.take(at(MEDIA)).is_none());
    }

    #[test]
    fn a_relay_released_before_its_answer_is_given_back_when_the_answer_comes() {
        let now = Instant::now();
        let mut relays = Relays::new(at(SERVER), "alice", "correct horse", [10; 32]);
        relays.allocate(at(MEDIA), now);
        let request = drain(&mut relays).remove(0);
        relays.release(at(MEDIA), now);
        assert!(drain(&mut relays).is_empty(), "nothing allocated yet");

        let reply = answer(&request.payload).expect("an answer");
        assert!(relays.receive(at(MEDIA), at(SERVER), &reply, now));
        let sent = drain(&mut relays);
        assert_eq!(sent.len(), 1, "{sent:?}");
        assert_eq!(refresh_lifetime(&sent[0].payload), Some(0));
        assert_eq!(
            (sent[0].local, sent[0].destination),
            (at(MEDIA), at(SERVER))
        );
        assert!(
            events(&mut relays).is_empty(),
            "a socket let go hears nothing"
        );
        assert!(relays.take(at(MEDIA)).is_none());
        // the server's, so it goes nowhere else, but it gives nothing back twice
        let _repeated = relays.receive(at(MEDIA), at(SERVER), &reply, now);
        assert!(drain(&mut relays).is_empty(), "answered once");
        assert!(relays.holds(at(MEDIA)), "the deletion waits for its answer");
        let deleted = answer(&sent[0].payload).expect("an answer");
        assert!(relays.receive(at(MEDIA), at(SERVER), &deleted, now));
        assert!(!relays.holds(at(MEDIA)));
        assert_eq!(relays.poll_timeout(), None, "nothing left to wait for");
    }

    /// RFC 8489 §9.2.2's long-term key for `alice` and `correct horse` in [`REALM`]:
    /// MD5("alice:sipral.test:correct horse").
    const KEY: [u8; 16] = [
        0xb8, 0x4d, 0x80, 0xd8, 0x79, 0x94, 0xeb, 0xd5, 0xb1, 0x09, 0xb4, 0x10, 0xa0, 0x99, 0x9d,
        0xd1,
    ];
    const REALM: &[u8] = b"sipral.test";

    /// A 438 to `request` naming `nonce`: the nonce it carried went stale (RFC 8489 §9.2.5).
    fn stale(request: &[u8], nonce: &[u8]) -> Vec<u8> {
        let message = Message::parse(request).expect("a request");
        let mut builder =
            MessageBuilder::new(Class::Error, message.method(), message.transaction_id());
        builder.add_error_code(438, b"Stale Nonce").expect("room");
        builder.add(AttributeType::REALM, REALM).expect("room");
        builder.add(AttributeType::NONCE, nonce).expect("room");
        builder.finish()
    }

    /// The success to a deletion signed with [`KEY`], as a server answers once the client signs.
    fn signed_deletion(request: &[u8]) -> Vec<u8> {
        let message = Message::parse(request).expect("a request");
        let mut builder =
            MessageBuilder::new(Class::Success, message.method(), message.transaction_id());
        builder.add_u32(AttributeType::LIFETIME, 0).expect("room");
        builder.add_message_integrity(&KEY).expect("room");
        builder.finish()
    }

    /// Answer `deletion`, the Refresh that gave back `local`'s relay, with a 438, check it goes
    /// again from the same socket under the new nonce, and answer that.
    pub(crate) fn answer_stale_then_deleted(
        relays: &mut Relays,
        local: SocketAddr,
        deletion: &[u8],
        now: Instant,
    ) {
        assert_eq!(refresh_lifetime(deletion), Some(0));
        let refusal = stale(deletion, b"nonce-two");
        assert!(relays.receive(local, at(SERVER), &refusal, now));
        let again = drain(relays);
        assert_eq!(again.len(), 1, "the Refresh goes again: {again:?}");
        assert_eq!(refresh_lifetime(&again[0].payload), Some(0));
        let message = Message::parse(&again[0].payload).expect("a request");
        assert_eq!(message.nonce(), Some(&b"nonce-two"[..]));
        assert_eq!((again[0].local, again[0].destination), (local, at(SERVER)));
        assert!(relays.holds(local), "still waiting for the second answer");
        assert!(relays.receive(local, at(SERVER), &signed_deletion(&again[0].payload), now));
        assert!(!relays.holds(local), "the server let the allocation go");
        assert_eq!(relays.poll_timeout(), None);
        assert!(drain(relays).is_empty());
        assert!(events(relays).is_empty(), "a socket let go hears nothing");
    }

    #[test]
    fn a_deletion_answered_438_goes_again_under_the_new_nonce() {
        let now = Instant::now();
        let mut relays = allocated(now);
        let _ = events(&mut relays);
        relays.release(at(MEDIA), now);
        assert!(
            relays.holds(at(MEDIA)),
            "the socket stays open for the answer"
        );
        let sent = drain(&mut relays);
        assert_eq!(sent.len(), 1, "{sent:?}");
        assert_eq!(
            (sent[0].local, sent[0].destination),
            (at(MEDIA), at(SERVER))
        );
        answer_stale_then_deleted(&mut relays, at(MEDIA), &sent[0].payload, now);
    }

    #[test]
    fn a_relay_a_call_gave_back_is_followed_until_the_server_answers() {
        let now = Instant::now();
        let mut relays = allocated(now);
        let _ = events(&mut relays);
        let mut relay = relays.take(at(MEDIA)).expect("the relay");
        assert!(!relays.holds(at(MEDIA)), "the call holds it");
        // the call's farewell
        let farewell = relay.release(now);
        assert_eq!(farewell.len(), 1);
        assert!(relay.is_releasing());
        relays.see_off(relay);
        assert!(relays.holds(at(MEDIA)));
        assert!(
            drain(&mut relays).is_empty(),
            "the Refresh already went among the farewells"
        );
        answer_stale_then_deleted(&mut relays, at(MEDIA), &farewell[0], now);
    }

    #[test]
    fn a_socket_asked_for_again_while_its_relay_is_given_back_asks_once_that_is_answered() {
        let now = Instant::now();
        let mut relays = allocated(now);
        let _ = events(&mut relays);
        relays.release(at(MEDIA), now);
        let deletion = drain(&mut relays).remove(0);
        relays.allocate(at(MEDIA), now);
        assert!(
            drain(&mut relays).is_empty(),
            "an Allocate before the deletion is answered would be a mismatch"
        );
        assert!(relays.pending(at(MEDIA)));
        let deleted = answer(&deletion.payload).expect("an answer");
        assert!(relays.receive(at(MEDIA), at(SERVER), &deleted, now));
        let asked = drain(&mut relays);
        assert_eq!(asked.len(), 1, "{asked:?}");
        let message = Message::parse(&asked[0].payload).expect("a request");
        assert_eq!(message.method(), method::ALLOCATE);
        let reply = answer(&asked[0].payload).expect("an answer");
        assert!(relays.receive(at(MEDIA), at(SERVER), &reply, now));
        assert!(relays.take(at(MEDIA)).is_some(), "the new relay");
    }

    #[test]
    fn a_deletion_never_answered_goes_again_and_is_then_forgotten() {
        let mut now = Instant::now();
        let start = now;
        let mut relays = allocated(now);
        let _ = events(&mut relays);
        relays.release(at(MEDIA), now);
        assert_eq!(drain(&mut relays).len(), 1);
        let mut again = 0;
        let mut rounds = 0;
        while let Some(due) = relays.poll_timeout() {
            rounds += 1;
            assert!(rounds < 32, "still waiting at {:?}", due - now);
            now = due;
            relays.handle_timeout(now);
            for datagram in drain(&mut relays) {
                assert_eq!(refresh_lifetime(&datagram.payload), Some(0));
                again += 1;
            }
        }
        // RFC 8489 §6.2.1: seven sends in all, the last answer awaited 39.5 s from the first
        assert_eq!(again, 6);
        assert_eq!(now - start, Duration::from_millis(39_500));
        assert!(!relays.holds(at(MEDIA)));
        assert!(events(&mut relays).is_empty());
    }

    #[test]
    fn a_relay_released_and_never_answered_is_forgotten_without_asking_again() {
        let mut now = Instant::now();
        let mut relays = Relays::new(at(SERVER), "alice", "correct horse", [11; 32]);
        relays.allocate(at(MEDIA), now);
        let _ = drain(&mut relays);
        relays.release(at(MEDIA), now);
        let mut rounds = 0;
        while let Some(due) = relays.poll_timeout() {
            rounds += 1;
            assert!(rounds < 32, "still waiting at {:?}", due - now);
            now = due;
            relays.handle_timeout(now);
            assert!(drain(&mut relays).is_empty(), "the Allocate went again");
        }
        assert!(events(&mut relays).is_empty());
    }

    #[test]
    fn a_relay_released_and_wanted_again_before_its_answer_is_the_same_request() {
        let now = Instant::now();
        let mut relays = Relays::new(at(SERVER), "alice", "correct horse", [12; 32]);
        relays.allocate(at(MEDIA), now);
        let request = drain(&mut relays).remove(0);
        relays.release(at(MEDIA), now);
        relays.allocate(at(MEDIA), now);
        assert!(
            drain(&mut relays).is_empty(),
            "a second Allocate from the same socket would be a mismatch"
        );
        assert!(relays.pending(at(MEDIA)));
        let reply = answer(&request.payload).expect("an answer");
        assert!(relays.receive(at(MEDIA), at(SERVER), &reply, now));
        assert!(drain(&mut relays).is_empty(), "nothing given back");
        assert!(relays.take(at(MEDIA)).is_some(), "the socket's relay");
    }

    #[test]
    fn a_server_that_never_answers_is_a_failure_and_no_relay() {
        let start = Instant::now();
        let mut now = start;
        let mut relays = Relays::new(at(SERVER), "alice", "correct horse", [6; 32]);
        relays.allocate(at(MEDIA), now);
        let mut failed = None;
        for _ in 0..32 {
            let _ = drain(&mut relays);
            if let Some(RelayEvent::Failed { failure, .. }) = relays.poll_event() {
                failed = Some(failure);
                break;
            }
            let Some(due) = relays.poll_timeout() else {
                break;
            };
            now = due;
            relays.handle_timeout(now);
        }
        assert_eq!(failed, Some(TurnError::TimedOut));
        assert_eq!(now - start, ALLOCATE_WITHIN, "a call waits for this");
        assert!(relays.take(at(MEDIA)).is_none());
    }

    /// The server allocated all the same, and nobody would use it: it goes back when the answer
    /// comes, however late, instead of holding a port and a quota for ten minutes.
    #[test]
    fn an_answer_that_comes_after_the_wait_gives_its_allocation_back() {
        let start = Instant::now();
        let mut relays = Relays::new(at(SERVER), "alice", "correct horse", [6; 32]);
        relays.allocate(at(MEDIA), start);
        let request = drain(&mut relays).remove(0);
        relays.handle_timeout(start + ALLOCATE_WITHIN);
        assert_eq!(
            events(&mut relays),
            vec![RelayEvent::Failed {
                local: at(MEDIA),
                failure: TurnError::TimedOut,
            }]
        );
        assert!(!relays.pending(at(MEDIA)), "a call goes without it");
        assert!(relays.holds(at(MEDIA)), "the socket is still answered on");
        let _ = drain(&mut relays);
        let late = start + ALLOCATE_WITHIN + Duration::from_millis(100);
        let reply = answer(&request.payload).expect("an answer");
        assert!(relays.receive(at(MEDIA), at(SERVER), &reply, late));
        let back = drain(&mut relays);
        assert_eq!(back.len(), 1);
        assert_eq!(refresh_lifetime(&back[0].payload), Some(0));
        assert!(relays.take(at(MEDIA)).is_none());
    }

    /// The server is back when the relay is wanted again: it is asked then, not when the abandoned
    /// request's own schedule would have come round.
    #[test]
    fn a_relay_wanted_again_after_the_wait_is_asked_for_at_once() {
        let start = Instant::now();
        let mut relays = Relays::new(at(SERVER), "alice", "correct horse", [6; 32]);
        relays.allocate(at(MEDIA), start);
        let first = drain(&mut relays).remove(0);
        let again = start + Duration::from_secs(16);
        while let Some(due) = relays.poll_timeout().filter(|due| *due < again) {
            relays.handle_timeout(due);
        }
        let _ = (drain(&mut relays), events(&mut relays));
        relays.allocate(at(MEDIA), again);
        let asked = drain(&mut relays).remove(0);
        assert_eq!(
            asked.payload, first.payload,
            "another Allocate from the socket would be a mismatch"
        );
        let reply = answer(&asked.payload).expect("an answer");
        assert!(relays.receive(at(MEDIA), at(SERVER), &reply, again));
        assert!(relays.take(at(MEDIA)).is_some());
    }

    /// A retransmitted Allocate is challenged twice, and the second challenge comes after the wait:
    /// the signed request is still out, and what it allocates will have to go back.
    #[test]
    fn a_challenge_to_an_earlier_copy_does_not_forget_the_request_in_flight() {
        let start = Instant::now();
        let mut relays = Relays::new(at(SERVER), "alice", "correct horse", [6; 32]);
        relays.allocate(at(MEDIA), start);
        let first = drain(&mut relays).remove(0);
        let mut now = start + Duration::from_millis(600);
        relays.receive(at(MEDIA), at(SERVER), &challenge(&first.payload), now);
        assert_eq!(drain(&mut relays).len(), 1, "signed");
        now += ALLOCATE_WITHIN;
        relays.handle_timeout(now);
        let _ = drain(&mut relays);
        relays.receive(at(MEDIA), at(SERVER), &challenge(&first.payload), now);
        assert!(relays.holds(at(MEDIA)), "its answer is still to come");
    }

    /// The server has gone since: the call waits as long as for any other relay, not for the
    /// deletion to give up first.
    #[test]
    fn a_relay_wanted_behind_a_deletion_nobody_answers_fails_in_the_same_time() {
        let now = Instant::now();
        let mut relays = allocated(now);
        let _ = events(&mut relays);
        relays.release(at(MEDIA), now);
        relays.allocate(at(MEDIA), now);
        while let Some(due) = relays.poll_timeout().filter(|_| relays.pending(at(MEDIA))) {
            assert!(due <= now + ALLOCATE_WITHIN, "still waiting");
            relays.handle_timeout(due);
        }
        assert_eq!(
            events(&mut relays),
            vec![RelayEvent::Failed {
                local: at(MEDIA),
                failure: TurnError::TimedOut,
            }]
        );
        assert!(relays.holds(at(MEDIA)), "the deletion still goes on");
    }

    /// An allocation takes two requests, and the server has its time for each.
    #[test]
    fn a_challenge_gives_the_server_its_time_again() {
        let start = Instant::now();
        let mut relays = Relays::new(at(SERVER), "alice", "correct horse", [6; 32]);
        relays.allocate(at(MEDIA), start);
        let request = drain(&mut relays).remove(0);
        let slow = start + Duration::from_secs(5);
        assert!(relays.receive(at(MEDIA), at(SERVER), &challenge(&request.payload), slow));
        relays.handle_timeout(start + ALLOCATE_WITHIN);
        assert!(relays.pending(at(MEDIA)));
        relays.handle_timeout(slow + ALLOCATE_WITHIN);
        assert!(!relays.pending(at(MEDIA)));
    }

    #[test]
    fn a_socket_of_the_other_family_is_refused_without_asking() {
        let mut relays = Relays::new(at(SERVER), "alice", "correct horse", [7; 32]);
        relays.allocate(at("[2001:db8::1]:40000"), Instant::now());
        assert!(drain(&mut relays).is_empty());
        assert_eq!(
            events(&mut relays),
            vec![RelayEvent::Failed {
                local: at("[2001:db8::1]:40000"),
                failure: TurnError::AddressFamilyNotSupported,
            }]
        );
    }

    #[cfg(feature = "stun")]
    #[test]
    fn a_binding_answer_from_the_same_server_is_left_for_the_mappings() {
        let now = Instant::now();
        let mut relays = Relays::new(at(SERVER), "alice", "correct horse", [9; 32]);
        relays.allocate(at(MEDIA), now);
        assert!(relays.pending(at(MEDIA)));
        let _ = drain(&mut relays);
        let stun = crate::nat::tests::answer(
            &MessageBuilder::new(
                Class::Request,
                Method::BINDING,
                sipral_nat::stun::TransactionId::new([3; 12]),
            )
            .finish(),
            at(MAPPED),
        );
        assert!(!relays.receive(at(MEDIA), at(SERVER), &stun, now));
        assert!(
            relays.pending(at(MEDIA)),
            "still waiting for its own answer"
        );
    }

    #[test]
    fn only_the_server_is_believed() {
        let now = Instant::now();
        let mut relays = Relays::new(at(SERVER), "alice", "correct horse", [8; 32]);
        relays.allocate(at(MEDIA), now);
        let request = drain(&mut relays).remove(0);
        let reply = answer(&request.payload).expect("an answer");
        assert!(!relays.receive(at(MEDIA), at("198.51.100.66:3478"), &reply, now));
        assert!(events(&mut relays).is_empty());
    }
}
