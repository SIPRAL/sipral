// SPDX-License-Identifier: AGPL-3.0-only OR LicenseRef-Sipral-Commercial
// Copyright (c) 2026 Sipral

//! An account on a connection of its own, to its own server.
//!
//! One stack can hold an account registered over UDP with one PBX and
//! another over TLS with a second: every account names the transport its
//! requests go out on and the server they go to, and the calls it places
//! keep that flow for every request inside them, since a dialog keeps the
//! flow its INVITE went out on (`sipral_core::endpoint`'s resolve module).
//! What a connection adds is that it has to exist first, and that this crate
//! opens no socket. An account made with [`Account::on_stream`] says which
//! protocol its connection speaks, and this module asks the application for
//! one to the account's server — [`UaEvent::TransportWanted`], the event RFC
//! 3261 §18.1.1 already raises when a request outgrows a datagram — and
//! adopts whatever transport the application binds to that address, under
//! any number it likes.
//!
//! **When it asks.** When the account's REGISTER is about to go and no
//! connection to its server is bound, and for an account that never
//! registers, once when it is added. The REGISTER waits, as one waits for a
//! lookup; [`crate::oversize::STREAM_WAIT`] after the question it is given up
//! as unreachable and retried after the back-off any registration that found
//! nobody gets (RFC 5626 §4.5), and the retry asks again. A server located
//! by RFC 3263 with more than one address is not given up on: the REGISTER
//! goes at once to the next address (§4.3), and asks for a connection there,
//! when the wait runs out or the application says the connection could not
//! be opened ([`UserAgent::flow_unavailable`]). A connection that
//! closes or fails is asked for again at once: by a REGISTER for an account
//! that was registered over it, which nothing can reach until it registers
//! again (RFC 5626 §4.4.1), and directly for one that never registers.
//!
//! **What it adopts.** A transport of the account's protocol bound to the
//! account's server — connected to that address, or an unconnected one of
//! that protocol — whenever one is bound, so a connection the application
//! opened before the account was added is used as it stands.
//!
//! **Whose it is.** One TLS connection is checked against one name and one
//! pin and presents one client certificate, a [`StreamIdentity`], so
//! accounts whose server is at one address share a connection only when
//! their identities are the same: a multi-tenant PBX serves a SIP domain per
//! tenant from one address, and a certificate valid for one tenant's domain
//! says nothing of another's; a server that admits clients by certificate
//! takes what arrives on a connection as from the user its certificate
//! names. A
//! layer that opens connections asks which identities wait for one there
//! ([`UserAgent::stream_identities_wanted`]), opens one for each, and says
//! which it was checked against before binding it
//! ([`UserAgent::stream_opening`]); that connection then carries the
//! accounts of that identity alone, and an account of another asks for its
//! own, even with that one open. A connection bound with nothing said of it
//! is any account's, as the application checked it.
//!
//! [`Account::on_stream`]: crate::Account::on_stream

use std::net::SocketAddr;
use std::time::Instant;

use sipral_core::endpoint::{TransportId, TransportProtocol};
use sipral_core::msg::HostRef;
use sipral_core::pin::CertificatePin;

use crate::account::{Account, AccountId, NO_FLOW_YET};
use crate::agent::UserAgent;
use crate::event::{RegistrationState, UaEvent};
use crate::oversize::STREAM_WAIT;

/// What a TLS connection to an account's server is checked against, and
/// what it presents: the name the server's certificate must carry, the one
/// certificate trusted in place of a chain, and the tag of the client
/// certificate shown to the server.
///
/// An account's is the host of its [`Account::server`] when that is a name
/// (RFC 5922 §7.3: the domain the user configured, not the host SRV turned
/// it into), else none, which checks the address; its
/// [`Account::pinned_certificate`]; and its
/// [`Account::client_certificate_tag`], since a server that admits clients
/// by certificate (RFC 8446 §4.4.2) takes every request on a connection as
/// from the one that connection presented. On a protocol without TLS every
/// account has the same one, nothing.
///
/// [`Account::server`]: crate::Account::server
/// [`Account::pinned_certificate`]: crate::Account::pinned_certificate
/// [`Account::client_certificate_tag`]: crate::Account::client_certificate_tag
#[derive(Clone, Debug, Default, PartialEq, Eq, Hash)]
pub struct StreamIdentity {
    server_name: Option<Box<str>>,
    pin: Option<CertificatePin>,
    client_tag: Option<Box<str>>,
}

impl StreamIdentity {
    /// Checked against `server_name` (`None`: the address), pinned to `pin`
    /// when there is one, presenting the default client certificate. Names
    /// compare without regard to case.
    #[must_use]
    pub fn new(server_name: Option<&str>, pin: Option<CertificatePin>) -> Self {
        Self {
            server_name: server_name.map(|name| name.to_ascii_lowercase().into_boxed_str()),
            pin,
            client_tag: None,
        }
    }

    /// The same, presenting the client certificate `tag` tells apart
    /// ([`Account::tls_client_tag`]); `None` or empty for the default one.
    /// Tags compare exactly.
    ///
    /// [`Account::tls_client_tag`]: crate::Account::tls_client_tag
    #[must_use]
    pub fn with_client_tag(mut self, tag: Option<&str>) -> Self {
        self.client_tag = tag.filter(|tag| !tag.is_empty()).map(Box::from);
        self
    }

    /// The tag of the client certificate presented; `None` for the default
    /// one.
    #[must_use]
    pub fn client_tag(&self) -> Option<&str> {
        self.client_tag.as_deref()
    }

    /// The name the server's certificate must carry, lowercase; `None`
    /// checks the address.
    #[must_use]
    pub fn server_name(&self) -> Option<&str> {
        self.server_name.as_deref()
    }

    /// The one certificate trusted, if any.
    #[must_use]
    pub const fn pin(&self) -> Option<&CertificatePin> {
        self.pin.as_ref()
    }

    /// `account`'s, on its connection of `protocol`.
    fn of(account: &Account, protocol: TransportProtocol) -> Self {
        if !protocol.is_secure() {
            return Self::default();
        }
        let name = account
            .server
            .as_ref()
            .and_then(crate::Uri::sip)
            .and_then(|sip| match sip.host {
                HostRef::Name(name) => Some(name),
                HostRef::Ipv4(_) | HostRef::Ipv6(_) => None,
            });
        Self::new(name, account.tls_pin).with_client_tag(account.tls_client_tag.as_deref())
    }
}

/// A connection said to be checked against one identity
/// ([`UserAgent::stream_opening`]).
#[derive(Clone, Debug)]
pub(crate) struct Checked {
    protocol: TransportProtocol,
    destination: SocketAddr,
    identity: StreamIdentity,
}

impl Checked {
    /// Whether it is `account`'s kind of connection: of its protocol, to its
    /// server, checked against its identity.
    fn serves(&self, account: &Account) -> bool {
        account.own_stream == Some(self.protocol)
            && account.remote == self.destination
            && StreamIdentity::of(account, self.protocol) == self.identity
    }
}

/// Whether an account's requests can go now.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum Flow {
    /// On the transport it names, which is bound.
    Ready,
    /// A connection was asked for and has not been bound yet; wait until
    /// `until`.
    Asked { until: Instant },
    /// A connection was asked for [`STREAM_WAIT`] ago and none came.
    NotComing,
}

impl UserAgent {
    /// Where `account`'s requests stand: on a transport that is bound, or
    /// waiting for the connection it was made to have. Adopts a connection
    /// that is bound, and asks for one that is not.
    pub(crate) fn account_flow(&mut self, account: AccountId, now: Instant) -> Flow {
        let Some(config) = self.accounts.get(&account) else {
            return Flow::Ready;
        };
        let Some(protocol) = config.own_stream else {
            return Flow::Ready;
        };
        // a server still being looked up has no address to connect to; the
        // lookup is what this waits for first
        if !config.located {
            return Flow::Ready;
        }
        let server = config.remote;
        if let Some(found) = self.flow_for(account, protocol, server) {
            if let Some(config) = self.accounts.get_mut(&account) {
                config.transport = found;
            }
            self.flows_wanted.remove(&account);
            return Flow::Ready;
        }
        match self.flows_wanted.get(&account).copied() {
            Some(asked) if now < asked + STREAM_WAIT => Flow::Asked {
                until: asked + STREAM_WAIT,
            },
            Some(_) => {
                self.flows_wanted.remove(&account);
                Flow::NotComing
            }
            None => {
                self.flows_wanted.insert(account, now);
                self.events.push_back(UaEvent::TransportWanted {
                    protocol,
                    destination: server,
                    request_bytes: 0,
                    limit_bytes: 0,
                });
                Flow::Asked {
                    until: now + STREAM_WAIT,
                }
            }
        }
    }

    /// Whether an account on a connection of its own has asked for one that
    /// is not bound yet: what makes a connection that could not be opened
    /// news to this agent, beside [`UserAgent::wants_a_stream`]. The account
    /// goes on waiting for it as long as it would have; only the reason is
    /// the application's to hear.
    #[must_use]
    pub fn wants_a_flow(&self) -> bool {
        !self.flows_wanted.is_empty()
    }

    /// The connection a [`UaEvent::TransportWanted`] asked for could not be
    /// opened: the application tried and failed, which names no server.
    ///
    /// When every account waiting for a connection waits for the same
    /// server, it is that server's: each one's held REGISTER goes on at once,
    /// to the next address the server's lookup gave (RFC 3263 §4.3), or
    /// fails as unreachable and backs off when there is none, rather than
    /// waiting out [`STREAM_WAIT`] first. Accounts waiting for different
    /// servers each wait on, since the failure cannot say whose it was; so
    /// does an account that never registers, which asks again when its wait
    /// runs out.
    pub fn flow_unavailable(&mut self, now: Instant) {
        let waiting: Vec<(AccountId, SocketAddr)> = self
            .flows_wanted
            .keys()
            .filter_map(|id| self.accounts.get(id).map(|config| (*id, config.remote)))
            .collect();
        let Some(&(_, server)) = waiting.first() else {
            return;
        };
        if waiting.iter().any(|(_, remote)| *remote != server) {
            return;
        }
        self.give_up_flows(waiting.into_iter().map(|(account, _)| account), now);
    }

    /// The connection being opened under `transport` could not be opened.
    ///
    /// One said to be checked against an identity
    /// ([`UserAgent::stream_opening`]) was the accounts' of that identity
    /// waiting for a connection there, and only theirs go on as
    /// [`UserAgent::flow_unavailable`] has them go on: an account of another
    /// identity at the same server waits for its own. For a transport this
    /// agent was told nothing of, it is [`UserAgent::flow_unavailable`].
    pub fn flow_unavailable_on(&mut self, transport: TransportId, now: Instant) {
        let Some(checked) = self.streams_checked.remove(&transport) else {
            self.flow_unavailable(now);
            return;
        };
        let theirs: Vec<AccountId> = self
            .flows_wanted
            .keys()
            .copied()
            .filter(|id| {
                self.accounts
                    .get(id)
                    .is_some_and(|config| checked.serves(config))
            })
            .collect();
        self.give_up_flows(theirs.into_iter(), now);
    }

    /// The identities the accounts waiting for a connection of `protocol` to
    /// `destination` are to be checked against, each once, in the order they
    /// asked: one connection is opened for each, since one connection is
    /// checked against one name and one pin and presents one client
    /// certificate. Whether one is already on its
    /// way is the caller's to know.
    #[must_use]
    pub fn stream_identities_wanted(
        &self,
        protocol: TransportProtocol,
        destination: SocketAddr,
    ) -> Vec<StreamIdentity> {
        let mut waiting: Vec<(Instant, AccountId, StreamIdentity)> = self
            .flows_wanted
            .iter()
            .filter_map(|(id, asked)| {
                let config = self.accounts.get(id)?;
                (config.own_stream == Some(protocol) && config.remote == destination)
                    .then(|| (*asked, *id, StreamIdentity::of(config, protocol)))
            })
            .collect();
        waiting.sort_by_key(|(asked, id, _)| (*asked, *id));
        let mut identities: Vec<StreamIdentity> = Vec::new();
        for (_, _, identity) in waiting {
            if !identities.contains(&identity) {
                identities.push(identity);
            }
        }
        identities
    }

    /// A connection of `protocol` to `destination` is being opened, to be
    /// bound as `transport`, and checked against `identity`. Said before it
    /// is bound: once bound it carries the accounts of that identity alone,
    /// and an account of another asks for a connection of its own. A
    /// connection bound with nothing said of it is any account's, as the
    /// application checked it.
    ///
    /// Forgotten when it closes or fails, or when another is said to be
    /// opened for the same identity there before this one was bound.
    pub fn stream_opening(
        &mut self,
        transport: TransportId,
        protocol: TransportProtocol,
        destination: SocketAddr,
        identity: StreamIdentity,
    ) {
        self.streams_checked.retain(|id, checked| {
            self.endpoint.bound_transport(*id).is_some()
                || checked.protocol != protocol
                || checked.destination != destination
                || checked.identity != identity
        });
        self.streams_checked.insert(
            transport,
            Checked {
                protocol,
                destination,
                identity,
            },
        );
    }

    /// The bound transport `account`'s requests go on, to `server` over
    /// `protocol`: one opened for its identity, else one bound with nothing
    /// said of it, never one opened for another identity.
    fn flow_for(
        &self,
        account: AccountId,
        protocol: TransportProtocol,
        server: SocketAddr,
    ) -> Option<TransportId> {
        let config = self.accounts.get(&account)?;
        let opened = self
            .streams_checked
            .iter()
            .filter(|(id, checked)| {
                checked.serves(config)
                    && self
                        .endpoint
                        .bound_transport(**id)
                        .is_some_and(|(spoken, _)| spoken == protocol)
            })
            .map(|(id, _)| *id)
            .min();
        opened.or_else(|| {
            self.endpoint
                .transport_to(protocol, server)
                .filter(|found| !self.streams_checked.contains_key(found))
        })
    }

    /// Each of `accounts` whose REGISTER is held for its connection goes on
    /// without it: to the next address its server's lookup gave, or failed
    /// as unreachable.
    fn give_up_flows(&mut self, accounts: impl Iterator<Item = AccountId>, now: Instant) {
        let error = crate::UaError::Send(sipral_core::endpoint::SendError::NeedsStreamTransport);
        for account in accounts {
            let held = self.registrations.get(&account).is_some_and(|reg| {
                reg.transaction.is_none()
                    && (reg.unregistering
                        || matches!(
                            reg.state,
                            RegistrationState::Registering | RegistrationState::Retrying
                        ))
            });
            if !held {
                continue;
            }
            self.flows_wanted.remove(&account);
            self.register_unsent(account, &error, now);
        }
        self.drain(now);
    }

    /// A REGISTER for `account` that has to wait for its connection: held
    /// until the connection is bound or the wait runs out.
    pub(crate) fn register_waits_for_flow(
        &mut self,
        account: AccountId,
        unregistering: bool,
        now: Instant,
    ) -> Result<bool, crate::UaError> {
        match self.account_flow(account, now) {
            Flow::Ready => Ok(false),
            Flow::Asked { until } => {
                self.hold_register(account, unregistering);
                if let Some(reg) = self.registrations.get_mut(&account)
                    && reg.transaction.is_none()
                {
                    reg.due = Some(until);
                    if !unregistering {
                        reg.state = RegistrationState::Registering;
                    }
                }
                Ok(true)
            }
            Flow::NotComing => Err(crate::UaError::Send(
                sipral_core::endpoint::SendError::NeedsStreamTransport,
            )),
        }
    }

    /// A transport was bound: every account waiting for a connection to the
    /// address it reaches takes it, and a REGISTER that was waiting goes.
    pub(crate) fn adopt_flows(&mut self, now: Instant) {
        let waiting: Vec<AccountId> = self.flows_wanted.keys().copied().collect();
        for account in waiting {
            if self.account_flow(account, now) != Flow::Ready {
                continue;
            }
            let held = self.registrations.get(&account).is_some_and(|reg| {
                reg.transaction.is_none()
                    && (reg.unregistering
                        || matches!(
                            reg.state,
                            RegistrationState::Registering | RegistrationState::Retrying
                        ))
            });
            if held {
                let unregistering = self
                    .registrations
                    .get(&account)
                    .is_some_and(|reg| reg.unregistering);
                if let Err(error) = self.send_register(account, unregistering, now) {
                    self.register_unsent(account, &error, now);
                }
            }
        }
    }

    /// `account` was pointed at `transport` again ([`UserAgent::rebind`]),
    /// and at another server when `moved`: one on a connection of its own
    /// keeps a transport of its protocol to its server — `transport` when it
    /// is one, else whichever is bound there — or names none, and asks
    /// again, rather than taking a transport of another protocol.
    ///
    /// A connection already asked for, to the same server and not bound
    /// yet, is the one it waits for: forgetting the question would leave the
    /// REGISTER held for it to wait out [`STREAM_WAIT`] after the connection
    /// came, and the next REGISTER to ask a second time for a connection
    /// already on its way. A layer that rewrites the `Contact` once the
    /// server is located does it while that connection is being opened.
    pub(crate) fn keep_own_flow(
        &mut self,
        account: AccountId,
        transport: TransportId,
        moved: bool,
    ) {
        let Some(config) = self.accounts.get(&account) else {
            return;
        };
        let Some(protocol) = config.own_stream else {
            return;
        };
        let given = self
            .endpoint
            .bound_transport(transport)
            .is_some_and(|(spoken, _)| spoken == protocol);
        if given {
            return;
        }
        let kept = self
            .flow_for(account, protocol, config.remote)
            .unwrap_or(NO_FLOW_YET);
        if let Some(config) = self.accounts.get_mut(&account) {
            config.transport = kept;
        }
        let none = kept == NO_FLOW_YET;
        let on_its_way = !moved && self.flows_wanted.contains_key(&account);
        if none && !on_its_way {
            self.flows_wanted.remove(&account);
            self.flows_asked.remove(&account);
        }
    }

    /// A transport closed or failed: an account whose connection it was asks
    /// for another — at once when it never registers, and with its next
    /// REGISTER otherwise.
    pub(crate) fn flow_lost(&mut self, transport: TransportId) {
        self.streams_checked.remove(&transport);
        for (account, config) in &self.accounts {
            if config.own_stream.is_some() && config.transport == transport {
                self.flows_wanted.remove(account);
                self.flows_lost.push(*account);
            }
        }
    }

    /// Ask for the connection of every account that never registers and has
    /// none: once when it is added, and again when the one it had is lost.
    /// Run at the end of every round of work.
    pub(crate) fn settle_flows(&mut self, now: Instant) {
        let fresh: Vec<AccountId> = self
            .accounts
            .iter()
            .filter(|(id, config)| {
                config.own_stream.is_some()
                    && config.registrar.is_none()
                    && config.located
                    && (!self.flows_asked.contains(id) || self.flows_lost.contains(id))
            })
            .map(|(id, _)| *id)
            .collect();
        // a registered account whose connection went is reachable through
        // nothing until it registers again (RFC 5626 §4.4.1): at once, which
        // asks for a new connection and waits for it, rather than at the
        // next refresh, up to an hour later
        let unreachable: Vec<AccountId> = self
            .flows_lost
            .iter()
            .copied()
            .filter(|id| {
                self.accounts
                    .get(id)
                    .is_some_and(|config| config.registrar.is_some())
                    && self.registrations.get(id).is_some_and(|reg| {
                        reg.transaction.is_none()
                            && !reg.unregistering
                            && matches!(
                                reg.state,
                                RegistrationState::Registered
                                    | RegistrationState::Refreshing
                                    | RegistrationState::Restored
                            )
                    })
            })
            .collect();
        self.flows_lost.clear();
        for account in fresh {
            self.flows_asked.insert(account);
            let _ = self.account_flow(account, now);
        }
        for account in unreachable {
            if let Err(error) = self.send_register(account, false, now) {
                self.register_unsent(account, &error, now);
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use std::net::SocketAddr;
    use std::time::{Duration, Instant};

    use sipral_core::endpoint::{Input, TransportErrorKind, TransportId, TransportProtocol};
    use sipral_core::msg::{HeaderName, ParseMode, ParseScratch, parse};
    use sipral_core::pin::CertificatePin;

    use crate::account::{Account, AccountId};
    use crate::agent::UserAgent;
    use crate::call::OutgoingCall;
    use crate::event::{RegistrationState, UaEvent};
    use crate::{EndpointConfig, StreamIdentity, Uri};

    const UDP: TransportId = TransportId(1);
    const TLS: TransportId = TransportId(7);

    fn addr(text: &str) -> SocketAddr {
        text.parse().unwrap()
    }

    fn uri(text: &str) -> Uri {
        Uri::parse_str(text).unwrap()
    }

    fn local() -> SocketAddr {
        addr("192.0.2.1:5060")
    }

    fn tls_local() -> SocketAddr {
        addr("192.0.2.1:50123")
    }

    /// The PBX on UDP.
    fn first() -> SocketAddr {
        addr("198.51.100.10:5060")
    }

    /// The one on TLS.
    fn second() -> SocketAddr {
        addr("203.0.113.20:5061")
    }

    fn bound_udp(seed: u8, now: Instant) -> UserAgent {
        let mut agent = UserAgent::new(EndpointConfig::default(), [seed; 32]).unwrap();
        agent
            .receive(
                Input::TransportBound {
                    transport: UDP,
                    protocol: TransportProtocol::Udp,
                    local: local(),
                    remote: None,
                },
                now,
            )
            .unwrap();
        agent
    }

    fn bind_stream(agent: &mut UserAgent, protocol: TransportProtocol, now: Instant) {
        agent
            .receive(
                Input::TransportBound {
                    transport: TLS,
                    protocol,
                    local: tls_local(),
                    remote: Some(second()),
                },
                now,
            )
            .unwrap();
    }

    /// An agent with the stack's UDP transport bound, an account on it with
    /// the first PBX and another, with the same user, on TLS with the second.
    fn two_lines(now: Instant) -> (UserAgent, AccountId, AccountId) {
        let mut agent = bound_udp(41, now);
        let on_udp = agent.add_account(Account::new(
            uri("sip:100@first.example.com"),
            uri("sip:first.example.com"),
            uri("sip:100@192.0.2.1:5060"),
            UDP,
            first(),
        ));
        let on_tls = agent.add_account(
            Account::new(
                uri("sip:100@second.example.com"),
                uri("sips:second.example.com"),
                uri("sips:100@192.0.2.1:50123;transport=tls"),
                UDP,
                second(),
            )
            .on_stream(TransportProtocol::Tls),
        );
        (agent, on_udp, on_tls)
    }

    struct Sent {
        transport: TransportId,
        destination: SocketAddr,
        bytes: Vec<u8>,
    }

    fn drain(agent: &mut UserAgent) -> (Vec<Sent>, Vec<UaEvent>) {
        let mut sent = Vec::new();
        while let Some(transmit) = agent.poll_transmit() {
            sent.push(Sent {
                transport: transmit.transport,
                destination: transmit.destination,
                bytes: transmit.payload.to_vec(),
            });
        }
        let mut events = Vec::new();
        while let Some(event) = agent.poll_event() {
            events.push(event);
        }
        (sent, events)
    }

    fn header(bytes: &[u8], name: HeaderName<'_>) -> Vec<u8> {
        let mut scratch = ParseScratch::new();
        let message = parse(bytes, &mut scratch, ParseMode::Lenient).unwrap();
        message.header(name).unwrap_or_default().to_vec()
    }

    /// A 200 for `request`, its `To` tagged and `contact` in its `Contact`.
    fn ok_for(request: &[u8], contact: &str) -> Vec<u8> {
        let mut out = b"SIP/2.0 200 OK\r\n".to_vec();
        let mut to = header(request, HeaderName::To);
        to.extend_from_slice(b";tag=pbx");
        for (name, value) in [
            ("Via", header(request, HeaderName::Via)),
            ("From", header(request, HeaderName::From)),
            ("To", to),
            ("Call-ID", header(request, HeaderName::CallId)),
            ("CSeq", header(request, HeaderName::CSeq)),
            ("Contact", contact.as_bytes().to_vec()),
        ] {
            out.extend_from_slice(name.as_bytes());
            out.extend_from_slice(b": ");
            out.extend_from_slice(&value);
            out.extend_from_slice(b"\r\n");
        }
        out.extend_from_slice(b"Expires: 3600\r\nContent-Length: 0\r\n\r\n");
        out
    }

    fn invite(request_uri: &str, call_id: &str, via: &str) -> Vec<u8> {
        format!(
            "INVITE {request_uri} SIP/2.0\r\nVia: {via};branch=z9hG4bK{call_id}\r\n\
             Max-Forwards: 70\r\nFrom: <sip:200@example.net>;tag=a{call_id}\r\n\
             To: <{request_uri}>\r\nCall-ID: {call_id}\r\nCSeq: 1 INVITE\r\n\
             Contact: <sip:200@example.net>\r\nContent-Length: 0\r\n\r\n"
        )
        .into_bytes()
    }

    fn incoming_account(events: &[UaEvent]) -> Option<AccountId> {
        events.iter().find_map(|event| match event {
            UaEvent::IncomingCall { account, .. } => Some(*account),
            _ => None,
        })?
    }

    fn wanted(events: &[UaEvent]) -> Vec<(TransportProtocol, SocketAddr)> {
        events
            .iter()
            .filter_map(|event| match event {
                UaEvent::TransportWanted {
                    protocol,
                    destination,
                    ..
                } => Some((*protocol, *destination)),
                _ => None,
            })
            .collect()
    }

    #[test]
    fn an_account_on_tls_asks_for_its_connection_and_registers_over_it() {
        let t0 = Instant::now();
        let (mut agent, on_udp, on_tls) = two_lines(t0);
        agent.register(on_udp, t0).unwrap();
        agent.register(on_tls, t0).unwrap();
        let (sent, events) = drain(&mut agent);
        assert_eq!(sent.len(), 1, "only the UDP account's REGISTER goes");
        assert_eq!((sent[0].transport, sent[0].destination), (UDP, first()));
        assert_eq!(wanted(&events), [(TransportProtocol::Tls, second())]);

        // the application connects, and binds the connection under a number
        // of its own
        bind_stream(&mut agent, TransportProtocol::Tls, t0);
        let (sent, _) = drain(&mut agent);
        assert_eq!(sent.len(), 1);
        assert!(
            sent[0]
                .bytes
                .starts_with(b"REGISTER sips:second.example.com")
        );
        assert_eq!((sent[0].transport, sent[0].destination), (TLS, second()));
        assert!(
            String::from_utf8_lossy(&header(&sent[0].bytes, HeaderName::Via))
                .starts_with("SIP/2.0/TLS"),
            "the Via says what it went over"
        );
    }

    #[test]
    fn a_call_before_the_connection_is_refused_and_nothing_goes_over_udp() {
        let t0 = Instant::now();
        let (mut agent, _, on_tls) = two_lines(t0);
        let refused = agent.call(
            on_tls,
            &OutgoingCall::new(uri("sips:300@second.example.com")),
            t0,
        );
        assert!(
            matches!(
                refused,
                Err(crate::UaError::Send(
                    sipral_core::endpoint::SendError::UnknownTransport
                ))
            ),
            "{refused:?}"
        );
        let (sent, _) = drain(&mut agent);
        assert!(sent.is_empty(), "nothing over the stack's UDP transport");
    }

    #[test]
    fn a_registration_whose_connection_never_comes_fails_and_asks_again() {
        let t0 = Instant::now();
        let (mut agent, _, on_tls) = two_lines(t0);
        agent.register(on_tls, t0).unwrap();
        let _ = drain(&mut agent);
        let mut now = t0;
        let mut failed = false;
        let mut asked_again = false;
        while let Some(due) = agent.poll_timeout() {
            if due > t0 + Duration::from_secs(120) {
                break;
            }
            now = due.max(now);
            agent.handle_timeout(now);
            let (sent, events) = drain(&mut agent);
            assert!(sent.iter().all(|one| one.transport == UDP));
            failed |= events
                .iter()
                .any(|event| matches!(event, UaEvent::RegistrationFailed { .. }));
            asked_again |= failed && !wanted(&events).is_empty();
        }
        assert!(failed, "given up as unreachable once the wait ran out");
        assert!(asked_again, "the retry asks for the connection again");
    }

    fn over_tls(agent: &mut UserAgent, bytes: &[u8], now: Instant) -> Vec<UaEvent> {
        agent
            .receive(
                Input::StreamData {
                    transport: TLS,
                    data: bytes,
                },
                now,
            )
            .unwrap();
        drain(agent).1
    }

    fn over_udp(agent: &mut UserAgent, bytes: &[u8], now: Instant) -> Vec<UaEvent> {
        agent
            .receive(
                Input::Datagram {
                    transport: UDP,
                    remote: first(),
                    local: local(),
                    data: bytes,
                },
                now,
            )
            .unwrap();
        drain(agent).1
    }

    /// Both lines registered, the TLS one over a connection bound before
    /// its REGISTER went.
    fn registered_lines(now: Instant) -> (UserAgent, AccountId, AccountId) {
        let (mut agent, on_udp, on_tls) = two_lines(now);
        bind_stream(&mut agent, TransportProtocol::Tls, now);
        agent.register(on_udp, now).unwrap();
        agent.register(on_tls, now).unwrap();
        let (sent, _) = drain(&mut agent);
        assert_eq!(sent.len(), 2, "a connection bound first is used at once");
        for register in &sent {
            let contact = header(&register.bytes, HeaderName::Contact);
            let ok = ok_for(&register.bytes, &String::from_utf8_lossy(&contact));
            if register.transport == TLS {
                over_tls(&mut agent, &ok, now);
            } else {
                over_udp(&mut agent, &ok, now);
            }
        }
        (agent, on_udp, on_tls)
    }

    #[test]
    fn requests_on_each_flow_reach_their_own_account() {
        let t0 = Instant::now();
        let (mut agent, on_udp, on_tls) = registered_lines(t0);
        // both PBXs call user 100, each at the contact its account gave
        let tls = invite(
            "sips:100@192.0.2.1:50123;transport=tls",
            "on-tls",
            "SIP/2.0/TLS 203.0.113.20:5061",
        );
        assert_eq!(
            incoming_account(&over_tls(&mut agent, &tls, t0)),
            Some(on_tls)
        );
        let udp = invite(
            "sip:100@192.0.2.1:5060",
            "on-udp",
            "SIP/2.0/UDP 198.51.100.10:5060",
        );
        assert_eq!(
            incoming_account(&over_udp(&mut agent, &udp, t0)),
            Some(on_udp)
        );
        // a PBX that rewrote the host still names the user: the flow says
        // which line, where the URI alone names neither
        let rewritten = invite(
            "sip:100@10.9.8.7:5060",
            "rewritten",
            "SIP/2.0/TLS 203.0.113.20:5061",
        );
        assert_eq!(
            incoming_account(&over_tls(&mut agent, &rewritten, t0)),
            Some(on_tls)
        );
    }

    #[test]
    fn a_registered_line_that_loses_its_connection_asks_for_another_at_once() {
        let t0 = Instant::now();
        let (mut agent, _, _) = registered_lines(t0);
        agent
            .receive(
                Input::TransportFailed {
                    transport: TLS,
                    error: TransportErrorKind::ConnectionReset,
                },
                t0,
            )
            .unwrap();
        let (sent, events) = drain(&mut agent);
        assert_eq!(wanted(&events), [(TransportProtocol::Tls, second())]);
        assert!(sent.is_empty(), "the REGISTER waits for the connection");
        bind_stream(&mut agent, TransportProtocol::Tls, t0);
        let (sent, _) = drain(&mut agent);
        assert!(
            sent.iter()
                .any(|one| one.bytes.starts_with(b"REGISTER ") && one.transport == TLS),
            "registered again over the new connection"
        );
    }

    /// The REGISTERs `sent` carried over the TLS connection, as the value
    /// of each one's `Expires`.
    fn expires_over_tls(sent: &[Sent]) -> Vec<Vec<u8>> {
        sent.iter()
            .filter(|one| one.transport == TLS && one.bytes.starts_with(b"REGISTER "))
            .map(|one| header(&one.bytes, HeaderName::Expires))
            .collect()
    }

    /// A registered line whose connection is gone, and whose REGISTER waits
    /// for another.
    fn waiting_line(now: Instant) -> (UserAgent, AccountId) {
        let (mut agent, _, on_tls) = registered_lines(now);
        agent
            .receive(
                Input::TransportFailed {
                    transport: TLS,
                    error: TransportErrorKind::ConnectionReset,
                },
                now,
            )
            .unwrap();
        let (sent, _) = drain(&mut agent);
        assert!(sent.is_empty(), "the REGISTER waits for the connection");
        (agent, on_tls)
    }

    #[test]
    fn a_de_registration_waiting_for_its_connection_goes_as_one() {
        let t0 = Instant::now();
        let (mut agent, on_tls) = waiting_line(t0);
        agent.unregister(on_tls, t0).unwrap();
        assert_eq!(
            agent.registration_state(on_tls),
            Some(RegistrationState::Unregistered),
            "a de-registration that waits reads as one sent at once does"
        );
        let (sent, _) = drain(&mut agent);
        assert!(sent.is_empty(), "nothing goes before the connection");

        bind_stream(&mut agent, TransportProtocol::Tls, t0);
        let (sent, _) = drain(&mut agent);
        assert_eq!(
            expires_over_tls(&sent),
            [b"0".to_vec()],
            "the connection carries the de-registration, not the binding back"
        );
        let leaving = sent
            .iter()
            .find(|one| one.transport == TLS)
            .expect("the de-registration");
        let contact = header(&leaving.bytes, HeaderName::Contact);
        let events = over_tls(
            &mut agent,
            &ok_for(&leaving.bytes, &String::from_utf8_lossy(&contact)),
            t0,
        );
        assert!(
            events.iter().any(
                |event| matches!(event, UaEvent::Unregistered { account } if *account == on_tls)
            ),
            "the 200 is read as the binding given up"
        );
        assert_eq!(
            agent.registration_state(on_tls),
            Some(RegistrationState::Unregistered)
        );
    }

    #[test]
    fn a_de_registration_whose_connection_never_comes_never_asks_for_the_binding_back() {
        let t0 = Instant::now();
        let (mut agent, on_tls) = waiting_line(t0);
        agent.unregister(on_tls, t0).unwrap();
        let _ = drain(&mut agent);
        let mut now = t0;
        let mut asked_again = false;
        while let Some(due) = agent.poll_timeout() {
            if due > t0 + Duration::from_secs(120) {
                break;
            }
            now = due.max(now);
            agent.handle_timeout(now);
            let (sent, events) = drain(&mut agent);
            assert!(expires_over_tls(&sent).is_empty());
            asked_again |= !wanted(&events).is_empty();
            assert_eq!(
                agent.registration_state(on_tls),
                Some(RegistrationState::Unregistered),
                "the retries are a de-registration's"
            );
        }
        assert!(asked_again, "the retry asks for the connection again");

        // a connection that comes in the end carries the de-registration,
        // at once or when the back-off it is in runs out
        bind_stream(&mut agent, TransportProtocol::Tls, now);
        let (mut sent, _) = drain(&mut agent);
        while expires_over_tls(&sent).is_empty() {
            let due = agent.poll_timeout().expect("a retry is scheduled");
            assert!(due < now + Duration::from_hours(1), "nothing went");
            now = due.max(now);
            agent.handle_timeout(now);
            sent = drain(&mut agent).0;
        }
        assert_eq!(expires_over_tls(&sent), [b"0".to_vec()]);
    }

    #[test]
    fn a_registration_asked_for_while_a_de_registration_waits_takes_its_place() {
        let t0 = Instant::now();
        let (mut agent, on_tls) = waiting_line(t0);
        agent.unregister(on_tls, t0).unwrap();
        agent.register(on_tls, t0).unwrap();
        let _ = drain(&mut agent);
        bind_stream(&mut agent, TransportProtocol::Tls, t0);
        let (sent, _) = drain(&mut agent);
        assert_eq!(expires_over_tls(&sent), [b"3600".to_vec()]);
    }

    #[test]
    fn a_call_keeps_its_accounts_flow_for_every_request_inside_it() {
        let t0 = Instant::now();
        let (mut agent, _, on_tls) = registered_lines(t0);
        let call = agent
            .call(
                on_tls,
                &OutgoingCall::new(uri("sips:300@second.example.com")),
                t0,
            )
            .unwrap();
        let (sent, _) = drain(&mut agent);
        let placed = sent
            .iter()
            .find(|one| one.bytes.starts_with(b"INVITE "))
            .unwrap();
        assert_eq!((placed.transport, placed.destination), (TLS, second()));
        let answer = ok_for(&placed.bytes, "<sips:300@203.0.113.20:5061;transport=tls>");
        over_tls(&mut agent, &answer, t0);
        agent.hangup(call, t0).unwrap();
        let (sent, _) = drain(&mut agent);
        let bye = sent
            .iter()
            .find(|one| one.bytes.starts_with(b"BYE "))
            .expect("a BYE");
        assert_eq!((bye.transport, bye.destination), (TLS, second()));
    }

    #[test]
    fn an_account_that_never_registers_asks_once_and_again_after_a_loss() {
        let t0 = Instant::now();
        let mut agent = bound_udp(43, t0);
        agent.add_account(
            Account::unregistered(
                uri("sip:trunk@second.example.com"),
                uri("sip:trunk@192.0.2.1:50123;transport=tcp"),
                UDP,
                second(),
            )
            .on_stream(TransportProtocol::Tcp),
        );
        agent.handle_timeout(t0);
        let (_, events) = drain(&mut agent);
        assert_eq!(
            wanted(&events),
            [(TransportProtocol::Tcp, second())],
            "asked once when added"
        );
        agent.handle_timeout(t0);
        let (_, events) = drain(&mut agent);
        assert!(wanted(&events).is_empty(), "and not again while it waits");
        bind_stream(&mut agent, TransportProtocol::Tcp, t0);
        let _ = drain(&mut agent);
        agent
            .receive(
                Input::TransportFailed {
                    transport: TLS,
                    error: TransportErrorKind::ConnectionReset,
                },
                t0,
            )
            .unwrap();
        let (_, events) = drain(&mut agent);
        assert_eq!(
            wanted(&events),
            [(TransportProtocol::Tcp, second())],
            "a lost connection is asked for again"
        );
    }

    /// What a layer does once the server is located: the `Contact` is
    /// rewritten toward it, by a rebind onto the main transport, while the
    /// connection asked for is still being opened.
    #[test]
    fn a_line_rebound_while_its_connection_is_on_its_way_registers_the_moment_it_comes() {
        let t0 = Instant::now();
        let (mut agent, _, on_tls) = two_lines(t0);
        agent.register(on_tls, t0).unwrap();
        let (_, events) = drain(&mut agent);
        assert_eq!(wanted(&events), [(TransportProtocol::Tls, second())]);

        let moved = uri("sips:100@192.0.2.9:50123;transport=tls");
        agent.rebind(on_tls, UDP, second(), &moved, t0).unwrap();
        // a REGISTER asked for meanwhile (a push's refresh) waits for the
        // same connection rather than asking for another
        agent.register(on_tls, t0).unwrap();
        let (sent, events) = drain(&mut agent);
        assert!(sent.is_empty(), "nothing goes before the connection");
        assert!(
            wanted(&events).is_empty(),
            "asked a second time: {events:?}"
        );

        bind_stream(&mut agent, TransportProtocol::Tls, t0);
        let (sent, _) = drain(&mut agent);
        let register = sent
            .iter()
            .find(|one| one.transport == TLS && one.bytes.starts_with(b"REGISTER "))
            .expect("the REGISTER goes when the connection is bound");
        assert!(
            String::from_utf8_lossy(&header(&register.bytes, HeaderName::Contact))
                .contains("192.0.2.9:50123"),
            "with the Contact the rebind wrote"
        );
    }

    /// A rebind toward another server forgets the question asked for the
    /// old one, and the next REGISTER asks for the new one.
    #[test]
    fn a_line_rebound_toward_another_server_asks_for_a_connection_there() {
        let t0 = Instant::now();
        let (mut agent, _, on_tls) = two_lines(t0);
        agent.register(on_tls, t0).unwrap();
        let _ = drain(&mut agent);
        let elsewhere = addr("203.0.113.30:5061");
        let moved = uri("sips:100@192.0.2.1:50123;transport=tls");
        agent.rebind(on_tls, UDP, elsewhere, &moved, t0).unwrap();
        agent.register(on_tls, t0).unwrap();
        let (_, events) = drain(&mut agent);
        assert_eq!(wanted(&events), [(TransportProtocol::Tls, elsewhere)]);
    }

    /// A line on TLS to the second PBX for `user`, pinned to `pin`.
    fn pinned_line(user: &str, pin: u8) -> Account {
        Account::new(
            uri(&format!("sip:{user}@second.example.com")),
            uri("sips:second.example.com"),
            uri(&format!("sips:{user}@192.0.2.1:50123;transport=tls")),
            UDP,
            second(),
        )
        .on_stream(TransportProtocol::Tls)
        .tls_pin(CertificatePin::of(&[pin; 16]))
    }

    /// Open, as a networking layer would, the connection each identity
    /// waiting at the second PBX asks for, numbered from `first`.
    fn open_asked(agent: &mut UserAgent, first: u32, now: Instant) -> usize {
        let identities = agent.stream_identities_wanted(TransportProtocol::Tls, second());
        for (at, identity) in (first..).zip(&identities) {
            agent.stream_opening(
                TransportId(at),
                TransportProtocol::Tls,
                second(),
                identity.clone(),
            );
            agent
                .receive(
                    Input::TransportBound {
                        transport: TransportId(at),
                        protocol: TransportProtocol::Tls,
                        local: tls_local(),
                        remote: Some(second()),
                    },
                    now,
                )
                .unwrap();
        }
        identities.len()
    }

    fn registers_on(sent: &[Sent]) -> Vec<TransportId> {
        sent.iter()
            .filter(|one| one.bytes.starts_with(b"REGISTER "))
            .map(|one| one.transport)
            .collect()
    }

    #[test]
    fn lines_pinning_different_certificates_at_one_address_each_ask_for_a_connection() {
        let t0 = Instant::now();
        let mut agent = bound_udp(47, t0);
        let alice = agent.add_account(pinned_line("alice", 1));
        let bob = agent.add_account(pinned_line("bob", 2));
        agent.register(alice, t0).unwrap();
        let (_, events) = drain(&mut agent);
        assert_eq!(wanted(&events), [(TransportProtocol::Tls, second())]);
        assert_eq!(open_asked(&mut agent, 20, t0), 1);
        let (sent, _) = drain(&mut agent);
        assert_eq!(registers_on(&sent), [TransportId(20)]);

        agent.register(bob, t0).unwrap();
        let (sent, events) = drain(&mut agent);
        assert_eq!(
            wanted(&events),
            [(TransportProtocol::Tls, second())],
            "a connection pinned to another certificate is not taken over"
        );
        assert!(registers_on(&sent).is_empty());
        assert_eq!(open_asked(&mut agent, 21, t0), 1);
        let (sent, _) = drain(&mut agent);
        assert_eq!(registers_on(&sent), [TransportId(21)]);
    }

    #[test]
    fn lines_pinning_the_same_certificate_share_a_connection() {
        let t0 = Instant::now();
        let mut agent = bound_udp(48, t0);
        let alice = agent.add_account(pinned_line("alice", 1));
        let bob = agent.add_account(pinned_line("bob", 1));
        agent.register(alice, t0).unwrap();
        let _ = drain(&mut agent);
        assert_eq!(open_asked(&mut agent, 20, t0), 1);
        let _ = drain(&mut agent);
        agent.register(bob, t0).unwrap();
        let (sent, events) = drain(&mut agent);
        assert!(wanted(&events).is_empty(), "{events:?}");
        assert_eq!(registers_on(&sent), [TransportId(20)]);
    }

    /// Two accounts at one server, one name and one pin, presenting client
    /// certificates of their own: a connection presents one, so each gets
    /// its own, and a connection opened for one carries that one alone.
    #[test]
    fn lines_presenting_different_client_certificates_each_get_a_connection() {
        let t0 = Instant::now();
        let mut agent = bound_udp(50, t0);
        let alice = agent.add_account(pinned_line("alice", 1).tls_client_tag("alice-certificate"));
        let bob = agent.add_account(pinned_line("bob", 1).tls_client_tag("bob-certificate"));
        agent.register(alice, t0).unwrap();
        agent.register(bob, t0).unwrap();
        let _ = drain(&mut agent);
        let identities = agent.stream_identities_wanted(TransportProtocol::Tls, second());
        assert_eq!(
            identities
                .iter()
                .map(StreamIdentity::client_tag)
                .collect::<Vec<_>>(),
            [Some("alice-certificate"), Some("bob-certificate")],
            "one connection for each certificate"
        );

        let (for_alice, for_bob) = (identities[0].clone(), identities[1].clone());
        agent.stream_opening(TransportId(20), TransportProtocol::Tls, second(), for_alice);
        agent
            .receive(
                Input::TransportBound {
                    transport: TransportId(20),
                    protocol: TransportProtocol::Tls,
                    local: tls_local(),
                    remote: Some(second()),
                },
                t0,
            )
            .unwrap();
        let (sent, _) = drain(&mut agent);
        assert_eq!(registers_on(&sent), [TransportId(20)], "alice's alone");
        assert!(
            sent.iter()
                .filter(|one| one.bytes.starts_with(b"REGISTER "))
                .all(|one| String::from_utf8_lossy(&one.bytes).contains("sip:alice@")),
            "bob's REGISTER waits for a connection of its own"
        );
        assert_eq!(
            agent.stream_identities_wanted(TransportProtocol::Tls, second()),
            std::slice::from_ref(&for_bob),
            "bob still waits"
        );

        // bob's connection failing is bob's alone
        agent.stream_opening(TransportId(21), TransportProtocol::Tls, second(), for_bob);
        agent.flow_unavailable_on(TransportId(21), t0);
        assert_eq!(
            agent.registration_state(alice),
            Some(RegistrationState::Registering),
            "alice's REGISTER is still out"
        );
        assert_ne!(
            agent.registration_state(bob),
            Some(RegistrationState::Registering),
            "bob's gave up"
        );
    }

    #[test]
    fn lines_presenting_the_same_client_certificate_share_a_connection() {
        let t0 = Instant::now();
        let mut agent = bound_udp(51, t0);
        let alice = agent.add_account(pinned_line("alice", 1).tls_client_tag("shared"));
        let bob = agent.add_account(pinned_line("bob", 1).tls_client_tag("shared"));
        agent.register(alice, t0).unwrap();
        agent.register(bob, t0).unwrap();
        let _ = drain(&mut agent);
        assert_eq!(open_asked(&mut agent, 20, t0), 1);
        let (sent, _) = drain(&mut agent);
        assert_eq!(registers_on(&sent), [TransportId(20), TransportId(20)]);
    }

    #[test]
    fn a_connection_without_tls_presents_no_certificate_and_is_shared() {
        let t0 = Instant::now();
        let mut agent = bound_udp(52, t0);
        let line = |user: &str, tag: &str| {
            Account::new(
                uri(&format!("sip:{user}@second.example.com")),
                uri("sip:second.example.com"),
                uri(&format!("sip:{user}@192.0.2.1:50123;transport=tcp")),
                UDP,
                second(),
            )
            .on_stream(TransportProtocol::Tcp)
            .tls_client_tag(tag)
        };
        let alice = agent.add_account(line("alice", "alice-certificate"));
        let bob = agent.add_account(line("bob", "bob-certificate"));
        agent.register(alice, t0).unwrap();
        agent.register(bob, t0).unwrap();
        let _ = drain(&mut agent);
        assert_eq!(
            agent.stream_identities_wanted(TransportProtocol::Tcp, second()),
            [StreamIdentity::default()]
        );
    }

    #[test]
    fn a_connection_bound_with_nothing_said_of_it_is_any_accounts() {
        // what the application checked it against is the application's
        let t0 = Instant::now();
        let mut agent = bound_udp(49, t0);
        let alice = agent.add_account(pinned_line("alice", 1));
        let bob = agent.add_account(pinned_line("bob", 2));
        bind_stream(&mut agent, TransportProtocol::Tls, t0);
        agent.register(alice, t0).unwrap();
        agent.register(bob, t0).unwrap();
        let (sent, events) = drain(&mut agent);
        assert!(wanted(&events).is_empty(), "{events:?}");
        assert_eq!(registers_on(&sent), [TLS, TLS]);
    }

    #[test]
    fn an_account_on_tls_pointed_at_the_udp_socket_keeps_its_connection() {
        let t0 = Instant::now();
        let (mut agent, _, on_tls) = registered_lines(t0);
        // what every layer does after a network change: the account is
        // rebound onto the stack's main transport
        let moved = uri("sips:100@192.0.2.9:50123;transport=tls");
        agent.rebind(on_tls, UDP, second(), &moved, t0).unwrap();
        let _ = drain(&mut agent);
        agent
            .call(
                on_tls,
                &OutgoingCall::new(uri("sips:300@second.example.com")),
                t0,
            )
            .unwrap();
        let (sent, _) = drain(&mut agent);
        let placed = sent
            .iter()
            .find(|one| one.bytes.starts_with(b"INVITE "))
            .expect("an INVITE");
        assert_eq!((placed.transport, placed.destination), (TLS, second()));

        // with the connection gone as well, nothing goes until another is
        // bound, and none of it over UDP
        agent
            .receive(Input::StreamClosed { transport: TLS }, t0)
            .unwrap();
        let _ = drain(&mut agent);
        agent.rebind(on_tls, UDP, second(), &moved, t0).unwrap();
        let refused = agent.call(
            on_tls,
            &OutgoingCall::new(uri("sips:301@second.example.com")),
            t0,
        );
        assert!(refused.is_err(), "{refused:?}");
        let (sent, _) = drain(&mut agent);
        assert!(
            sent.iter().all(|one| one.transport != UDP),
            "nothing of the TLS account's over UDP"
        );
    }
}
