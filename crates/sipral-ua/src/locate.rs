// SPDX-License-Identifier: AGPL-3.0-only OR LicenseRef-Sipral-Commercial
// Copyright (c) 2026 Sipral

//! Keeping an account's server located by name (RFC 3263).
//!
//! An account made with [`Account::located`](crate::Account::located) or
//! [`Account::unregistered_located`](crate::Account::unregistered_located)
//! names its registrar or its outbound proxy by a URI rather than an address,
//! and this module keeps an address for it. The procedure is
//! [`Locator`]'s; the lookups are the application's resolver's, asked for
//! with [`UaEvent::LookupWanted`] and answered with [`UserAgent::looked_up`],
//! the same division as the endpoint's own
//! [`UaEvent::ResolveNeeded`] for a
//! dialog: the core decides what to ask and what the answers mean, and never
//! does I/O.
//!
//! **When a lookup runs.** For an account that registers, when a REGISTER is
//! to go and there is no address — the first one, and the one after every
//! address found has failed — and the REGISTER waits for the answer. For a
//! trunk, from the first round of work after it was added. And for either,
//! again once the shortest time-to-live of the last answer has run out, while
//! the address it gave stays in use: a PBX that moves is followed as soon as
//! its DNS says so, without a restart and without a failed request first.
//!
//! **Failing over.** RFC 3263 §4.3: "failure occurs if the transaction layer
//! reports a 503 error response or a transport failure of some sort", or
//! "if the transaction layer times out without ever having received any
//! response", and then "the client SHOULD create a new request, which is
//! identical to the previous, but has a different value of the Via branch
//! ID", sent "to the next element in the list". A REGISTER that times out,
//! whose transport fails, or that is answered 503 is sent again at once to
//! the next address; RFC 3261 §10.2.7's "SHOULD NOT immediately re-attempt a
//! registration to the same registrar" is about the one that failed. Once
//! every address has failed, the account backs off as it always does (RFC
//! 5626 §4.5), and the attempt after the wait looks the name up again. Every
//! other request outside a dialog that went to the account's located address
//! — an INVITE, a MESSAGE, a SUBSCRIBE, a PUBLISH — fails over the same way,
//! as the very request that failed with a new branch
//! (`UserAgent::on_unreached_event`), and is reported as failed only once
//! no address is left. Any other final response — a 404, a 500 — is an
//! answer from the right server and moves nothing.
//!
//! **A time-to-live.** Honoured, but with a floor of [`MIN_TTL`] so that a
//! zone publishing zero does not turn an account into a stream of lookups,
//! and a ceiling of [`MAX_TTL`] so that a PBX that moved is found within a
//! day whatever its zone claimed. A lookup that fails while an older answer
//! is held keeps the older answer — an address the DNS last named is a better
//! guess than none — and tries again after the account's back-off.

use std::collections::HashMap;
use std::net::SocketAddr;
use std::time::{Duration, Instant};

use sipral_core::endpoint::{
    AddressFamily, Answer, Event, FailureReason, LocateError, Located, Locator, Query,
    TransportProtocol,
};
use sipral_core::msg::{HostRef, StatusCode, Uri};
use sipral_core::transaction::AnyTransactionId;

use crate::account::AccountId;
use crate::advertise::check_contact;
use crate::agent::UserAgent;
use crate::error::UaError;
use crate::event::{RegistrationState, UaEvent};
use crate::registration::{backoff_delay_within, spread};

/// The shortest a located address is held before the name is looked up again,
/// whatever the DNS said.
pub const MIN_TTL: Duration = Duration::from_secs(60);

/// The longest.
pub const MAX_TTL: Duration = Duration::from_hours(24);

/// How long a REGISTER released by a lookup waits for a `Contact` the server
/// found can reach. A socket bound on every interface has no route to
/// advertise before the server's address is known, so its `Contact` names
/// loopback until the application, told by [`UaEvent::Located`], names the
/// route toward that address with [`UserAgent::rebind`].
pub const CONTACT_WAIT: Duration = Duration::from_secs(2);

/// What is kept for one located account.
#[derive(Debug, Default)]
struct Location {
    /// The lookup running, if one is.
    lookup: Option<Locator>,
    /// Every address the last answer named, in §4.3's order.
    targets: Vec<SocketAddr>,
    /// Which of them requests go to now.
    at: usize,
    /// When to look the name up again: the answer's time-to-live, or the end
    /// of a back-off after a lookup that failed.
    again: Option<Instant>,
    /// A REGISTER waiting for an answer, and whether it takes the binding
    /// away.
    waiting: Option<bool>,
    /// The answer came while the `Contact` could not reach the address found:
    /// `waiting` waits until then for [`UserAgent::rebind`].
    contact_due: Option<Instant>,
    /// Lookups that failed in a row.
    failures: u32,
}

/// Every located account's location.
#[derive(Debug, Default)]
pub(crate) struct Locations {
    held: HashMap<AccountId, Location>,
    /// The accounts a [`Rung::WantAddress`](crate::Rung::WantAddress) looked
    /// up again and that have not answered yet.
    relocating: Vec<AccountId>,
    /// Whether one of them has named an address since that rung.
    relocated: bool,
}

impl UserAgent {
    /// The resolver's answer to a [`UaEvent::LookupWanted`] for `account`.
    ///
    /// Every query handed out is waited for, so answer each one, with
    /// [`Answer::Failed`] when the resolver failed and [`Answer::Nothing`]
    /// when the name has no such record — which is also the answer from a
    /// resolver that cannot ask for NAPTR or SRV, and then the host's own
    /// addresses are used. An answer to a query no lookup is waiting for any
    /// more changes nothing.
    ///
    /// # Errors
    /// [`UaError::NoSuchAccount`]; anything a REGISTER the answer releases
    /// runs into is reported as that REGISTER's failure, not here.
    pub fn looked_up(
        &mut self,
        account: AccountId,
        query: &Query,
        answer: Answer,
        now: Instant,
    ) -> Result<(), UaError> {
        if !self.accounts.contains_key(&account) {
            return Err(UaError::NoSuchAccount);
        }
        let Some(location) = self.locations.held.get_mut(&account) else {
            return Ok(());
        };
        let Some(lookup) = location.lookup.as_mut() else {
            return Ok(());
        };
        if !lookup.answer(query, answer) {
            return Ok(());
        }
        self.pump_lookup(account, now);
        if self.locations.relocated && self.locations.relocating.is_empty() {
            self.locations.relocated = false;
            self.address_found(now);
        }
        self.drain(now);
        Ok(())
    }

    /// What [`Rung::WantAddress`](crate::Rung::WantAddress) does for the
    /// accounts that locate their server by a name: look each one up again,
    /// the application's resolver answering as it does any other lookup. A
    /// lookup already running is waited for as it is. Once every one has
    /// answered and one of them named an address, the ladder climbs at once,
    /// as it does when the application answers the rung with
    /// [`UserAgent::rebind`] — the answer is what the rung was waiting for.
    /// A server written as an address never needed a resolver and is not
    /// looked up.
    pub(crate) fn relocate(&mut self, now: Instant) {
        self.locations.relocating.clear();
        self.locations.relocated = false;
        let named: Vec<AccountId> = self
            .accounts
            .iter()
            .filter(|(_, config)| {
                config
                    .server
                    .as_ref()
                    .and_then(Uri::sip)
                    .is_some_and(|uri| matches!(uri.host, HostRef::Name(_)))
            })
            .map(|(account, _)| *account)
            .collect();
        for account in named {
            let idle = self
                .locations
                .held
                .get(&account)
                .is_none_or(|location| location.lookup.is_none());
            if idle {
                if let Some(location) = self.locations.held.get_mut(&account) {
                    location.again = None;
                }
                self.start_lookup(account, now);
            }
            let running = self
                .locations
                .held
                .get(&account)
                .is_some_and(|location| location.lookup.is_some());
            if running {
                self.locations.relocating.push(account);
            }
        }
    }

    /// Every address the last lookup for `account` named, first the one its
    /// requests go to now; empty for an account made with an address, or one
    /// not located yet.
    #[must_use]
    pub fn located_targets(&self, account: AccountId) -> Vec<SocketAddr> {
        self.locations
            .held
            .get(&account)
            .map(|location| {
                let mut targets = location.targets.clone();
                if location.at < targets.len() {
                    targets.rotate_left(location.at);
                }
                targets
            })
            .unwrap_or_default()
    }

    /// Whether a REGISTER for `account` has to wait for a lookup first: a
    /// located account with no address in hand. Starts the lookup when none
    /// is running, and remembers the REGISTER.
    pub(crate) fn register_waits_for_location(
        &mut self,
        account: AccountId,
        unregistering: bool,
        now: Instant,
    ) -> bool {
        let Some(config) = self.accounts.get(&account) else {
            return false;
        };
        // an unbound transport has no family to look up for, and the
        // REGISTER goes on to be refused for it the way any other is — save
        // for an account whose connection is asked for once it has an
        // address, which looks up over the family of what is bound
        if config.server.is_none() || self.lookup_flow(account).is_none() {
            return false;
        }
        let location = self.locations.held.entry(account).or_default();
        // a REGISTER asked for now supersedes one held for its Contact
        if location.contact_due.take().is_some() {
            location.waiting = None;
        }
        if location.at < location.targets.len() {
            return false;
        }
        location.waiting = Some(unregistering);
        let idle = location.lookup.is_none();
        self.hold_register(account, unregistering);
        if idle {
            self.start_lookup(account, now);
        }
        // either it waits, or a lookup that settled at once — a numeric host
        // — has already sent it; both are this function's to have handled
        true
    }

    /// A REGISTER for `account` timed out or lost its transport. Move it to
    /// the next address the last answer named and send it there, and say
    /// whether that happened; when there is none, forget the answer so that
    /// the next attempt looks the name up again.
    pub(crate) fn fail_over_registration(&mut self, account: AccountId, now: Instant) -> bool {
        let Some(location) = self.locations.held.get_mut(&account) else {
            return false;
        };
        let next = location.at + 1;
        let Some(address) = location.targets.get(next).copied() else {
            location.targets.clear();
            location.at = 0;
            return false;
        };
        location.at = next;
        let unregistering = self
            .registrations
            .get(&account)
            .is_some_and(|reg| reg.unregistering);
        if let Some(config) = self.accounts.get_mut(&account) {
            config.remote = address;
        }
        self.send_register(account, unregistering, now).is_ok()
    }

    /// RFC 3263 §4.3 for every request but a REGISTER: an INVITE, a MESSAGE,
    /// a SUBSCRIBE or a PUBLISH outside any dialog, sent to the address a
    /// located account's name gave, that timed out, lost its transport or was
    /// answered 503, goes again at once to the next address the same answer
    /// named, and the account's requests go there from then on. The request
    /// is the one that failed but for its `Via` branch
    /// ([`Endpoint::send_elsewhere`](sipral_core::endpoint::Endpoint::send_elsewhere)),
    /// and whatever held it — the call, the message, the subscription, the
    /// publication — holds the new transaction instead, so the failure that
    /// was only the first server's is never reported. With no address left,
    /// or a request that went somewhere else, the event goes on as it came.
    pub(crate) fn on_unreached_event(&mut self, event: Event, now: Instant) -> Option<Event> {
        let failed = match event {
            Event::Failed {
                invite,
                status,
                reason,
                ..
            } if status == Some(StatusCode::SERVICE_UNAVAILABLE)
                || (status.is_none()
                    && matches!(
                        reason,
                        FailureReason::Timeout | FailureReason::TransportFailed
                    )) =>
            {
                AnyTransactionId::InviteClient(invite)
            }
            Event::RequestFailed {
                transaction,
                reason: FailureReason::Timeout | FailureReason::TransportFailed,
            }
            | Event::Response {
                transaction,
                status: StatusCode::SERVICE_UNAVAILABLE,
                ..
            } => AnyTransactionId::NonInviteClient(transaction),
            _ => return Some(event),
        };
        let Some(unreached) = self.endpoint.unreached(failed) else {
            return Some(event);
        };
        if unreached.register {
            // a registration fails over by a REGISTER of its own
            self.endpoint.forget_unreached(failed);
            return Some(event);
        }
        let next = self.accounts.iter().find_map(|(account, config)| {
            if config.server.is_none()
                || !config.located
                || config.remote != unreached.destination
                || config.transport != unreached.transport
            {
                return None;
            }
            let location = self.locations.held.get(account)?;
            if location.targets.get(location.at) != Some(&unreached.destination) {
                return None;
            }
            let address = location.targets.get(location.at + 1).copied()?;
            Some((*account, address))
        });
        let Some((account, address)) = next else {
            self.endpoint.forget_unreached(failed);
            return Some(event);
        };
        let Ok(sent) = self.endpoint.send_elsewhere(failed, address, now) else {
            return Some(event);
        };
        if let Some(location) = self.locations.held.get_mut(&account) {
            location.at += 1;
        }
        if let Some(config) = self.accounts.get_mut(&account) {
            config.remote = address;
        }
        self.events.push_back(UaEvent::Located {
            account,
            targets: self.located_targets(account),
        });
        self.request_sent_elsewhere(failed, sent);
        None
    }

    /// Whatever named the transaction that failed names the one that went to
    /// the next server.
    fn request_sent_elsewhere(&mut self, failed: AnyTransactionId, sent: AnyTransactionId) {
        if let (AnyTransactionId::InviteClient(old), AnyTransactionId::InviteClient(new)) =
            (failed, sent)
            && let Some(call) = self.by_invite.get(&old).copied()
        {
            self.call_retry_went(call, failed, new);
            return;
        }
        if let Some(message) = self.by_message.get(&failed).copied() {
            self.message_retry_went(message, failed, sent);
            return;
        }
        if let Some(subscription) = self.by_subscribe.remove(&failed) {
            self.by_subscribe.insert(sent, subscription);
            return;
        }
        self.publish_retry_went_if_held(failed, sent);
    }

    /// The protocol a lookup for `account` asks SRV for and the address
    /// whose family it asks addresses in: its transport's, once bound, and
    /// for an account on a connection of its own not opened yet
    /// ([`crate::Account::on_stream`]), that protocol over the family of any
    /// transport that is bound.
    fn lookup_flow(&self, account: AccountId) -> Option<(TransportProtocol, SocketAddr)> {
        let config = self.accounts.get(&account)?;
        match (
            self.endpoint.bound_transport(config.transport),
            config.own_stream,
        ) {
            (Some((protocol, local)), Some(own)) if protocol != own => Some((own, local)),
            (Some(bound), _) => Some(bound),
            (None, Some(own)) => self.endpoint.any_bound_address().map(|local| (own, local)),
            (None, None) => None,
        }
    }

    /// The account is gone, and nothing is looked up for it.
    pub(crate) fn forget_location(&mut self, account: AccountId) {
        self.locations.held.remove(&account);
    }

    /// When a located address is next due to be looked up again, or a
    /// REGISTER held for its `Contact` stops waiting.
    pub(crate) fn location_deadline(&self) -> Option<Instant> {
        self.locations
            .held
            .values()
            .filter_map(|location| {
                let again = location.again.filter(|_| location.lookup.is_none());
                match (again, location.contact_due) {
                    (Some(again), Some(due)) => Some(again.min(due)),
                    (again, due) => again.or(due),
                }
            })
            .min()
    }

    /// Send the REGISTER held for `account`'s `Contact`, if one is: the
    /// application named it again, or the wait is over. A `Contact` still
    /// unreachable gives up as any REGISTER would.
    pub(crate) fn release_held_register(&mut self, account: AccountId, now: Instant) {
        let Some(location) = self.locations.held.get_mut(&account) else {
            return;
        };
        if location.contact_due.take().is_none() {
            return;
        }
        let Some(unregistering) = location.waiting.take() else {
            return;
        };
        if let Err(error) = self.send_register(account, unregistering, now) {
            self.register_unsent(account, &error, now);
        }
    }

    /// Look again whatever has come due, keeping the address in hand while
    /// the lookup runs, and stop holding a REGISTER whose wait is over.
    pub(crate) fn fire_locations(&mut self, now: Instant) {
        let held: Vec<AccountId> = self
            .locations
            .held
            .iter()
            .filter(|(_, location)| location.contact_due.is_some_and(|at| at <= now))
            .map(|(account, _)| *account)
            .collect();
        for account in held {
            self.release_held_register(account, now);
        }
        let due: Vec<AccountId> = self
            .locations
            .held
            .iter()
            .filter(|(_, location)| {
                location.lookup.is_none() && location.again.is_some_and(|at| at <= now)
            })
            .map(|(account, _)| *account)
            .collect();
        for account in due {
            if let Some(location) = self.locations.held.get_mut(&account) {
                location.again = None;
            }
            self.start_lookup(account, now);
        }
    }

    /// Start the first lookup of every located trunk that has none, once its
    /// transport is bound. Run at the end of every round of work.
    pub(crate) fn settle_locations(&mut self, now: Instant) {
        let trunks: Vec<AccountId> = self
            .accounts
            .iter()
            .filter(|(_, config)| {
                config.server.is_some() && config.registrar.is_none() && !config.located
            })
            .map(|(account, _)| *account)
            .collect();
        for account in trunks {
            let idle = self
                .locations
                .held
                .get(&account)
                .is_none_or(|location| location.lookup.is_none() && location.again.is_none());
            if idle {
                self.start_lookup(account, now);
            }
        }
    }

    /// Start a lookup of `account`'s server, over the family and for the
    /// protocol of the transport it is bound to. An unbound transport leaves
    /// nothing started: there is no family to ask for yet.
    fn start_lookup(&mut self, account: AccountId, now: Instant) {
        let Some(config) = self.accounts.get(&account) else {
            return;
        };
        let Some(server) = config.server.clone() else {
            return;
        };
        let naptr = config.naptr;
        let Some((protocol, local)) = self.lookup_flow(account) else {
            return;
        };
        let seed = u64::from(spread(&self.endpoint.token())) << 32
            | u64::from(spread(&self.endpoint.token()));
        let locator = Locator::new(
            &server,
            protocol,
            AddressFamily::of(local.ip()),
            naptr,
            seed,
        );
        self.locations.held.entry(account).or_default().lookup = Some(locator);
        self.pump_lookup(account, now);
    }

    /// Hand out the queries the lookup has made, and apply its outcome once
    /// it has one.
    fn pump_lookup(&mut self, account: AccountId, now: Instant) {
        let Some(location) = self.locations.held.get_mut(&account) else {
            return;
        };
        let Some(lookup) = location.lookup.as_mut() else {
            return;
        };
        while let Some(query) = lookup.poll_query() {
            self.events
                .push_back(UaEvent::LookupWanted { account, query });
        }
        let Some(outcome) = lookup.take_outcome() else {
            return;
        };
        location.lookup = None;
        match outcome {
            Ok(located) => self.on_located(account, located, now),
            Err(reason) => self.on_locate_failed(account, reason, now),
        }
    }

    fn on_located(&mut self, account: AccountId, located: Located, now: Instant) {
        if let Some(at) = self
            .locations
            .relocating
            .iter()
            .position(|id| *id == account)
        {
            self.locations.relocating.swap_remove(at);
            self.locations.relocated = true;
        }
        let Some(location) = self.locations.held.get_mut(&account) else {
            return;
        };
        let Some(config) = self.accounts.get_mut(&account) else {
            return;
        };
        location.failures = 0;
        location.again = located.ttl.map(|ttl| now + ttl.clamp(MIN_TTL, MAX_TTL));
        // a refresh that still names the address in use keeps it: moving a
        // working registration to an equal peer for no reason is a REGISTER
        // and a new flow through the NAT for nothing
        let kept = config
            .located
            .then(|| {
                located
                    .targets
                    .iter()
                    .position(|target| *target == config.remote)
            })
            .flatten();
        let moved = kept.is_none();
        location.at = kept.unwrap_or(0);
        location.targets = located.targets;
        let Some(address) = location.targets.get(location.at).copied() else {
            return;
        };
        config.remote = address;
        config.located = true;
        if location.waiting.is_some() && check_contact(&config.contact, address).is_err() {
            location.contact_due = Some(now + CONTACT_WAIT);
        }
        let held = location.contact_due.is_some();
        let waiting = location.waiting.take_if(|_| !held);
        self.events.push_back(UaEvent::Located {
            account,
            targets: self.located_targets(account),
        });
        if held {
            return;
        }
        match waiting {
            Some(unregistering) => {
                if let Err(error) = self.send_register(account, unregistering, now) {
                    self.register_unsent(account, &error, now);
                }
            }
            None if moved => self.follow_move(account, now),
            None => {}
        }
    }

    /// The name now points somewhere else than the address a registration
    /// holds: register there at once, as [`UserAgent::retarget`] does, rather
    /// than wait for a refresh or a failure to find out.
    fn follow_move(&mut self, account: AccountId, now: Instant) {
        let Some(reg) = self.registrations.get(&account) else {
            return;
        };
        let live = reg.transaction.is_some()
            || matches!(
                reg.state,
                RegistrationState::Registered
                    | RegistrationState::Refreshing
                    | RegistrationState::Registering
                    | RegistrationState::Retrying
                    | RegistrationState::Restored
            );
        if !live || reg.unregistering {
            return;
        }
        if let Err(error) = self.send_register(account, false, now) {
            self.register_unsent(account, &error, now);
        }
    }

    fn on_locate_failed(&mut self, account: AccountId, reason: LocateError, now: Instant) {
        self.locations.relocating.retain(|id| *id != account);
        let entropy = self.endpoint.token();
        let limit = self.registration_retry(account);
        let Some(location) = self.locations.held.get_mut(&account) else {
            return;
        };
        location.failures = location.failures.saturating_add(1);
        let retry_in = backoff_delay_within(location.failures, limit, &entropy);
        let waiting = location.waiting.take();
        // a REGISTER that was waiting backs off as the registration does, and
        // its retry looks the name up again; anything else looks again here
        location.again = if waiting.is_some() {
            None
        } else {
            Some(now + retry_in)
        };
        self.events.push_back(UaEvent::LocateFailed {
            account,
            reason,
            retry_in,
        });
        if waiting.is_some() {
            self.retry_later(account, None, None, None, now);
        }
    }
}

#[cfg(test)]
mod tests {
    use super::{MAX_TTL, MIN_TTL};
    use crate::account::{Account, AccountId};
    use crate::agent::UserAgent;
    use crate::call::OutgoingCall;
    use crate::event::{RegistrationFailure, RegistrationState, UaEvent};
    use crate::{
        EndpointConfig, Input, StreamIdentity, TransportId, TransportProtocol, UaError, Uri,
    };
    use sipral_core::endpoint::{Answer, LocateError, Query, Record, RecordType, Srv};
    use sipral_core::msg::{HeaderName, ParseMode, ParseScratch, parse};
    use std::collections::HashMap;
    use std::net::SocketAddr;
    use std::time::{Duration, Instant};

    const UDP: TransportId = TransportId(1);

    fn local() -> SocketAddr {
        "192.0.2.1:5060".parse().unwrap()
    }

    fn addr(text: &str) -> SocketAddr {
        text.parse().unwrap()
    }

    fn uri(text: &str) -> Uri {
        Uri::parse_str(text).unwrap()
    }

    fn agent(now: Instant) -> UserAgent {
        let mut agent = UserAgent::new(EndpointConfig::default(), [23; 32]).unwrap();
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

    fn located(registrar: &str) -> Account {
        Account::located(
            uri("sip:alice@example.com"),
            uri(registrar),
            uri("sip:alice@192.0.2.1"),
            UDP,
        )
    }

    /// A resolver answering from a table; anything not in it has nothing.
    #[derive(Default, Clone)]
    struct Dns(HashMap<(String, RecordType), Answer>);

    impl Dns {
        fn with(mut self, name: &str, record: RecordType, answer: Answer) -> Self {
            self.0.insert((name.to_owned(), record), answer);
            self
        }

        fn srv(self, name: &str, targets: &[(u16, &str)], ttl: u64) -> Self {
            let records = targets
                .iter()
                .enumerate()
                .map(|(at, (port, target))| {
                    Record::Srv(Srv::new(
                        u16::try_from(at).unwrap(),
                        0,
                        *port,
                        *target,
                        Duration::from_secs(ttl),
                    ))
                })
                .collect();
            self.with(name, RecordType::Srv, Answer::Records(records))
        }

        fn a(self, name: &str, address: &str, ttl: u64) -> Self {
            self.with(
                name,
                RecordType::A,
                Answer::Records(vec![Record::Address {
                    address: address.parse().unwrap(),
                    ttl: Duration::from_secs(ttl),
                }]),
            )
        }
    }

    /// Everything that happened: what left, where to, and the events, with
    /// every lookup asked for answered from `dns` as it goes.
    #[derive(Default)]
    struct Seen {
        sent: Vec<(SocketAddr, Vec<u8>)>,
        events: Vec<UaEvent>,
        asked: Vec<Query>,
    }

    impl Seen {
        fn registers(&self) -> Vec<SocketAddr> {
            self.sent
                .iter()
                .filter(|(_, bytes)| bytes.starts_with(b"REGISTER "))
                .map(|(to, _)| *to)
                .collect()
        }
    }

    fn settle(agent: &mut UserAgent, account: AccountId, dns: &Dns, now: Instant) -> Seen {
        let mut seen = Seen::default();
        loop {
            let mut moved = false;
            while let Some(transmit) = agent.poll_transmit() {
                seen.sent
                    .push((transmit.destination, transmit.payload.to_vec()));
                moved = true;
            }
            while let Some(event) = agent.poll_event() {
                moved = true;
                if let UaEvent::LookupWanted { query, .. } = &event {
                    seen.asked.push(query.clone());
                    let answer = dns
                        .0
                        .get(&(query.name.to_string(), query.record))
                        .cloned()
                        .unwrap_or(Answer::Nothing);
                    agent.looked_up(account, query, answer, now).unwrap();
                }
                seen.events.push(event);
            }
            if !moved {
                return seen;
            }
        }
    }

    fn header(bytes: &[u8], name: HeaderName<'_>) -> Vec<u8> {
        let mut scratch = ParseScratch::new();
        let message = parse(bytes, &mut scratch, ParseMode::Lenient).unwrap();
        message.header(name).unwrap_or_default().to_vec()
    }

    fn granted(request: &[u8]) -> Vec<u8> {
        let mut out = b"SIP/2.0 200 OK\r\n".to_vec();
        for (name, value) in [
            ("Via", header(request, HeaderName::Via)),
            ("From", header(request, HeaderName::From)),
            ("To", header(request, HeaderName::To)),
            ("Call-ID", header(request, HeaderName::CallId)),
            ("CSeq", header(request, HeaderName::CSeq)),
            ("Contact", header(request, HeaderName::Contact)),
        ] {
            out.extend_from_slice(name.as_bytes());
            out.extend_from_slice(b": ");
            out.extend_from_slice(&value);
            out.extend_from_slice(b"\r\n");
        }
        out.extend_from_slice(b"Expires: 3600\r\nContent-Length: 0\r\n\r\n");
        out
    }

    fn deliver(agent: &mut UserAgent, from: SocketAddr, bytes: &[u8], now: Instant) {
        agent
            .receive(
                Input::Datagram {
                    transport: UDP,
                    remote: from,
                    local: local(),
                    data: bytes,
                },
                now,
            )
            .unwrap();
    }

    /// Run every deadline up to `until`, answering lookups on the way.
    fn run(
        agent: &mut UserAgent,
        account: AccountId,
        dns: &Dns,
        from: Instant,
        until: Instant,
    ) -> Seen {
        let mut all = settle(agent, account, dns, from);
        let mut now = from;
        while let Some(due) = agent.poll_timeout() {
            if due > until {
                break;
            }
            now = due.max(now);
            agent.handle_timeout(now);
            let seen = settle(agent, account, dns, now);
            all.sent.extend(seen.sent);
            all.events.extend(seen.events);
            all.asked.extend(seen.asked);
        }
        all
    }

    fn pbx(ttl: u64) -> Dns {
        Dns::default()
            .srv(
                "_sip._udp.pbx.example.com",
                &[(5080, "sip1.example.com"), (5080, "sip2.example.com")],
                ttl,
            )
            .a("sip1.example.com", "192.0.2.40", ttl)
            .a("sip2.example.com", "198.51.100.41", ttl)
    }

    #[test]
    fn a_registrar_named_by_srv_is_registered_with_where_srv_and_a_point() {
        // the trial's failure: a UDP registrar could only be given as ip:port
        let t0 = Instant::now();
        let mut agent = agent(t0);
        let id = agent.add_account(located("sip:pbx.example.com"));
        assert_eq!(
            agent
                .call(id, &OutgoingCall::new(uri("sip:bob@example.com")), t0)
                .err(),
            Some(UaError::NotLocated),
            "nowhere to send a call before the first answer"
        );
        agent.register(id, t0).unwrap();
        let seen = settle(&mut agent, id, &pbx(300), t0);
        assert_eq!(
            seen.asked
                .iter()
                .map(|query| (query.name.to_string(), query.record))
                .collect::<Vec<_>>(),
            [
                ("_sip._udp.pbx.example.com".to_owned(), RecordType::Srv),
                ("sip1.example.com".to_owned(), RecordType::A),
                ("sip2.example.com".to_owned(), RecordType::A),
            ]
        );
        assert_eq!(
            seen.registers(),
            [addr("192.0.2.40:5080")],
            "one REGISTER, there"
        );
        let (_, request) = seen.sent.last().unwrap();
        assert!(request.starts_with(b"REGISTER sip:pbx.example.com SIP/2.0"));
        assert!(seen.events.iter().any(|event| matches!(
            event,
            UaEvent::Located { account, targets }
                if *account == id
                    && targets == &[addr("192.0.2.40:5080"), addr("198.51.100.41:5080")]
        )));
        assert_eq!(
            agent.located_targets(id),
            [addr("192.0.2.40:5080"), addr("198.51.100.41:5080")]
        );
    }

    #[test]
    fn a_de_registration_waiting_for_a_lookup_never_asks_for_the_binding_back() {
        let t0 = Instant::now();
        let mut agent = agent(t0);
        let id = agent.add_account(located("sip:pbx.example.com"));
        agent.register(id, t0).unwrap();
        let nothing = Dns::default();
        let _ = settle(&mut agent, id, &nothing, t0);

        // asked to leave while no address is known: the lookup it waits for
        // fails too, and the retry after that finds the registrar
        agent.unregister(id, t0).unwrap();
        assert_eq!(
            agent.registration_state(id),
            Some(RegistrationState::Unregistered),
            "a de-registration that waits reads as one sent at once does"
        );
        let seen = settle(&mut agent, id, &nothing, t0);
        assert!(seen.registers().is_empty());
        assert_eq!(
            agent.registration_state(id),
            Some(RegistrationState::Unregistered)
        );
        let seen = run(&mut agent, id, &pbx(300), t0, t0 + Duration::from_secs(600));
        let expires: Vec<Vec<u8>> = seen
            .sent
            .iter()
            .filter(|(_, bytes)| bytes.starts_with(b"REGISTER "))
            .map(|(_, bytes)| header(bytes, HeaderName::Expires))
            .collect();
        assert!(!expires.is_empty(), "the de-registration went once located");
        assert!(
            expires.iter().all(|value| value == b"0"),
            "a retry asked for the binding back: {expires:?}"
        );
    }

    #[test]
    fn a_register_that_times_out_goes_to_the_next_address_at_once() {
        // RFC 3263 §4.3: the first server proved unusable, so the next
        let t0 = Instant::now();
        let mut agent = agent(t0);
        let id = agent.add_account(located("sip:pbx.example.com"));
        agent.register(id, t0).unwrap();
        let dns = pbx(3_600);
        let seen = settle(&mut agent, id, &dns, t0);
        assert_eq!(seen.registers(), [addr("192.0.2.40:5080")]);
        // timer F, 64·T1, and not a moment's back-off after it
        let seen = run(&mut agent, id, &dns, t0, t0 + Duration::from_secs(33));
        let registers = seen.registers();
        assert_eq!(registers.last(), Some(&addr("198.51.100.41:5080")));
        assert!(
            !seen
                .events
                .iter()
                .any(|event| matches!(event, UaEvent::RegistrationFailed { .. })),
            "a failover is not a failure"
        );
        assert!(seen.asked.is_empty(), "nothing looked up again yet");
        let (_, request) = seen
            .sent
            .iter()
            .rev()
            .find(|(to, _)| *to == addr("198.51.100.41:5080"))
            .unwrap();
        let answered = t0 + Duration::from_secs(33);
        deliver(
            &mut agent,
            addr("198.51.100.41:5080"),
            &granted(request),
            answered,
        );
        let seen = settle(&mut agent, id, &dns, answered);
        assert!(
            seen.events
                .iter()
                .any(|event| matches!(event, UaEvent::Registered { .. }))
        );
    }

    #[test]
    fn a_register_answered_503_goes_to_the_next_address_and_a_404_does_not() {
        let t0 = Instant::now();
        let mut agent = agent(t0);
        let id = agent.add_account(located("sip:pbx.example.com"));
        agent.register(id, t0).unwrap();
        let dns = pbx(3_600);
        let seen = settle(&mut agent, id, &dns, t0);
        let (_, request) = seen.sent.last().unwrap();
        let busy = String::from_utf8_lossy(&granted(request))
            .replace("SIP/2.0 200 OK", "SIP/2.0 503 Service Unavailable");
        deliver(&mut agent, addr("192.0.2.40:5080"), busy.as_bytes(), t0);
        let seen = settle(&mut agent, id, &dns, t0);
        assert_eq!(seen.registers(), [addr("198.51.100.41:5080")]);
        assert!(
            !seen
                .events
                .iter()
                .any(|event| matches!(event, UaEvent::RegistrationFailed { .. })),
            "a failover is not a failure"
        );

        let (_, request) = seen.sent.last().unwrap();
        let missing = String::from_utf8_lossy(&granted(request))
            .replace("SIP/2.0 200 OK", "SIP/2.0 404 Not Found");
        deliver(
            &mut agent,
            addr("198.51.100.41:5080"),
            missing.as_bytes(),
            t0,
        );
        let seen = settle(&mut agent, id, &dns, t0);
        assert!(
            seen.registers().is_empty(),
            "a 404 is the right server's answer"
        );
        assert!(seen.events.iter().any(|event| matches!(
            event,
            UaEvent::RegistrationFailed {
                reason: RegistrationFailure::Rejected,
                ..
            }
        )));
    }

    /// A response to `request` with `status_line`, the To tagged.
    fn respond(request: &[u8], status_line: &str) -> Vec<u8> {
        let mut out = format!("{status_line}\r\n").into_bytes();
        let mut to = header(request, HeaderName::To);
        to.extend_from_slice(b";tag=far");
        for (name, value) in [
            ("Via", header(request, HeaderName::Via)),
            ("From", header(request, HeaderName::From)),
            ("To", to),
            ("Call-ID", header(request, HeaderName::CallId)),
            ("CSeq", header(request, HeaderName::CSeq)),
        ] {
            out.extend_from_slice(name.as_bytes());
            out.extend_from_slice(b": ");
            out.extend_from_slice(&value);
            out.extend_from_slice(b"\r\n");
        }
        out.extend_from_slice(b"Content-Length: 0\r\n\r\n");
        out
    }

    /// A located account registered at the first address the name gave.
    fn registered_at_the_first(t0: Instant) -> (UserAgent, AccountId, Dns) {
        let mut agent = agent(t0);
        let id = agent.add_account(located("sip:pbx.example.com"));
        agent.register(id, t0).unwrap();
        let dns = pbx(3_600);
        let seen = settle(&mut agent, id, &dns, t0);
        let (_, register) = seen.sent.last().unwrap();
        deliver(&mut agent, addr("192.0.2.40:5080"), &granted(register), t0);
        let _ = settle(&mut agent, id, &dns, t0);
        (agent, id, dns)
    }

    fn sent<'a>(seen: &'a Seen, method: &str) -> Vec<&'a (SocketAddr, Vec<u8>)> {
        seen.sent
            .iter()
            .filter(|(_, bytes)| bytes.starts_with(format!("{method} ").as_bytes()))
            .collect()
    }

    #[test]
    fn a_call_answered_503_goes_to_the_next_address_as_the_same_request() {
        // RFC 3263 §4.3 for every request, not only REGISTER
        let t0 = Instant::now();
        let (mut agent, id, dns) = registered_at_the_first(t0);
        let call = agent
            .call(id, &OutgoingCall::new(uri("sip:bob@example.com")), t0)
            .unwrap();
        let seen = settle(&mut agent, id, &dns, t0);
        let (to, invite) = sent(&seen, "INVITE")[0].clone();
        assert_eq!(to, addr("192.0.2.40:5080"));
        deliver(
            &mut agent,
            to,
            &respond(&invite, "SIP/2.0 503 Service Unavailable"),
            t0,
        );
        let seen = settle(&mut agent, id, &dns, t0);
        let again = sent(&seen, "INVITE");
        assert_eq!(again.len(), 1, "one INVITE, to the next address");
        let (to, retried) = again[0];
        assert_eq!(*to, addr("198.51.100.41:5080"));
        for name in [HeaderName::CallId, HeaderName::From, HeaderName::CSeq] {
            assert_eq!(header(retried, name), header(&invite, name));
        }
        assert_ne!(
            header(retried, HeaderName::Via),
            header(&invite, HeaderName::Via),
            "a new branch, so a new transaction"
        );
        assert!(
            !seen
                .events
                .iter()
                .any(|event| matches!(event, UaEvent::CallEnded { .. })),
            "a failover is not the end of the call: {:?}",
            seen.events
        );
        assert_eq!(
            agent.located_targets(id).first(),
            Some(&addr("198.51.100.41:5080")),
            "the account's requests go there from now on"
        );

        // and what the next server answers is the call's
        deliver(
            &mut agent,
            *to,
            &respond(retried, "SIP/2.0 486 Busy Here"),
            t0,
        );
        let seen = settle(&mut agent, id, &dns, t0);
        assert!(seen.events.iter().any(|event| matches!(
            event,
            UaEvent::CallEnded { call: ended, .. } if *ended == call
        )));
        assert!(
            sent(&seen, "INVITE").is_empty(),
            "a 486 is the server's answer"
        );
    }

    #[test]
    fn a_message_that_times_out_and_a_subscribe_answered_503_go_to_the_next_address() {
        let t0 = Instant::now();
        let (mut agent, id, dns) = registered_at_the_first(t0);
        agent
            .message(id, uri("sip:bob@example.com"), b"text/plain", b"hello", t0)
            .unwrap();
        let seen = run(&mut agent, id, &dns, t0, t0 + Duration::from_secs(33));
        let messages = sent(&seen, "MESSAGE");
        assert_eq!(
            messages.last().map(|(to, _)| *to),
            Some(addr("198.51.100.41:5080")),
            "timer F, then the next address"
        );
        assert!(
            !seen
                .events
                .iter()
                .any(|event| matches!(event, UaEvent::MessageSent { .. })),
            "nothing was reported of the first server's silence"
        );
        let (to, message) = messages.last().unwrap();
        deliver(&mut agent, *to, &respond(message, "SIP/2.0 200 OK"), t0);
        let seen = settle(&mut agent, id, &dns, t0);
        assert!(seen.events.iter().any(|event| matches!(
            event,
            UaEvent::MessageSent { status, .. } if status.get() == 200
        )));

        // the account now sends to the second address; a SUBSCRIBE refused
        // 503 there has nowhere left to go and is reported
        let wanted = crate::subscription::Subscribe::new(uri("sip:bob@example.com"), "presence");
        agent.subscribe(id, &wanted, t0).unwrap();
        let seen = settle(&mut agent, id, &dns, t0);
        let (to, subscribe) = sent(&seen, "SUBSCRIBE")[0].clone();
        assert_eq!(to, addr("198.51.100.41:5080"));
        deliver(
            &mut agent,
            to,
            &respond(&subscribe, "SIP/2.0 503 Service Unavailable"),
            t0,
        );
        let seen = settle(&mut agent, id, &dns, t0);
        assert!(sent(&seen, "SUBSCRIBE").is_empty(), "no address left");
        assert!(
            seen.events
                .iter()
                .any(|event| matches!(event, UaEvent::SubscriptionEnded { .. })),
            "{:?}",
            seen.events
        );
    }

    #[test]
    fn a_subscribe_answered_503_by_the_first_address_goes_to_the_second() {
        let t0 = Instant::now();
        let (mut agent, id, dns) = registered_at_the_first(t0);
        let wanted = crate::subscription::Subscribe::new(uri("sip:bob@example.com"), "presence");
        agent.subscribe(id, &wanted, t0).unwrap();
        let seen = settle(&mut agent, id, &dns, t0);
        let (to, subscribe) = sent(&seen, "SUBSCRIBE")[0].clone();
        assert_eq!(to, addr("192.0.2.40:5080"));
        deliver(
            &mut agent,
            to,
            &respond(&subscribe, "SIP/2.0 503 Service Unavailable"),
            t0,
        );
        let seen = settle(&mut agent, id, &dns, t0);
        let again = sent(&seen, "SUBSCRIBE");
        assert_eq!(again.len(), 1);
        assert_eq!(again[0].0, addr("198.51.100.41:5080"));
        assert!(
            !seen
                .events
                .iter()
                .any(|event| matches!(event, UaEvent::SubscriptionEnded { .. }))
        );
    }

    #[test]
    fn a_call_to_a_destination_of_its_own_is_not_moved() {
        let t0 = Instant::now();
        let (mut agent, id, dns) = registered_at_the_first(t0);
        let elsewhere = addr("203.0.113.9:5060");
        agent
            .call(
                id,
                &OutgoingCall::new(uri("sip:bob@example.com")).to_address(UDP, elsewhere),
                t0,
            )
            .unwrap();
        let seen = settle(&mut agent, id, &dns, t0);
        let (_, invite) = sent(&seen, "INVITE")[0].clone();
        deliver(
            &mut agent,
            elsewhere,
            &respond(&invite, "SIP/2.0 503 Service Unavailable"),
            t0,
        );
        let seen = settle(&mut agent, id, &dns, t0);
        assert!(sent(&seen, "INVITE").is_empty());
        assert!(
            seen.events
                .iter()
                .any(|event| matches!(event, UaEvent::CallEnded { .. }))
        );
    }

    #[test]
    fn once_every_address_has_failed_the_name_is_looked_up_again_and_followed() {
        // the PBX moved: every address the old answer named is dead, and the
        // retry after the back-off asks the DNS again and finds it
        let t0 = Instant::now();
        let mut agent = agent(t0);
        let id = agent.add_account(located("sip:pbx.example.com"));
        agent.register(id, t0).unwrap();
        let old = Dns::default()
            .srv(
                "_sip._udp.pbx.example.com",
                &[(5060, "sip.example.com")],
                3_600,
            )
            .a("sip.example.com", "192.0.2.40", 3_600);
        let seen = settle(&mut agent, id, &old, t0);
        assert_eq!(seen.registers(), [addr("192.0.2.40:5060")]);

        let moved = Dns::default()
            .srv(
                "_sip._udp.pbx.example.com",
                &[(5060, "sip.example.com")],
                3_600,
            )
            .a("sip.example.com", "203.0.113.77", 3_600);
        let seen = run(&mut agent, id, &moved, t0, t0 + Duration::from_secs(33));
        assert!(seen.events.iter().any(|event| matches!(
            event,
            UaEvent::RegistrationFailed {
                reason: RegistrationFailure::Unreachable,
                retry_in: Some(_),
                ..
            }
        )));
        let seen = run(
            &mut agent,
            id,
            &moved,
            t0 + Duration::from_secs(33),
            t0 + Duration::from_secs(33 + 600),
        );
        assert!(
            seen.asked
                .iter()
                .any(|query| query.record == RecordType::Srv),
            "the retry looked the name up again"
        );
        assert_eq!(seen.registers().first(), Some(&addr("203.0.113.77:5060")));
    }

    #[test]
    fn when_the_answer_expires_a_registration_follows_the_name_to_its_new_address() {
        let t0 = Instant::now();
        let mut agent = agent(t0);
        let id = agent.add_account(located("sip:pbx.example.com"));
        agent.register(id, t0).unwrap();
        let dns = Dns::default()
            .srv(
                "_sip._udp.pbx.example.com",
                &[(5060, "sip.example.com")],
                600,
            )
            .a("sip.example.com", "192.0.2.40", 300);
        let seen = settle(&mut agent, id, &dns, t0);
        let (_, request) = seen.sent.last().unwrap();
        deliver(&mut agent, addr("192.0.2.40:5060"), &granted(request), t0);
        let _ = settle(&mut agent, id, &dns, t0);

        // the same answer at 300 s: looked up, and nothing sent
        let at = t0 + Duration::from_secs(300);
        let seen = run(&mut agent, id, &dns, t0, at);
        assert_eq!(
            seen.asked.len(),
            2,
            "SRV and A, once the A record's 300 s ran out"
        );
        assert!(
            seen.registers().is_empty(),
            "the address in use is still named"
        );

        // then the PBX moves, and the next expiry follows it at once
        let moved = Dns::default()
            .srv(
                "_sip._udp.pbx.example.com",
                &[(5060, "sip.example.com")],
                600,
            )
            .a("sip.example.com", "203.0.113.77", 300);
        let later = at + Duration::from_secs(300);
        let seen = run(&mut agent, id, &moved, at, later);
        assert_eq!(seen.registers(), [addr("203.0.113.77:5060")]);
    }

    #[test]
    fn a_lost_resolver_has_a_located_account_looked_up_again_and_the_ladder_climbs_on_the_answer() {
        let t0 = Instant::now();
        let mut agent = agent(t0);
        let id = agent.add_account(located("sip:pbx.example.com"));
        agent.register(id, t0).unwrap();
        let seen = settle(&mut agent, id, &pbx(3_600), t0);
        let (_, request) = seen.sent.last().unwrap();
        deliver(&mut agent, addr("192.0.2.40:5080"), &granted(request), t0);
        let _ = settle(&mut agent, id, &pbx(3_600), t0);

        // the resolver comes back naming another server: the rung that
        // asks for an address asks it of the resolver, and the REGISTER
        // goes there as soon as it answers, not a transaction's time later
        let t1 = t0 + Duration::from_secs(10);
        agent.name_resolution_lost(t1);
        let moved = Dns::default()
            .srv(
                "_sip._udp.pbx.example.com",
                &[(5060, "sip3.example.com")],
                3_600,
            )
            .a("sip3.example.com", "203.0.113.90", 3_600);
        let seen = settle(&mut agent, id, &moved, t1);
        assert_eq!(
            seen.asked
                .iter()
                .map(|query| query.name.to_string())
                .collect::<Vec<_>>(),
            ["_sip._udp.pbx.example.com", "sip3.example.com"]
        );
        assert_eq!(seen.registers(), [addr("203.0.113.90:5060")]);
    }

    #[test]
    fn a_time_to_live_is_held_between_a_minute_and_a_day() {
        let t0 = Instant::now();
        for (ttl, expected) in [(0, MIN_TTL), (5, MIN_TTL), (7 * 86_400, MAX_TTL)] {
            let mut agent = agent(t0);
            let id = agent.add_account(located("sip:pbx.example.com:5060"));
            agent.register(id, t0).unwrap();
            let dns = Dns::default().a("pbx.example.com", "192.0.2.40", ttl);
            let _ = settle(&mut agent, id, &dns, t0);
            assert_eq!(
                agent.location_deadline(),
                Some(t0 + expected),
                "a TTL of {ttl}"
            );
        }
    }

    #[test]
    fn a_name_that_resolves_to_nothing_fails_the_register_and_backs_off() {
        let t0 = Instant::now();
        let mut agent = agent(t0);
        let id = agent.add_account(located("sip:nowhere.example.com"));
        agent.register(id, t0).unwrap();
        let seen = settle(&mut agent, id, &Dns::default(), t0);
        assert!(seen.sent.is_empty());
        assert!(seen.events.iter().any(|event| matches!(
            event,
            UaEvent::LocateFailed {
                reason: LocateError::NotFound,
                ..
            }
        )));
        assert!(seen.events.iter().any(|event| matches!(
            event,
            UaEvent::RegistrationFailed {
                reason: RegistrationFailure::Unreachable,
                retry_in: Some(_),
                ..
            }
        )));
    }

    /// The lookup and the REGISTER behind it wait no longer than the account said.
    #[test]
    fn a_name_that_stays_away_is_asked_for_within_the_accounts_own_maximum() {
        let t0 = Instant::now();
        let limit = Duration::from_mins(2);
        let mut agent = agent(t0);
        let id =
            agent.add_account(located("sip:nowhere.example.com").registration_retry_max(limit));
        agent.register(id, t0).unwrap();
        let end = t0 + Duration::from_hours(1);
        let seen = run(&mut agent, id, &Dns::default(), t0, end);
        let mut waits = Vec::new();
        for event in &seen.events {
            match event {
                UaEvent::LocateFailed { retry_in, .. } => waits.push(*retry_in),
                UaEvent::RegistrationFailed { retry_in, .. } => waits.extend(*retry_in),
                _ => {}
            }
        }
        assert!(waits.len() > 50, "{waits:?}");
        assert!(waits.iter().all(|wait| *wait <= limit), "{waits:?}");
    }

    #[test]
    fn a_numeric_registrar_is_registered_with_at_once_and_only_once() {
        let t0 = Instant::now();
        let mut agent = agent(t0);
        let id = agent.add_account(located("sip:192.0.2.9"));
        agent.register(id, t0).unwrap();
        let seen = settle(&mut agent, id, &Dns::default(), t0);
        assert!(seen.asked.is_empty());
        assert_eq!(seen.registers(), [addr("192.0.2.9:5060")]);
        assert_eq!(agent.location_deadline(), None, "a literal never expires");
    }

    #[test]
    fn a_trunk_named_by_host_is_located_on_its_first_round_and_can_then_call() {
        let t0 = Instant::now();
        let mut agent = agent(t0);
        let id = agent.add_account(Account::unregistered_located(
            uri("sip:pbx@example.com"),
            uri("sip:pbx@192.0.2.1"),
            UDP,
            uri("sip:proxy.example.com"),
        ));
        agent.handle_timeout(t0);
        let dns = Dns::default().a("proxy.example.com", "198.51.100.20", 3_600);
        let seen = settle(&mut agent, id, &dns, t0);
        assert_eq!(seen.asked.len(), 2, "SRV, then the host");
        assert_eq!(agent.located_targets(id), [addr("198.51.100.20:5060")]);
        agent
            .call(id, &OutgoingCall::new(uri("sip:bob@example.com")), t0)
            .unwrap();
        let seen = settle(&mut agent, id, &dns, t0);
        assert!(
            seen.sent
                .iter()
                .any(|(to, bytes)| bytes.starts_with(b"INVITE ")
                    && *to == addr("198.51.100.20:5060"))
        );
    }

    const TLS: TransportId = TransportId(7);

    /// A push proxy over TLS, found by SRV at two hosts.
    fn proxy() -> Dns {
        Dns::default()
            .srv(
                "_sips._tcp.pbx.example.com",
                &[(5061, "nova.example.com"), (5061, "orion.example.com")],
                3_600,
            )
            .a("nova.example.com", "192.0.2.54", 3_600)
            .a("orion.example.com", "198.51.100.55", 3_600)
    }

    fn nova() -> SocketAddr {
        addr("192.0.2.54:5061")
    }

    fn orion() -> SocketAddr {
        addr("198.51.100.55:5061")
    }

    /// An account on a TLS connection of its own to a server found by SRV,
    /// asked to register: what it asked for.
    fn on_tls(now: Instant) -> (UserAgent, AccountId, Seen) {
        let mut agent = agent(now);
        let id = agent.add_account(
            Account::located(
                uri("sips:alice@pbx.example.com"),
                uri("sips:pbx.example.com"),
                uri("sips:alice@192.0.2.1;transport=tls"),
                UDP,
            )
            .on_stream(TransportProtocol::Tls),
        );
        agent.register(id, now).unwrap();
        let seen = settle(&mut agent, id, &proxy(), now);
        (agent, id, seen)
    }

    fn wanted(seen: &Seen) -> Vec<SocketAddr> {
        seen.events
            .iter()
            .filter_map(|event| match event {
                UaEvent::TransportWanted {
                    protocol: TransportProtocol::Tls,
                    destination,
                    ..
                } => Some(*destination),
                _ => None,
            })
            .collect()
    }

    fn failed(seen: &Seen) -> bool {
        seen.events
            .iter()
            .any(|event| matches!(event, UaEvent::RegistrationFailed { .. }))
    }

    #[test]
    fn a_connection_that_could_not_be_opened_sends_the_register_to_the_next_address_at_once() {
        // RFC 3263 §4.3: the first host refused the connection, so the next
        // one the same answer named is tried now, not after the back-off
        let t0 = Instant::now();
        let (mut agent, id, seen) = on_tls(t0);
        assert_eq!(wanted(&seen), [nova()]);
        assert!(seen.registers().is_empty(), "the REGISTER waits for it");

        agent.flow_unavailable(t0);
        let seen = settle(&mut agent, id, &proxy(), t0);
        assert_eq!(wanted(&seen), [orion()], "{:?}", seen.events);
        assert!(!failed(&seen), "a failover is not a failure");
        assert!(seen.asked.is_empty(), "nothing looked up again");

        agent
            .receive(
                Input::TransportBound {
                    transport: TLS,
                    protocol: TransportProtocol::Tls,
                    local: addr("192.0.2.1:50123"),
                    remote: Some(orion()),
                },
                t0,
            )
            .unwrap();
        let seen = settle(&mut agent, id, &proxy(), t0);
        assert_eq!(seen.registers(), [orion()]);
    }

    #[test]
    fn a_connection_that_never_came_sends_the_register_to_the_next_address() {
        let t0 = Instant::now();
        let (mut agent, id, _) = on_tls(t0);
        // nothing said about it: the wait runs out instead
        let seen = run(
            &mut agent,
            id,
            &proxy(),
            t0,
            t0 + crate::oversize::STREAM_WAIT + Duration::from_secs(1),
        );
        assert_eq!(wanted(&seen), [orion()], "{:?}", seen.events);
        assert!(!failed(&seen), "a failover is not a failure");
    }

    #[test]
    fn a_connection_refused_at_the_last_address_fails_at_once_and_backs_off() {
        let t0 = Instant::now();
        let (mut agent, id, _) = on_tls(t0);
        agent.flow_unavailable(t0);
        let _ = settle(&mut agent, id, &proxy(), t0);
        agent.flow_unavailable(t0);
        let seen = settle(&mut agent, id, &proxy(), t0);
        assert!(
            seen.events.iter().any(|event| matches!(
                event,
                UaEvent::RegistrationFailed {
                    reason: RegistrationFailure::Unreachable,
                    retry_in: Some(_),
                    ..
                }
            )),
            "{:?}",
            seen.events
        );
        assert!(wanted(&seen).is_empty(), "nothing asked until the retry");
    }

    #[test]
    fn a_failure_with_two_servers_waited_for_names_neither() {
        // the failure names no server: with two in question, each waits on
        let t0 = Instant::now();
        let (mut agent, id, _) = on_tls(t0);
        let other = agent.add_account(
            Account::new(
                uri("sips:bob@other.example.com"),
                uri("sips:other.example.com"),
                uri("sips:bob@192.0.2.1;transport=tls"),
                UDP,
                addr("203.0.113.20:5061"),
            )
            .on_stream(TransportProtocol::Tls),
        );
        agent.register(other, t0).unwrap();
        let _ = settle(&mut agent, id, &proxy(), t0);
        agent.flow_unavailable(t0);
        let seen = settle(&mut agent, id, &proxy(), t0);
        assert!(wanted(&seen).is_empty(), "{:?}", seen.events);
        assert!(!failed(&seen));
    }

    /// One PBX hosting two tenants, each with a SIP domain of its own, both
    /// served at [`nova`].
    fn tenants() -> Dns {
        Dns::default()
            .srv(
                "_sips._tcp.pbx.example.com",
                &[(5061, "nova.example.com")],
                3_600,
            )
            .srv(
                "_sips._tcp.tenant.example.net",
                &[(5061, "nova.example.com")],
                3_600,
            )
            .a("nova.example.com", "192.0.2.54", 3_600)
    }

    /// `user` at `domain`, on a TLS connection of its own.
    fn tenant(user: &str, domain: &str) -> Account {
        Account::located(
            uri(&format!("sips:{user}@{domain}")),
            uri(&format!("sips:{domain}")),
            uri(&format!("sips:{user}@192.0.2.1;transport=tls")),
            UDP,
        )
        .on_stream(TransportProtocol::Tls)
    }

    /// What went out, by transport, and the events, every lookup answered
    /// from `dns` for the account that asked it.
    fn settle_all(
        agent: &mut UserAgent,
        dns: &Dns,
        now: Instant,
    ) -> (Vec<(TransportId, Vec<u8>)>, Vec<UaEvent>) {
        let mut sent = Vec::new();
        let mut events = Vec::new();
        loop {
            let mut moved = false;
            while let Some(transmit) = agent.poll_transmit() {
                sent.push((transmit.transport, transmit.payload.to_vec()));
                moved = true;
            }
            while let Some(event) = agent.poll_event() {
                moved = true;
                if let UaEvent::LookupWanted { account, query } = &event {
                    // names are read without regard to case (RFC 4343)
                    let name = query.name.to_string().to_ascii_lowercase();
                    let answer = dns
                        .0
                        .get(&(name, query.record))
                        .cloned()
                        .unwrap_or(Answer::Nothing);
                    agent.looked_up(*account, query, answer, now).unwrap();
                }
                events.push(event);
            }
            if !moved {
                return (sent, events);
            }
        }
    }

    fn asks(events: &[UaEvent]) -> usize {
        events
            .iter()
            .filter(|event| matches!(event, UaEvent::TransportWanted { .. }))
            .count()
    }

    fn registers_on(sent: &[(TransportId, Vec<u8>)]) -> Vec<TransportId> {
        sent.iter()
            .filter(|(_, bytes)| bytes.starts_with(b"REGISTER "))
            .map(|(transport, _)| *transport)
            .collect()
    }

    /// What a networking layer does with an ask: a connection for each
    /// identity waiting at `nova`, said to be checked against it and bound.
    fn open_for_each(agent: &mut UserAgent, first: u32, now: Instant) -> Vec<StreamIdentity> {
        let identities = agent.stream_identities_wanted(TransportProtocol::Tls, nova());
        for (at, identity) in (first..).zip(&identities) {
            agent.stream_opening(
                TransportId(at),
                TransportProtocol::Tls,
                nova(),
                identity.clone(),
            );
            agent
                .receive(
                    Input::TransportBound {
                        transport: TransportId(at),
                        protocol: TransportProtocol::Tls,
                        local: addr("192.0.2.1:50123"),
                        remote: Some(nova()),
                    },
                    now,
                )
                .unwrap();
        }
        identities
    }

    #[test]
    fn tenants_of_two_domains_at_one_address_each_ask_for_a_connection_of_their_own() {
        let t0 = Instant::now();
        let mut agent = agent(t0);
        let alice = agent.add_account(tenant("alice", "pbx.example.com"));
        let bob = agent.add_account(tenant("bob", "tenant.example.net"));
        agent.register(alice, t0).unwrap();
        let (_, events) = settle_all(&mut agent, &tenants(), t0);
        assert_eq!(asks(&events), 1);
        let opened = open_for_each(&mut agent, 7, t0);
        assert_eq!(
            opened
                .iter()
                .map(StreamIdentity::server_name)
                .collect::<Vec<_>>(),
            [Some("pbx.example.com")]
        );
        let (sent, _) = settle_all(&mut agent, &tenants(), t0);
        assert_eq!(registers_on(&sent), [TransportId(7)]);

        // the connection to that address is held to the first tenant's name
        agent.register(bob, t0).unwrap();
        let (sent, events) = settle_all(&mut agent, &tenants(), t0);
        assert_eq!(asks(&events), 1, "the second tenant asks for its own");
        assert!(registers_on(&sent).is_empty(), "and waits for it");
        let opened = open_for_each(&mut agent, 8, t0);
        assert_eq!(
            opened
                .iter()
                .map(StreamIdentity::server_name)
                .collect::<Vec<_>>(),
            [Some("tenant.example.net")]
        );
        let (sent, _) = settle_all(&mut agent, &tenants(), t0);
        assert_eq!(registers_on(&sent), [TransportId(8)]);

        // each refresh stays on its own
        agent.register(alice, t0).unwrap();
        agent.register(bob, t0).unwrap();
        let (sent, events) = settle_all(&mut agent, &tenants(), t0);
        assert_eq!(asks(&events), 0);
        let mut on = registers_on(&sent);
        on.sort_unstable();
        assert_eq!(on, [TransportId(7), TransportId(8)]);
    }

    #[test]
    fn accounts_of_one_domain_at_one_address_share_one_connection() {
        let t0 = Instant::now();
        let mut agent = agent(t0);
        let alice = agent.add_account(tenant("alice", "pbx.example.com"));
        let bob = agent.add_account(tenant("bob", "PBX.example.com"));
        agent.register(alice, t0).unwrap();
        let _ = settle_all(&mut agent, &tenants(), t0);
        assert_eq!(open_for_each(&mut agent, 7, t0).len(), 1);
        let _ = settle_all(&mut agent, &tenants(), t0);
        agent.register(bob, t0).unwrap();
        let (sent, events) = settle_all(&mut agent, &tenants(), t0);
        assert_eq!(asks(&events), 0, "the same name, without regard to case");
        assert_eq!(registers_on(&sent), [TransportId(7)]);
    }

    #[test]
    fn a_connection_refused_for_one_tenant_moves_on_only_that_tenant() {
        let t0 = Instant::now();
        let mut agent = agent(t0);
        let alice = agent.add_account(tenant("alice", "pbx.example.com"));
        let bob = agent.add_account(tenant("bob", "tenant.example.net"));
        agent.register(alice, t0).unwrap();
        agent.register(bob, t0).unwrap();
        let (_, events) = settle_all(&mut agent, &tenants(), t0);
        assert_eq!(asks(&events), 2);
        let identities = agent.stream_identities_wanted(TransportProtocol::Tls, nova());
        assert_eq!(identities.len(), 2, "one connection for each name");
        for (at, identity) in [7, 8].into_iter().zip(identities) {
            agent.stream_opening(TransportId(at), TransportProtocol::Tls, nova(), identity);
        }

        // the server's certificate does not name the second tenant
        agent.flow_unavailable_on(TransportId(8), t0);
        let (_, events) = settle_all(&mut agent, &tenants(), t0);
        assert!(
            events.iter().any(|event| matches!(
                event,
                UaEvent::RegistrationFailed { account, .. } if *account == bob
            )),
            "{events:?}"
        );
        assert_eq!(
            agent.registration_state(alice),
            Some(RegistrationState::Registering),
            "the first tenant waits on for its own"
        );
        agent
            .receive(
                Input::TransportBound {
                    transport: TransportId(7),
                    protocol: TransportProtocol::Tls,
                    local: addr("192.0.2.1:50123"),
                    remote: Some(nova()),
                },
                t0,
            )
            .unwrap();
        let (sent, _) = settle_all(&mut agent, &tenants(), t0);
        assert_eq!(registers_on(&sent), [TransportId(7)]);
    }
}
