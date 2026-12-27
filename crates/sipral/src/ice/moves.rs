// SPDX-License-Identifier: AGPL-3.0-only OR LicenseRef-Sipral-Commercial
// Copyright (c) 2026 Sipral

//! A stream that changes sockets, for a call that follows its host to another network.
//!
//! An agent is made of its socket: candidates, pairs and relay all name it. So the stream gets
//! another agent, under new credentials in the same role, and the offer that describes it is an ICE
//! restart (RFC 8445 §9, RFC 8839 §4.4.1.1.1). It runs from the moment that offer has gone, since
//! the old socket reaches nobody any more: it answers the checks that overtake the answer (RFC 8445
//! §7.3), sends nothing of its own before a pair of its own is valid (§12.1), and is given the far
//! end's side with the answer.
//!
//! A failed offer leaves ICE as it was (RFC 8839 §4.4), which for the descriptions is the agent
//! before it. [`Ice::replaces`] remembers which, so that an exchange about that one, a hold for
//! instance, does not touch the one that waits.

use std::net::SocketAddr;
use std::time::Instant;

use sipral_core::auth::KeySource;

use super::{Ice, LocalIce, Running, SharedRelay};
use crate::error::MediaError;
use crate::relay::Relay;

/// The ICE of one stream in an offer that moves its call or restarts it, taken up once the offer
/// has gone.
pub(crate) enum Path {
    /// Its socket stays, and so do its agent and its lines.
    Kept,
    /// Its agent restarts on the socket it has.
    Restarted(LocalIce),
    /// Another agent takes over, on another socket.
    Moved(LocalIce, Box<Ice>),
}

impl Path {
    /// What to describe the stream with; `None` leaves its lines as they are.
    pub(crate) const fn local(&self) -> Option<&LocalIce> {
        match self {
            Self::Kept => None,
            Self::Restarted(local) | Self::Moved(local, _) => Some(local),
        }
    }

    /// The offer did not go: the relay it named, live.
    pub(crate) fn into_relay(self) -> Option<Relay> {
        match self {
            Self::Moved(_, agent) => agent.into_relays().pop(),
            Self::Kept | Self::Restarted(_) => None,
        }
    }
}

impl Ice {
    /// The ICE for the stream this agent runs, described next at `address`, with `public` as its
    /// address from outside. `agreed` is what the two ends last agreed on, and `restart` asks for
    /// new credentials where nothing else does.
    ///
    /// A `relay` for the socket goes to the new agent. One the stream has no use for, in the lite
    /// role or of the other address family, stays in its slot.
    ///
    /// # Errors
    ///
    /// As [`LocalIce::draw`].
    pub(crate) fn path(
        &self,
        agreed: &LocalIce,
        (address, public): (SocketAddr, Option<SocketAddr>),
        relay: &mut Option<Relay>,
        restart: bool,
        keys: &mut KeySource,
        now: Instant,
    ) -> Result<Path, MediaError> {
        let relayed = relay.as_ref().and_then(Relay::relayed);
        let relayed = relayed.is_some_and(|at| !agreed.lite && at.is_ipv4() == address.is_ipv4());
        let seen_elsewhere = public.is_some() && public != agreed.public;
        // a lite end's agent holds nothing but where it is reached
        if address != self.local || relayed || (agreed.lite && seen_elsewhere) {
            return self.moved(agreed, (address, public), relay, keys, now);
        }
        if !(restart || self.is_unagreed() || seen_elsewhere) {
            return Ok(Path::Kept);
        }
        self.restarted(agreed, public, keys, now)
            .map(Path::Restarted)
    }

    /// The ICE of a restart on the socket this agent has: the candidates it holds, `public` among
    /// them, which stands for the address the last two descriptions agreed on where it is `None`.
    ///
    /// # Errors
    ///
    /// As [`LocalIce::draw`].
    pub(crate) fn restarted(
        &self,
        agreed: &LocalIce,
        public: Option<SocketAddr>,
        keys: &mut KeySource,
        now: Instant,
    ) -> Result<LocalIce, MediaError> {
        // what was agreed says nothing of a socket the far end has yet to agree to
        let public = public.or_else(|| agreed.public.filter(|_| !self.is_unagreed()));
        if agreed.lite && self.is_unagreed() {
            let (local, _) = agreed.beside(keys, (self.local, public), &mut None, now)?;
            return Ok(local);
        }
        let mut local = agreed.restarted(keys, self.gathered())?;
        local.public = None;
        match public {
            Some(public) if !agreed.lite => {
                local.learn_public(self.local, public, now)?;
            }
            public => local.public = public,
        }
        Ok(local)
    }

    /// An agent for another socket, in the role this one has come to (RFC 8445 §9 keeps it).
    fn moved(
        &self,
        agreed: &LocalIce,
        at: (SocketAddr, Option<SocketAddr>),
        relay: &mut Option<Relay>,
        keys: &mut KeySource,
        now: Instant,
    ) -> Result<Path, MediaError> {
        let mut was = agreed.clone();
        if let Running::Full(full) = &self.running {
            was.role = full.agent.role();
        }
        let (local, agent) = was.beside(keys, at, relay, now)?;
        let mut agent = match agent {
            Some(agent) => agent,
            None => local.agent(at.0, keys.block(), now)?,
        };
        agent.replaces = Some(agreed.credentials.clone());
        Ok(Path::Moved(local, Box::new(agent)))
    }

    /// Whether the far end has yet to agree to the socket this agent is on.
    pub(crate) const fn is_unagreed(&self) -> bool {
        self.replaces.is_some()
    }

    /// Whether `local`, of the last exchange, is of the agent before this one.
    pub(crate) fn is_ahead_of(&self, local: &LocalIce) -> bool {
        self.replaces.as_ref() == Some(local.credentials())
    }

    /// Whether `local`, of the last exchange, is what this agent waited for.
    pub(crate) fn is_agreed_by(&self, local: &LocalIce) -> bool {
        self.is_unagreed() && !self.is_ahead_of(local)
    }

    /// Take the relays off the socket this agent leaves, for [`crate::Relays::see_off`]: each with
    /// the Refresh that deletes it (RFC 8656 §8) still to go from that socket, or gone already and
    /// not answered.
    ///
    /// One that shares its socket, server and transport with an allocation of `next`, the agent
    /// that takes over, is left alone: on a socket bound again at the same address the server
    /// would take the deletion for the new allocation's (RFC 8656 §2.2).
    pub(crate) fn leave(
        self,
        next: &(SocketAddr, Vec<SharedRelay>),
        keys: &mut KeySource,
        now: Instant,
    ) -> Vec<Relay> {
        if self.shared_relay().is_none() {
            return self.into_releasing();
        }
        let mut relays = self.into_relays();
        let (local, held) = next;
        relays.retain_mut(|relay| {
            let kept = relay.local() == *local
                && held.iter().any(|next| {
                    next.server() == relay.server() && next.transport() == relay.transport()
                });
            if kept {
                return false;
            }
            relay.ask_back(keys, now);
            relay.is_releasing()
        });
        relays
    }
}
