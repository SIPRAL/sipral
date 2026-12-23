// SPDX-License-Identifier: AGPL-3.0-only OR LicenseRef-Sipral-Commercial
// Copyright (c) 2026 Sipral

//! Moved while it still rings: the INVITE's own exchange is over for the phone that was asked, and
//! stands for every other one.

use std::cell::RefCell;

use super::*;

/// The INVITE as a proxy that takes `100rel` out leaves it: its 183 needs no PRACK.
fn unreliable(message: &[u8]) -> Vec<u8> {
    if message.starts_with(b"INVITE ") {
        String::from_utf8_lossy(message)
            .replace("100rel", "norel1")
            .into_bytes()
    } else {
        message.to_vec()
    }
}

fn body(message: &[u8]) -> String {
    let text = String::from_utf8_lossy(message);
    let (_, body) = text.split_once("\r\n\r\n").expect("a blank line");
    body.to_owned()
}

impl End {
    /// Take the INVITE and ring with media.
    fn ring(&mut self, invites: &[Vec<u8>], now: Instant) {
        let _ = self.stack.account("bob", caller_sip());
        for invite in invites {
            self.stack.deliver(invite, caller_sip(), now);
        }
        self.stack.drain(now, false);
        self.call = self.stack.call();
        let (media, socket) = (self.media(None), self.socket);
        let (engine, agent, call) = self.parts();
        engine
            .ring_with(agent, call, socket, media, now)
            .expect("rings with media");
    }
}

impl Net {
    fn invites(&mut self) -> Vec<Vec<u8>> {
        let caller = &mut self.ends[CALLER].stack;
        caller.drain(self.now, false);
        caller.outbound()
    }

    fn answer_early(&mut self) {
        let now = self.now;
        let (engine, agent, call) = self.ends[CALLEE].parts();
        engine
            .answer(agent, call, callee_media(), now)
            .expect("answered");
    }
}

/// The 200 to the INVITE says again what the 183 said (RFC 6337 §3.1.1), which the move has
/// replaced: the far end's next offer is no restart, so the path stands (RFC 8839 §4.4).
#[test]
fn a_late_200_does_not_undo_the_move() {
    let mut net = Net::between(Pair::asymmetric(catalog(), catalog()));
    net.place(None);
    let now = net.now;
    let invites: Vec<_> = net.invites().iter().map(|sent| unreliable(sent)).collect();
    net.ends[CALLEE].ring(&invites, now);
    let first = RefCell::new(String::new());
    net.signal_through(|message| {
        if message.starts_with(b"SIP/2.0 183") {
            *first.borrow_mut() = body(message);
        }
        message.to_vec()
    });
    net.assert_heard();
    net.moved(CALLER, second());
    net.assert_heard();
    net.answer_early();
    net.signal_through(|message| {
        let text = String::from_utf8_lossy(message);
        if text.starts_with("SIP/2.0 200") && text.contains(" INVITE\r\n") {
            assert_ne!(body(message), *first.borrow());
            with_body(message, "application/sdp", &first.borrow())
        } else {
            message.to_vec()
        }
    });
    net.assert_heard();
    let path = net.path(CALLER);

    let now = net.now;
    let (engine, agent, call) = net.ends[CALLEE].parts();
    engine
        .change_codecs(agent, call, &["PCMU", "PCMA"], now)
        .expect("the offer goes");
    net.signal();
    net.assert_heard();
    assert_eq!(net.path(CALLER), path);
    assert_eq!(net.failures(), []);
}

/// A second phone that rings after the call moved with the first one answers the INVITE's offer
/// (RFC 3261 §12.1), under that offer's ICE credentials and keys.
#[test]
fn a_phone_that_rings_after_the_move_answers_the_invite() {
    for srtp in [
        SrtpPolicy::NotOffered,
        SrtpPolicy::Required,
        SrtpPolicy::DtlsRequired,
    ] {
        let catalog = catalog().with_srtp(srtp);
        let mut net = Net::between(Pair::asymmetric(catalog.clone(), catalog.clone()));
        let now = net.now;
        let socket = at("192.0.2.3:40004");
        let stack = Stack::new(33, at("192.0.2.3:5060"), socket, catalog, now);
        let mut mobile = End::new(stack, socket);
        net.place_with(None, ForkPolicy::KeepAll);
        let invites = net.invites();
        net.ends[CALLEE].ring(&invites, now);
        mobile.ring(&invites, now);
        mobile.stack.drain(now, false);
        let late = mobile.stack.outbound();
        net.signal();
        net.assert_heard();
        net.moved(CALLER, second());
        net.assert_heard();

        let now = net.now;
        let caller = &mut net.ends[CALLER];
        for ringing in &late {
            caller.stack.deliver(ringing, callee_sip(), now);
        }
        caller.stack.drain(now, false);
        let sibling = caller.stack.heard.iter().find_map(|event| match event {
            Event::Signalling(UaEvent::CallForked { sibling, .. }) => Some(*sibling),
            _ => None,
        });
        caller.call = Some(sibling.expect("another dialog"));
        net.ends[CALLEE] = mobile;
        net.signal();
        net.assert_heard();
        assert_eq!(net.path(CALLEE), Some((socket, second())), "{srtp:?}");
        assert_eq!(net.failures(), []);
    }
}
