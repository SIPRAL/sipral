// SPDX-License-Identifier: AGPL-3.0-only OR LicenseRef-Sipral-Commercial
// Copyright (c) 2026 Sipral

//! What a peer said about where it lives, carried into every request the
//! dialog sends afterwards.
//!
//! A dialog learns its remote target from a `Contact` and its route set from
//! `Record-Route` (RFC 3261 §12.1), and keeps both for as long as the call
//! lasts. Everything sent inside it later -- the ACK, a re-INVITE, UPDATE,
//! INFO, REFER, the BYE -- is addressed from what was learned (§12.2.1.1). A
//! fault anywhere along that path does not show when the call is set up. It
//! shows at the end, as a BYE that goes to the wrong place, or as one the
//! stack wrote and cannot read back itself.
//!
//! So this drives the endpoint through a whole call, from either end, with
//! the peer's dialog-creating message -- and, when asked, a target refresh
//! -- built out of the input:
//!
//! - the first byte says what happens: bit 0, the peer calls us rather than
//!   we it; bit 1, a provisional opens an early dialog first; bit 2, a target
//!   refresh follows; bit 3, the refresh is an UPDATE rather than a
//!   re-INVITE; bit 6, every request we write goes out compact;
//! - every line after it is one piece of what the peer sends. `C` is a
//!   `Contact`, `A` one written as a bare addr-spec where §20 allows that,
//!   `R` a `Record-Route` entry, `E` one on the provisional or the refresh,
//!   `D` (and `B`, bare) the `Contact` of the refresh, `F` the peer's own
//!   `From` when it calls, `T` its `To` tag when we call, and `H` and `h`
//!   whole header lines for the dialog-creating message and the refresh. A
//!   lowercase `c`, `a`, `r`, `e`, `d` or `b` joins the previous field with
//!   a comma instead of starting a line of its own. An address is
//!   `display|uri|params`, or `display|uri`, or just the URI; the display
//!   name and the parameter values are quoted and escaped as a peer that
//!   follows §25.1 would write them.
//!
//! Every request the endpoint writes inside the dialog is read back with this
//! stack's own parser, which has to succeed, and then held to what the peer
//! sent: the Request-URI is the remote target, or the first hop when that is
//! a strict router; the `Route` values are the route set in order --
//! reversed from `Record-Route` on the calling side, as received on the
//! called side -- with the target last behind a strict router (§12.2.1.1,
//! §16.12); a URI is carried byte for byte, escapes included, and only where
//! §19.1.5 takes something out of a Request-URI is it compared part by part.
//! A target refresh moves the target and leaves the route set (§12.2.1.2).
//! Each request goes to its next hop -- the first route, else the target,
//! its `maddr` first (RFC 3263 §4) -- or the caller has been asked to resolve
//! that very hop; and a 1xx or 2xx this end answers with copies the caller's
//! `Record-Route` (§12.1.1). When the peer wrote nothing but well-formed
//! fields, the expectation comes from the input rather than from the parser,
//! which is then held to the same bytes; a dialog has to open, and every
//! request in it has to go out.

#![no_main]

use std::net::{IpAddr, SocketAddr};
use std::sync::Arc;
use std::time::Instant;

use libfuzzer_sys::fuzz_target;
use sipral_core::endpoint::{
    AckError, Compaction, Endpoint, EndpointConfig, Event, Host, Input, OutgoingInDialogRequest,
    OutgoingRequest, OutgoingResponse, SendError, TransportId, TransportProtocol,
};
use sipral_core::msg::{
    Contacts, HeaderName, Method, NameAddrRef, ParseMode, ParseScratch, StatusCode, Uri, parse,
    unfold,
};
use sipral_core::transaction::DialogId;

const UDP: TransportId = TransportId(1);
const OUR_CONTACT: &[u8] = b"<sip:alice@192.0.2.1>";
const THEIR_URI: &[u8] = b"sip:bob@example.com";
const THEIR_TAG: &[u8] = b"peer1";

fuzz_target!(|data: &[u8]| {
    let Some((script, peer)) = Peer::read(data) else {
        return;
    };
    let now = Instant::now();
    let mut config = EndpointConfig::default();
    // room for any route set the input can hold, so that §18.1.1's move to
    // a stream is not what every long input ends in
    config.datagram_limit.max_datagram_bytes = 65_000;
    if script.compact() {
        config.datagram_limit.compaction = Compaction::Always;
    }
    let Ok(mut endpoint) = Endpoint::new(config, [7; 32]) else {
        return;
    };
    endpoint
        .receive(
            Input::TransportBound {
                transport: UDP,
                protocol: TransportProtocol::Udp,
                local: local(),
                remote: None,
            },
            now,
        )
        .expect("a transport binds");
    let mut call = Call {
        endpoint,
        now,
        script,
        peer,
        asked: Vec::new(),
        told: None,
    };
    if script.they_call() {
        call.answered();
    } else {
        call.placed();
    }
});

/// What the first byte asks for.
#[derive(Clone, Copy)]
struct Script(u8);

impl Script {
    const fn they_call(self) -> bool {
        self.0 & 1 != 0
    }
    const fn early(self) -> bool {
        self.0 & 2 != 0
    }
    const fn refresh(self) -> bool {
        self.0 & 4 != 0
    }
    const fn by_update(self) -> bool {
        self.0 & 8 != 0
    }
    const fn compact(self) -> bool {
        self.0 & 0x40 != 0
    }
}

/// One address the peer writes: a `Contact`, a `Record-Route` entry, a
/// `From`.
#[derive(Clone, Copy)]
struct Entry<'a> {
    display: &'a [u8],
    uri: &'a [u8],
    params: &'a [u8],
    /// Written after a comma on the line before rather than on a line of its
    /// own.
    joined: bool,
    /// Written as an addr-spec, where §20 allows one.
    bare: bool,
}

impl<'a> Entry<'a> {
    fn read(line: &'a [u8], joined: bool, bare: bool) -> Self {
        let mut fields = line.splitn(3, |&b| b == b'|');
        let first = fields.next().unwrap_or_default();
        let (display, uri, params) = match (fields.next(), fields.next()) {
            (None, _) => (&b""[..], first, &b""[..]),
            (Some(uri), None) => (first, uri, &b""[..]),
            (Some(uri), Some(params)) => (first, uri, params),
        };
        Self {
            display: if bare { b"" } else { display },
            uri,
            params,
            joined,
            bare,
        }
    }

    /// §20: a URI with a comma, a semicolon or a question mark is written in
    /// angle brackets, and so is one with a display name.
    fn bracketed(&self) -> bool {
        !self.bare || self.uri.iter().any(|b| matches!(b, b';' | b'?' | b','))
    }

    /// Whether a peer that follows RFC 3261 could have meant this URI: a
    /// `sip:` or `sips:` URI this stack reads, written in the characters
    /// §25.1 allows in one, every escape complete.
    fn well_formed(&self) -> bool {
        let escapes_complete = self
            .uri
            .iter()
            .enumerate()
            .filter(|(_, b)| **b == b'%')
            .all(|(at, _)| {
                self.uri
                    .get(at + 1..at + 3)
                    .is_some_and(|hex| hex.iter().all(u8::is_ascii_hexdigit))
            });
        escapes_complete
            && self.uri.iter().copied().all(is_uri_byte)
            && Uri::parse(self.uri).is_ok_and(|uri| uri.sip().is_some())
    }
}

/// Everything the peer sends that the input decides.
#[derive(Default)]
struct Peer<'a> {
    contact: Vec<Entry<'a>>,
    record_route: Vec<Entry<'a>>,
    /// `Record-Route` on the provisional, and on the refresh.
    other_route: Vec<Entry<'a>>,
    refreshed: Vec<Entry<'a>>,
    from: Option<Entry<'a>>,
    to_tag: Option<&'a [u8]>,
    lines: Vec<&'a [u8]>,
    refresh_lines: Vec<&'a [u8]>,
}

impl<'a> Peer<'a> {
    fn read(data: &'a [u8]) -> Option<(Script, Self)> {
        let (&first, rest) = data.split_first()?;
        let mut peer = Self::default();
        for line in rest.split(|&b| b == b'\n') {
            let line = line.strip_suffix(b"\r").unwrap_or(line);
            let Some((&kind, value)) = line.split_first() else {
                continue;
            };
            let joined = kind.is_ascii_lowercase();
            match kind.to_ascii_uppercase() {
                b'C' => peer.contact.push(Entry::read(value, joined, false)),
                b'A' => peer.contact.push(Entry::read(value, joined, true)),
                b'R' => peer.record_route.push(Entry::read(value, joined, false)),
                b'E' => peer.other_route.push(Entry::read(value, joined, false)),
                b'D' => peer.refreshed.push(Entry::read(value, joined, false)),
                b'B' => peer.refreshed.push(Entry::read(value, joined, true)),
                b'F' if !joined => peer.from = Some(Entry::read(value, false, false)),
                b'T' if !joined => peer.to_tag = Some(value),
                b'H' if !joined => peer.lines.push(value),
                b'H' => peer.refresh_lines.push(value),
                _ => (),
            }
        }
        Some((Script(first), peer))
    }

    /// Whether the dialog-creating message is all well-formed fields, so what
    /// the dialog should learn can be read off the input itself.
    fn faithful(&self) -> bool {
        self.lines.is_empty()
            && !self.contact.is_empty()
            && self.contact.iter().all(Entry::well_formed)
            && self.record_route.iter().all(Entry::well_formed)
            && self.from.as_ref().is_none_or(Entry::well_formed)
            && self
                .to_tag
                .is_none_or(|tag| !tag.is_empty() && tag.iter().copied().all(is_token_byte))
    }

    /// The same for the refresh.
    fn refresh_faithful(&self) -> bool {
        self.refresh_lines.is_empty()
            && self.refreshed.iter().all(Entry::well_formed)
            && self.other_route.iter().all(Entry::well_formed)
    }

    fn their_uri(&self) -> &'a [u8] {
        self.from.map_or(THEIR_URI, |from| from.uri)
    }
}

/// What this end should hold about the dialog.
#[derive(Clone, Debug, PartialEq, Eq)]
struct Learned {
    target: Vec<u8>,
    /// Nearest first.
    route: Vec<Vec<u8>>,
}

struct Call<'a> {
    endpoint: Endpoint,
    now: Instant,
    script: Script,
    peer: Peer<'a>,
    /// Every `ResolveNeeded` not yet held to the dialog it names.
    asked: Vec<(DialogId, Host, Option<u16>)>,
    /// The hop the caller was last asked to resolve.
    told: Option<(String, Option<u16>)>,
}

impl Call<'_> {
    /// We call; the peer answers.
    fn placed(&mut self) {
        let invite = OutgoingRequest::new(
            Method::Invite,
            Uri::parse(THEIR_URI).expect("a URI"),
            UDP,
            peer(),
        )
        .to(b"<sip:bob@example.com>")
        .from(b"Alice <sip:alice@example.com>")
        .contact(OUR_CONTACT);
        self.endpoint
            .invite(&invite, self.now)
            .expect("the INVITE goes");
        let invite = self.only_request(Method::Invite);
        let tag = self.peer.to_tag.unwrap_or(THEIR_TAG);

        if self.script.early() {
            let ringing = answer(
                &invite,
                180,
                tag,
                &self.peer.contact,
                &self.peer.other_route,
                &self.peer.lines,
            );
            self.deliver(&ringing);
            let early = self.drain().into_iter().find_map(|event| match event {
                Event::Provisional { dialog, .. } => dialog,
                _ => None,
            });
            if let Some(early) = early {
                let held = self.held(early);
                self.resolved(early, &held);
            }
        }

        let ok = answer(
            &invite,
            200,
            tag,
            &self.peer.contact,
            &self.peer.record_route,
            &self.peer.lines,
        );
        // §12.1.2: "taken in reverse order"
        let said = self.said(&ok, true);
        self.deliver(&ok);
        let dialog = self.drain().into_iter().find_map(|event| match event {
            Event::Established { dialog, .. } => Some(dialog),
            _ => None,
        });
        let Some(dialog) = dialog else {
            assert!(
                said.is_none(),
                "a well-formed 2xx opened no dialog:\n{}",
                lossy(&ok)
            );
            return;
        };
        let mut learned = self.learned(dialog, said, &ok, true);
        let remote = Remote {
            uri: THEIR_URI.to_vec(),
            tag: read_tag(&ok, true),
            local_tag: read_tag(&invite, false),
            call_id: read_call_id(&invite),
        };
        let mut seq = read_cseq(&invite);

        if !sent(
            self.endpoint
                .ack_2xx(dialog, None, self.now)
                .map_err(ack_refused),
        ) {
            return;
        }
        let ack = self.in_dialog(Method::Ack, &learned);
        check(&ack, Method::Ack, &learned, &remote, seq);

        if self.script.refresh() {
            let method = if self.script.by_update() {
                Method::Update
            } else {
                Method::Invite
            };
            let refresh = OutgoingInDialogRequest::new(method).contact(OUR_CONTACT);
            let started = if method == Method::Invite {
                self.endpoint.reinvite(dialog, &refresh, self.now).map(Some)
            } else {
                self.endpoint
                    .request_in_dialog(dialog, &refresh, self.now)
                    .map(|_| None)
            };
            let reinvite = match started {
                Ok(reinvite) => reinvite,
                Err(refused) => {
                    sent::<()>(Err(refused));
                    return;
                }
            };
            let request = self.in_dialog(method, &learned);
            seq = check(&request, method, &learned, &remote, seq + 1);

            let ok = answer(
                &request,
                200,
                tag,
                &self.peer.refreshed,
                &self.peer.other_route,
                &self.peer.refresh_lines,
            );
            self.deliver(&ok);
            let answered = self.drain().into_iter().any(|event| {
                matches!(
                    event,
                    Event::ReinviteAnswered { .. } | Event::Response { .. }
                )
            });
            learned = self.refreshed(dialog, learned, &ok);
            if let Some(reinvite) = reinvite.filter(|_| answered) {
                if !sent(
                    self.endpoint
                        .ack_reinvite(reinvite, None, self.now)
                        .map_err(ack_refused),
                ) {
                    return;
                }
                let ack = self.in_dialog(Method::Ack, &learned);
                check(&ack, Method::Ack, &learned, &remote, seq);
            }
        }

        self.rest_of_the_call(dialog, &learned, &remote, seq, false);
    }

    /// The peer calls; we answer.
    fn answered(&mut self) {
        let their_from = self.their_from();
        let invite = their_request(
            "INVITE",
            1,
            "in1",
            &their_from,
            b"<sip:alice@192.0.2.1>",
            &self.peer.contact,
            &self.peer.record_route,
            &self.peer.lines,
        );
        // §12.1.1: "taken in order"
        let said = self.said(&invite, false);
        self.deliver(&invite);
        let transaction = self.drain().into_iter().find_map(|event| match event {
            Event::IncomingInvite { transaction, .. } => Some(transaction),
            _ => None,
        });
        let Some(transaction) = transaction else {
            assert!(
                said.is_none(),
                "a well-formed INVITE was not offered as a call:\n{}",
                lossy(&invite)
            );
            return;
        };

        if self.script.early() {
            let ringing = OutgoingResponse::new(StatusCode::RINGING).contact(OUR_CONTACT);
            if let Ok(early) = self
                .endpoint
                .respond_invite(transaction, &ringing, self.now)
            {
                let written = self.only_response();
                same_record_route(&invite, &written);
                self.drain();
                if let Some(early) = early {
                    let held = self.held(early);
                    self.resolved(early, &held);
                }
            }
        }

        let ok = OutgoingResponse::new(StatusCode::OK).contact(OUR_CONTACT);
        let opened = self.endpoint.respond_invite(transaction, &ok, self.now);
        let dialog = match opened {
            Ok(Some(dialog)) => dialog,
            other => {
                assert!(
                    said.is_none(),
                    "a well-formed INVITE was answered with no dialog ({other:?}):\n{}",
                    lossy(&invite)
                );
                return;
            }
        };
        let written = self.only_response();
        same_record_route(&invite, &written);
        self.drain();

        let faithful = said.is_some();
        let mut learned = self.learned(dialog, said, &invite, false);
        let remote = Remote {
            uri: read_from_uri(&invite),
            tag: read_tag(&invite, false),
            local_tag: read_tag(&written, true),
            call_id: read_call_id(&invite),
        };
        if faithful {
            assert_eq!(
                lossy(&remote.uri),
                lossy(self.peer.their_uri()),
                "the parser reads another From than the peer wrote:\n{}",
                lossy(&invite)
            );
        }
        let our_to = [
            &b"<sip:alice@192.0.2.1>;tag="[..],
            remote.local_tag.as_deref().unwrap_or_default(),
        ]
        .concat();

        let their_ack = their_request("ACK", 1, "in1ack", &their_from, &our_to, &[], &[], &[]);
        self.deliver(&their_ack);
        self.drain();

        if self.script.refresh() {
            let method = if self.script.by_update() {
                "UPDATE"
            } else {
                "INVITE"
            };
            let refresh = their_request(
                method,
                2,
                "in2",
                &their_from,
                &our_to,
                &self.peer.refreshed,
                &self.peer.other_route,
                &self.peer.refresh_lines,
            );
            self.deliver(&refresh);
            for event in self.drain() {
                match event {
                    Event::IncomingReinvite { transaction, .. } => {
                        let ok = OutgoingResponse::new(StatusCode::OK).contact(OUR_CONTACT);
                        let _ = self.endpoint.respond_invite(transaction, &ok, self.now);
                        let ack =
                            their_request("ACK", 2, "in2", &their_from, &our_to, &[], &[], &[]);
                        self.drain_transmits();
                        self.deliver(&ack);
                    }
                    Event::IncomingInDialog { transaction, .. } => {
                        let ok = OutgoingResponse::new(StatusCode::OK).contact(OUR_CONTACT);
                        let _ = self.endpoint.respond(transaction, &ok, self.now);
                    }
                    _ => (),
                }
            }
            self.drain_transmits();
            self.drain();
            learned = self.refreshed(dialog, learned, &refresh);
        }

        self.rest_of_the_call(dialog, &learned, &remote, 0, true);
    }

    /// INFO, UPDATE, REFER, a re-INVITE when we have not sent one yet, and
    /// the BYE, each held to what the dialog learned.
    fn rest_of_the_call(
        &mut self,
        dialog: DialogId,
        learned: &Learned,
        remote: &Remote,
        mut seq: u32,
        reinvite: bool,
    ) {
        let info = OutgoingInDialogRequest::new(Method::Info);
        let update = OutgoingInDialogRequest::new(Method::Update).contact(OUR_CONTACT);
        let refer = OutgoingInDialogRequest::new(Method::Refer)
            .contact(OUR_CONTACT)
            .header(HeaderName::ReferTo, b"<sip:carol@example.com>");
        for request in [info, update, refer] {
            let method = request.method();
            if !sent(self.endpoint.request_in_dialog(dialog, &request, self.now)) {
                return;
            }
            let written = self.in_dialog(method, learned);
            seq = check(&written, method, learned, remote, seq + 1);
        }
        if reinvite {
            let request = OutgoingInDialogRequest::new(Method::Invite).contact(OUR_CONTACT);
            if !sent(self.endpoint.reinvite(dialog, &request, self.now)) {
                return;
            }
            let written = self.in_dialog(Method::Invite, learned);
            seq = check(&written, Method::Invite, learned, remote, seq + 1);
        }
        if !sent(self.endpoint.bye(dialog, self.now)) {
            return;
        }
        let written = self.in_dialog(Method::Bye, learned);
        check(&written, Method::Bye, learned, remote, seq + 1);
        self.drain();
        self.resolved(dialog, learned);
    }

    /// What the dialog should take from `message`: from the input when the
    /// peer wrote only well-formed fields, `None` otherwise.
    fn said(&self, message: &[u8], reverse: bool) -> Option<Learned> {
        if !self.peer.faithful() || !fits(message) {
            return None;
        }
        let target = self.peer.contact.first()?.uri.to_vec();
        let mut route: Vec<Vec<u8>> = self
            .peer
            .record_route
            .iter()
            .map(|entry| entry.uri.to_vec())
            .collect();
        if reverse {
            route.reverse();
        }
        Some(Learned { target, route })
    }

    /// What the dialog took, checked against what the peer said and against
    /// what this stack's parser reads in the same message.
    fn learned(
        &mut self,
        dialog: DialogId,
        said: Option<Learned>,
        message: &[u8],
        reverse: bool,
    ) -> Learned {
        let held = self.held(dialog);
        let read = read_learned(message, reverse);
        if let (Some(said), Some(read)) = (&said, &read) {
            assert_eq!(
                read,
                said,
                "the parser reads other addresses than the peer wrote:\n{}",
                lossy(message)
            );
        }
        if let Some(expected) = said.or(read) {
            assert_eq!(
                held,
                expected,
                "the dialog holds other addresses than its peer gave:\n{}",
                lossy(message)
            );
        }
        self.resolved(dialog, &held);
        held
    }

    /// The dialog after a target refresh: the target moves to the refresh's
    /// `Contact` when it has one, and the route set stays (§12.2.1.2,
    /// §12.2.2).
    fn refreshed(&mut self, dialog: DialogId, before: Learned, message: &[u8]) -> Learned {
        let held = self.held(dialog);
        assert_eq!(
            held.route,
            before.route,
            "a target refresh changed the route set:\n{}",
            lossy(message)
        );
        let said = (self.peer.refresh_faithful() && fits(message)).then(|| {
            self.peer
                .refreshed
                .first()
                .map_or_else(|| before.target.clone(), |entry| entry.uri.to_vec())
        });
        if let Some(target) = said {
            assert_eq!(
                lossy(&held.target),
                lossy(&target),
                "a target refresh left the dialog elsewhere than its Contact:\n{}",
                lossy(message)
            );
        }
        self.resolved(dialog, &held);
        held
    }

    fn held(&self, dialog: DialogId) -> Learned {
        let snapshot = self
            .endpoint
            .dialog(dialog)
            .expect("a dialog the endpoint just named");
        Learned {
            target: snapshot.remote_target.as_bytes().to_vec(),
            route: snapshot
                .route_set
                .iter()
                .map(|hop| hop.as_bytes().to_vec())
                .collect(),
        }
    }

    /// Any `ResolveNeeded` the last step raised has to name the hop the next
    /// request goes to: the first route, else the target (§12.2.1.1), its
    /// `maddr` before its host (RFC 3263 §4).
    fn resolved(&mut self, dialog: DialogId, learned: &Learned) {
        for (asked, host, port) in core::mem::take(&mut self.asked) {
            if asked != dialog {
                continue;
            }
            let (expected, expected_port) = next_hop(learned).expect("only a SIP URI is resolved");
            let asked = (host.to_string(), port);
            assert_eq!(
                asked,
                (expected.to_string(), expected_port),
                "asked to resolve another hop than {}",
                lossy(learned.route.first().unwrap_or(&learned.target))
            );
            self.told = Some(asked);
        }
    }

    /// The one request of `method` the endpoint just wrote inside the
    /// dialog. It goes to its next hop, or the caller has been asked to
    /// resolve that hop: a request sent anywhere else without a word is a BYE
    /// that reaches somebody other than the proxies that asked to see it.
    fn in_dialog(&mut self, method: Method<'_>, learned: &Learned) -> Vec<u8> {
        let (destination, bytes) = self.only_request_to(method);
        let Some((host, port)) = next_hop(learned) else {
            return bytes;
        };
        let there = host
            .ip()
            .map(|address| SocketAddr::new(address, port.unwrap_or(5060)));
        if there != Some(destination) {
            assert_eq!(
                self.told,
                Some((host.to_string(), port)),
                "the {method} goes to {destination}, its next hop is {}, and nobody was asked \
                 to resolve that",
                lossy(learned.route.first().unwrap_or(&learned.target))
            );
        }
        bytes
    }

    /// The peer's `From` when it calls, with the tag it keeps.
    fn their_from(&self) -> Vec<u8> {
        let mut out = Vec::new();
        match self.peer.from {
            Some(from) => write_entry(&mut out, &from, &[&b"tag"[..]]),
            None => out.extend_from_slice(b"Bob <sip:bob@example.com>"),
        }
        out.extend_from_slice(b";tag=bobtag");
        out
    }

    fn deliver(&mut self, bytes: &[u8]) {
        let _ = self.endpoint.receive(
            Input::Datagram {
                transport: UDP,
                remote: peer(),
                local: local(),
                data: bytes,
            },
            self.now,
        );
    }

    /// Every event, with each `ResolveNeeded` kept back to be held to the
    /// dialog as it stands once the step that raised it is over.
    fn drain(&mut self) -> Vec<Event> {
        let mut out = Vec::new();
        while let Some(event) = self.endpoint.poll_event() {
            if let Event::ResolveNeeded {
                dialog,
                ref host,
                port,
                ..
            } = event
            {
                self.asked.push((dialog, host.clone(), port));
            }
            out.push(event);
        }
        out
    }

    fn drain_transmits(&mut self) -> Vec<(SocketAddr, Arc<[u8]>)> {
        let mut out = Vec::new();
        while let Some(transmit) = self.endpoint.poll_transmit() {
            out.push((transmit.destination, transmit.payload));
        }
        out
    }

    /// The one request of `method` the endpoint just wrote, and where to.
    fn only_request_to(&mut self, method: Method<'_>) -> (SocketAddr, Vec<u8>) {
        let start = [method.as_str().as_bytes(), b" "].concat();
        let written: Vec<(SocketAddr, Arc<[u8]>)> = self
            .drain_transmits()
            .into_iter()
            .filter(|(_, payload)| payload.starts_with(&start))
            .collect();
        assert_eq!(written.len(), 1, "expected one {method} on the wire");
        written
            .first()
            .map(|(to, one)| (*to, one.to_vec()))
            .unwrap_or((peer(), Vec::new()))
    }

    /// The one request of `method` the endpoint just wrote.
    fn only_request(&mut self, method: Method<'_>) -> Vec<u8> {
        self.only_request_to(method).1
    }

    /// The last response the endpoint just wrote, past any 100 Trying.
    fn only_response(&mut self) -> Vec<u8> {
        self.drain_transmits()
            .into_iter()
            .rfind(|(_, payload)| payload.starts_with(b"SIP/2.0 "))
            .map(|(_, one)| one.to_vec())
            .expect("a response on the wire")
    }
}

/// Where a request in the dialog goes next (§12.2.1.1): the first route,
/// else the target; its `maddr` before its host (RFC 3263 §4). `None` for a
/// URI that is not `sip:` or `sips:`, which nothing here can resolve.
fn next_hop(learned: &Learned) -> Option<(Host, Option<u16>)> {
    let next = learned.route.first().unwrap_or(&learned.target);
    let next = Uri::parse(next).ok()?;
    let sip = next.sip()?;
    let host = match sip.maddr() {
        Some(maddr) => maddr
            .trim_matches(['[', ']'])
            .parse::<IpAddr>()
            .map_or_else(|_| Host::Name(Arc::from(maddr)), Host::Ip),
        None => Host::from_ref(sip.host),
    };
    Some((host, sip.port))
}

/// Who the requests are addressed to and from.
struct Remote {
    uri: Vec<u8>,
    tag: Option<Vec<u8>>,
    local_tag: Option<Vec<u8>>,
    call_id: Vec<u8>,
}

/// `Ok`, or one of the refusals a dialog this stack opened may meet when it
/// sends: a request too large for anything but a stream, or a `sips:` hop
/// over UDP (§26.2.2). Anything else means the dialog holds what it cannot
/// send.
fn sent<T>(result: Result<T, SendError>) -> bool {
    match result {
        Ok(_) => true,
        Err(SendError::NeedsStreamTransport | SendError::SipsNeedsTls) => false,
        Err(other) => panic!("a dialog this stack opened cannot send: {other:?}"),
    }
}

fn ack_refused(error: AckError) -> SendError {
    match error {
        AckError::Build(error) => error,
        other => panic!("the 2xx cannot be acknowledged: {other:?}"),
    }
}

/// Read back a request the endpoint wrote inside the dialog, and hold it to
/// what the dialog learned (§12.2.1.1). Returns its sequence number, which
/// has to be `seq`, or for an ACK the INVITE's own (§13.2.2.4).
fn check(bytes: &[u8], method: Method<'_>, learned: &Learned, remote: &Remote, seq: u32) -> u32 {
    let mut scratch = ParseScratch::new();
    let message = parse(bytes, &mut scratch, ParseMode::Strict).unwrap_or_else(|why| {
        panic!(
            "the {method} this stack wrote does not parse back ({why:?}):\n{}",
            lossy(bytes)
        )
    });
    assert_eq!(message.method(), Some(method));

    let route: Vec<&[u8]> = message
        .route()
        .map(|hop| {
            let hop = hop.unwrap_or_else(|why| {
                panic!(
                    "a Route value in the {method} does not read back ({why:?}):\n{}",
                    lossy(bytes)
                )
            });
            assert!(
                hop.addr().display_name_raw().is_none() && hop.params().next().is_none(),
                "a Route value carries more than its URI:\n{}",
                lossy(bytes)
            );
            hop.addr().uri_bytes()
        })
        .collect();

    // §12.2.1.1: behind a strict router the first hop takes the Request-URI
    // and the target goes last; otherwise the target is the Request-URI and
    // the route set goes out as it is
    let (request_uri, expected): (&[u8], Vec<&[u8]>) = match learned.route.split_first() {
        Some((first, rest)) if !is_loose(first) => (
            first,
            rest.iter()
                .map(Vec::as_slice)
                .chain([learned.target.as_slice()])
                .collect(),
        ),
        _ => (
            &learned.target,
            learned.route.iter().map(Vec::as_slice).collect(),
        ),
    };
    same_request_uri(
        message.request_uri_bytes().unwrap_or_default(),
        request_uri,
        bytes,
    );
    assert!(
        route == expected,
        "the {method} is routed {:?}, and the dialog holds {:?}:\n{}",
        route.iter().map(|hop| lossy(hop)).collect::<Vec<_>>(),
        expected.iter().map(|hop| lossy(hop)).collect::<Vec<_>>(),
        lossy(bytes)
    );

    let to = message.to().expect("a To that reads back");
    assert_eq!(
        lossy(to.uri_bytes()),
        lossy(&remote.uri),
        "the {method} is addressed to another URI than the peer's"
    );
    assert_eq!(to.tag().map(|tag| tag.to_vec()), remote.tag);
    let from = message.from().expect("a From that reads back");
    assert_eq!(from.tag().map(|tag| tag.to_vec()), remote.local_tag);
    assert_eq!(message.call_id().ok(), Some(remote.call_id.as_slice()));
    let cseq = message.cseq().expect("a CSeq that reads back");
    assert_eq!(cseq.method, method);
    if method == Method::Ack {
        assert_eq!(cseq.seq, seq, "an ACK takes its INVITE's number");
    } else {
        assert!(
            cseq.seq >= seq,
            "the {method} went backwards: {} after {seq}",
            cseq.seq
        );
    }
    cseq.seq
}

/// The Request-URI a request carries against the URI it was made from.
///
/// Byte for byte, unless §19.1.5 takes something out of a Request-URI: the
/// URI headers and the `method` parameter. Then everything else is compared
/// part by part, and still byte for byte where §19.1.4 makes escapes count.
fn same_request_uri(sent: &[u8], learned: &[u8], bytes: &[u8]) {
    let learned_uri = Uri::parse(learned).expect("a URI the dialog holds");
    let sent_uri = Uri::parse(sent).unwrap_or_else(|why| {
        panic!(
            "the Request-URI does not read back ({why:?}):\n{}",
            lossy(bytes)
        )
    });
    let (Some(l), Some(s)) = (learned_uri.sip(), sent_uri.sip()) else {
        assert_eq!(lossy(sent), lossy(learned), "the Request-URI moved");
        return;
    };
    if l.headers_raw().is_empty() && !l.has_param("method") {
        assert_eq!(lossy(sent), lossy(learned), "the Request-URI moved");
        return;
    }
    let what = || format!("{} made from {}", lossy(sent), lossy(learned));
    assert_eq!(s.scheme, l.scheme, "{}", what());
    assert_eq!(s.user, l.user, "{}", what());
    assert_eq!(s.password, l.password, "{}", what());
    assert_eq!(s.host, l.host, "{}", what());
    assert_eq!(s.port, l.port, "{}", what());
    // an empty segment, as in `;;`, is no parameter at all (§25.1 `pname` is
    // `1*paramchar`), so where it goes is not compared
    let kept: Vec<_> = l
        .params()
        .filter(|(name, _)| !name.is_empty() && !name.eq_ignore_ascii_case("method"))
        .collect();
    let carried: Vec<_> = s.params().filter(|(name, _)| !name.is_empty()).collect();
    assert_eq!(carried, kept, "{}", what());
    assert!(s.headers_raw().is_empty(), "{}", what());
}

/// §12.1.1: a 2xx or 1xx to a request that opens a dialog copies every
/// `Record-Route` value of the request, in order.
fn same_record_route(request: &[u8], response: &[u8]) {
    let entries = |bytes: &[u8]| -> Option<Vec<String>> {
        let mut scratch = ParseScratch::new();
        let message = parse(bytes, &mut scratch, ParseMode::Lenient).ok()?;
        message
            .record_route()
            .map(|hop| hop.ok().map(|hop| written(&hop.addr())))
            .collect()
    };
    let (Some(asked), Some(copied)) = (entries(request), entries(response)) else {
        return;
    };
    assert_eq!(
        copied,
        asked,
        "the response did not copy the request's Record-Route:\n{}",
        lossy(response)
    );
}

/// One `Record-Route` value as it reads, every run of linear white space,
/// a fold among them, counted as the single space it stands for (§7.3.1), so
/// a copy that writes it on one line is the same value.
fn written(addr: &NameAddrRef<'_>) -> String {
    let text = |bytes: &[u8]| {
        lossy(&unfold(bytes))
            .split([' ', '\t'])
            .filter(|word| !word.is_empty())
            .collect::<Vec<_>>()
            .join(" ")
    };
    let params: Vec<String> = addr
        .params()
        .map(|(name, value)| format!("{};{}", text(name), text(value.unwrap_or_default())))
        .collect();
    format!(
        "{} <{}> {params:?}",
        text(addr.display_name_raw().unwrap_or_default()),
        text(addr.uri_bytes())
    )
}

/// What this stack's parser reads in a dialog-creating message: the first
/// `Contact` and the `Record-Route` entries, or `None` when any of it does
/// not read.
fn read_learned(bytes: &[u8], reverse: bool) -> Option<Learned> {
    let mut scratch = ParseScratch::new();
    let message = parse(bytes, &mut scratch, ParseMode::Lenient).ok()?;
    let target = match message.contact().ok()? {
        Contacts::Addrs(mut addrs) => addrs.next()?.ok()?.uri_bytes().to_vec(),
        Contacts::Star => return None,
    };
    let mut route = message
        .record_route()
        .map(|hop| hop.ok().map(|hop| hop.addr().uri_bytes().to_vec()))
        .collect::<Option<Vec<_>>>()?;
    if reverse {
        route.reverse();
    }
    Some(Learned { target, route })
}

/// The tag of `To`, or of `From`.
fn read_tag(bytes: &[u8], to: bool) -> Option<Vec<u8>> {
    let mut scratch = ParseScratch::new();
    let message = parse(bytes, &mut scratch, ParseMode::Lenient).ok()?;
    let side: Option<NameAddrRef<'_>> = if to {
        message.to().ok()
    } else {
        message.from().ok()
    };
    side?.tag().map(|tag| tag.to_vec())
}

fn read_from_uri(bytes: &[u8]) -> Vec<u8> {
    let mut scratch = ParseScratch::new();
    parse(bytes, &mut scratch, ParseMode::Lenient)
        .ok()
        .and_then(|message| message.from().ok().map(|from| from.uri_bytes().to_vec()))
        .unwrap_or_default()
}

fn read_call_id(bytes: &[u8]) -> Vec<u8> {
    let mut scratch = ParseScratch::new();
    parse(bytes, &mut scratch, ParseMode::Lenient)
        .ok()
        .and_then(|message| message.call_id().ok().map(<[u8]>::to_vec))
        .unwrap_or_default()
}

fn read_cseq(bytes: &[u8]) -> u32 {
    let mut scratch = ParseScratch::new();
    parse(bytes, &mut scratch, ParseMode::Lenient)
        .ok()
        .and_then(|message| message.cseq().ok().map(|cseq| cseq.seq))
        .unwrap_or_default()
}

fn is_loose(hop: &[u8]) -> bool {
    Uri::parse(hop).is_ok_and(|uri| uri.is_loose_route())
}

/// The peer's response to a request this end wrote: what §8.2.6.2 echoes,
/// then what the input says.
fn answer(
    request: &[u8],
    status: u16,
    tag: &[u8],
    contact: &[Entry<'_>],
    route: &[Entry<'_>],
    lines: &[&[u8]],
) -> Vec<u8> {
    let mut scratch = ParseScratch::new();
    let Ok(message) = parse(request, &mut scratch, ParseMode::Lenient) else {
        return Vec::new();
    };
    let mut out = format!("SIP/2.0 {status} Whatever\r\n").into_bytes();
    for via in message.header_values(HeaderName::Via) {
        field(&mut out, b"Via", via);
    }
    for (name, header) in [
        (&b"From"[..], HeaderName::From),
        (b"To", HeaderName::To),
        (b"Call-ID", HeaderName::CallId),
        (b"CSeq", HeaderName::CSeq),
    ] {
        let value = message.header(header).unwrap_or_default();
        if header == HeaderName::To && !message.to().is_ok_and(|to| to.tag().is_some()) {
            field(&mut out, name, &[value, b";tag=", tag].concat());
        } else {
            field(&mut out, name, value);
        }
    }
    write_field(&mut out, b"Contact", contact);
    write_field(&mut out, b"Record-Route", route);
    for line in lines {
        out.extend_from_slice(line);
        out.extend_from_slice(b"\r\n");
    }
    out.extend_from_slice(b"Content-Length: 0\r\n\r\n");
    out
}

/// A request from the peer.
#[allow(clippy::too_many_arguments)]
fn their_request(
    method: &str,
    cseq: u32,
    branch: &str,
    from: &[u8],
    to: &[u8],
    contact: &[Entry<'_>],
    route: &[Entry<'_>],
    lines: &[&[u8]],
) -> Vec<u8> {
    let mut out = format!(
        "{method} sip:alice@192.0.2.1 SIP/2.0\r\n\
         Via: SIP/2.0/UDP 192.0.2.9:5060;branch=z9hG4bK{branch};rport\r\n\
         Max-Forwards: 70\r\n"
    )
    .into_bytes();
    field(&mut out, b"From", from);
    field(&mut out, b"To", to);
    field(&mut out, b"Call-ID", b"learned-1@192.0.2.9");
    field(&mut out, b"CSeq", format!("{cseq} {method}").as_bytes());
    write_field(&mut out, b"Contact", contact);
    write_field(&mut out, b"Record-Route", route);
    for line in lines {
        out.extend_from_slice(line);
        out.extend_from_slice(b"\r\n");
    }
    out.extend_from_slice(b"Content-Length: 0\r\n\r\n");
    out
}

fn field(out: &mut Vec<u8>, name: &[u8], value: &[u8]) {
    out.extend_from_slice(name);
    out.extend_from_slice(b": ");
    out.extend_from_slice(value);
    out.extend_from_slice(b"\r\n");
}

/// One header field per line, or several entries on one line where the
/// input joined them.
fn write_field(out: &mut Vec<u8>, name: &[u8], entries: &[Entry<'_>]) {
    let mut open = false;
    for entry in entries {
        if open && entry.joined {
            out.extend_from_slice(b", ");
        } else {
            if open {
                out.extend_from_slice(b"\r\n");
            }
            out.extend_from_slice(name);
            out.extend_from_slice(b": ");
            open = true;
        }
        write_entry(out, entry, &[]);
    }
    if open {
        out.extend_from_slice(b"\r\n");
    }
}

/// An address as a peer that follows §25.1 writes one: the display name a
/// token or a quoted string, the URI in brackets wherever §20 asks for them,
/// each parameter a token name and a token or quoted value. Parameters named
/// in `leave_out` are not written.
fn write_entry(out: &mut Vec<u8>, entry: &Entry<'_>, leave_out: &[&[u8]]) {
    if entry.bracketed() {
        if !entry.display.is_empty() {
            write_word(out, entry.display);
            out.push(b' ');
        }
        out.push(b'<');
        out.extend_from_slice(entry.uri);
        out.push(b'>');
    } else {
        out.extend_from_slice(entry.uri);
    }
    if entry.params.is_empty() {
        return;
    }
    for param in entry.params.split(|&b| b == b';') {
        let (name, value) = match param.iter().position(|&b| b == b'=') {
            Some(at) => (param.get(..at).unwrap_or_default(), param.get(at + 1..)),
            None => (param, None),
        };
        let name: Vec<u8> = name.iter().copied().filter(|&b| is_token_byte(b)).collect();
        if name.is_empty() || leave_out.iter().any(|left| name.eq_ignore_ascii_case(left)) {
            continue;
        }
        out.push(b';');
        out.extend_from_slice(&name);
        if let Some(value) = value {
            out.push(b'=');
            write_word(out, value);
        }
    }
}

/// A token as it is, anything else as a quoted string (§25.1): `"` and `\`
/// escaped, the control characters no peer puts in a name left out, and
/// whatever is not UTF-8 replaced, since `UTF8-NONASCII` asks for UTF-8.
fn write_word(out: &mut Vec<u8>, word: &[u8]) {
    if !word.is_empty() && word.iter().copied().all(is_token_byte) {
        out.extend_from_slice(word);
        return;
    }
    out.push(b'"');
    for &b in String::from_utf8_lossy(word).as_bytes() {
        match b {
            b'"' | b'\\' => {
                out.push(b'\\');
                out.push(b);
            }
            0x00..=0x1f | 0x7f => (),
            _ => out.push(b),
        }
    }
    out.push(b'"');
}

/// §25.1 `token`.
fn is_token_byte(b: u8) -> bool {
    b.is_ascii_alphanumeric() || b"-.!%*_+`'~".contains(&b)
}

/// The characters §25.1 lets a SIP URI be written in: `unreserved`,
/// `reserved`, `%` for an escape, and the brackets of an IPv6 reference.
fn is_uri_byte(b: u8) -> bool {
    b.is_ascii_alphanumeric() || b"-_.!~*'();/?:@&=+$,%[]".contains(&b)
}

/// A message the parser's default limits take whole (`Limits::DEFAULT`):
/// under 64 KiB, under 128 fields, no field over 16 KiB.
fn fits(message: &[u8]) -> bool {
    let lines = message.split(|&b| b == b'\n');
    message.len() < 60_000
        && lines.clone().count() < 100
        && lines.map(<[u8]>::len).max().unwrap_or_default() < 16_000
}

fn lossy(bytes: &[u8]) -> String {
    String::from_utf8_lossy(bytes).into_owned()
}

fn local() -> SocketAddr {
    SocketAddr::from(([192, 0, 2, 1], 5060))
}

fn peer() -> SocketAddr {
    SocketAddr::from(([192, 0, 2, 9], 5060))
}
