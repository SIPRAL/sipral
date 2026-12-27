// SPDX-License-Identifier: AGPL-3.0-only OR LicenseRef-Sipral-Commercial
// Copyright (c) 2026 Sipral

//! What an account does when it comes back and what it left behind is no
//! longer true: a connection the network forgot while the machine slept, and
//! a registration restored from a snapshot older than the registrar's.

use std::net::SocketAddr;
use std::time::{Duration, Instant};

use sipral_core::msg::{HeaderName, ParseMode, ParseScratch, parse};

use crate::account::{Account, AccountId};
use crate::agent::UserAgent;
use crate::event::{RegistrationState, UaEvent};
use crate::lifecycle::{LifecycleState, PROOF_OF_LIFE, Rung};
use crate::{EndpointConfig, Input, RECOVERY_SPACING, TransportId, TransportProtocol, Uri};

const FIRST: TransportId = TransportId(1);
const SECOND: TransportId = TransportId(2);
const THIRD: TransportId = TransportId(3);
const MOMENT: Duration = Duration::from_millis(1);

fn addr(text: &str) -> SocketAddr {
    text.parse().expect("an address")
}

fn uri(text: &str) -> Uri {
    Uri::parse_str(text).expect("a URI")
}

fn pbx() -> SocketAddr {
    addr("198.51.100.20:5061")
}

fn other_pbx() -> SocketAddr {
    addr("203.0.113.30:5061")
}

fn bind(
    agent: &mut UserAgent,
    transport: TransportId,
    protocol: TransportProtocol,
    remote: SocketAddr,
    now: Instant,
) {
    let port = 50_000 + u16::try_from(transport.0).expect("a small number");
    agent
        .receive(
            Input::TransportBound {
                transport,
                protocol,
                local: SocketAddr::new(addr("192.0.2.1:0").ip(), port),
                remote: Some(remote),
            },
            now,
        )
        .expect("a transport bound");
}

fn account(user: &str, transport: TransportId, server: SocketAddr) -> Account {
    Account::new(
        uri(&format!("sip:{user}@example.com")),
        uri("sip:example.com"),
        uri(&format!("sip:{user}@192.0.2.1")),
        transport,
        server,
    )
}

fn agent() -> UserAgent {
    UserAgent::new(EndpointConfig::default(), [23; 32]).expect("an agent")
}

/// Everything written since the last look, with the transport it went on.
fn written(agent: &mut UserAgent) -> Vec<(TransportId, Vec<u8>)> {
    let mut out = Vec::new();
    while let Some(transmit) = agent.poll_transmit() {
        out.push((transmit.transport, transmit.payload.to_vec()));
    }
    out
}

fn events(agent: &mut UserAgent) -> Vec<UaEvent> {
    let mut out = Vec::new();
    while let Some(event) = agent.poll_event() {
        out.push(event);
    }
    out
}

fn header(bytes: &[u8], name: HeaderName<'_>) -> String {
    let mut scratch = ParseScratch::new();
    let message = parse(bytes, &mut scratch, ParseMode::Lenient).expect("a message");
    String::from_utf8_lossy(message.header(name).unwrap_or_default()).into_owned()
}

fn cseq(request: &[u8]) -> u32 {
    header(request, HeaderName::CSeq)
        .split(' ')
        .next()
        .and_then(|number| number.parse().ok())
        .expect("a CSeq")
}

fn reply(request: &[u8], status: &str) -> Vec<u8> {
    format!(
        "SIP/2.0 {status}\r\nVia: {}\r\nFrom: {}\r\nTo: {};tag=r\r\nCall-ID: {}\r\nCSeq: {}\r\n\
Contact: {}\r\nExpires: 3600\r\nContent-Length: 0\r\n\r\n",
        header(request, HeaderName::Via),
        header(request, HeaderName::From),
        header(request, HeaderName::To),
        header(request, HeaderName::CallId),
        header(request, HeaderName::CSeq),
        header(request, HeaderName::Contact),
    )
    .into_bytes()
}

fn arrives(agent: &mut UserAgent, transport: TransportId, bytes: &[u8], now: Instant) {
    agent
        .receive(
            Input::StreamData {
                transport,
                data: bytes,
            },
            now,
        )
        .expect("bytes the agent can read");
}

/// Registers `id` over `transport` and leaves nothing queued.
fn settle(agent: &mut UserAgent, id: AccountId, transport: TransportId, now: Instant) {
    agent.register(id, now).expect("a REGISTER");
    let (on, request) = written(agent).pop().expect("the REGISTER");
    assert_eq!(on, transport);
    arrives(agent, transport, &reply(&request, "200 OK"), now);
    assert_eq!(
        agent.registration_state(id),
        Some(RegistrationState::Registered)
    );
    let _ = events(agent);
}

/// One account registered over a connection the application bound.
fn over(protocol: TransportProtocol, now: Instant) -> (UserAgent, AccountId) {
    let mut agent = agent();
    bind(&mut agent, FIRST, protocol, pbx(), now);
    let id = agent.add_account(account("alice", FIRST, pbx()));
    settle(&mut agent, id, FIRST, now);
    (agent, id)
}

fn asked_for_a_transport(seen: &[UaEvent]) -> bool {
    seen.iter().any(|event| {
        matches!(
            event,
            UaEvent::Lifecycle {
                rung: Some(Rung::WantTransport),
                ..
            }
        )
    })
}

fn failed(seen: &[UaEvent], gone: TransportId) -> bool {
    seen.iter()
        .any(|event| matches!(event, UaEvent::FlowFailed { transport } if *transport == gone))
}

// -- a connection that died asleep -----------------------------------------------

#[test]
fn a_connection_that_answers_nothing_after_a_resume_is_given_up_in_three_seconds() {
    let t0 = Instant::now();
    let (mut agent, id) = over(TransportProtocol::Tcp, t0);
    agent.resumed(t0);
    assert_eq!(written(&mut agent).len(), 1, "a REGISTER on the connection");
    let _ = events(&mut agent);

    agent.handle_timeout(t0 + PROOF_OF_LIFE.saturating_sub(MOMENT));
    let early = events(&mut agent);
    assert!(!asked_for_a_transport(&early), "{early:?}");
    assert!(!failed(&early, FIRST), "{early:?}");
    assert_eq!(agent.poll_timeout(), Some(t0 + PROOF_OF_LIFE));

    agent.handle_timeout(t0 + PROOF_OF_LIFE);
    let seen = events(&mut agent);
    assert!(asked_for_a_transport(&seen), "{seen:?}");
    assert!(failed(&seen, FIRST), "{seen:?}");
    assert!(
        !seen
            .iter()
            .any(|event| matches!(event, UaEvent::RegistrationFailed { .. })),
        "the REGISTER goes again at once, not after a back-off: {seen:?}"
    );
    assert_eq!(
        agent.registration_state(id),
        Some(RegistrationState::Unverified)
    );

    // the application opens another and says so
    let at = t0 + PROOF_OF_LIFE + Duration::from_millis(200);
    bind(&mut agent, SECOND, TransportProtocol::Tcp, pbx(), at);
    agent
        .rebind(id, SECOND, pbx(), &uri("sip:alice@192.0.2.1"), at)
        .expect("the account");
    let out = written(&mut agent);
    assert_eq!(out.len(), 1);
    assert_eq!(out[0].0, SECOND);
    arrives(&mut agent, SECOND, &reply(&out[0].1, "200 OK"), at);
    assert_eq!(
        agent.registration_state(id),
        Some(RegistrationState::Registered)
    );
    assert_eq!(agent.lifecycle(), LifecycleState::Running);
}

#[test]
fn a_challenge_in_time_keeps_the_connection() {
    let t0 = Instant::now();
    let (mut agent, _) = over(TransportProtocol::Tls, t0);
    agent.resumed(t0);
    let (_, request) = written(&mut agent).pop().expect("the REGISTER");
    let challenge = reply(
        &request,
        "401 Unauthorized\r\nWWW-Authenticate: Digest realm=\"r\", nonce=\"n\"",
    );
    arrives(&mut agent, FIRST, &challenge, t0 + Duration::from_secs(2));
    let _ = events(&mut agent);
    agent.handle_timeout(t0 + PROOF_OF_LIFE);
    let seen = events(&mut agent);
    assert!(!asked_for_a_transport(&seen), "{seen:?}");
    assert!(!failed(&seen, FIRST), "{seen:?}");
}

/// It answers a ping sent before the sleep, and the socket kept it.
#[test]
fn a_pong_that_waited_in_the_socket_is_not_an_answer() {
    let t0 = Instant::now();
    let (mut agent, _) = over(TransportProtocol::Tls, t0);
    agent.suspending(t0);
    let woke = t0 + MOMENT;
    agent.resumed(woke);
    arrives(&mut agent, FIRST, b"\r\n", woke + MOMENT);
    let _ = events(&mut agent);
    agent.handle_timeout(woke + PROOF_OF_LIFE);
    assert!(failed(&events(&mut agent), FIRST));
}

#[test]
fn a_request_that_waited_in_the_socket_is_not_an_answer() {
    let t0 = Instant::now();
    let (mut agent, _) = over(TransportProtocol::Tcp, t0);
    agent.resumed(t0);
    let _ = written(&mut agent);
    arrives(
        &mut agent,
        FIRST,
        b"OPTIONS sip:alice@192.0.2.1 SIP/2.0\r\nVia: SIP/2.0/TCP 198.51.100.20;branch=z9hG4bKold\r\n\
From: <sip:pbx@example.com>;tag=q\r\nTo: <sip:alice@example.com>\r\nCall-ID: qualify\r\n\
CSeq: 7 OPTIONS\r\nMax-Forwards: 70\r\nContent-Length: 0\r\n\r\n",
        t0 + Duration::from_millis(5),
    );
    agent.handle_timeout(t0 + PROOF_OF_LIFE);
    assert!(failed(&events(&mut agent), FIRST));
}

#[test]
fn a_datagram_has_no_connection_to_prove() {
    let t0 = Instant::now();
    let mut agent = agent();
    bind(&mut agent, FIRST, TransportProtocol::Udp, pbx(), t0);
    let id = agent.add_account(account("alice", FIRST, pbx()));
    agent.register(id, t0).expect("a REGISTER");
    let (_, request) = written(&mut agent).pop().expect("the REGISTER");
    let granted = |agent: &mut UserAgent, now| {
        agent
            .receive(
                Input::Datagram {
                    transport: FIRST,
                    remote: pbx(),
                    local: addr("192.0.2.1:50001"),
                    data: &reply(&request, "200 OK"),
                },
                now,
            )
            .expect("an answer");
    };
    granted(&mut agent, t0);
    let _ = events(&mut agent);
    agent.resumed(t0);
    agent.handle_timeout(t0 + PROOF_OF_LIFE);
    let seen = events(&mut agent);
    assert!(!asked_for_a_transport(&seen), "{seen:?}");
    assert!(!failed(&seen, FIRST), "{seen:?}");
}

#[test]
fn two_accounts_on_one_connection_are_timed_from_the_first_and_both_move() {
    let t0 = Instant::now();
    let (mut agent, alice) = over(TransportProtocol::Tcp, t0);
    let bob = agent.add_account(account("bob", FIRST, pbx()));
    settle(&mut agent, bob, FIRST, t0);
    agent.resumed(t0);
    agent.handle_timeout(t0 + RECOVERY_SPACING);
    assert_eq!(written(&mut agent).len(), 2, "one REGISTER each, paced");
    let _ = events(&mut agent);

    let at = t0 + PROOF_OF_LIFE;
    agent.handle_timeout(at);
    assert!(asked_for_a_transport(&events(&mut agent)));

    // a new number for the new connection, so each account is pointed at it
    bind(&mut agent, SECOND, TransportProtocol::Tcp, pbx(), at);
    for (id, user) in [(alice, "alice"), (bob, "bob")] {
        agent
            .rebind(
                id,
                SECOND,
                pbx(),
                &uri(&format!("sip:{user}@192.0.2.1")),
                at,
            )
            .expect("the account");
    }
    agent.handle_timeout(at + RECOVERY_SPACING);
    let out = written(&mut agent);
    assert_eq!(out.len(), 2, "both accounts register on the new connection");
    assert!(out.iter().all(|(on, _)| *on == SECOND));
}

/// Bob's refresh went out just before the sleep and its answer waited in the
/// socket: it is no answer to the resume, and the dead connection is found.
#[test]
fn a_response_that_waited_in_the_socket_is_not_an_answer() {
    let t0 = Instant::now();
    let (mut agent, _alice) = over(TransportProtocol::Tcp, t0);
    let bob = agent.add_account(account("bob", FIRST, pbx()));
    settle(&mut agent, bob, FIRST, t0);
    agent.register(bob, t0).expect("a refresh");
    let (_, refresh) = written(&mut agent).pop().expect("a REGISTER");
    agent.suspending(t0);
    let woke = t0 + Duration::from_secs(5);
    agent.resumed(woke);
    let _ = (written(&mut agent), events(&mut agent));
    arrives(&mut agent, FIRST, &reply(&refresh, "200 OK"), woke);
    agent.handle_timeout(woke + RECOVERY_SPACING);
    let _ = written(&mut agent);
    agent.handle_timeout(woke + PROOF_OF_LIFE);
    let seen = events(&mut agent);
    assert!(failed(&seen, FIRST), "{seen:?}");
}

/// The account was pointed at another connection while the first was being
/// asked, so the first one's answer, which came, counts for nobody.
#[test]
fn a_connection_its_account_has_left_is_not_blamed() {
    let t0 = Instant::now();
    let (mut agent, alice) = over(TransportProtocol::Tls, t0);
    agent.resumed(t0);
    let (_, request) = written(&mut agent).pop().expect("a REGISTER");
    let at = t0 + Duration::from_secs(1);
    bind(&mut agent, SECOND, TransportProtocol::Tls, pbx(), at);
    agent
        .rebind(alice, SECOND, pbx(), &uri("sip:alice@192.0.2.1"), at)
        .expect("the account");
    let _ = written(&mut agent);
    arrives(&mut agent, FIRST, &reply(&request, "200 OK"), at);
    let _ = events(&mut agent);
    agent.handle_timeout(t0 + PROOF_OF_LIFE);
    let seen = events(&mut agent);
    assert!(!failed(&seen, FIRST), "{seen:?}");
}

#[test]
fn a_dead_connection_is_found_even_after_another_servers_answer() {
    // the first answer ends the ladder; the second server's connection is
    // still a question
    let t0 = Instant::now();
    let mut agent = agent();
    bind(&mut agent, FIRST, TransportProtocol::Tls, pbx(), t0);
    bind(&mut agent, SECOND, TransportProtocol::Tls, other_pbx(), t0);
    let alice = agent.add_account(account("alice", FIRST, pbx()));
    let bob =
        agent.add_account(account("bob", SECOND, other_pbx()).on_stream(TransportProtocol::Tls));
    settle(&mut agent, alice, FIRST, t0);
    settle(&mut agent, bob, SECOND, t0);

    agent.resumed(t0);
    let (_, request) = written(&mut agent).pop().expect("alice's REGISTER");
    arrives(&mut agent, FIRST, &reply(&request, "200 OK"), t0 + MOMENT);
    assert_eq!(agent.lifecycle(), LifecycleState::Running);
    let sent = t0 + RECOVERY_SPACING;
    agent.handle_timeout(sent);
    assert_eq!(written(&mut agent).len(), 1, "bob's REGISTER");
    let _ = events(&mut agent);

    agent.handle_timeout(sent + PROOF_OF_LIFE);
    let seen = events(&mut agent);
    assert!(failed(&seen, SECOND), "{seen:?}");
    assert!(
        seen.iter().any(|event| matches!(
            event,
            UaEvent::TransportWanted { destination, .. } if *destination == other_pbx()
        )),
        "an account with connections of its own asks for a new one: {seen:?}"
    );

    let at = sent + PROOF_OF_LIFE + Duration::from_millis(200);
    bind(&mut agent, THIRD, TransportProtocol::Tls, other_pbx(), at);
    let out = written(&mut agent);
    assert_eq!(out.len(), 1, "the REGISTER goes as the connection comes");
    assert_eq!(out[0].0, THIRD);
    arrives(&mut agent, THIRD, &reply(&out[0].1, "200 OK"), at);
    for id in [alice, bob] {
        assert_eq!(
            agent.registration_state(id),
            Some(RegistrationState::Registered)
        );
    }
}

#[test]
fn an_account_whose_application_never_answers_is_tried_again_by_itself() {
    let t0 = Instant::now();
    let mut agent = agent();
    bind(&mut agent, FIRST, TransportProtocol::Tcp, pbx(), t0);
    bind(&mut agent, SECOND, TransportProtocol::Tcp, other_pbx(), t0);
    let alice = agent.add_account(account("alice", FIRST, pbx()));
    let bob = agent.add_account(account("bob", SECOND, other_pbx()));
    settle(&mut agent, alice, FIRST, t0);
    settle(&mut agent, bob, SECOND, t0);
    agent.resumed(t0);
    let (_, request) = written(&mut agent).pop().expect("alice's REGISTER");
    arrives(&mut agent, FIRST, &reply(&request, "200 OK"), t0);
    let sent = t0 + RECOVERY_SPACING;
    agent.handle_timeout(sent);
    agent.handle_timeout(sent + PROOF_OF_LIFE);
    assert!(failed(&events(&mut agent), SECOND));
    assert_eq!(
        agent.registration_state(bob),
        Some(RegistrationState::Unverified)
    );
    assert!(
        agent.idle().registrations >= 2,
        "bob's next try is scheduled beside alice's refresh"
    );
}

/// The application says it twice: the question starts again with the REGISTER
/// the second one sends.
#[test]
fn a_second_resume_asks_anew() {
    let t0 = Instant::now();
    let (mut agent, _) = over(TransportProtocol::Tcp, t0);
    agent.resumed(t0);
    let again = t0 + Duration::from_secs(2);
    agent.resumed(again);
    let _ = written(&mut agent);
    let _ = events(&mut agent);
    agent.handle_timeout(t0 + PROOF_OF_LIFE);
    let seen = events(&mut agent);
    assert!(!failed(&seen, FIRST), "{seen:?}");
    agent.handle_timeout(again + PROOF_OF_LIFE);
    assert!(failed(&events(&mut agent), FIRST));
}

/// Alice on the first connection and Bob, at another server, on the second.
fn two_apart(now: Instant) -> (UserAgent, AccountId, AccountId) {
    let mut agent = agent();
    bind(&mut agent, FIRST, TransportProtocol::Tcp, pbx(), now);
    bind(&mut agent, SECOND, TransportProtocol::Tcp, other_pbx(), now);
    let alice = agent.add_account(account("alice", FIRST, pbx()));
    let bob = agent.add_account(account("bob", SECOND, other_pbx()));
    settle(&mut agent, alice, FIRST, now);
    settle(&mut agent, bob, SECOND, now);
    (agent, alice, bob)
}

/// The question was put to the connection that closed, not to the one that
/// took its number.
#[test]
fn a_connection_bound_under_the_number_of_a_closed_one_is_not_blamed_for_it() {
    let t0 = Instant::now();
    let (mut agent, id) = over(TransportProtocol::Tls, t0);
    agent.resumed(t0);
    let _ = written(&mut agent);
    let closed = Input::StreamClosed { transport: FIRST };
    agent
        .receive(closed, t0 + Duration::from_secs(1))
        .expect("a close");
    let at = t0 + Duration::from_millis(2_900);
    bind(&mut agent, FIRST, TransportProtocol::Tls, pbx(), at);
    agent
        .rebind(id, FIRST, pbx(), &uri("sip:alice@192.0.2.1"), at)
        .expect("the account");
    let _ = written(&mut agent);
    let _ = events(&mut agent);
    agent.handle_timeout(t0 + PROOF_OF_LIFE);
    let seen = events(&mut agent);
    assert!(!failed(&seen, FIRST), "{seen:?}");
}

/// The application closed it itself while it was being asked: there is nothing
/// left to report as failed at the end of the three seconds.
#[test]
fn a_connection_closed_while_it_is_asked_is_not_reported_as_failed() {
    let t0 = Instant::now();
    let (mut agent, _) = over(TransportProtocol::Tcp, t0);
    agent.resumed(t0);
    let closed = Input::StreamClosed { transport: FIRST };
    agent
        .receive(closed, t0 + Duration::from_secs(1))
        .expect("a close");
    agent.handle_timeout(t0 + PROOF_OF_LIFE);
    let seen = events(&mut agent);
    assert!(!failed(&seen, FIRST), "{seen:?}");
}

/// Bob's connection failed the question; the one that replaced it did not
/// sleep, and his registrar takes longer than three seconds to answer.
#[test]
fn a_new_connection_to_a_slow_registrar_is_left_to_answer() {
    let t0 = Instant::now();
    let (mut agent, _, bob) = two_apart(t0);
    agent.resumed(t0);
    let (_, request) = written(&mut agent).pop().expect("alice's REGISTER");
    arrives(&mut agent, FIRST, &reply(&request, "200 OK"), t0);
    let sent = t0 + RECOVERY_SPACING;
    agent.handle_timeout(sent);
    agent.handle_timeout(sent + PROOF_OF_LIFE);
    assert!(failed(&events(&mut agent), SECOND));
    let _ = written(&mut agent);

    let at = sent + PROOF_OF_LIFE + Duration::from_millis(100);
    bind(&mut agent, THIRD, TransportProtocol::Tcp, other_pbx(), at);
    agent
        .rebind(bob, THIRD, other_pbx(), &uri("sip:bob@192.0.2.1"), at)
        .expect("the account");
    let (on, request) = written(&mut agent).pop().expect("bob's REGISTER");
    assert_eq!(on, THIRD);
    agent.handle_timeout(at + PROOF_OF_LIFE);
    let seen = events(&mut agent);
    assert!(!failed(&seen, THIRD), "{seen:?}");
    let late = at + PROOF_OF_LIFE + Duration::from_secs(1);
    arrives(&mut agent, THIRD, &reply(&request, "200 OK"), late);
    assert_eq!(
        agent.registration_state(bob),
        Some(RegistrationState::Registered)
    );
}

/// Both connections died. The application replaces Alice's, her answer ends
/// the ladder, and Bob's REGISTER still has no connection to leave on.
#[test]
fn an_account_still_without_a_connection_when_the_ladder_ends_is_tried_again() {
    let t0 = Instant::now();
    let (mut agent, alice, bob) = two_apart(t0);
    agent.resumed(t0);
    let (mut now, mut wanted, mut rebound) = (t0, false, false);
    while now < t0 + Duration::from_secs(200) {
        let Some(due) = agent.poll_timeout() else {
            break;
        };
        now = now.max(due);
        agent.handle_timeout(now);
        wanted |= asked_for_a_transport(&events(&mut agent));
        if wanted && !rebound && now >= t0 + Duration::from_millis(3_400) {
            rebound = true;
            bind(&mut agent, THIRD, TransportProtocol::Tcp, pbx(), now);
            let _ = written(&mut agent);
            agent
                .rebind(alice, THIRD, pbx(), &uri("sip:alice@192.0.2.1"), now)
                .expect("the account");
        }
        for (on, request) in written(&mut agent) {
            if on == THIRD && request.starts_with(b"REGISTER") {
                arrives(&mut agent, THIRD, &reply(&request, "200 OK"), now);
            }
        }
    }
    assert!(rebound);
    let idle = agent.idle();
    assert!(
        idle.registrations >= 2 || idle.transactions > 0,
        "bob is left as {:?} with nothing to bring him back",
        agent.registration_state(bob)
    );
}

#[test]
fn going_back_to_sleep_stops_the_question() {
    let t0 = Instant::now();
    let (mut agent, _) = over(TransportProtocol::Tcp, t0);
    agent.resumed(t0);
    agent.suspending(t0 + MOMENT);
    let _ = events(&mut agent);
    agent.handle_timeout(t0 + PROOF_OF_LIFE);
    assert!(!failed(&events(&mut agent), FIRST));
}

// -- a registration restored from an old snapshot --------------------------------

/// A process that starts from a snapshot taken after one REGISTER, its first
/// REGISTER already written.
fn restored(t0: Instant) -> (UserAgent, AccountId, Vec<u8>) {
    let (before, id) = over(TransportProtocol::Tcp, t0);
    let snapshot = before
        .freeze_registration(id, t0)
        .expect("a bound registration");
    let mut agent = UserAgent::new(EndpointConfig::default(), [29; 32]).expect("an agent");
    bind(&mut agent, FIRST, TransportProtocol::Tcp, pbx(), t0);
    let id = agent.add_account(account("alice", FIRST, pbx()));
    agent
        .thaw_registration(id, &snapshot, Duration::from_mins(1), t0)
        .expect("the same account");
    agent.register(id, t0).expect("a REGISTER");
    let (_, request) = written(&mut agent).pop().expect("the REGISTER");
    assert!(cseq(&request) > 1, "it goes on from the snapshot");
    let _ = events(&mut agent);
    (agent, id, request)
}

/// Back in the foreground for a moment and away again, the REGISTER that
/// proves the binding sent and not answered: what is written down goes on
/// from that one, not from the one the registrar answered last.
#[test]
fn a_registration_written_down_while_its_register_is_unanswered_goes_on_from_it() {
    let t0 = Instant::now();
    let (mut agent, id) = over(TransportProtocol::Tcp, t0);
    let _ = written(&mut agent);
    agent.suspending(t0 + MOMENT);
    assert!(agent.freeze_registration(id, t0 + MOMENT).is_some());
    agent.resumed(t0 + MOMENT * 2);
    let (_, unanswered) = written(&mut agent).pop().expect("the binding is asked for");
    agent.suspending(t0 + MOMENT * 3);
    let snapshot = agent
        .freeze_registration(id, t0 + MOMENT * 3)
        .expect("the registrar still holds the binding");

    let mut next = UserAgent::new(EndpointConfig::default(), [31; 32]).expect("an agent");
    bind(&mut next, FIRST, TransportProtocol::Tcp, pbx(), t0);
    let id = next.add_account(account("alice", FIRST, pbx()));
    next.thaw_registration(id, &snapshot, MOMENT, t0 + MOMENT * 4)
        .expect("the same account");
    next.register(id, t0 + MOMENT * 4).expect("a REGISTER");
    let (_, request) = written(&mut next).pop().expect("the REGISTER");
    assert!(cseq(&request) > cseq(&unanswered), "a number of its own");
}

/// Given up, or lapsed, there is nothing to go on from.
#[test]
fn a_registration_that_is_over_is_not_written_down() {
    let t0 = Instant::now();
    let (mut agent, id) = over(TransportProtocol::Tcp, t0);
    let _ = written(&mut agent);
    agent.suspending(t0);
    agent.resumed(t0);
    let lapsed = t0 + Duration::from_hours(2);
    assert_eq!(agent.freeze_registration(id, lapsed), None);
    agent.unregister(id, t0).expect("a farewell");
    assert_eq!(agent.freeze_registration(id, t0), None);
}

#[test]
fn a_registrar_ahead_of_the_snapshot_gets_a_registration_of_its_own() {
    for status in ["400 Invalid CSeq", "500 Server Internal Error"] {
        let t0 = Instant::now();
        let (mut agent, id, request) = restored(t0);
        arrives(&mut agent, FIRST, &reply(&request, status), t0);
        let out = written(&mut agent);
        assert_eq!(out.len(), 1, "{status}: another REGISTER at once");
        let again = &out[0].1;
        assert_ne!(
            header(again, HeaderName::CallId),
            header(&request, HeaderName::CallId),
            "{status}"
        );
        assert_eq!(cseq(again), 1, "{status}");
        let seen = events(&mut agent);
        assert!(
            !seen
                .iter()
                .any(|event| matches!(event, UaEvent::RegistrationFailed { .. })),
            "{status}: {seen:?}"
        );
        arrives(&mut agent, FIRST, &reply(again, "200 OK"), t0);
        assert_eq!(
            agent.registration_state(id),
            Some(RegistrationState::Registered)
        );
    }
}

#[test]
fn a_second_refusal_is_the_accounts() {
    let t0 = Instant::now();
    let (mut agent, id, request) = restored(t0);
    arrives(&mut agent, FIRST, &reply(&request, "400 Bad Request"), t0);
    let (_, again) = written(&mut agent).pop().expect("the second REGISTER");
    arrives(&mut agent, FIRST, &reply(&again, "400 Bad Request"), t0);
    assert!(written(&mut agent).is_empty());
    assert_eq!(
        agent.registration_state(id),
        Some(RegistrationState::Failed)
    );
}

#[test]
fn a_refusal_of_what_was_never_restored_or_already_confirmed_is_final() {
    let t0 = Instant::now();
    // never restored
    let (mut agent, id) = over(TransportProtocol::Tcp, t0);
    agent.register(id, t0).expect("a refresh");
    let (_, request) = written(&mut agent).pop().expect("the REGISTER");
    arrives(&mut agent, FIRST, &reply(&request, "400 Bad Request"), t0);
    assert!(written(&mut agent).is_empty());
    assert_eq!(
        agent.registration_state(id),
        Some(RegistrationState::Failed)
    );

    // restored, and confirmed by a 2xx since
    let (mut agent, id, request) = restored(t0);
    arrives(&mut agent, FIRST, &reply(&request, "200 OK"), t0);
    agent.register(id, t0).expect("a refresh");
    let (_, request) = written(&mut agent).pop().expect("the REGISTER");
    arrives(&mut agent, FIRST, &reply(&request, "400 Bad Request"), t0);
    assert!(written(&mut agent).is_empty());
    assert_eq!(
        agent.registration_state(id),
        Some(RegistrationState::Failed)
    );
}

#[test]
fn giving_up_a_restored_registration_survives_an_old_cseq_too() {
    let t0 = Instant::now();
    let (mut agent, id, _) = restored(t0);
    agent.unregister(id, t0).expect("a de-registration");
    let (_, request) = written(&mut agent).pop().expect("the REGISTER");
    arrives(&mut agent, FIRST, &reply(&request, "400 Invalid CSeq"), t0);
    let (_, again) = written(&mut agent).pop().expect("the second REGISTER");
    assert_eq!(header(&again, HeaderName::Expires), "0");
    arrives(&mut agent, FIRST, &reply(&again, "200 OK"), t0);
    assert_eq!(
        agent.registration_state(id),
        Some(RegistrationState::Unregistered)
    );
}
