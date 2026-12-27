// SPDX-License-Identifier: AGPL-3.0-only OR LicenseRef-Sipral-Commercial
// Copyright (c) 2026 Sipral

//! One agent at a time, against messages written by hand.

use std::net::SocketAddr;
use std::time::{Duration, Instant};

use super::sim_tests::{STUN_SERVER, TURN_SERVER, address};
use super::{agent, config, credentials};
use crate::ice::{
    Candidate, CandidateType, ComponentId, Credentials, Foundation, IceAgent, IceConfig, IceError,
    IceEvent, IceState, PairState, REFUSAL_CEILING, Received, RemoteIce, Role, StreamId,
    TRANSMIT_CEILING, Transmit, pair_priority,
};
use crate::stun::{
    AttributeType, Class, Integrity, Message, MessageBuilder, Method, TransactionId, error_code,
};

const LOCAL: &str = "198.51.100.10:5000";
const PEER: &str = "198.51.100.20:6000";
const PEER_PRIORITY: u32 = 1_845_501_695;

struct Ids(u32);

impl Ids {
    fn feed(&mut self, agent: &mut IceAgent) {
        while agent.transaction_ids_wanted() > 0 {
            self.0 += 1;
            let mut bytes = [0xaa_u8; 12];
            bytes[..4].copy_from_slice(&self.0.to_be_bytes());
            agent.supply_transaction_id(TransactionId::new(bytes));
        }
    }
}

fn drain(agent: &mut IceAgent) -> Vec<Transmit> {
    let mut all = Vec::new();
    while let Some(transmit) = agent.poll_transmit() {
        all.push(transmit);
    }
    all
}

fn events(agent: &mut IceAgent) -> Vec<IceEvent> {
    let mut all = Vec::new();
    while let Some(event) = agent.poll_event() {
        all.push(event);
    }
    all
}

fn host(at: &str, priority: u32, foundation: &str) -> Candidate {
    Candidate {
        foundation: Foundation::parse(foundation).expect("a foundation"),
        component: ComponentId::RTP,
        priority,
        address: address(at),
        kind: CandidateType::Host,
        related: None,
    }
}

fn from_peer(candidates: Vec<Candidate>) -> RemoteIce {
    RemoteIce {
        ufrag: "Bfrag".to_owned(),
        pwd: credentials("B").pwd().to_owned(),
        lite: false,
        ice2: true,
        candidates,
        pacing: None,
        mismatch: false,
        trickle: false,
        end_of_candidates: true,
    }
}

/// A host-only agent that has finished gathering.
fn gathered(role: Role, config: IceConfig) -> (IceAgent, StreamId, Ids, Instant) {
    let now = Instant::now();
    let (mut agent, stream) = agent(config, "A", role, 10, address(LOCAL));
    let mut ids = Ids(0);
    ids.feed(&mut agent);
    agent.gather(now).expect("gathering starts");
    (agent, stream, ids, now)
}

/// A check from the peer, signed with this agent's password.
fn check_from_peer(id: u8, priority: Option<u32>, use_candidate: bool) -> Vec<u8> {
    let mut builder = MessageBuilder::new(
        Class::Request,
        Method::BINDING,
        TransactionId::new([id; 12]),
    );
    builder
        .add(AttributeType::USERNAME, b"Afrag:Bfrag")
        .expect("username");
    if let Some(priority) = priority {
        builder
            .add_u32(AttributeType::PRIORITY, priority)
            .expect("priority");
    }
    if use_candidate {
        builder
            .add_flag(AttributeType::USE_CANDIDATE)
            .expect("use-candidate");
    }
    builder
        .add_u64(AttributeType::ICE_CONTROLLED, 20)
        .expect("role");
    builder
        .add_message_integrity(credentials("A").pwd().as_bytes())
        .expect("integrity");
    builder.add_fingerprint().expect("fingerprint");
    builder.finish()
}

/// A response from the peer to one of this agent's checks, signed with the
/// peer's password.
fn response(id: TransactionId, class: Class, fill: impl FnOnce(&mut MessageBuilder)) -> Vec<u8> {
    let mut builder = MessageBuilder::new(class, Method::BINDING, id);
    fill(&mut builder);
    builder
        .add_message_integrity(credentials("B").pwd().as_bytes())
        .expect("integrity");
    builder.add_fingerprint().expect("fingerprint");
    builder.finish()
}

fn requests(sent: &[Transmit]) -> Vec<(SocketAddr, TransactionId)> {
    sent.iter()
        .filter_map(|transmit| {
            let message = Message::parse(&transmit.data).ok()?;
            (message.class() == Class::Request)
                .then(|| (transmit.destination, message.transaction_id()))
        })
        .collect()
}

#[test]
fn credentials_outside_the_shape_rfc_8839_gives_them_are_refused() {
    assert!(Credentials::new("abcd", "0123456789abcdefghij+/").is_ok());
    for (ufrag, pwd) in [
        ("abc", "0123456789abcdefghij+/"),
        (&"u".repeat(33), "0123456789abcdefghij+/"),
        ("abcd", "0123456789abcdefghij+"),
        ("ab-d", "0123456789abcdefghij+/"),
        ("abcd", "0123456789 bcdefghij+/"),
    ] {
        assert_eq!(
            Credentials::new(ufrag, pwd),
            Err(IceError::InvalidCredentials),
            "{ufrag} {pwd}"
        );
    }
}

#[test]
fn a_restart_has_to_change_both_the_fragment_and_the_password() {
    let (mut agent, ..) = gathered(Role::Controlling, config(false, false));
    let same_ufrag = Credentials::new("Afrag", "anotherpassword0123456789").expect("shape");
    let same_pwd = Credentials::new("Anew", credentials("A").pwd()).expect("shape");
    assert_eq!(
        agent.restart(credentials("A")),
        Err(IceError::SameCredentials)
    );
    assert_eq!(agent.restart(same_ufrag), Err(IceError::SameCredentials));
    assert_eq!(agent.restart(same_pwd), Err(IceError::SameCredentials));
    assert_eq!(agent.restart(credentials("Anew")), Ok(()));
    assert_eq!(agent.local_credentials().ufrag(), "Anewfrag");
}

#[test]
fn the_peer_changing_its_credentials_without_a_restart_is_refused() {
    let (mut agent, stream, _ids, now) = gathered(Role::Controlling, config(false, false));
    let first = from_peer(vec![host(PEER, PEER_PRIORITY, "1")]);
    assert_eq!(agent.set_remote(stream, &first, now), Ok(()));
    assert_eq!(agent.set_remote(stream, &first, now), Ok(()));
    let mut changed = first;
    changed.ufrag = "Cfrag".to_owned();
    assert_eq!(
        agent.set_remote(stream, &changed, now),
        Err(IceError::RestartRequired)
    );
}

/// A check signed with `local`'s password, naming `username`.
fn check_named(id: u8, username: &[u8], local: &Credentials) -> Vec<u8> {
    let mut builder = MessageBuilder::new(
        Class::Request,
        Method::BINDING,
        TransactionId::new([id; 12]),
    );
    builder
        .add(AttributeType::USERNAME, username)
        .expect("username");
    builder
        .add_u32(AttributeType::PRIORITY, PEER_PRIORITY)
        .expect("priority");
    builder
        .add_u64(AttributeType::ICE_CONTROLLED, 20)
        .expect("role");
    builder
        .add_message_integrity(local.pwd().as_bytes())
        .expect("integrity");
    builder.add_fingerprint().expect("fingerprint");
    builder.finish()
}

/// What an agent sent back to `to` for the transaction `id`.
fn answers_to(sent: &[Transmit], to: SocketAddr, id: u8) -> Vec<Class> {
    sent.iter()
        .filter(|transmit| transmit.destination == to)
        .filter_map(|transmit| Message::parse(&transmit.data).ok())
        .filter(|message| {
            message.class() != Class::Request
                && message.transaction_id() == TransactionId::new([id; 12])
        })
        .map(|message| message.class())
        .collect()
}

#[test]
fn a_check_for_another_branch_of_the_fork_is_neither_answered_nor_claimed() {
    // two phones answered one forked offer, so two sessions hold this end's
    // credentials; this one's peer is B, and C's checks are the other one's
    let (mut agent, stream, mut ids, now) = gathered(Role::Controlling, config(false, false));
    agent
        .set_remote(
            stream,
            &from_peer(vec![host(PEER, PEER_PRIORITY, "1")]),
            now,
        )
        .expect("the answer");
    ids.feed(&mut agent);
    agent.handle_timeout(now);
    drain(&mut agent);
    let sibling = address("198.51.100.30:7000");
    let theirs = check_named(21, b"Afrag:Cfrag", &credentials("A"));
    assert_eq!(
        agent.claims(address(LOCAL), sibling, &theirs),
        crate::ice::Claim::Not
    );
    agent.handle_datagram(address(LOCAL), sibling, &theirs, now);
    assert!(
        answers_to(&drain(&mut agent), sibling, 21).is_empty(),
        "the other branch's check was answered here"
    );

    // this session's own peer is claimed, answered, and checked back
    let ours = check_named(22, b"Afrag:Bfrag", &credentials("A"));
    assert_eq!(
        agent.claims(address(LOCAL), address(PEER), &ours),
        crate::ice::Claim::Mine
    );
    agent.handle_datagram(address(LOCAL), address(PEER), &ours, now);
    assert_eq!(
        answers_to(&drain(&mut agent), address(PEER), 22),
        vec![Class::Success]
    );
    // and so is media from an address among its peer's candidates, which
    // the other branch's peer is not
    assert_eq!(
        agent.claims(address(LOCAL), address(PEER), b"\x80\x00media"),
        crate::ice::Claim::Mine
    );
    assert_eq!(
        agent.claims(address(LOCAL), sibling, b"\x80\x00media"),
        crate::ice::Claim::Not
    );
}

#[test]
fn the_agent_vouches_for_an_address_once_a_signed_check_came_from_it_or_was_answered_there() {
    let record = [22, 254, 253];
    let mapped = |builder: &mut MessageBuilder| {
        builder
            .add_xor_address(AttributeType::XOR_MAPPED_ADDRESS, address(LOCAL))
            .expect("address");
    };
    for theirs_first in [true, false] {
        let (mut agent, stream, mut ids, now) = gathered(Role::Controlling, config(false, false));
        agent
            .set_remote(
                stream,
                &from_peer(vec![host(PEER, PEER_PRIORITY, "1")]),
                now,
            )
            .expect("the answer");
        ids.feed(&mut agent);
        agent.handle_timeout(now);
        let sent = requests(&drain(&mut agent));
        let vouches = |agent: &IceAgent, from| agent.vouches_for(address(LOCAL), from, &record);
        assert!(!vouches(&agent, address(PEER)), "only named so far");
        let proof = if theirs_first {
            check_named(41, b"Afrag:Bfrag", &credentials("A"))
        } else {
            let (_, id) = *sent.first().expect("a check of this agent's");
            response(id, Class::Success, mapped)
        };
        agent.handle_datagram(address(LOCAL), address(PEER), &proof, now);
        assert!(vouches(&agent, address(PEER)), "{theirs_first}");

        // an unsigned request, and a check signed for nobody here
        let stranger = address("198.51.100.30:7000");
        for other in [
            unsigned_request(1),
            check_named(42, b"Afrag:Bfrag", &credentials("C")),
        ] {
            agent.handle_datagram(address(LOCAL), stranger, &other, now);
            assert!(!vouches(&agent, stranger));
        }

        // the old session's path carries data until the new one has its own
        agent.restart(credentials("Anew")).expect("a restart");
        assert!(vouches(&agent, address(PEER)));
    }
}

#[test]
fn checks_signed_for_a_restart_this_end_offered_wait_for_it_rather_than_being_refused() {
    let (mut agent, stream, mut ids, now) = gathered(Role::Controlling, config(false, false));
    agent
        .set_remote(
            stream,
            &from_peer(vec![host(PEER, PEER_PRIORITY, "1")]),
            now,
        )
        .expect("the answer");
    ids.feed(&mut agent);
    agent.handle_timeout(now);
    drain(&mut agent);

    // this end offered a restart; the peer answered and started checking
    // under the new credentials before its answer got here
    let offered = credentials("Anew");
    agent.expect_restart(Some(offered.clone()));
    let early = check_named(31, b"Anewfrag:Dfrag", &offered);
    assert_eq!(
        agent.claims(address(LOCAL), address(PEER), &early),
        crate::ice::Claim::Mine
    );
    agent.handle_datagram(address(LOCAL), address(PEER), &early, now);
    assert!(
        answers_to(&drain(&mut agent), address(PEER), 31).is_empty(),
        "answered under the credentials still in force: an unsigned 401"
    );

    // the answer arrives: the restart is taken up and the check answered,
    // signed with the password it was sent under, and checked back
    let later = now + Duration::from_millis(40);
    agent.restart(offered.clone()).expect("a restart");
    ids.feed(&mut agent);
    let mut answer = from_peer(vec![host(PEER, PEER_PRIORITY, "1")]);
    answer.ufrag = "Dfrag".to_owned();
    answer.pwd = credentials("D").pwd().to_owned();
    agent
        .set_remote(stream, &answer, later)
        .expect("the answer");
    let sent = drain(&mut agent);
    assert_eq!(answers_to(&sent, address(PEER), 31), vec![Class::Success]);
    let reply = sent
        .iter()
        .filter_map(|transmit| Message::parse(&transmit.data).ok())
        .find(|message| message.transaction_id() == TransactionId::new([31; 12]))
        .expect("the answer");
    assert_eq!(
        reply.verify_integrity(offered.pwd().as_bytes()),
        Integrity::Valid
    );

    // a restart offered and refused keeps nothing for it
    agent.expect_restart(Some(credentials("Athird")));
    let stray = check_named(32, b"Athirdfrag:Efrag", &credentials("Athird"));
    agent.handle_datagram(address(LOCAL), address(PEER), &stray, later);
    agent.expect_restart(None);
    agent.handle_timeout(later);
    assert!(answers_to(&drain(&mut agent), address(PEER), 32).is_empty());
}

#[test]
fn every_pair_tried_says_what_became_of_it() {
    use crate::ice::PairOutcome;

    // four candidates from the peer, best first: one that never answers,
    // one that refuses, the one that is chosen, and one that works but is
    // worth less. The nomination waits long enough for the silent one's
    // check to run out (RFC 8489 §6.2.1's 39.5 seconds)
    let patient = IceConfig {
        nomination_wait: Duration::from_secs(60),
        ..config(false, false)
    };
    let (mut agent, stream, mut ids, mut now) = gathered(Role::Controlling, patient);
    let silent = address("198.51.100.40:6000");
    let refusing = address("198.51.100.41:6000");
    let worse = address("198.51.100.42:6000");
    agent
        .set_remote(
            stream,
            &from_peer(vec![
                host("198.51.100.40:6000", PEER_PRIORITY + 30, "1"),
                host("198.51.100.41:6000", PEER_PRIORITY + 20, "2"),
                host(PEER, PEER_PRIORITY, "3"),
                host("198.51.100.42:6000", PEER_PRIORITY - 10, "4"),
            ]),
            now,
        )
        .expect("the answer");
    assert!(
        agent
            .pair_report(stream)
            .iter()
            .all(|pair| pair.outcome == PairOutcome::Waiting)
    );
    for _ in 0..1_000 {
        ids.feed(&mut agent);
        agent.handle_timeout(now);
        for transmit in drain(&mut agent) {
            let Ok(request) = Message::parse(&transmit.data) else {
                continue;
            };
            if request.class() != Class::Request {
                continue;
            }
            let id = request.transaction_id();
            let reply = if transmit.destination == refusing {
                response(id, Class::Error, |builder| {
                    builder
                        .add_error_code(error_code::BAD_REQUEST, b"no")
                        .expect("code");
                })
            } else if transmit.destination == silent {
                continue;
            } else {
                response(id, Class::Success, |builder| {
                    builder
                        .add_xor_address(AttributeType::XOR_MAPPED_ADDRESS, address(LOCAL))
                        .expect("mapped");
                })
            };
            agent.handle_datagram(address(LOCAL), transmit.destination, &reply, now);
        }
        if agent.selected_pair(stream, ComponentId::RTP).is_some() {
            break;
        }
        now += Duration::from_millis(50);
    }
    let report = agent.pair_report(stream);
    let outcome = |remote: SocketAddr| {
        report
            .iter()
            .find(|pair| pair.remote == remote)
            .map(|pair| pair.outcome)
    };
    assert_eq!(outcome(silent), Some(PairOutcome::TimedOut), "{report:?}");
    assert_eq!(
        outcome(refusing),
        Some(PairOutcome::Refused {
            code: error_code::BAD_REQUEST
        }),
        "{report:?}"
    );
    assert_eq!(
        outcome(address(PEER)),
        Some(PairOutcome::Selected),
        "{report:?}"
    );
    assert_eq!(outcome(worse), Some(PairOutcome::Outranked), "{report:?}");
    assert!(report.iter().all(|pair| pair.local == address(LOCAL)
        && pair.local_kind == CandidateType::Host
        && pair.remote_kind == CandidateType::Host));
    // no relay here, and so none to report
    assert!(agent.relay_report().is_empty());
}

#[test]
fn loopback_unspecified_and_deprecated_addresses_are_not_host_candidates() {
    let mut agent =
        IceAgent::new(IceConfig::default(), credentials("A"), Role::Controlling, 1).expect("agent");
    for bad in [
        "127.0.0.1:5000",
        "0.0.0.0:5000",
        "[::1]:5000",
        "[fec0::1]:5000",
        "[::ffff:192.0.2.1]:5000",
        "[::c000:201]:5000",
        "198.51.100.10:0",
    ] {
        assert_eq!(
            agent.add_stream(&[(ComponentId::RTP, address(bad))]),
            Err(IceError::NoUsableHost),
            "{bad}"
        );
    }
    let stream = agent
        .add_stream(&[
            (ComponentId::RTP, address("127.0.0.1:5000")),
            (ComponentId::RTP, address(LOCAL)),
        ])
        .expect("one usable address");
    agent.gather(Instant::now()).expect("gathering starts");
    let addresses: Vec<SocketAddr> = agent
        .local_candidates(stream)
        .iter()
        .map(|candidate| candidate.address)
        .collect();
    assert_eq!(addresses, vec![address(LOCAL)]);
}

#[test]
fn a_check_before_the_answer_is_answered_at_once_and_checked_back_once_the_answer_arrives() {
    let (mut agent, stream, mut ids, now) = gathered(Role::Controlling, config(false, false));
    let request = check_from_peer(1, Some(PEER_PRIORITY), false);
    assert_eq!(
        agent.handle_datagram(address(LOCAL), address(PEER), &request, now),
        Received::Consumed
    );
    let replies = drain(&mut agent);
    assert_eq!(replies.len(), 1);
    let reply = Message::parse(&replies[0].data).expect("STUN");
    assert_eq!(reply.class(), Class::Success);
    assert_eq!(reply.xor_mapped_address(), Some(address(PEER)));
    assert_eq!(replies[0].destination, address(PEER));

    // no password to check back with yet
    agent.handle_timeout(now);
    assert!(drain(&mut agent).is_empty());

    // an answer with no candidates at all: the peer is known only from its
    // check (RFC 8445 SS7.3.1.3)
    agent
        .set_remote(stream, &from_peer(Vec::new()), now)
        .expect("the answer");
    ids.feed(&mut agent);
    agent.handle_timeout(now);
    let sent = drain(&mut agent);
    assert_eq!(requests(&sent).len(), 1);
    let check = Message::parse(&sent[0].data).expect("STUN");
    assert_eq!(sent[0].destination, address(PEER));
    assert_eq!(check.username(), Some(&b"Bfrag:Afrag"[..]));
    assert_eq!(
        check.verify_integrity(credentials("B").pwd().as_bytes()),
        Integrity::Valid
    );
    assert!(check.ice_controlling().is_some());
    assert!(agent.remotes.iter().any(|remote| {
        remote.candidate.kind == CandidateType::PeerReflexive
            && remote.candidate.address == address(PEER)
            && remote.candidate.priority == PEER_PRIORITY
    }));
}

#[test]
fn a_check_without_priority_is_refused_with_a_signed_400() {
    let (mut agent, _stream, _ids, now) = gathered(Role::Controlling, config(false, false));
    let request = check_from_peer(2, None, false);
    agent.handle_datagram(address(LOCAL), address(PEER), &request, now);
    let replies = drain(&mut agent);
    assert_eq!(replies.len(), 1);
    let reply = Message::parse(&replies[0].data).expect("STUN");
    assert_eq!(
        reply.error_code().map(|error| error.code()),
        Some(error_code::BAD_REQUEST)
    );
    assert_eq!(
        reply.verify_integrity(credentials("A").pwd().as_bytes()),
        Integrity::Valid
    );
    assert!(agent.early.is_empty());
}

#[test]
fn a_response_from_where_the_check_was_not_sent_fails_the_pair() {
    let (mut agent, stream, mut ids, now) = gathered(Role::Controlling, config(false, false));
    agent
        .set_remote(
            stream,
            &from_peer(vec![host(PEER, PEER_PRIORITY, "1")]),
            now,
        )
        .expect("the answer");
    ids.feed(&mut agent);
    agent.handle_timeout(now);
    let (_, id) = requests(&drain(&mut agent))[0];
    let answer = response(id, Class::Success, |builder| {
        builder
            .add_xor_address(AttributeType::XOR_MAPPED_ADDRESS, address(LOCAL))
            .expect("mapped");
    });
    agent.handle_datagram(address(LOCAL), address("198.51.100.99:6000"), &answer, now);
    assert_eq!(agent.pairs[0].state, PairState::Failed);

    // the pair is gone at once; the checklist is not. RFC 8863 has the agent
    // wait out `patience` first, because the peer may yet arrive with a check
    // that forms a pair this end could not form for itself
    assert!(!events(&mut agent).contains(&IceEvent::StreamFailed { stream }));
    agent.handle_timeout(now + IceConfig::default().patience);
    assert!(events(&mut agent).contains(&IceEvent::StreamFailed { stream }));
}

#[test]
fn a_response_that_arrives_on_the_wrong_local_candidate_fails_the_pair() {
    // RFC 8445 SS7.2.5.2.1: a response is symmetric only when it "was sent
    // from the same IP address and port to which the Binding request was
    // sent, and ... received on the same host candidate from which the
    // Binding request was sent" - the right peer address alone is not
    // enough; it has to also arrive on the local candidate the check left
    // from, not merely a local candidate this agent owns.
    let now = Instant::now();
    let local_rtcp = address("198.51.100.10:5001");
    let peer_rtcp = address("198.51.100.20:6001");
    let mut agent = IceAgent::new(
        config(false, false),
        credentials("A"),
        Role::Controlling,
        10,
    )
    .expect("an agent");
    let stream = agent
        .add_stream(&[
            (ComponentId::RTP, address(LOCAL)),
            (ComponentId::RTCP, local_rtcp),
        ])
        .expect("usable hosts");
    let mut ids = Ids(0);
    ids.feed(&mut agent);
    agent.gather(now).expect("gathering starts");
    let rtcp = Candidate {
        component: ComponentId::RTCP,
        address: peer_rtcp,
        priority: PEER_PRIORITY - 1,
        ..host(PEER, PEER_PRIORITY, "1")
    };
    agent
        .set_remote(
            stream,
            &from_peer(vec![host(PEER, PEER_PRIORITY, "1"), rtcp]),
            now,
        )
        .expect("the answer");

    // only the RTP pair's check goes out: it and the RTCP pair share a
    // foundation, and RTP's lower component id is unfrozen first
    ids.feed(&mut agent);
    agent.handle_timeout(now);
    let sent = requests(&drain(&mut agent));
    assert_eq!(sent.len(), 1);
    let (destination, rtp_id) = sent[0];
    assert_eq!(destination, address(PEER));

    let answer = response(rtp_id, Class::Success, |builder| {
        builder
            .add_xor_address(AttributeType::XOR_MAPPED_ADDRESS, address(LOCAL))
            .expect("mapped");
    });
    // the right peer address, but delivered as if it arrived on the RTCP
    // socket rather than the RTP one the check actually left from
    agent.handle_datagram(local_rtcp, address(PEER), &answer, now);
    let rtp_pair = agent
        .pairs
        .iter()
        .find(|pair| pair.component == ComponentId::RTP)
        .expect("the RTP pair");
    assert_eq!(rtp_pair.state, PairState::Failed);
}

#[test]
fn a_487_switches_the_role_changes_the_tiebreaker_and_checks_the_pair_again() {
    let (mut agent, stream, mut ids, now) = gathered(Role::Controlling, config(false, false));
    agent
        .set_remote(
            stream,
            &from_peer(vec![host(PEER, PEER_PRIORITY, "1")]),
            now,
        )
        .expect("the answer");
    ids.feed(&mut agent);
    agent.handle_timeout(now);
    let (_, id) = requests(&drain(&mut agent))[0];
    let before = agent.tiebreaker;

    let conflict = response(id, Class::Error, |builder| {
        builder
            .add_error_code(error_code::ROLE_CONFLICT, b"Role Conflict")
            .expect("code");
    });
    agent.handle_datagram(address(LOCAL), address(PEER), &conflict, now);
    assert_eq!(agent.role(), Role::Controlled);
    assert_ne!(agent.tiebreaker, before);
    assert!(events(&mut agent).contains(&IceEvent::RoleChanged(Role::Controlled)));
    assert_eq!(agent.pairs[0].state, PairState::Waiting);

    ids.feed(&mut agent);
    let later = now + agent.ta();
    agent.handle_timeout(later);
    let sent = drain(&mut agent);
    let again = Message::parse(&sent[0].data).expect("STUN");
    assert_eq!(again.ice_controlled(), Some(agent.tiebreaker));
    assert!(again.ice_controlling().is_none());
}

#[test]
fn an_unsigned_487_is_not_believed() {
    let (mut agent, stream, mut ids, now) = gathered(Role::Controlling, config(false, false));
    agent
        .set_remote(
            stream,
            &from_peer(vec![host(PEER, PEER_PRIORITY, "1")]),
            now,
        )
        .expect("the answer");
    ids.feed(&mut agent);
    agent.handle_timeout(now);
    let (_, id) = requests(&drain(&mut agent))[0];
    let mut builder = MessageBuilder::new(Class::Error, Method::BINDING, id);
    builder
        .add_error_code(error_code::ROLE_CONFLICT, b"Role Conflict")
        .expect("code");
    builder.add_fingerprint().expect("fingerprint");
    agent.handle_datagram(address(LOCAL), address(PEER), &builder.finish(), now);
    assert_eq!(agent.role(), Role::Controlling);
    assert_eq!(agent.pairs[0].state, PairState::InProgress);
}

#[test]
fn an_unsigned_error_of_any_code_is_not_believed() {
    // RFC 8489 §9.1.4: a response to a request sent under a short-term
    // credential, without an integrity attribute that checks out, "MUST be
    // discarded, as if it had never been received". Anyone who has seen the
    // request can write one of these from the peer's address; none of them
    // may fail the pair
    let (mut agent, stream, mut ids, now) = gathered(Role::Controlling, config(false, false));
    agent
        .set_remote(
            stream,
            &from_peer(vec![host(PEER, PEER_PRIORITY, "1")]),
            now,
        )
        .expect("the answer");
    ids.feed(&mut agent);
    agent.handle_timeout(now);
    let (_, id) = requests(&drain(&mut agent))[0];
    for code in [
        error_code::BAD_REQUEST,
        error_code::UNAUTHENTICATED,
        error_code::UNKNOWN_ATTRIBUTE,
        500,
    ] {
        let mut builder = MessageBuilder::new(Class::Error, Method::BINDING, id);
        builder.add_error_code(code, b"no").expect("code");
        builder.add_fingerprint().expect("fingerprint");
        agent.handle_datagram(address(LOCAL), address(PEER), &builder.finish(), now);
        assert_eq!(
            agent.pairs[0].state,
            PairState::InProgress,
            "an unsigned {code} failed the pair"
        );
    }
}

#[test]
fn a_flood_of_sources_is_held_to_the_remote_candidate_and_pair_limits() {
    let limits = IceConfig {
        max_remote_candidates: 8,
        max_pairs: 5,
        ..config(false, false)
    };
    let (mut agent, stream, mut ids, now) = gathered(Role::Controlling, limits);
    agent
        .set_remote(stream, &from_peer(Vec::new()), now)
        .expect("the answer");
    let mut answered = 0;
    for index in 0..200_u16 {
        let source = SocketAddr::new("203.0.113.9".parse().expect("ip"), 10_000 + index);
        let request = check_from_peer(
            u8::try_from(index % 250).expect("fits"),
            Some(PEER_PRIORITY),
            false,
        );
        ids.feed(&mut agent);
        agent.handle_datagram(address(LOCAL), source, &request, now);
        answered += drain(&mut agent)
            .iter()
            .filter(|transmit| {
                Message::parse(&transmit.data)
                    .is_ok_and(|message| message.class() == Class::Success)
            })
            .count();
    }
    assert_eq!(answered, 200, "every check is still answered");
    assert!(agent.remotes.len() <= 8, "{}", agent.remotes.len());
    assert!(agent.pairs.len() <= 5, "{}", agent.pairs.len());
    for step in 0..400_u64 {
        ids.feed(&mut agent);
        agent.handle_timeout(now + Duration::from_millis(50 * step));
        drain(&mut agent);
        assert!(agent.checks.len() <= 16, "{}", agent.checks.len());
    }
}

/// A Binding request anybody who can reach the port can send: no USERNAME,
/// nothing signing it, which the agent answers 400 (RFC 8445 §7.3).
fn unsigned_request(index: u32) -> Vec<u8> {
    let mut id = [0x5a_u8; 12];
    id[..4].copy_from_slice(&index.to_be_bytes());
    let mut builder = MessageBuilder::new(Class::Request, Method::BINDING, TransactionId::new(id));
    builder.add_fingerprint().expect("fingerprint");
    builder.finish()
}

#[test]
fn a_flood_nobody_drains_is_held_to_the_outbox_ceiling_and_counted() {
    let (mut agent, stream, _ids, now) = gathered(Role::Controlling, config(false, false));
    agent
        .set_remote(stream, &from_peer(Vec::new()), now)
        .expect("the answer");
    drain(&mut agent);
    let flood = 10_000_u32;
    for index in 0..flood {
        let source = SocketAddr::new(
            "203.0.113.9".parse().expect("ip"),
            10_000 + u16::try_from(index % 50_000).expect("fits"),
        );
        agent.handle_datagram(address(LOCAL), source, &unsigned_request(index), now);
    }
    let queued = drain(&mut agent);
    assert_eq!(
        queued.len(),
        REFUSAL_CEILING,
        "a stranger's refusals grew past their share of the outbox"
    );
    let dropped = u64::from(flood) - u64::try_from(REFUSAL_CEILING).expect("fits");
    assert!(queued.iter().all(|transmit| {
        Message::parse(&transmit.data).is_ok_and(|message| {
            message.error_code().map(|error| error.code()) == Some(error_code::BAD_REQUEST)
        })
    }));
    assert_eq!(agent.transmits_dropped(), dropped);

    // a drained agent has room again: the peer's own check is answered
    agent.handle_datagram(
        address(LOCAL),
        address(PEER),
        &check_from_peer(3, Some(PEER_PRIORITY), false),
        now,
    );
    let answered = drain(&mut agent);
    assert!(answered.iter().any(|transmit| {
        transmit.destination == address(PEER)
            && Message::parse(&transmit.data).is_ok_and(|message| message.class() == Class::Success)
    }));
    assert_eq!(agent.transmits_dropped(), dropped);
}

#[test]
fn a_flood_the_caller_drains_as_it_goes_loses_nothing() {
    let (mut agent, _stream, _ids, now) = gathered(Role::Controlling, config(false, false));
    drain(&mut agent);
    for index in 0..2_000_u32 {
        agent.handle_datagram(address(LOCAL), address(PEER), &unsigned_request(index), now);
        assert_eq!(drain(&mut agent).len(), 1);
    }
    assert_eq!(agent.transmits_dropped(), 0);
}

#[test]
fn a_strangers_flood_nobody_drains_leaves_room_for_the_peer_and_the_agent() {
    let (mut agent, stream, _ids, now) = gathered(Role::Controlling, config(false, false));
    agent
        .set_remote(stream, &from_peer(Vec::new()), now)
        .expect("the answer");
    drain(&mut agent);
    for index in 0..10_000_u32 {
        let source = SocketAddr::new(
            "203.0.113.9".parse().expect("ip"),
            10_000 + u16::try_from(index % 50_000).expect("fits"),
        );
        agent.handle_datagram(address(LOCAL), source, &unsigned_request(index), now);
    }
    // the peer's check lands behind the flood, with nothing drained: its
    // answer and the triggered check back, sent on the agent's next tick,
    // are the call's own traffic, and a stranger's refusals must not have
    // taken their room
    agent.handle_datagram(
        address(LOCAL),
        address(PEER),
        &check_from_peer(3, Some(PEER_PRIORITY), false),
        now,
    );
    let tick = agent.deadline().expect("a triggered check to send");
    agent.handle_timeout(tick);
    let queued = drain(&mut agent);
    let to_peer = |class: Class| {
        queued.iter().any(|transmit| {
            transmit.destination == address(PEER)
                && Message::parse(&transmit.data).is_ok_and(|message| message.class() == class)
        })
    };
    assert!(to_peer(Class::Success), "the peer's check went unanswered");
    assert!(to_peer(Class::Request), "the triggered check was dropped");
}

#[test]
fn the_peers_own_checks_nobody_drains_are_held_to_the_whole_ceiling() {
    let (mut agent, stream, _ids, now) = gathered(Role::Controlling, config(false, false));
    agent
        .set_remote(stream, &from_peer(Vec::new()), now)
        .expect("the answer");
    drain(&mut agent);
    let checks = 2_000_u32;
    for index in 0..checks {
        let id = u8::try_from(index % 256).expect("fits");
        agent.handle_datagram(
            address(LOCAL),
            address(PEER),
            &check_from_peer(id, Some(PEER_PRIORITY), false),
            now,
        );
    }
    let queued = drain(&mut agent);
    assert_eq!(
        queued.len(),
        TRANSMIT_CEILING,
        "the outbox grew past its ceiling"
    );
    assert!(agent.transmits_dropped() > 0);
    assert!(queued.iter().any(|transmit| {
        Message::parse(&transmit.data).is_ok_and(|message| message.class() == Class::Success)
    }));
}

/// A nominating check from a controlling peer under this USERNAME, signed
/// with this agent's password.
fn nomination_from_peer(id: u8, username: &[u8]) -> Vec<u8> {
    let mut builder = MessageBuilder::new(
        Class::Request,
        Method::BINDING,
        TransactionId::new([id; 12]),
    );
    builder
        .add(AttributeType::USERNAME, username)
        .expect("username");
    builder
        .add_u32(AttributeType::PRIORITY, PEER_PRIORITY)
        .expect("priority");
    builder
        .add_flag(AttributeType::USE_CANDIDATE)
        .expect("use-candidate");
    builder
        .add_u64(AttributeType::ICE_CONTROLLING, 20)
        .expect("role");
    builder
        .add_message_integrity(credentials("A").pwd().as_bytes())
        .expect("integrity");
    builder.add_fingerprint().expect("fingerprint");
    builder.finish()
}

#[test]
fn a_nomination_the_bounds_leave_no_room_for_is_refused_rather_than_answered_and_dropped() {
    // RFC 8445 SS7.3.1.5: "If the controlled agent does not accept the request
    // from the controlling agent, the controlled agent MUST reject the
    // nomination request with an appropriate error code response (e.g., 400)"
    let no_room_for_the_source = IceConfig {
        max_remote_candidates: 1,
        ..config(false, false)
    };
    let no_room_for_the_pair = IceConfig {
        max_pairs: 1,
        ..config(false, false)
    };
    for (case, limits) in [
        ("remote candidates", no_room_for_the_source),
        ("pairs", no_room_for_the_pair),
    ] {
        let (mut agent, stream, mut ids, now) = gathered(Role::Controlled, limits);
        agent
            .set_remote(
                stream,
                &from_peer(vec![host(PEER, PEER_PRIORITY, "1")]),
                now,
            )
            .expect("the answer");
        ids.feed(&mut agent);
        agent.handle_timeout(now);
        drain(&mut agent);

        // the peer, from behind a NAT nobody advertised, nominates the pair
        // its own check validated; one of the bounds is already full
        let behind_nat = address("192.0.2.77:40000");
        agent.handle_datagram(
            address(LOCAL),
            behind_nat,
            &nomination_from_peer(3, b"Afrag:Bfrag"),
            now,
        );
        let sent = drain(&mut agent);
        let reply = sent
            .iter()
            .find(|transmit| transmit.destination == behind_nat)
            .expect("an answer to the nomination");
        let message = Message::parse(&reply.data).expect("STUN");
        let followed = agent.pairs.iter().any(|pair| {
            agent
                .remotes
                .get(pair.remote)
                .is_some_and(|remote| remote.candidate.address == behind_nat)
        });
        assert!(
            message.class() == Class::Error || followed,
            "{case}: the nomination was answered with {:?} and then dropped",
            message.class()
        );
        assert_eq!(
            message.error_code().map(|error| error.code()),
            Some(error_code::BAD_REQUEST),
            "{case}"
        );
        assert_eq!(
            message.verify_integrity(credentials("A").pwd().as_bytes()),
            Integrity::Valid,
            "{case}"
        );
    }
}

#[test]
fn the_checklist_set_keeps_only_the_highest_priority_pairs_under_the_limit() {
    let limits = IceConfig {
        max_pairs: 10,
        ..config(false, false)
    };
    let (mut agent, stream, _ids, now) = gathered(Role::Controlling, limits);
    let candidates: Vec<Candidate> = (0..30_u32)
        .map(|index| {
            let at = format!("203.0.113.{}:6000", index + 1);
            host(&at, 1_000 + index, &(index + 1).to_string())
        })
        .collect();
    agent
        .set_remote(stream, &from_peer(candidates), now)
        .expect("the answer");
    assert_eq!(agent.pairs.len(), 10);
    let lowest_kept = agent
        .pairs
        .iter()
        .filter_map(|pair| agent.remotes.get(pair.remote))
        .map(|remote| remote.candidate.priority)
        .min();
    assert_eq!(lowest_kept, Some(1_020));
}

#[test]
fn a_pair_never_crosses_address_families_or_link_local_with_global() {
    // RFC 8445 SS6.1.2.2: pairs form only "of the same component and of the
    // same IP address family" (checked against the *base*, since a
    // server-reflexive candidate's own family always matches its base's);
    // link-local addresses "MUST NOT be paired with other than link-local
    // addresses" (SS6.1.2.2).
    let (mut agent, stream, _ids, now) = gathered(Role::Controlling, config(false, false));
    let v6_global = Candidate {
        address: address("[2001:db8::9]:6000"),
        ..host(PEER, PEER_PRIORITY, "1")
    };
    agent
        .set_remote(
            stream,
            &from_peer(vec![host(PEER, PEER_PRIORITY, "1"), v6_global]),
            now,
        )
        .expect("the answer");
    assert_eq!(
        agent.pairs.len(),
        1,
        "an IPv6 remote candidate paired with an IPv4 host"
    );
    assert_eq!(
        agent.remotes[agent.pairs[0].remote].candidate.address,
        address(PEER)
    );

    // a link-local IPv6 host base only pairs with another link-local address
    let link_local_host = address("[fe80::1]:5000");
    let mut agent = IceAgent::new(
        config(false, false),
        credentials("A"),
        Role::Controlling,
        10,
    )
    .expect("an agent");
    let stream = agent
        .add_stream(&[(ComponentId::RTP, link_local_host)])
        .expect("a usable host");
    let mut ids = Ids(0);
    ids.feed(&mut agent);
    agent.gather(now).expect("gathering starts");
    let link_local_peer = Candidate {
        address: address("[fe80::2]:6000"),
        ..host(PEER, PEER_PRIORITY, "1")
    };
    let global_peer = Candidate {
        address: address("[2001:db8::2]:6000"),
        ..host(PEER, PEER_PRIORITY - 1, "2")
    };
    agent
        .set_remote(
            stream,
            &from_peer(vec![link_local_peer.clone(), global_peer]),
            now,
        )
        .expect("the answer");
    assert_eq!(
        agent.pairs.len(),
        1,
        "a global IPv6 remote candidate paired with a link-local host"
    );
    assert_eq!(
        agent.remotes[agent.pairs[0].remote].candidate.address,
        link_local_peer.address
    );
}

#[test]
fn a_peers_candidates_are_filtered_and_bounded_the_same_way_a_check_source_is() {
    // the SDP path into add_remote_candidates applies the same RFC 8445
    // SS5.1.2 and SS7.3.1.3 checks the peer-reflexive learning path does:
    // a priority of zero or past 2^31-1, a wildcard port or address, a
    // component this stream does not have, and a bound on how many are kept
    let (mut agent, stream, _ids, now) = gathered(Role::Controlling, config(false, false));
    let garbage = vec![
        host("203.0.113.1:6000", 0, "1"),
        host("203.0.113.2:6000", 0x8000_0000, "2"),
        Candidate {
            address: address("203.0.113.3:0"),
            ..host("203.0.113.3:1", 1_000, "3")
        },
        Candidate {
            address: address("0.0.0.0:6000"),
            ..host("0.0.0.0:6000", 1_000, "4")
        },
        Candidate {
            component: ComponentId::RTCP,
            ..host("203.0.113.5:6000", 1_000, "5")
        },
    ];
    let good = host(PEER, PEER_PRIORITY, "6");
    let mut offered = garbage;
    offered.push(good.clone());
    offered.push(good.clone()); // a duplicate address, also dropped
    agent
        .set_remote(stream, &from_peer(offered), now)
        .expect("the answer");
    assert_eq!(agent.remotes.len(), 1, "{:?}", agent.remotes.len());
    assert_eq!(agent.remotes[0].candidate.address, good.address);

    // the bound on the SDP path is exact, not approximate
    let limited = IceConfig {
        max_remote_candidates: 3,
        ..config(false, false)
    };
    let (mut agent, stream, _ids, now) = gathered(Role::Controlling, limited);
    let many: Vec<Candidate> = (0..10_u32)
        .map(|index| {
            let at = format!("203.0.113.{}:6000", index + 10);
            host(&at, 1_000 + index, &(index + 10).to_string())
        })
        .collect();
    agent
        .set_remote(stream, &from_peer(many), now)
        .expect("the answer");
    assert_eq!(agent.remotes.len(), 3, "{:?}", agent.remotes.len());
}

#[test]
fn a_pairs_priority_uses_the_controlling_agents_candidate_as_g() {
    // RFC 8445 SS6.1.2.3: G is "the priority for the candidate provided by
    // the controlling agent, and D is the priority for the candidate
    // provided by the controlled agent" - whichever side that is, not
    // whichever side is local.
    const HOST_PRIORITY: u32 = 2_130_706_431; // candidate_priority(Host, 65535, RTP)
    let (mut agent, stream, _ids, now) = gathered(Role::Controlling, config(false, false));
    agent
        .set_remote(
            stream,
            &from_peer(vec![host(PEER, PEER_PRIORITY, "1")]),
            now,
        )
        .expect("the answer");
    assert_eq!(
        agent.pairs[0].priority,
        pair_priority(HOST_PRIORITY, PEER_PRIORITY)
    );

    let (mut agent, stream, _ids, now) = gathered(Role::Controlled, config(false, false));
    agent
        .set_remote(
            stream,
            &from_peer(vec![host(PEER, PEER_PRIORITY, "1")]),
            now,
        )
        .expect("the answer");
    assert_eq!(
        agent.pairs[0].priority,
        pair_priority(PEER_PRIORITY, HOST_PRIORITY)
    );
}

/// Hand a nomination to the agent and insist it is refused with a signed 400.
fn assert_refused(
    agent: &mut IceAgent,
    local: SocketAddr,
    from: SocketAddr,
    request: &[u8],
    now: Instant,
    case: &str,
) {
    agent.handle_datagram(local, from, request, now);
    let sent = drain(agent);
    let reply = sent
        .iter()
        .find(|transmit| transmit.destination == from)
        .unwrap_or_else(|| panic!("{case}: no answer"));
    let message = Message::parse(&reply.data).expect("STUN");
    assert_eq!(
        message.class(),
        Class::Error,
        "{case}: the nomination was answered with {:?} and then dropped",
        message.class()
    );
    assert_eq!(
        message.error_code().map(|error| error.code()),
        Some(error_code::BAD_REQUEST),
        "{case}"
    );
    assert_eq!(
        message.verify_integrity(credentials("A").pwd().as_bytes()),
        Integrity::Valid,
        "{case}"
    );
}

#[test]
fn a_nomination_the_agent_will_not_act_on_is_refused_on_every_path() {
    // RFC 8445 SS7.3.1.5, as in the test above, for the paths that drop a
    // nomination for a reason other than a full bound

    // the stream's checklist has Failed
    let (mut agent, stream, mut ids, now) = gathered(Role::Controlled, config(false, false));
    agent
        .set_remote(
            stream,
            &from_peer(vec![host(PEER, PEER_PRIORITY, "1")]),
            now,
        )
        .expect("the answer");
    ids.feed(&mut agent);
    agent.handle_timeout(now);
    let (_, id) = requests(&drain(&mut agent))[0];
    let elsewhere = response(id, Class::Success, |builder| {
        builder
            .add_xor_address(AttributeType::XOR_MAPPED_ADDRESS, address(LOCAL))
            .expect("mapped");
    });
    agent.handle_datagram(
        address(LOCAL),
        address("198.51.100.99:6000"),
        &elsewhere,
        now,
    );
    // the checklist Fails once patience runs out, not on the response itself
    let now = now + IceConfig::default().patience;
    agent.handle_timeout(now);
    assert!(events(&mut agent).contains(&IceEvent::StreamFailed { stream }));
    assert_refused(
        &mut agent,
        address(LOCAL),
        address(PEER),
        &nomination_from_peer(4, b"Afrag:Bfrag"),
        now,
        "a failed checklist",
    );

    // signed with this agent's password, but naming a peer fragment this
    // stream does not hold: not a request from this session's peer at all,
    // but another session's that shares the credentials — a fork's other
    // branch (RFC 8839 §7) — and left for it, unanswered
    let (mut agent, stream, mut ids, now) = gathered(Role::Controlled, config(false, false));
    agent
        .set_remote(
            stream,
            &from_peer(vec![host(PEER, PEER_PRIORITY, "1")]),
            now,
        )
        .expect("the answer");
    ids.feed(&mut agent);
    agent.handle_timeout(now);
    drain(&mut agent);
    agent.handle_datagram(
        address(LOCAL),
        address(PEER),
        &nomination_from_peer(5, b"Afrag:Cfrag"),
        now,
    );
    assert!(
        drain(&mut agent)
            .iter()
            .all(|transmit| transmit.destination != address(PEER)
                || Message::parse(&transmit.data)
                    .is_ok_and(|message| message.class() == Class::Request)),
        "another session's nomination was answered"
    );

    // a component the stream no longer has: the peer offered component 1
    // only, which reduces the stream to it (SS6.1.2.2)
    let now = Instant::now();
    let local_rtcp = address("198.51.100.10:5001");
    let mut agent = IceAgent::new(config(false, false), credentials("A"), Role::Controlled, 10)
        .expect("an agent");
    let stream = agent
        .add_stream(&[
            (ComponentId::RTP, address(LOCAL)),
            (ComponentId::RTCP, local_rtcp),
        ])
        .expect("usable hosts");
    let mut ids = Ids(0);
    ids.feed(&mut agent);
    agent.gather(now).expect("gathering starts");
    agent
        .set_remote(
            stream,
            &from_peer(vec![host(PEER, PEER_PRIORITY, "1")]),
            now,
        )
        .expect("the answer");
    ids.feed(&mut agent);
    agent.handle_timeout(now);
    drain(&mut agent);
    assert_refused(
        &mut agent,
        local_rtcp,
        address("198.51.100.20:6001"),
        &nomination_from_peer(6, b"Afrag:Bfrag"),
        now,
        "a component the stream no longer has",
    );
}

#[test]
fn a_stream_whose_checklist_failed_carries_nothing_and_selects_nothing() {
    // RFC 8445 SS12.1: "Unless an agent is able to produce a selected pair for
    // each component associated with a data stream, the agent MUST NOT
    // continue sending data for any component associated with that data
    // stream"
    let now = Instant::now();
    let local_rtcp = address("198.51.100.10:5001");
    let peer_rtcp = address("198.51.100.20:6001");
    let mut agent = IceAgent::new(config(false, false), credentials("A"), Role::Controlled, 10)
        .expect("an agent");
    let stream = agent
        .add_stream(&[
            (ComponentId::RTP, address(LOCAL)),
            (ComponentId::RTCP, local_rtcp),
        ])
        .expect("usable hosts");
    let mut ids = Ids(0);
    ids.feed(&mut agent);
    agent.gather(now).expect("gathering starts");
    let rtcp = Candidate {
        component: ComponentId::RTCP,
        address: peer_rtcp,
        priority: PEER_PRIORITY - 1,
        ..host(PEER, PEER_PRIORITY, "1")
    };
    agent
        .set_remote(
            stream,
            &from_peer(vec![host(PEER, PEER_PRIORITY, "1"), rtcp]),
            now,
        )
        .expect("the answer");

    // the RTP pair's own check goes out and is not answered yet
    ids.feed(&mut agent);
    agent.handle_timeout(now);
    let first = requests(&drain(&mut agent));
    assert_eq!(first.len(), 1);
    let (_, rtp_first) = first[0];

    // the peer nominates both components before either pair has succeeded
    agent.handle_datagram(
        local_rtcp,
        peer_rtcp,
        &nomination_from_peer(7, b"Afrag:Bfrag"),
        now,
    );
    agent.handle_datagram(
        address(LOCAL),
        address(PEER),
        &nomination_from_peer(8, b"Afrag:Bfrag"),
        now,
    );
    drain(&mut agent);

    // the triggered checks: RTCP first, then RTP again
    let mut triggered = Vec::new();
    let mut at = now;
    while triggered.len() < 2 && at < now + Duration::from_secs(1) {
        at += agent.ta();
        ids.feed(&mut agent);
        agent.handle_timeout(at);
        triggered.extend(requests(&drain(&mut agent)));
    }
    let (rtcp_check, _) = triggered
        .iter()
        .find(|(destination, _)| *destination == peer_rtcp)
        .map(|(destination, id)| (*id, *destination))
        .expect("a triggered check on the RTCP pair");

    // RTCP's nominated check comes back from somewhere else: the pair fails,
    // and with it the checklist (SS7.2.5.3.4)
    let elsewhere = response(rtcp_check, Class::Success, |builder| {
        builder
            .add_xor_address(AttributeType::XOR_MAPPED_ADDRESS, local_rtcp)
            .expect("mapped");
    });
    agent.handle_datagram(local_rtcp, address("198.51.100.99:6001"), &elsewhere, at);
    assert!(events(&mut agent).contains(&IceEvent::StreamFailed { stream }));

    // and only now does the answer to RTP's first, cancelled check arrive
    let late = response(rtp_first, Class::Success, |builder| {
        builder
            .add_xor_address(AttributeType::XOR_MAPPED_ADDRESS, address(LOCAL))
            .expect("mapped");
    });
    agent.handle_datagram(address(LOCAL), address(PEER), &late, at);

    let mut out = Vec::new();
    assert!(
        agent
            .send(stream, ComponentId::RTP, b"\x80\x00media", &mut out, at)
            .is_err(),
        "data was routed on a stream whose checklist Failed"
    );
    assert_eq!(agent.selected_pair(stream, ComponentId::RTP), None);
    let until = at + Duration::from_secs(10);
    while at < until {
        at += Duration::from_millis(250);
        ids.feed(&mut agent);
        agent.handle_timeout(at);
        let sent = requests(&drain(&mut agent));
        assert!(
            sent.is_empty(),
            "a Binding request left for a failed stream: {sent:?}"
        );
    }
}

#[test]
fn the_pair_limit_never_discards_a_pair_a_check_has_already_validated() {
    // RFC 8445 SS8.1.1: the controlling agent "MUST eventually pick one and
    // only one candidate pair and generate a check for that pair with the
    // USE-CANDIDATE attribute set", by repeating "the connectivity check
    // that produced this valid pair"
    let limits = IceConfig {
        max_pairs: 1,
        ..config(false, false)
    };
    let (mut agent, stream, mut ids, now) = gathered(Role::Controlling, limits);
    let first = host("203.0.113.1:6000", 1_000, "1");
    agent
        .set_remote(stream, &from_peer(vec![first.clone()]), now)
        .expect("the answer");
    ids.feed(&mut agent);
    agent.handle_timeout(now);
    let (destination, id) = requests(&drain(&mut agent))[0];
    assert_eq!(destination, first.address);
    let answer = response(id, Class::Success, |builder| {
        builder
            .add_xor_address(AttributeType::XOR_MAPPED_ADDRESS, address(LOCAL))
            .expect("mapped");
    });
    agent.handle_datagram(address(LOCAL), first.address, &answer, now);

    // the same peer, the same credentials, one better candidate more: the
    // set is at its limit of one pair
    let better = host("203.0.113.2:6000", 3_000, "2");
    agent
        .set_remote(stream, &from_peer(vec![first.clone(), better.clone()]), now)
        .expect("more candidates");

    let mut at = now;
    let mut nominated = false;
    while at < now + Duration::from_secs(5) && !nominated {
        ids.feed(&mut agent);
        agent.handle_timeout(at);
        for transmit in drain(&mut agent) {
            let Ok(message) = Message::parse(&transmit.data) else {
                continue;
            };
            if message.class() != Class::Request {
                continue;
            }
            if transmit.destination == better.address {
                // the better pair does not work: its answer comes back from
                // somewhere else
                let refused = response(message.transaction_id(), Class::Success, |builder| {
                    builder
                        .add_xor_address(AttributeType::XOR_MAPPED_ADDRESS, address(LOCAL))
                        .expect("mapped");
                });
                agent.handle_datagram(address(LOCAL), address("203.0.113.99:6000"), &refused, at);
            } else if transmit.destination == first.address && message.use_candidate() {
                nominated = true;
            }
        }
        at += Duration::from_millis(10);
    }
    assert!(
        nominated,
        "the only valid pair was never nominated; pairs: {:?}",
        agent
            .pairs
            .iter()
            .map(|pair| (pair.remote, pair.state))
            .collect::<Vec<_>>()
    );
}

#[test]
fn a_server_reflexive_candidate_is_advertised_but_checked_from_its_base() {
    let now = Instant::now();
    let (mut agent, stream) = agent(
        config(true, false),
        "A",
        Role::Controlling,
        10,
        address(LOCAL),
    );
    let mut ids = Ids(0);
    ids.feed(&mut agent);
    agent.gather(now).expect("gathering starts");
    agent.handle_timeout(now);
    let sent = drain(&mut agent);
    let (server, id) = requests(&sent)[0];
    assert_eq!(server, address(STUN_SERVER));
    let mut builder = MessageBuilder::new(Class::Success, Method::BINDING, id);
    builder
        .add_xor_address(
            AttributeType::XOR_MAPPED_ADDRESS,
            address("192.0.2.1:40000"),
        )
        .expect("mapped");
    agent.handle_datagram(address(LOCAL), server, &builder.finish(), now);
    assert!(events(&mut agent).contains(&IceEvent::GatheringComplete));
    let kinds: Vec<CandidateType> = agent
        .local_candidates(stream)
        .iter()
        .map(|candidate| candidate.kind)
        .collect();
    assert_eq!(
        kinds,
        vec![CandidateType::Host, CandidateType::ServerReflexive]
    );

    // RFC 8445 SS6.1.2.4: the pair from the reflexive candidate becomes the
    // host pair and is pruned against it
    agent
        .set_remote(
            stream,
            &from_peer(vec![host(PEER, PEER_PRIORITY, "1")]),
            now,
        )
        .expect("the answer");
    assert_eq!(agent.pairs.len(), 1);
    assert_eq!(
        agent.locals[agent.pairs[0].local].candidate.kind,
        CandidateType::Host
    );
}

#[test]
fn a_reflexive_address_the_application_learned_is_the_candidate_the_agent_would_have_gathered() {
    // the agent asking the server itself
    let now = Instant::now();
    let (mut asked, asked_stream) = agent(
        config(true, false),
        "A",
        Role::Controlling,
        10,
        address(LOCAL),
    );
    let mut ids = Ids(0);
    ids.feed(&mut asked);
    asked.gather(now).expect("gathering starts");
    asked.handle_timeout(now);
    let (server, id) = requests(&drain(&mut asked))[0];
    let mut builder = MessageBuilder::new(Class::Success, Method::BINDING, id);
    builder
        .add_xor_address(
            AttributeType::XOR_MAPPED_ADDRESS,
            address("192.0.2.1:40000"),
        )
        .expect("mapped");
    asked.handle_datagram(address(LOCAL), server, &builder.finish(), now);

    // and one told the same answer by an application that asked for it
    let (mut told, told_stream, _, _) = gathered(Role::Controlling, config(false, false));
    told.add_server_reflexive(
        told_stream,
        ComponentId::RTP,
        address(LOCAL),
        address("192.0.2.1:40000"),
        Some(address(STUN_SERVER)),
    )
    .expect("a base this stream has");

    let told_candidates = told.local_candidates(told_stream);
    assert_eq!(told_candidates, asked.local_candidates(asked_stream));
    assert_eq!(told_candidates[1].kind, CandidateType::ServerReflexive);
    assert_eq!(told_candidates[1].related, Some(address(LOCAL)));
    assert_eq!(
        told.default_candidate(told_stream, ComponentId::RTP)
            .map(|candidate| candidate.address),
        Some(address("192.0.2.1:40000")),
        "RFC 8839 §4.2.1.2 prefers the reflexive address for c= and m="
    );
}

#[test]
fn a_reflexive_address_equal_to_its_base_adds_nothing() {
    // RFC 8445 §5.1.3: the same transport address on the same base is
    // redundant, and a host with no NAT in front of it gets exactly that
    let (mut agent, stream, _, _) = gathered(Role::Controlling, config(false, false));
    agent
        .add_server_reflexive(
            stream,
            ComponentId::RTP,
            address(LOCAL),
            address(LOCAL),
            None,
        )
        .expect("a base this stream has");
    assert_eq!(agent.local_candidates(stream).len(), 1);
}

#[test]
fn a_reflexive_address_is_refused_where_nothing_would_check_it() {
    let now = Instant::now();
    let (mut fresh, fresh_stream) = agent(
        config(false, false),
        "A",
        Role::Controlling,
        10,
        address(LOCAL),
    );
    let learned = address("192.0.2.1:40000");
    let server = Some(address(STUN_SERVER));
    assert_eq!(
        fresh.add_server_reflexive(
            fresh_stream,
            ComponentId::RTP,
            address(LOCAL),
            learned,
            server
        ),
        Err(IceError::UnknownBase),
        "before gathering there is no host candidate to be the base"
    );

    let (mut agent, stream, _, _) = gathered(Role::Controlling, config(false, false));
    assert_eq!(
        agent.add_server_reflexive(
            stream,
            ComponentId::RTP,
            address("198.51.100.11:5000"),
            learned,
            server
        ),
        Err(IceError::UnknownBase)
    );
    agent
        .set_remote(
            stream,
            &from_peer(vec![host(PEER, PEER_PRIORITY, "1")]),
            now,
        )
        .expect("the answer");
    assert_eq!(
        agent.add_server_reflexive(stream, ComponentId::RTP, address(LOCAL), learned, server),
        Err(IceError::AlreadyPaired)
    );
}

#[test]
fn gathering_gives_up_on_a_silent_server_when_the_timeout_says_so() {
    let now = Instant::now();
    let (mut agent, stream) = agent(
        config(true, true),
        "A",
        Role::Controlling,
        10,
        address(LOCAL),
    );
    let mut ids = Ids(0);
    let mut at = now;
    ids.feed(&mut agent);
    agent.gather(now).expect("gathering starts");
    let mut done_at = None;
    while at < now + Duration::from_secs(10) {
        ids.feed(&mut agent);
        agent.handle_timeout(at);
        for transmit in drain(&mut agent) {
            assert!(
                [address(STUN_SERVER), address(TURN_SERVER)].contains(&transmit.destination),
                "{transmit:?}"
            );
        }
        if done_at.is_none() && events(&mut agent).contains(&IceEvent::GatheringComplete) {
            done_at = Some(at);
        }
        at = agent
            .deadline()
            .filter(|deadline| *deadline > at)
            .unwrap_or(at + Duration::from_millis(10));
    }
    assert_eq!(done_at, Some(now + Duration::from_secs(5)));
    assert_eq!(agent.local_candidates(stream).len(), 1);
}

/// A second STUN server, beside [`STUN_SERVER`].
const OTHER_STUN_SERVER: &str = "203.0.113.210:3478";

/// Gathers from `servers` on one host candidate, answering every request
/// sent to a server `answers` names (as the mapped address it says) after
/// the wait it names, and says when gathering ended and with what.
fn gathering_with(
    servers: &[&str],
    answers: &[(&str, &str, Duration)],
) -> (Duration, Vec<Candidate>) {
    let now = Instant::now();
    let config = IceConfig {
        stun_servers: servers.iter().map(|server| address(server)).collect(),
        ..IceConfig::default()
    };
    let (mut agent, stream) = agent(config, "A", Role::Controlling, 10, address(LOCAL));
    let mut ids = Ids(0);
    let mut at = now;
    ids.feed(&mut agent);
    agent.gather(now).expect("gathering starts");
    let mut waiting: Vec<(Instant, SocketAddr, Vec<u8>)> = Vec::new();
    let mut done_at = None;
    while at < now + Duration::from_secs(10) && done_at.is_none() {
        ids.feed(&mut agent);
        agent.handle_timeout(at);
        for (server, id) in requests(&drain(&mut agent)) {
            if let Some((_, mapped, after)) = answers
                .iter()
                .find(|(answering, _, _)| address(answering) == server)
            {
                let mut builder = MessageBuilder::new(Class::Success, Method::BINDING, id);
                builder
                    .add_xor_address(AttributeType::XOR_MAPPED_ADDRESS, address(mapped))
                    .expect("mapped");
                waiting.push((at + *after, server, builder.finish()));
            }
        }
        waiting.retain(|(due, server, answer)| {
            if *due > at {
                return true;
            }
            agent.handle_datagram(address(LOCAL), *server, answer, at);
            false
        });
        if events(&mut agent).contains(&IceEvent::GatheringComplete) {
            done_at = Some(at);
        }
        let next = waiting.iter().map(|(due, _, _)| *due).min();
        at = [agent.deadline(), next]
            .into_iter()
            .flatten()
            .filter(|deadline| *deadline > at)
            .min()
            .unwrap_or(at + Duration::from_millis(10));
    }
    (
        done_at.expect("gathering ends") - now,
        agent.local_candidates(stream),
    )
}

#[test]
fn a_server_that_says_nothing_is_not_waited_for_once_another_has_answered() {
    let at_once = Duration::ZERO;
    let pacing = IceConfig::default().ta;
    let first_wait = Duration::from_millis(500);

    // the silent one asked second: its request goes one Ta after the first
    // server's, and is sent again half a second after that
    let (took, candidates) = gathering_with(
        &[STUN_SERVER, OTHER_STUN_SERVER],
        &[(STUN_SERVER, "192.0.2.1:40000", at_once)],
    );
    assert_eq!(took, pacing + first_wait);
    assert_eq!(candidates.len(), 2, "{candidates:?}");
    assert_eq!(candidates[1].kind, CandidateType::ServerReflexive);
    assert_eq!(candidates[1].address, address("192.0.2.1:40000"));

    // and asked first: over when its own first wait is, the other having
    // answered meanwhile
    let (took, candidates) = gathering_with(
        &[OTHER_STUN_SERVER, STUN_SERVER],
        &[(STUN_SERVER, "192.0.2.1:40000", at_once)],
    );
    assert_eq!(took, first_wait);
    assert_eq!(candidates.len(), 2, "{candidates:?}");

    // the answer coming after the silent one's second request ends it there
    let (took, candidates) = gathering_with(
        &[OTHER_STUN_SERVER, STUN_SERVER],
        &[(STUN_SERVER, "192.0.2.1:40000", Duration::from_millis(700))],
    );
    assert_eq!(took, pacing + Duration::from_millis(700));
    assert_eq!(candidates.len(), 2, "{candidates:?}");
}

#[test]
fn a_server_that_sees_the_host_address_itself_does_not_stand_for_one_further_out() {
    // the first server is on the host's own network and says so at once; the
    // one beyond the NAT answers after its first wait has run out
    let pacing = IceConfig::default().ta;
    let late = Duration::from_millis(700);
    let (took, candidates) = gathering_with(
        &[STUN_SERVER, OTHER_STUN_SERVER],
        &[
            (STUN_SERVER, LOCAL, Duration::ZERO),
            (OTHER_STUN_SERVER, "192.0.2.1:40000", late),
        ],
    );
    assert_eq!(took, pacing + late);
    assert_eq!(candidates.len(), 2, "{candidates:?}");
    assert_eq!(candidates[1].kind, CandidateType::ServerReflexive);
    assert_eq!(candidates[1].address, address("192.0.2.1:40000"));
}

#[test]
fn a_server_that_is_only_slow_is_still_heard() {
    // behind a NAT whose mapping depends on the destination each server sees
    // another port, and both are candidates
    let slow = Duration::from_millis(400);
    let (took, candidates) = gathering_with(
        &[STUN_SERVER, OTHER_STUN_SERVER],
        &[
            (STUN_SERVER, "192.0.2.1:40000", Duration::ZERO),
            (OTHER_STUN_SERVER, "192.0.2.1:40002", slow),
        ],
    );
    assert_eq!(took, IceConfig::default().ta + slow);
    assert_eq!(candidates.len(), 3, "{candidates:?}");
    assert!(
        candidates
            .iter()
            .any(|candidate| candidate.address == address("192.0.2.1:40002"))
    );
}

#[test]
fn servers_that_all_say_nothing_are_waited_for_until_the_timeout() {
    let (took, candidates) = gathering_with(&[STUN_SERVER, OTHER_STUN_SERVER], &[]);
    assert_eq!(took, IceConfig::default().gathering_timeout);
    assert_eq!(candidates.len(), 1, "{candidates:?}");
}

#[test]
fn checks_go_out_no_faster_than_ta() {
    let (mut agent, stream, mut ids, now) = gathered(Role::Controlling, config(false, false));
    let candidates = vec![
        host("203.0.113.1:6000", 3_000, "1"),
        host("203.0.113.2:6000", 2_000, "2"),
        host("203.0.113.3:6000", 1_000, "3"),
    ];
    agent
        .set_remote(stream, &from_peer(candidates), now)
        .expect("the answer");
    ids.feed(&mut agent);
    agent.handle_timeout(now);
    assert_eq!(requests(&drain(&mut agent)).len(), 1);
    assert_eq!(agent.deadline(), Some(now + agent.ta()));

    ids.feed(&mut agent);
    let early = (now + agent.ta())
        .checked_sub(Duration::from_millis(1))
        .expect("an instant a millisecond earlier");
    agent.handle_timeout(early);
    assert!(requests(&drain(&mut agent)).is_empty());

    ids.feed(&mut agent);
    agent.handle_timeout(now + agent.ta());
    let second = requests(&drain(&mut agent));
    assert_eq!(second.len(), 1);
    // and in priority order
    assert_eq!(second[0].0, address("203.0.113.2:6000"));
}

#[test]
fn ta_is_the_larger_of_the_two_proposals_within_a_bound() {
    let (mut agent, stream, _ids, now) = gathered(Role::Controlling, config(false, false));
    let mut remote = from_peer(Vec::new());
    remote.pacing = Some(Duration::from_millis(80));
    agent.set_remote(stream, &remote, now).expect("the answer");
    assert_eq!(agent.ta(), Duration::from_millis(80));

    let (mut agent, stream, _ids, now) = gathered(Role::Controlling, config(false, false));
    remote.pacing = Some(Duration::from_millis(20));
    agent.set_remote(stream, &remote, now).expect("the answer");
    assert_eq!(agent.ta(), Duration::from_millis(50));

    let (mut agent, stream, _ids, now) = gathered(Role::Controlling, config(false, false));
    remote.pacing = Some(Duration::from_secs(3_600));
    agent.set_remote(stream, &remote, now).expect("the answer");
    assert_eq!(agent.ta(), Duration::from_secs(10));
}

#[test]
fn a_peer_that_proposes_no_pacing_counts_as_proposing_the_default() {
    // RFC 8445 SS14.2: "Both agents MUST use the higher value of the proposed
    // values. If an agent does not propose a value, the default value is used
    // for that agent when comparing which value is higher." A lite peer never
    // proposes one (RFC 8839 SS4.3.1), so this is also every lite peer.
    let fast = IceConfig {
        ta: Duration::from_millis(20),
        ..config(false, false)
    };
    let (mut agent, stream, mut ids, now) = gathered(Role::Controlling, fast);
    assert_eq!(agent.ta(), Duration::from_millis(20));
    let candidates = vec![
        host("203.0.113.1:6000", 3_000, "1"),
        host("203.0.113.2:6000", 2_000, "2"),
    ];
    agent
        .set_remote(stream, &from_peer(candidates), now)
        .expect("the answer");
    assert_eq!(agent.ta(), Duration::from_millis(50));

    ids.feed(&mut agent);
    agent.handle_timeout(now);
    assert_eq!(requests(&drain(&mut agent)).len(), 1);
    ids.feed(&mut agent);
    agent.handle_timeout(now + Duration::from_millis(20));
    assert!(
        requests(&drain(&mut agent)).is_empty(),
        "a second check 20 ms after the first"
    );
}

#[test]
fn one_pair_per_foundation_starts_waiting_and_its_success_unfreezes_the_rest() {
    let (mut agent, stream, mut ids, now) = gathered(Role::Controlling, config(false, false));
    let candidates = vec![
        host("203.0.113.1:6000", 3_000, "7"),
        host("203.0.113.1:6002", 2_000, "7"),
    ];
    agent
        .set_remote(stream, &from_peer(candidates), now)
        .expect("the answer");
    let states: Vec<PairState> = agent.pairs.iter().map(|pair| pair.state).collect();
    assert_eq!(states, vec![PairState::Waiting, PairState::Frozen]);

    ids.feed(&mut agent);
    agent.handle_timeout(now);
    let (destination, id) = requests(&drain(&mut agent))[0];
    assert_eq!(destination, address("203.0.113.1:6000"));
    // with the first In-Progress, the second stays Frozen: its foundation has
    // a pair under way (RFC 8445 SS6.1.4.2, step 2)
    ids.feed(&mut agent);
    agent.handle_timeout(now + agent.ta());
    assert!(requests(&drain(&mut agent)).is_empty());
    assert_eq!(agent.pairs[1].state, PairState::Frozen);

    let answer = response(id, Class::Success, |builder| {
        builder
            .add_xor_address(AttributeType::XOR_MAPPED_ADDRESS, address(LOCAL))
            .expect("mapped");
    });
    agent.handle_datagram(address(LOCAL), destination, &answer, now + agent.ta());
    assert_eq!(agent.pairs[0].state, PairState::Succeeded);
    assert_eq!(agent.pairs[1].state, PairState::Waiting);
}

/// A small generator, so that the inputs below are the same on every run.
struct Noise(u64);

impl Noise {
    fn next(&mut self) -> u64 {
        self.0 ^= self.0 << 13;
        self.0 ^= self.0 >> 7;
        self.0 ^= self.0 << 17;
        self.0
    }

    fn byte(&mut self) -> u8 {
        self.next().to_be_bytes()[0]
    }
}

#[test]
fn no_datagram_panics_the_agent_in_any_state() {
    let sources = [
        address(PEER),
        address(STUN_SERVER),
        address(TURN_SERVER),
        address("203.0.113.77:1"),
    ];
    let mut noise = Noise(0x5eed_1ce5);
    for phase in 0..3 {
        let now = Instant::now();
        let (mut agent, stream) = agent(
            config(true, true),
            "A",
            Role::Controlling,
            10,
            address(LOCAL),
        );
        let mut ids = Ids(0);
        ids.feed(&mut agent);
        if phase > 0 {
            agent.gather(now).expect("gathering starts");
        }
        if phase > 1 {
            agent
                .set_remote(
                    stream,
                    &from_peer(vec![host(PEER, PEER_PRIORITY, "1")]),
                    now,
                )
                .expect("the answer");
        }
        let valid_check = check_from_peer(9, Some(PEER_PRIORITY), true);
        let mut at = now;
        for round in 0..3_000_u64 {
            let datagram: Vec<u8> = match round % 3 {
                0 => {
                    let length = usize::from(noise.byte() % 120);
                    (0..length).map(|_| noise.byte()).collect()
                }
                1 => {
                    let mut mutated = valid_check.clone();
                    let position = usize::try_from(noise.next()).unwrap_or(0) % mutated.len();
                    mutated[position] ^= noise.byte() | 1;
                    mutated
                }
                _ => {
                    // a STUN header with a random class, method and body
                    let mut header = vec![noise.byte() & 0x3f, noise.byte(), 0, 8];
                    header.extend_from_slice(&0x2112_a442_u32.to_be_bytes());
                    header.extend((0..20).map(|_| noise.byte()));
                    header
                }
            };
            let source = sources[usize::from(noise.byte()) % sources.len()];
            ids.feed(&mut agent);
            let _ = agent.handle_datagram(address(LOCAL), source, &datagram, at);
            at += Duration::from_millis(u64::from(noise.byte() % 50));
            agent.handle_timeout(at);
            drain(&mut agent);
            events(&mut agent);
            let _ = agent.deadline();
        }
    }
}

/// A peer's pacing is the peer's, for one session. RFC 8445 §14.2 has Ta be
/// the larger of the two agents' values, and a restart is a new session with
/// possibly a new peer at the other end of it.
///
/// Left carried forward, one peer asking for the ten seconds RFC 8839 §5.5
/// allows would slow every check this agent ever sends again — and a restart
/// is what a network change causes, which is when pacing matters most.
#[test]
fn a_peers_pacing_does_not_outlive_the_session_it_was_proposed_for() {
    let (mut agent, stream, _ids, now) = gathered(Role::Controlling, config(false, false));
    assert_eq!(agent.ta(), IceConfig::default().ta);

    let mut slow = from_peer(vec![host(PEER, PEER_PRIORITY, "1")]);
    slow.pacing = Some(Duration::from_secs(9));
    agent.set_remote(stream, &slow, now).expect("the answer");
    assert_eq!(agent.ta(), Duration::from_secs(9));

    agent.restart(credentials("Anew")).expect("new credentials");
    assert_eq!(
        agent.ta(),
        IceConfig::default().ta,
        "a restart is a new session, and the peer's pacing was the old one's"
    );
}

/// The reason [`Received::Data`] answers with a position rather than a
/// borrow: a caller that keys its media has to write over the datagram it
/// just handed in, and a borrow held by the answer would stop it.
///
/// This test is the shape of the facade's receive path, and it would not
/// compile against an answer that borrowed.
#[test]
fn the_caller_can_still_write_over_a_datagram_the_agent_read() {
    let (mut agent, stream, mut ids, now) = gathered(Role::Controlling, config(false, false));
    agent
        .set_remote(
            stream,
            &from_peer(vec![host(PEER, PEER_PRIORITY, "1")]),
            now,
        )
        .expect("the answer");
    ids.feed(&mut agent);

    // an RTP packet, which is what a media socket mostly carries
    let mut datagram = vec![0x80, 0x00, 0x00, 0x01];
    datagram.extend_from_slice(&[0x11; 168]);

    let Received::Data { range, .. } =
        agent.handle_datagram(address(LOCAL), address(PEER), &datagram, now)
    else {
        panic!("anything that is not STUN is the application's");
    };
    assert_eq!(range, 0..datagram.len());

    // the answer is not holding the buffer, so this is allowed
    let payload = &mut datagram[range];
    payload[0] = 0x00;
    assert_eq!(datagram[0], 0x00);
}

/// The case RFC 8863 is written for, and the one that used to have no way
/// out: a peer whose candidates this agent cannot pair with anything, so no
/// check is ever sent and none of the paths that fail a checklist is ever
/// reached.
///
/// Before the timer this checklist stayed Running for the life of the call
/// with `deadline()` answering `None` — so a caller that slept until the
/// agent next had something to do slept for ever, on a call that was never
/// going to carry a packet.
#[test]
fn a_checklist_that_never_had_a_pair_is_waited_on_and_then_fails() {
    let (mut agent, stream, mut ids, now) = gathered(Role::Controlling, config(false, false));
    // an IPv6 candidate against an IPv4 base: RFC 8445 §6.1.2.2 pairs only
    // candidates of the same family, so nothing can be formed
    let mut unpairable = host("198.51.100.20:6000", PEER_PRIORITY, "1");
    unpairable.address = address("[2001:db8::1]:6000");
    agent
        .set_remote(stream, &from_peer(vec![unpairable]), now)
        .expect("the answer");
    ids.feed(&mut agent);

    assert!(agent.pairs.is_empty(), "nothing should have paired");
    assert_eq!(agent.state(), IceState::Running);

    // the agent now has something to do, and says when
    let deadline = agent
        .deadline()
        .expect("a checklist with no pairs has a deadline");
    assert!(
        deadline <= now + IceConfig::default().patience,
        "the wait is bounded by patience"
    );

    // and it is patience, not a moment less
    agent.handle_timeout(
        now + IceConfig::default()
            .patience
            .saturating_sub(Duration::from_millis(1)),
    );
    assert!(!events(&mut agent).contains(&IceEvent::StreamFailed { stream }));

    agent.handle_timeout(now + IceConfig::default().patience);
    let told = events(&mut agent);
    assert!(
        told.contains(&IceEvent::StreamFailed { stream }),
        "{told:?}"
    );
    assert!(told.contains(&IceEvent::Failed), "{told:?}");
    assert_eq!(agent.state(), IceState::Failed);
}

/// The other half of the same rule: patience is not a delay on failure, it is
/// a window in which the peer can still connect the call. A check that
/// arrives inside it forms a peer-reflexive pair and the checklist lives.
#[test]
fn a_peer_that_arrives_inside_the_wait_still_connects_the_call() {
    // controlling here, because the check the peer sends says ICE-CONTROLLED
    // and two agents that both believe they are controlled is a role
    // conflict, which is a different rule being tested somewhere else
    let (mut agent, stream, mut ids, now) = gathered(Role::Controlling, config(false, false));
    let mut unpairable = host("198.51.100.20:6000", PEER_PRIORITY, "1");
    unpairable.address = address("[2001:db8::1]:6000");
    agent
        .set_remote(stream, &from_peer(vec![unpairable]), now)
        .expect("the answer");
    ids.feed(&mut agent);
    assert!(agent.pairs.is_empty());

    // the peer reaches us from an address nobody named, a round trip before
    // patience would have run out
    let arrived = now
        + IceConfig::default()
            .patience
            .saturating_sub(Duration::from_secs(1));
    agent.handle_datagram(
        address(LOCAL),
        address(PEER),
        &check_from_peer(9, Some(PEER_PRIORITY), false),
        arrived,
    );
    assert!(
        !agent.pairs.is_empty(),
        "a check from a source nobody knew is a peer-reflexive pair (RFC 8445 §7.3.1.3)"
    );

    // and the checklist is not failed at the moment the old wait would have
    // expired, because it now has something to check
    agent.handle_timeout(now + IceConfig::default().patience);
    assert!(!events(&mut agent).contains(&IceEvent::StreamFailed { stream }));
    assert_eq!(agent.state(), IceState::Running);
}

// -- trickle ICE (RFC 8838) ---------------------------------------------------

fn trickling(role: Role, config: IceConfig) -> (IceAgent, StreamId, Ids, Instant) {
    gathered(
        role,
        IceConfig {
            trickle: true,
            ..config
        },
    )
}

/// The peer's description of a stream it trickles, with the candidates it
/// knew when it wrote it.
fn trickling_peer(candidates: Vec<Candidate>) -> RemoteIce {
    RemoteIce {
        trickle: true,
        end_of_candidates: false,
        ..from_peer(candidates)
    }
}

/// The peer's generation, as an INFO body names it.
fn peer_generation() -> (String, String) {
    let peer = credentials("B");
    (peer.ufrag().to_owned(), peer.pwd().to_owned())
}

#[test]
fn a_failed_pair_discarded_to_make_room_is_not_formed_and_checked_again() {
    // RFC 8838 §10, item 6: a pair formed late discards a Failed one to make
    // room; the next candidate the peer trickles must not pair the same two
    // candidates again, only for the new pair to be checked and fail again
    let (mut agent, stream, mut ids, now) = trickling(
        Role::Controlling,
        IceConfig {
            max_pairs: 1,
            ..config(false, false)
        },
    );
    let (ufrag, pwd) = peer_generation();
    agent
        .set_remote(
            stream,
            &trickling_peer(vec![host(PEER, PEER_PRIORITY, "1")]),
            now,
        )
        .expect("the answer");
    ids.feed(&mut agent);
    agent.handle_timeout(now);
    let (_, id) = requests(&drain(&mut agent))[0];
    let answer = response(id, Class::Success, |builder| {
        builder
            .add_xor_address(AttributeType::XOR_MAPPED_ADDRESS, address(LOCAL))
            .expect("mapped");
    });
    // answered from where the check was not sent: the pair fails
    agent.handle_datagram(address(LOCAL), address("198.51.100.99:6000"), &answer, now);
    assert_eq!(agent.pairs[0].state, PairState::Failed);

    let towards = |agent: &IceAgent, remote: &str| {
        agent
            .pairs
            .iter()
            .filter(|pair| {
                agent
                    .remotes
                    .get(pair.remote)
                    .is_some_and(|candidate| candidate.candidate.address == address(remote))
            })
            .count()
    };
    agent
        .trickle_remote(
            stream,
            (&ufrag, &pwd),
            &[host("198.51.100.21:6000", PEER_PRIORITY - 10, "2")],
            false,
            now,
        )
        .expect("trickled");
    assert_eq!(towards(&agent, PEER), 0, "the failed pair made room");
    agent
        .trickle_remote(
            stream,
            (&ufrag, &pwd),
            &[host("198.51.100.22:6000", PEER_PRIORITY - 20, "3")],
            false,
            now,
        )
        .expect("trickled");
    assert_eq!(
        towards(&agent, PEER),
        0,
        "the pair that failed was formed again"
    );
}

/// Run the agent's checks for a while, answering every one sent to an
/// address in `answering` as the peer would, and return every request sent.
fn checks_answered(
    agent: &mut IceAgent,
    ids: &mut Ids,
    now: &mut Instant,
    answering: &[SocketAddr],
    until: impl Fn(&IceAgent) -> bool,
) -> Vec<(Instant, Transmit)> {
    let mut sent = Vec::new();
    for _ in 0..400 {
        ids.feed(agent);
        agent.handle_timeout(*now);
        for transmit in drain(agent) {
            let Ok(request) = Message::parse(&transmit.data) else {
                continue;
            };
            if request.class() != Class::Request {
                continue;
            }
            if answering.contains(&transmit.destination) {
                let reply = response(request.transaction_id(), Class::Success, |builder| {
                    builder
                        .add_xor_address(AttributeType::XOR_MAPPED_ADDRESS, address(LOCAL))
                        .expect("mapped");
                });
                agent.handle_datagram(address(LOCAL), transmit.destination, &reply, *now);
            }
            sent.push((*now, transmit));
        }
        if until(agent) {
            break;
        }
        *now += Duration::from_millis(10);
    }
    sent
}

/// Run a controlling agent until its nomination is queued with a second,
/// plain check on the same pair still out: the peer's own check crossed the
/// first one on the wire. Returns the pair's second check.
fn nomination_queued_behind_a_check(
    agent: &mut IceAgent,
    ids: &mut Ids,
    now: &mut Instant,
) -> Transmit {
    let first = checks_answered(agent, ids, now, &[], |agent| !agent.checks.is_empty())
        .pop()
        .expect("the first check")
        .1;
    let crossing = check_from_peer(7, Some(PEER_PRIORITY), false);
    agent.handle_datagram(address(LOCAL), address(PEER), &crossing, *now);
    let second = checks_answered(agent, ids, now, &[], |agent| {
        agent.checks.iter().any(|check| !check.cancelled)
    })
    .pop()
    .expect("the triggered check")
    .1;
    answer(agent, &first, Class::Success, *now);
    agent.handle_timeout(*now);
    assert!(agent.checks.iter().all(|check| !check.use_candidate));
    assert!(
        agent.pairs.iter().any(|pair| pair.nominate),
        "the nomination is queued"
    );
    second
}

/// The peer's response to `request`, signed as it signs.
fn answer(agent: &mut IceAgent, request: &Transmit, class: Class, now: Instant) {
    let id = Message::parse(&request.data)
        .expect("a check")
        .transaction_id();
    let reply = response(id, class, |builder| {
        if class == Class::Success {
            builder
                .add_xor_address(AttributeType::XOR_MAPPED_ADDRESS, address(LOCAL))
                .expect("mapped");
        } else {
            builder.add_error_code(500, b"no").expect("the error");
        }
    });
    agent.handle_datagram(address(LOCAL), request.destination, &reply, now);
}

/// A plain check answered between the nomination's queueing and its turn
/// takes nothing from it, whatever the answer is.
#[test]
fn a_queued_nomination_outlives_the_answer_to_an_earlier_check() {
    for class in [Class::Success, Class::Error] {
        let (mut agent, stream, mut ids, mut now) =
            gathered(Role::Controlling, config(false, false));
        agent
            .set_remote(
                stream,
                &from_peer(vec![host(PEER, PEER_PRIORITY, "1")]),
                now,
            )
            .expect("the answer");
        let second = nomination_queued_behind_a_check(&mut agent, &mut ids, &mut now);
        answer(&mut agent, &second, class, now);
        checks_answered(&mut agent, &mut ids, &mut now, &[address(PEER)], |agent| {
            agent.state() == IceState::Completed
        });
        assert_eq!(agent.state(), IceState::Completed, "{class:?}");
    }
}

/// A nomination queued before a role switch goes with the role: this agent
/// chooses afresh if the role comes back.
#[test]
fn a_role_switched_and_switched_back_still_nominates() {
    let (mut agent, stream, mut ids, mut now) = gathered(Role::Controlling, config(false, false));
    agent
        .set_remote(
            stream,
            &from_peer(vec![host(PEER, PEER_PRIORITY, "1")]),
            now,
        )
        .expect("the answer");
    let second = nomination_queued_behind_a_check(&mut agent, &mut ids, &mut now);
    agent.switch_role(Role::Controlled);
    answer(&mut agent, &second, Class::Success, now);
    checks_answered(&mut agent, &mut ids, &mut now, &[address(PEER)], |agent| {
        agent.checks.is_empty()
    });
    agent.switch_role(Role::Controlling);
    checks_answered(&mut agent, &mut ids, &mut now, &[address(PEER)], |agent| {
        agent.state() == IceState::Completed
    });
    assert_eq!(agent.state(), IceState::Completed);
}

/// The pair works and the peer, whose choice it is, never makes it: the wait
/// ends in a failure, and every deadline on the way is one to sleep until.
#[test]
fn a_peer_that_never_nominates_is_given_up_on_and_asks_for_no_busy_loop() {
    let (mut agent, stream, mut ids, start) = gathered(Role::Controlled, config(false, false));
    agent
        .set_remote(
            stream,
            &from_peer(vec![host(PEER, PEER_PRIORITY, "1")]),
            start,
        )
        .expect("the answer");
    let mut now = start;
    checks_answered(&mut agent, &mut ids, &mut now, &[address(PEER)], |agent| {
        !agent.valid.is_empty()
    });
    assert!(!agent.valid.is_empty(), "the check was answered");
    let patience = IceConfig::default().patience;
    let mut wakes = 0;
    let failed = loop {
        if events(&mut agent).contains(&IceEvent::StreamFailed { stream }) {
            break now;
        }
        let deadline = agent.deadline().expect("something to wait for");
        assert!(deadline > now, "asked to come back at once");
        now = deadline;
        agent.handle_timeout(now);
        drain(&mut agent);
        wakes += 1;
        assert!(wakes < 100, "still waiting after {:?}", now - start);
    };
    // its own patience, then the same again for the peer's choice
    assert_eq!(failed, start + patience * 2);
    assert_eq!(agent.state(), IceState::Failed);
}

/// The same peer, choosing late rather than never.
#[test]
fn a_peer_that_nominates_after_patience_still_connects_the_call() {
    let (mut agent, stream, mut ids, start) = gathered(Role::Controlled, config(false, false));
    agent
        .set_remote(
            stream,
            &from_peer(vec![host(PEER, PEER_PRIORITY, "1")]),
            start,
        )
        .expect("the answer");
    let mut now = start;
    checks_answered(&mut agent, &mut ids, &mut now, &[address(PEER)], |agent| {
        !agent.valid.is_empty()
    });
    let now = start + IceConfig::default().patience + Duration::from_secs(10);
    agent.handle_timeout(now);
    agent.handle_datagram(
        address(LOCAL),
        address(PEER),
        &nomination_from_peer(9, b"Afrag:Bfrag"),
        now,
    );
    assert_eq!(agent.state(), IceState::Completed);
    let later = now + IceConfig::default().patience * 3;
    assert!(agent.deadline().is_none_or(|deadline| deadline > now));
    agent.handle_timeout(later);
    assert!(!events(&mut agent).contains(&IceEvent::StreamFailed { stream }));
}

#[test]
fn a_candidate_trickled_into_an_empty_checklist_is_paired_and_checked() {
    let (mut agent, stream, mut ids, now) = trickling(Role::Controlling, config(false, false));
    agent
        .set_remote(stream, &trickling_peer(Vec::new()), now)
        .expect("an answer with no candidates");
    ids.feed(&mut agent);
    agent.handle_timeout(now);
    assert!(
        requests(&drain(&mut agent)).is_empty(),
        "an empty checklist sends nothing"
    );
    assert_eq!(agent.state(), IceState::Running);

    let (ufrag, pwd) = peer_generation();
    agent
        .trickle_remote(
            stream,
            (&ufrag, &pwd),
            &[host(PEER, PEER_PRIORITY, "1")],
            false,
            now,
        )
        .expect("the stream's generation");
    ids.feed(&mut agent);
    agent.handle_timeout(now);
    let checked: Vec<SocketAddr> = requests(&drain(&mut agent))
        .into_iter()
        .map(|(to, _)| to)
        .collect();
    assert_eq!(checked, vec![address(PEER)]);
}

#[test]
fn trickled_candidates_are_tied_to_a_generation_and_stop_at_the_peers_last() {
    let (mut agent, stream, _, now) = trickling(Role::Controlled, config(false, false));
    let (ufrag, pwd) = peer_generation();
    let one = [host(PEER, PEER_PRIORITY, "1")];
    assert_eq!(
        agent.trickle_remote(stream, (&ufrag, &pwd), &one, false, now),
        Err(IceError::NotDescribed)
    );
    agent
        .set_remote(stream, &trickling_peer(Vec::new()), now)
        .expect("an answer with no candidates");
    assert!(!agent.remote_ended(stream));
    let stale = credentials("C");
    assert_eq!(
        agent.trickle_remote(stream, (stale.ufrag(), stale.pwd()), &one, false, now),
        Err(IceError::OtherGeneration),
        "a delayed update from another generation (RFC 8838 §9)"
    );
    assert!(agent.remotes.is_empty());

    agent
        .trickle_remote(stream, (&ufrag, &pwd), &one, true, now)
        .expect("the last of them");
    assert!(agent.remote_ended(stream));
    agent
        .trickle_remote(
            stream,
            (&ufrag, &pwd),
            &[host("198.51.100.21:6000", PEER_PRIORITY, "2")],
            false,
            now,
        )
        .expect("ignored rather than refused");
    // and the answer repeated in a 2xx, listing what it listed then (RFC
    // 8840 §4.3.2), adds nothing either
    agent
        .set_remote(
            stream,
            &trickling_peer(vec![host("198.51.100.22:6000", PEER_PRIORITY, "3")]),
            now,
        )
        .expect("the same generation");
    assert_eq!(
        agent.remotes.len(),
        1,
        "nothing after the end of candidates (RFC 8838 §14)"
    );
}

#[test]
fn a_peer_that_does_not_trickle_has_sent_its_last_candidate() {
    let (mut agent, stream, _, now) = trickling(Role::Controlled, config(false, false));
    agent
        .set_remote(
            stream,
            &from_peer(vec![host(PEER, PEER_PRIORITY, "1")]),
            now,
        )
        .expect("a regular ICE answer");
    assert!(agent.remote_ended(stream));
}

#[test]
fn a_candidate_the_caller_learns_late_is_taken_only_while_the_session_trickles() {
    let learned = address("192.0.2.1:40000");
    let server = Some(address(STUN_SERVER));

    let (mut regular, stream, _, now) = gathered(Role::Controlling, config(false, false));
    regular
        .set_remote(
            stream,
            &from_peer(vec![host(PEER, PEER_PRIORITY, "1")]),
            now,
        )
        .expect("the answer");
    assert_eq!(
        regular.add_server_reflexive(stream, ComponentId::RTP, address(LOCAL), learned, server),
        Err(IceError::AlreadyPaired),
        "without trickle nothing would ever tell the peer"
    );

    let (mut agent, stream, _, now) = trickling(Role::Controlling, config(false, false));
    agent
        .set_remote(
            stream,
            &trickling_peer(vec![host(PEER, PEER_PRIORITY, "1")]),
            now,
        )
        .expect("the answer");
    assert!(agent.may_trickle(stream));
    let pairs = agent.pairs.len();
    agent
        .add_server_reflexive(stream, ComponentId::RTP, address(LOCAL), learned, server)
        .expect("trickled after the answer");
    assert!(
        agent
            .local_candidates(stream)
            .iter()
            .any(|candidate| candidate.address == learned
                && candidate.kind == CandidateType::ServerReflexive),
        "listed for the caller to send"
    );
    assert_eq!(
        agent.pairs.len(),
        pairs,
        "it pairs as its base does, so no pair is added (RFC 8838 §10, item 4)"
    );

    agent.end_of_candidates();
    assert!(!agent.may_trickle(stream));
    assert_eq!(
        agent.add_server_reflexive(
            stream,
            ComponentId::RTP,
            address(LOCAL),
            address("192.0.2.1:40002"),
            server
        ),
        Err(IceError::TrickleOver),
        "no candidate after the end of candidates (RFC 8838 §13)"
    );
}

#[test]
fn a_restarted_session_trickles_again() {
    // the end of candidates is one ICE session's (RFC 8838 §13), and a restart starts another
    let server = Some(address(STUN_SERVER));
    let (mut agent, stream, _, now) = trickling(Role::Controlling, config(false, false));
    agent
        .set_remote(
            stream,
            &trickling_peer(vec![host(PEER, PEER_PRIORITY, "1")]),
            now,
        )
        .expect("the answer");
    agent.end_of_candidates();
    assert!(!agent.may_trickle(stream));

    agent.restart(credentials("Anew")).expect("new credentials");
    let mut renewed = trickling_peer(vec![host(PEER, PEER_PRIORITY, "1")]);
    renewed.ufrag = "Bnew".to_owned();
    renewed.pwd = credentials("Bnew").pwd().to_owned();
    agent
        .set_remote(stream, &renewed, now)
        .expect("the restarted answer");
    assert!(agent.may_trickle(stream), "the new session trickles");
    agent
        .add_server_reflexive(
            stream,
            ComponentId::RTP,
            address(LOCAL),
            address("192.0.2.1:40003"),
            server,
        )
        .expect("a candidate learned on the new path is trickled");
}

/// A trickling agent asking the STUN server, answered with `mapped` once
/// `ended` has or has not said this end's last candidate; the events that
/// answer raised.
fn reflexive_answered(ended: bool, mapped: &str) -> Vec<IceEvent> {
    let (mut agent, _, _, now) = trickling(Role::Controlling, config(true, false));
    agent.handle_timeout(now);
    let sent = drain(&mut agent);
    let (server, id) = requests(&sent)[0];
    if ended {
        agent.end_of_candidates();
    }
    events(&mut agent);
    let mut builder = MessageBuilder::new(Class::Success, Method::BINDING, id);
    builder
        .add_xor_address(AttributeType::XOR_MAPPED_ADDRESS, address(mapped))
        .expect("mapped");
    agent.handle_datagram(address(LOCAL), server, &builder.finish(), now);
    events(&mut agent)
}

#[test]
fn a_candidate_gathered_after_the_end_of_candidates_is_not_offered_for_trickling() {
    let trickled = |events: &[IceEvent]| {
        events
            .iter()
            .any(|event| matches!(event, IceEvent::NewCandidates { .. }))
    };
    assert!(trickled(&reflexive_answered(false, "192.0.2.1:40000")));
    assert!(
        !trickled(&reflexive_answered(true, "192.0.2.1:40000")),
        "nothing is trickled after the end of candidates (RFC 8838 §13)"
    );
}

#[test]
fn pairs_formed_late_start_waiting_or_frozen_by_their_foundation() {
    let (mut agent, stream, mut ids, mut now) = trickling(Role::Controlled, config(false, false));
    let (ufrag, pwd) = peer_generation();
    agent
        .set_remote(
            stream,
            &trickling_peer(vec![host(PEER, PEER_PRIORITY, "1")]),
            now,
        )
        .expect("the answer");
    let state_of = |agent: &IceAgent, remote: &str| {
        agent
            .pairs
            .iter()
            .find(|pair| {
                agent
                    .remotes
                    .get(pair.remote)
                    .is_some_and(|candidate| candidate.candidate.address == address(remote))
            })
            .map(|pair| pair.state)
    };
    // rule 3: a foundation whose first pair has not succeeded leaves a lower
    // pair of it Frozen
    agent
        .trickle_remote(
            stream,
            (&ufrag, &pwd),
            &[host("198.51.100.21:6000", PEER_PRIORITY - 10, "1")],
            false,
            now,
        )
        .expect("trickled");
    assert_eq!(
        state_of(&agent, "198.51.100.21:6000"),
        Some(PairState::Frozen)
    );
    // rule 1: a new foundation's first pair is Waiting at once
    agent
        .trickle_remote(
            stream,
            (&ufrag, &pwd),
            &[host("198.51.100.30:6000", PEER_PRIORITY - 20, "2")],
            false,
            now,
        )
        .expect("trickled");
    assert_eq!(
        state_of(&agent, "198.51.100.30:6000"),
        Some(PairState::Waiting)
    );

    let succeeded = |agent: &IceAgent| {
        agent
            .pairs
            .iter()
            .any(|pair| pair.state == PairState::Succeeded)
    };
    checks_answered(&mut agent, &mut ids, &mut now, &[address(PEER)], succeeded);
    assert_eq!(state_of(&agent, PEER), Some(PairState::Succeeded));
    // rule 2: once a pair of the foundation has succeeded, a new one of it
    // starts Waiting even though it is not the first of its column
    agent
        .trickle_remote(
            stream,
            (&ufrag, &pwd),
            &[host("198.51.100.22:6000", PEER_PRIORITY - 30, "1")],
            false,
            now,
        )
        .expect("trickled");
    assert_eq!(
        state_of(&agent, "198.51.100.22:6000"),
        Some(PairState::Waiting)
    );
}

#[test]
fn a_signalled_candidate_takes_over_the_peer_reflexive_one_a_check_taught() {
    let (mut agent, stream, mut ids, now) = trickling(Role::Controlling, config(false, false));
    agent
        .set_remote(stream, &trickling_peer(Vec::new()), now)
        .expect("the answer");
    // the peer's check beats its INFO: its source is learned as
    // peer-reflexive (RFC 8445 §7.3.1.3)
    ids.feed(&mut agent);
    agent.handle_datagram(
        address(LOCAL),
        address(PEER),
        &check_from_peer(3, Some(PEER_PRIORITY + 7), false),
        now,
    );
    let kind = |agent: &IceAgent| {
        agent
            .remotes
            .iter()
            .find(|remote| {
                remote.stream == stream.index() && remote.candidate.address == address(PEER)
            })
            .map(|remote| remote.candidate.kind)
    };
    assert_eq!(kind(&agent), Some(CandidateType::PeerReflexive));
    let pairs = agent.pairs.len();

    let (ufrag, pwd) = peer_generation();
    let mut signalled = host(PEER, PEER_PRIORITY, "4");
    signalled.kind = CandidateType::ServerReflexive;
    agent
        .trickle_remote(stream, (&ufrag, &pwd), &[signalled], false, now)
        .expect("trickled");
    assert_eq!(agent.pairs.len(), pairs, "the same pair, not a second one");
    assert_eq!(kind(&agent), Some(CandidateType::ServerReflexive));
    let priority = agent.pairs.first().map(|pair| pair.priority);
    let local = agent.local_candidates(stream)[0].priority;
    assert_eq!(
        priority,
        Some(pair_priority(local, PEER_PRIORITY)),
        "ranked by the signalled priority, as the peer ranks it (RFC 8838 §11, 4.A)"
    );
}

#[test]
fn a_controlling_agent_waits_for_both_ends_to_finish_before_settling_early() {
    let nominated_at = |sent: &[(Instant, Transmit)]| {
        sent.iter()
            .find(|(_, transmit)| {
                Message::parse(&transmit.data).is_ok_and(|message| message.use_candidate())
            })
            .map(|(at, _)| *at)
    };
    let selected = |stream: StreamId| {
        move |agent: &IceAgent| agent.selected_pair(stream, ComponentId::RTP).is_some()
    };

    // one pair, which succeeds at once: with both ends done there is nothing
    // to wait for, as without trickle
    let (mut agent, stream, mut ids, mut now) = trickling(Role::Controlling, config(false, false));
    let start = now;
    agent
        .set_remote(
            stream,
            &RemoteIce {
                end_of_candidates: true,
                ..trickling_peer(vec![host(PEER, PEER_PRIORITY, "1")])
            },
            now,
        )
        .expect("the answer");
    agent.end_of_candidates();
    let sent = checks_answered(
        &mut agent,
        &mut ids,
        &mut now,
        &[address(PEER)],
        selected(stream),
    );
    let early = nominated_at(&sent).expect("a nomination");
    assert!(
        early.duration_since(start) < Duration::from_millis(500),
        "nominated after {:?}",
        early.duration_since(start)
    );

    // the same pair while the peer may still trickle a better one: the
    // nomination waits `nomination_wait` (RFC 8838 §14)
    let (mut agent, stream, mut ids, mut now) = trickling(Role::Controlling, config(false, false));
    let start = now;
    agent
        .set_remote(
            stream,
            &trickling_peer(vec![host(PEER, PEER_PRIORITY, "1")]),
            now,
        )
        .expect("the answer");
    agent.end_of_candidates();
    let sent = checks_answered(
        &mut agent,
        &mut ids,
        &mut now,
        &[address(PEER)],
        selected(stream),
    );
    let late = nominated_at(&sent).expect("a nomination");
    assert!(
        late.duration_since(start) >= IceConfig::default().nomination_wait,
        "nominated after {:?}",
        late.duration_since(start)
    );
    assert!(
        !agent.may_trickle(stream),
        "nothing is trickled after a nomination (RFC 8838 §13)"
    );
}
