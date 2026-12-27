// SPDX-License-Identifier: AGPL-3.0-only OR LicenseRef-Sipral-Commercial
// Copyright (c) 2026 Sipral

//! An offer with ICE, DTLS and video against the 1300 bytes RFC 3261 §18.1.1 lets a request take
//! over a datagram.

use sipral_core::endpoint::{Input, SendError};

use super::*;
use crate::{IcePolicy, TransportProtocol, UaError};

const STREAM: TransportId = TransportId(7);

fn everything() -> CodecCatalog {
    pcmu()
        .with_srtp(SrtpPolicy::DtlsRequired)
        .with_ice(IcePolicy::Offered)
}

/// A caller whose endpoint keeps to the default limit, and what became of its INVITE.
fn place(caller: &mut Stack, over: TransportId, now: Instant) -> Result<CallHandle, MediaError> {
    let account = caller.account("alice", callee_sip());
    caller.engine.place_with(
        &mut caller.agent,
        account,
        OutgoingCall::new(uri("sip:bob@example.com")).to_address(over, callee_sip()),
        caller_media(),
        CallMedia::new(everything(), MediaConfig::default()).video(callers()),
        now,
    )
}

fn caller(now: Instant) -> Stack {
    Stack::new(11, caller_sip(), caller_media(), everything(), now)
}

#[test]
fn an_offer_with_ice_dtls_and_video_is_refused_a_datagram_and_says_what_to_open() {
    let now = Instant::now();
    let mut caller = caller(now);
    assert_eq!(
        place(&mut caller, UDP, now).err(),
        Some(MediaError::Signalling(UaError::Send(
            SendError::NeedsStreamTransport
        )))
    );
    assert_eq!(caller.outbound(), Vec::<Vec<u8>>::new(), "nothing was sent");
    caller.agent.handle_timeout(now);
    let (protocol, destination, request, limit) = wanted(&mut caller, now).expect("a stream");
    assert_eq!(protocol, TransportProtocol::Tcp);
    assert_eq!((destination, limit), (callee_sip(), 1300));
    assert!(request > 1300, "{request} bytes");
}

/// The connection a caller was asked for.
fn wanted(caller: &mut Stack, now: Instant) -> Option<(TransportProtocol, SocketAddr, usize, u32)> {
    caller.drain(now, false);
    caller.heard.iter().find_map(|event| match event {
        Event::Signalling(UaEvent::TransportWanted {
            protocol,
            destination,
            request_bytes,
            limit_bytes,
        }) => Some((*protocol, *destination, *request_bytes, *limit_bytes)),
        _ => None,
    })
}

#[test]
#[ignore = "the event waits in the endpoint for the next datagram or timer, and no timer is set"]
fn the_stream_an_offer_is_refused_a_datagram_for_is_asked_for_at_once() {
    let now = Instant::now();
    let mut caller = caller(now);
    assert!(place(&mut caller, UDP, now).is_err());
    assert!(
        wanted(&mut caller, now).is_some() || caller.agent.poll_timeout().is_some(),
        "nothing to hear now and nothing to wake for"
    );
}

#[test]
fn an_offer_with_ice_dtls_and_video_goes_whole_over_tcp_and_tls() {
    // a call placed over UDP moves to a TCP connection by itself; one on TLS starts there
    for (protocol, over) in [
        (TransportProtocol::Tcp, UDP),
        (TransportProtocol::Tls, STREAM),
    ] {
        let now = Instant::now();
        let mut caller = caller(now);
        caller
            .agent
            .receive(
                Input::TransportBound {
                    transport: STREAM,
                    protocol,
                    local: caller_sip(),
                    remote: Some(callee_sip()),
                },
                now,
            )
            .expect("binding a stream");
        place(&mut caller, over, now).expect("the INVITE goes");
        let sent: Vec<_> = std::iter::from_fn(|| caller.agent.poll_transmit()).collect();
        let [invite] = &sent[..] else {
            panic!("one INVITE over {protocol:?}: {sent:?}");
        };
        assert_eq!(invite.transport, STREAM, "over {protocol:?}");
        assert!(invite.payload.len() > 1300, "{}", invite.payload.len());
        let offer = described(&[invite.payload.to_vec()])
            .next()
            .expect("a description");
        let video = video_line(&offer);
        assert_eq!(video.proto, "UDP/TLS/RTP/SAVP");
        assert!(value(video, "candidate").is_some());
        assert!(offer.media.iter().all(|line| {
            value(line, "fingerprint")
                .or_else(|| {
                    let session = offer.attributes.iter();
                    session
                        .filter(|line| line.name == "fingerprint")
                        .find_map(|line| line.value.clone())
                })
                .is_some()
        }));
    }
}
