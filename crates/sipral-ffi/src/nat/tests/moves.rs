// SPDX-License-Identifier: AGPL-3.0-only OR LicenseRef-Sipral-Commercial
// Copyright (c) 2026 Sipral

//! What `sipral_call_media_readdress` does with what the servers said of the new socket.

use super::*;
#[cfg(feature = "ice")]
use crate::call::tests::answered_with;
use crate::call::tests::{ANSWER, accepted, deliver, readdress};

/// The call's sockets on the network it moves to, and on the one after that.
const NEXT: &str = "198.51.100.7:42000";
const NEXT_PUBLIC: &str = "203.0.113.8:42002";
#[cfg(feature = "ice")]
const NEXT_RELAYED: &str = "198.51.100.1:50002";
#[cfg(feature = "ice")]
const LAST: &str = "198.51.100.9:44000";
#[cfg(feature = "ice")]
const LAST_PUBLIC: &str = "203.0.113.9:44002";
#[cfg(feature = "ice")]
const LAST_RELAYED: &str = "198.51.100.1:50004";

fn map(stack: SipralHandle, local: &str, now_ms: u64) {
    let (name, len) = as_text(local);
    let status = unsafe { sipral_stack_nat_map(stack, name, len, now_ms) };
    assert_eq!(status, SipralStatus::Ok, "{}", last_error_text());
}

pub(crate) fn on(stack: SipralHandle, local: &str, said: &[u8], now_ms: u64) {
    let ((from, from_len), (to, to_len)) = (as_text(SERVER), as_text(local));
    let (data, len) = (said.as_ptr(), said.len());
    let status =
        unsafe { sipral_stack_receive_stun(stack, data, len, from, from_len, to, to_len, now_ms) };
    assert_eq!(status, SipralStatus::Ok, "{}", last_error_text());
}

/// Map `local` and answer for it, with `meanwhile` between one answer and the next.
#[cfg(feature = "ice")]
pub(crate) fn relay_on(
    stack: SipralHandle,
    (local, public, relayed): (&str, &str, &str),
    now_ms: u64,
    meanwhile: impl Fn(&str),
) {
    map(stack, local, now_ms);
    let asked = stun_out(stack);
    assert_eq!(asked.len(), 2, "a Binding request and an Allocate");
    meanwhile("STUN server has not answered");
    on(stack, local, &answer(&asked[0].0, public), now_ms);
    meanwhile("TURN server has not answered");
    on(
        stack,
        local,
        &turn_answer(&asked[1].0, relayed, public),
        now_ms,
    );
    let _ = poll(stack, now_ms);
}

fn offered(stack: SipralHandle) -> Option<(Vec<u8>, String)> {
    let invite = signalling_out(stack)
        .into_iter()
        .map(|(message, _)| message)
        .find(|message| message.starts_with(b"INVITE "))?;
    let text = String::from_utf8_lossy(&invite).into_owned();
    Some((invite, text))
}

/// A stack with a TURN server, and a call on `MEDIA` that has its relay.
#[cfg(feature = "ice")]
fn relayed_call(observed: &mut Observed) -> (SipralHandle, SipralHandle, String) {
    let _ = relayed();
    let (status, stack) = create(&relaying(observed));
    assert_eq!(status, SipralStatus::Ok, "{}", last_error_text());
    let account = account_on(stack);
    let _ = signalling_out(stack);
    relay_on_the_socket(stack, 10);
    let (call, invite, ufrag, _) = place_ice(stack, account, 30);
    deliver(stack, &accepted(&invite, &ice_answer(), true), 50);
    let _ = poll(stack, 50);
    let _ = signalling_out(stack);
    (stack, call, ufrag)
}

/// The old relay's deletion leaves among the stack's own requests and from the old socket, the
/// allocation being that 5-tuple's (RFC 8656 §2.2), and `sipral_stack_nat_held` keeps the socket
/// open for the answer.
#[cfg(feature = "ice")]
#[test]
fn a_call_that_moves_over_ice_takes_the_new_sockets_relay_and_gives_the_old_one_back() {
    let mut observed = Observed::default();
    let (stack, call, ufrag) = relayed_call(&mut observed);
    relay_on(stack, (NEXT, NEXT_PUBLIC, NEXT_RELAYED), 1_000, |waits| {
        assert_eq!(
            readdress(stack, call, NEXT, 1_000),
            SipralStatus::WrongState
        );
        assert!(last_error_text().contains(waits), "{}", last_error_text());
    });
    assert_eq!(offered(stack), None);
    assert_eq!((held(stack, MEDIA), held(stack, NEXT)), (0, 1));

    assert_eq!(
        readdress(stack, call, NEXT, 1_010),
        SipralStatus::Ok,
        "{}",
        last_error_text()
    );
    let (_, text) = offered(stack).expect("the re-offer");
    assert!(text.contains("c=IN IP4 203.0.113.8\r\n"), "{text}");
    assert!(
        text.contains("198.51.100.1 50002 typ relay raddr 203.0.113.8 rport 42002"),
        "{text}"
    );
    assert!(!text.contains("198.51.100.1 50000"), "{text}");
    assert_ne!(attribute(&text, "ice-ufrag"), ufrag);

    // said before the next poll, for the application to know what it may close
    assert_eq!((held(stack, MEDIA), held(stack, NEXT)), (1, 0));
    assert_eq!(farewells_marked(stack), vec![]);
    let asked = stun_out(stack);
    let [(deletion, to, from)] = asked.as_slice() else {
        panic!("one request: {asked:?}");
    };
    assert_eq!(refresh_lifetime(deletion), Some(0));
    assert_eq!((to.as_str(), from.as_str()), (SERVER, MEDIA));
    on(
        stack,
        MEDIA,
        &turn_answer(deletion, RELAYED_AT, MEDIA_PUBLIC),
        1_020,
    );
    assert_eq!(held(stack, MEDIA), 0, "the socket can close");

    // the mapping is the call's now, and the stack asks nobody about the socket any more
    let _ = poll(stack, 40_000);
    let after = stun_out(stack);
    assert!(after.iter().all(|(.., from)| from != NEXT), "{after:?}");
    assert_eq!(unsafe { sipral_stack_destroy(stack) }, SipralStatus::Ok);
}

/// A move refused because the last is still unanswered costs the next socket nothing, and the far
/// end's refusal leaves the call to be moved there.
#[cfg(feature = "ice")]
#[test]
fn a_move_that_is_refused_leaves_the_relay_on_its_socket_for_the_next() {
    let mut observed = Observed::default();
    let (stack, call, _) = relayed_call(&mut observed);
    relay_on(stack, (NEXT, NEXT_PUBLIC, NEXT_RELAYED), 1_000, |_waits| ());
    assert_eq!(readdress(stack, call, NEXT, 1_010), SipralStatus::Ok);
    let (invite, _) = offered(stack).expect("the re-offer");
    let _ = stun_out(stack);

    relay_on(stack, (LAST, LAST_PUBLIC, LAST_RELAYED), 1_020, |_waits| ());
    assert_eq!(
        readdress(stack, call, LAST, 1_030),
        SipralStatus::WrongState
    );
    assert_eq!(held(stack, LAST), 1);
    let kept = stun_out(stack);
    assert!(
        kept.iter()
            .all(|(request, _, from)| from != LAST || refresh_lifetime(request) != Some(0)),
        "{kept:?}"
    );

    deliver(
        stack,
        &answered_with(&invite, 488, "Not Acceptable Here"),
        1_040,
    );
    let _ = poll(stack, 1_040);
    let _ = signalling_out(stack);
    assert_eq!(
        readdress(stack, call, LAST, 1_050),
        SipralStatus::Ok,
        "{}",
        last_error_text()
    );
    let (_, text) = offered(stack).expect("the second re-offer");
    assert!(text.contains(" 198.51.100.1 50004 typ relay"), "{text}");
    assert_eq!((held(stack, NEXT), held(stack, LAST)), (1, 0));
    assert_eq!(unsafe { sipral_stack_destroy(stack) }, SipralStatus::Ok);
}

/// A call without ICE has no use for the relay, which goes back, nor for the wait for it.
#[cfg(feature = "ice")]
#[test]
fn a_call_without_ice_moves_onto_the_mapping_and_the_relay_goes_back() {
    for waits in [false, true] {
        let mut observed = Observed::default();
        let (status, stack) = create(&relaying(&mut observed));
        assert_eq!(status, SipralStatus::Ok, "{}", last_error_text());
        let account = account_on(stack);
        let _ = signalling_out(stack);
        let call = up_without_ice(stack, account);
        map(stack, NEXT, 1_000);
        let asked = stun_out(stack);
        on(stack, NEXT, &answer(&asked[0].0, NEXT_PUBLIC), 1_000);
        let allocated = turn_answer(&asked[1].0, NEXT_RELAYED, NEXT_PUBLIC);
        if !waits {
            on(stack, NEXT, &allocated, 1_000);
        }
        assert_eq!(
            readdress(stack, call, NEXT, 1_010),
            SipralStatus::Ok,
            "{}",
            last_error_text()
        );
        let (_, text) = offered(stack).expect("the re-offer");
        assert!(text.contains("c=IN IP4 203.0.113.8\r\n"), "{text}");
        assert!(text.contains("m=audio 42002 "), "{text}");
        if waits {
            on(stack, NEXT, &allocated, 1_020);
        }
        assert_eq!(held(stack, NEXT), 1, "until the server has answered");
        assert!(
            stun_out(stack)
                .iter()
                .any(|(request, to, from)| refresh_lifetime(request) == Some(0)
                    && (to.as_str(), from.as_str()) == (SERVER, NEXT)),
            "the relay nobody took was kept"
        );
        assert_eq!(unsafe { sipral_stack_destroy(stack) }, SipralStatus::Ok);
    }
}

fn up_without_ice(stack: SipralHandle, account: SipralHandle) -> SipralHandle {
    let (status, call) = place(stack, account, &managed_config(), 30);
    assert_eq!(status, SipralStatus::Ok, "{}", last_error_text());
    let (invite, _) = offered(stack).expect("the INVITE");
    deliver(stack, &accepted(&invite, ANSWER, true), 50);
    let _ = poll(stack, 50);
    let _ = signalling_out(stack);
    call
}

#[test]
fn a_call_that_moves_spends_the_mapping_of_its_new_socket() {
    let mut observed = Observed::default();
    let stack = asking_stack(&mut observed);
    let account = account_on(stack);
    let _ = signalling_out(stack);
    let call = up_without_ice(stack, account);
    map(stack, NEXT, 1_000);
    let asked = stun_out(stack);
    // the answer names an address the offer has to carry
    assert_eq!(
        readdress(stack, call, NEXT, 1_000),
        SipralStatus::WrongState
    );
    on(stack, NEXT, &answer(&asked[0].0, NEXT_PUBLIC), 1_010);
    assert_eq!(
        readdress(stack, call, NEXT, 1_020),
        SipralStatus::Ok,
        "{}",
        last_error_text()
    );
    let (_, text) = offered(stack).expect("the re-offer");
    assert!(text.contains("m=audio 42002 "), "{text}");
    let _ = poll(stack, 40_000);
    let after = stun_out(stack);
    assert!(after.iter().all(|(.., from)| from != NEXT), "{after:?}");
    assert_eq!(unsafe { sipral_stack_destroy(stack) }, SipralStatus::Ok);
}
