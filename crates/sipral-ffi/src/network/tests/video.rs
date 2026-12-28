// SPDX-License-Identifier: AGPL-3.0-only OR LicenseRef-Sipral-Commercial
// Copyright (c) 2026 Sipral

//! A call's video carried by the component. Between two stacks the test opens no socket at all;
//! where the packets themselves are looked at, the far end is sockets of the test's own.

use super::*;
use crate::call::tests::{called, managed_config, readdress, ring_media_config};
use crate::media::{SipralToggle, sipral_media_release};
use crate::stack::{SipralStackConfig, SipralStackSettings, sipral_stack_settings};
use crate::video::{
    SipralVideoChange, SipralVideoConfig, SipralVideoEvent, SipralVideoFrame, SipralVideoNews,
    SipralVideoStats, sipral_call_add_video, sipral_call_answer_with_video, sipral_call_move_video,
    sipral_call_place_with_video, sipral_call_remove_video, sipral_call_video,
    sipral_stack_poll_video_event, sipral_video_next, sipral_video_release,
    sipral_video_request_keyframe, sipral_video_send_frame, sipral_video_set_bit_rate,
    sipral_video_statistics,
};

use super::super::sipral_network_video_attach;
#[cfg(all(feature = "stun", feature = "ice"))]
use crate::video::{SipralVideoInfo, sipral_video_info};

const STARTED: u32 = SipralVideoChange::Started as u32;
const ENDED: u32 = SipralVideoChange::Ended as u32;

/// A phone whose only networking is the component, its line at its own address and one codec for
/// its audio, so that an INVITE with video fits a datagram.
struct Phone {
    stack: SipralHandle,
    account: SipralHandle,
    /// Its SIP socket.
    at: String,
    origin: Instant,
    call: SipralHandle,
    /// The socket of its audio, attached with the first video.
    audio: String,
    media: SipralHandle,
    /// The socket of its video, attached when the video starts if the component carries it.
    film: String,
    carried: bool,
    video: SipralHandle,
    changes: Vec<u32>,
    pictures: Vec<Vec<u8>>,
    /// Times its encoder was asked for a keyframe.
    asked: usize,
    // the callback's, for as long as the stack lives
    observed: Box<Observed>,
}

impl Phone {
    fn new() -> Self {
        Self::with("127.0.0.1", |_| {})
    }

    /// One at `host`, whose stack `tune` configures.
    fn with(host: &str, tune: impl FnOnce(&mut SipralStackConfig)) -> Self {
        let origin = Instant::now();
        let mut observed = Box::new(Observed::default());
        let at = format!("{host}:{}", free_pair());
        let mut settings = config(record, &mut observed);
        (settings.bind_address, settings.bind_address_len) = text(&at);
        (settings.codecs, settings.codecs_len) = text("PCMU");
        tune(&mut settings);
        let (status, stack) = create(&settings);
        assert_eq!(status, SipralStatus::Ok, "{}", last_error_text());
        assert_eq!(
            unsafe { sipral_network_start(stack, ptr::null(), now(origin)) },
            SipralStatus::Ok,
            "{}",
            last_error_text()
        );
        let contact = format!("sip:phone@{at}");
        let mut line = account_config();
        (line.aor, line.aor_len) = text("sip:phone@127.0.0.1");
        (line.registrar, line.registrar_len) = text("sip:127.0.0.1");
        (line.contact, line.contact_len) = text(&contact);
        (line.registrar_address, line.registrar_address_len) = text(&at);
        let mut account = SIPRAL_HANDLE_NONE;
        assert_eq!(
            unsafe { sipral_account_add(stack, &raw const line, &raw mut account) },
            SipralStatus::Ok,
            "{}",
            last_error_text()
        );
        Self {
            stack,
            account,
            at,
            origin,
            call: SIPRAL_HANDLE_NONE,
            audio: media_socket(stack).unwrap(),
            media: SIPRAL_HANDLE_NONE,
            film: media_socket(stack).unwrap(),
            carried: true,
            video: SIPRAL_HANDLE_NONE,
            changes: Vec::new(),
            pictures: Vec::new(),
            asked: 0,
            observed,
        }
    }

    fn now(&self) -> u64 {
        now(self.origin)
    }

    fn attach(&self, address: &str) -> SipralStatus {
        let (address, len) = text(address);
        unsafe { sipral_network_video_attach(self.stack, address, len, self.call, self.video) }
    }

    fn attach_audio(&mut self) {
        let status = unsafe { sipral_call_media(self.stack, self.call, &raw mut self.media) };
        assert_eq!(status, SipralStatus::Ok, "{}", last_error_text());
        let (address, len) = text(&self.audio);
        let status =
            unsafe { sipral_network_media_attach(self.stack, address, len, self.call, self.media) };
        assert_eq!(status, SipralStatus::Ok, "{}", last_error_text());
    }

    /// One run of the component's loop, and what an application does after it.
    fn serve(&mut self, wait_ms: u32) {
        let status = unsafe { sipral_network_run(self.stack, self.now(), wait_ms) };
        assert_eq!(status, SipralStatus::Ok, "{}", last_error_text());
        self.hear();
    }

    /// What became of the video, and what it has to say.
    fn hear(&mut self) {
        loop {
            let mut event = SipralVideoEvent {
                size: size_of::<SipralVideoEvent>(),
                // Safety: integers
                ..unsafe { std::mem::zeroed() }
            };
            let status = unsafe { sipral_stack_poll_video_event(self.stack, &raw mut event) };
            assert_eq!(status, SipralStatus::Ok, "{}", last_error_text());
            match event.change {
                0 => break,
                STARTED => {
                    if self.media == SIPRAL_HANDLE_NONE {
                        self.attach_audio();
                    }
                    let status =
                        unsafe { sipral_call_video(self.stack, self.call, &raw mut self.video) };
                    assert_eq!(status, SipralStatus::Ok, "{}", last_error_text());
                    if self.carried {
                        let attached = self.attach(&self.film);
                        assert_eq!(attached, SipralStatus::Ok, "{}", last_error_text());
                    }
                }
                ENDED => self.release(),
                _ => {}
            }
            self.changes.push(event.change);
        }
        while self.video != SIPRAL_HANDLE_NONE {
            let mut room = vec![0_u8; 1 << 20];
            let mut news = SipralVideoFrame {
                size: size_of::<SipralVideoFrame>(),
                data: room.as_mut_ptr(),
                capacity: room.len(),
                // Safety: integers
                ..unsafe { std::mem::zeroed() }
            };
            if unsafe { sipral_video_next(self.video, &raw mut news) } != SipralStatus::Ok {
                // over, which the next event says
                break;
            }
            if news.kind == SipralVideoNews::None as u32 {
                break;
            } else if news.kind == SipralVideoNews::Frame as u32 {
                room.truncate(news.len);
                self.pictures.push(room);
            } else if news.kind == SipralVideoNews::KeyframeRequested as u32 {
                self.asked += 1;
            }
        }
    }

    fn release(&mut self) {
        let video = std::mem::replace(&mut self.video, SIPRAL_HANDLE_NONE);
        assert_eq!(unsafe { sipral_video_release(video) }, SipralStatus::Ok);
    }

    fn send(&self, picture: &[u8]) {
        let sent = unsafe {
            sipral_video_send_frame(
                self.video,
                picture.as_ptr(),
                picture.len(),
                self.now(),
                ptr::null_mut(),
            )
        };
        assert_eq!(sent, SipralStatus::Ok, "{}", last_error_text());
    }

    fn statistics(&self) -> SipralVideoStats {
        let mut counted = SipralVideoStats {
            size: size_of::<SipralVideoStats>(),
            // Safety: integers
            ..unsafe { std::mem::zeroed() }
        };
        let status = unsafe { sipral_video_statistics(self.video, &raw mut counted) };
        assert_eq!(status, SipralStatus::Ok, "{}", last_error_text());
        counted
    }

    /// Whether the video has its path and takes frames.
    #[cfg(all(feature = "stun", feature = "ice"))]
    fn sending(&self) -> bool {
        let mut info = SipralVideoInfo {
            size: size_of::<SipralVideoInfo>(),
            // Safety: integers
            ..unsafe { std::mem::zeroed() }
        };
        let status = unsafe { sipral_video_info(self.video, &raw mut info) };
        assert_eq!(status, SipralStatus::Ok, "{}", last_error_text());
        info.sending == 1
    }

    /// Call the phone at `at` with video.
    fn call(&mut self, at: &str) {
        assert_eq!(self.place(at), SipralStatus::Ok, "{}", last_error_text());
    }

    fn place(&mut self, at: &str) -> SipralStatus {
        let mut placing = managed_config();
        let target = format!("sip:phone@{at}");
        (placing.target, placing.target_len) = text(&target);
        (placing.destination, placing.destination_len) = text(at);
        (placing.media_address, placing.media_address_len) = text(&self.audio);
        let video = filmed(&self.film);
        unsafe {
            sipral_call_place_with_video(
                self.stack,
                self.account,
                &raw const placing,
                &raw const video,
                &raw mut self.call,
                self.now(),
            )
        }
    }

    fn hang_up(&self) {
        assert_eq!(
            unsafe { sipral_call_hangup(self.stack, self.call, self.now()) },
            SipralStatus::Ok,
            "{}",
            last_error_text()
        );
    }
}

impl Drop for Phone {
    fn drop(&mut self) {
        if self.media != SIPRAL_HANDLE_NONE {
            let _ = unsafe { sipral_media_release(self.media) };
        }
        let _ = unsafe { sipral_stack_destroy(self.stack) };
    }
}

/// H.264 alone at `address`, for the same reason as the one audio codec.
fn filmed(address: &str) -> SipralVideoConfig {
    let (address, address_len) = text(address);
    let (codecs, codecs_len) = text("H264");
    SipralVideoConfig {
        size: size_of::<SipralVideoConfig>(),
        address,
        address_len,
        codecs,
        codecs_len,
        h264_profile_level_id: 0,
        h264_input: 0,
        direction: 0,
        reserved: 0,
    }
}

/// An H.264 keyframe of `len` bytes that begin with `mark`, its parameter sets in front.
fn picture(mark: u8, len: usize) -> Vec<u8> {
    let mut frame = vec![0, 0, 0, 1, 0x67, 0x42, 0xe0, 0x1f];
    frame.extend_from_slice(&[0, 0, 0, 1, 0x68, 0xce, 0x06, 0xe2]);
    frame.extend_from_slice(&[0, 0, 0, 1, 0x65]);
    frame.push(mark);
    frame.extend((1..len).map(|at| u8::try_from(at % 250 + 3).unwrap()));
    frame
}

/// Serve both ends until `done`, fifteen seconds at most.
fn both(alice: &mut Phone, bob: &mut Phone, what: &str, done: impl Fn(&Phone, &Phone) -> bool) {
    let deadline = Instant::now() + Duration::from_secs(15);
    while !done(alice, bob) {
        assert!(
            Instant::now() < deadline,
            "{what}: not in fifteen seconds; {:?} {:?}",
            alice.changes,
            bob.changes
        );
        alice.serve(2);
        bob.serve(2);
    }
}

/// `alice` calls `bob`, who answers with video, and both videos start.
fn connected(alice: &mut Phone, bob: &mut Phone) {
    alice.call(&bob.at);
    answered(alice, bob);
    both(
        alice,
        bob,
        "the video started and wants pictures",
        |a, b| {
            a.changes.contains(&STARTED)
                && b.changes.contains(&STARTED)
                && a.asked > 0
                && b.asked > 0
        },
    );
}

/// `bob` answers the call of `alice` with video.
fn answered(alice: &mut Phone, bob: &mut Phone) {
    both(alice, bob, "the call arrived", |_, bob| {
        bob.observed
            .kinds()
            .contains(&SipralEventKind::IncomingCall)
    });
    bob.call = called(&bob.observed);
    let mut answering = ring_media_config();
    (answering.media_address, answering.media_address_len) = text(&bob.audio);
    let video = filmed(&bob.film);
    let status = unsafe {
        sipral_call_answer_with_video(
            bob.stack,
            bob.call,
            &raw const answering,
            &raw const video,
            bob.now(),
        )
    };
    assert_eq!(status, SipralStatus::Ok, "{}", last_error_text());
}

/// A picture of `mark` goes from `alice` to `bob` and one back.
fn crosses(alice: &mut Phone, bob: &mut Phone, mark: u8) {
    let (there, back) = (picture(mark, 3_000), picture(mark | 0x80, 3_000));
    alice.send(&there);
    bob.send(&back);
    both(alice, bob, "a picture both ways", |a, b| {
        a.pictures.contains(&back) && b.pictures.contains(&there)
    });
}

/// Whether nothing is bound at `address` or at the port after it.
fn free(address: &str) -> bool {
    let at: SocketAddr = address.parse().unwrap();
    UdpSocket::bind(at).is_ok() && UdpSocket::bind((at.ip(), at.port() + 1)).is_ok()
}

#[test]
fn a_film_crosses_both_ways_with_its_reports_and_requests_on_a_port_of_their_own() {
    let (mut alice, mut bob) = (Phone::new(), Phone::new());
    for phone in [&alice, &bob] {
        // so that RTCP has the port after the video's, which the system had to leave free
        let mut settings = SipralStackSettings {
            size: size_of::<SipralStackSettings>(),
            // Safety: integers
            ..unsafe { std::mem::zeroed() }
        };
        let status = unsafe { sipral_stack_settings(phone.stack, &raw mut settings) };
        assert_eq!(status, SipralStatus::Ok, "{}", last_error_text());
        assert_eq!(settings.offer_rtcp_mux, SipralToggle::Off as u32);
        assert_eq!(settings.rtp_port_min, 0);
    }
    connected(&mut alice, &mut bob);
    for mark in 1..6 {
        crosses(&mut alice, &mut bob, mark);
    }

    let asked = alice.asked;
    let status = unsafe { sipral_video_request_keyframe(bob.video, bob.now()) };
    assert_eq!(status, SipralStatus::Ok, "{}", last_error_text());
    both(&mut alice, &mut bob, "a keyframe asked for", |alice, _| {
        alice.asked > asked
    });
    crosses(&mut alice, &mut bob, 6);
    both(&mut alice, &mut bob, "reports both ways", |alice, bob| {
        alice.statistics().has_far_lost == 1 && bob.statistics().has_far_lost == 1
    });

    let films = [alice.film.clone(), bob.film.clone()];
    alice.hang_up();
    both(&mut alice, &mut bob, "both ends' sockets closed", |_, _| {
        films.iter().all(|film| free(film))
    });
}

/// The packets of a keyframe leave faster than a loop kept busy elsewhere reads them: they wait for
/// it, all of them.
#[test]
fn a_large_picture_that_comes_while_the_loop_is_away_is_there_whole() {
    let (mut alice, mut bob) = (Phone::new(), Phone::new());
    connected(&mut alice, &mut bob);
    crosses(&mut alice, &mut bob, 1);
    for phone in [&alice, &bob] {
        let status = unsafe { sipral_video_set_bit_rate(phone.video, 50_000_000, phone.now()) };
        assert_eq!(status, SipralStatus::Ok, "{}", last_error_text());
    }
    let large = picture(2, 700_000);
    let before = alice.statistics().packets_sent;
    let mut packets = 0;
    let sent = unsafe {
        sipral_video_send_frame(
            alice.video,
            large.as_ptr(),
            large.len(),
            alice.now(),
            &raw mut packets,
        )
    };
    assert_eq!(sent, SipralStatus::Ok, "{}", last_error_text());
    assert!(packets > 500, "{packets}");
    let deadline = Instant::now() + Duration::from_secs(15);
    while alice.statistics().packets_sent < before + u64::from(packets) {
        assert!(Instant::now() < deadline, "the picture never left");
        alice.serve(2);
    }
    both(&mut alice, &mut bob, "the picture whole", |_, bob| {
        bob.pictures.contains(&large)
    });
    assert_eq!(bob.statistics().packets_lost, 0);
}

/// A socket is asked for when a call is answered, on the thread that draws the screen.
#[test]
fn a_media_socket_is_opened_and_closed_while_the_loop_waits() {
    let phone = Phone::new();
    let over = Arc::new(std::sync::atomic::AtomicBool::new(false));
    let (stack, origin, still) = (phone.stack, phone.origin, Arc::clone(&over));
    let looping = thread::spawn(move || {
        while !still.load(Ordering::SeqCst) {
            let status = unsafe { sipral_network_run(stack, now(origin), 60_000) };
            assert_eq!(status, SipralStatus::Ok, "{}", last_error_text());
        }
    });
    let mut waited = Vec::new();
    for _ in 0..10 {
        let since = Instant::now();
        let at = media_socket(stack).unwrap();
        let closed = unsafe { sipral_network_media_close(stack, at.as_ptr().cast(), at.len()) };
        assert_eq!(closed, SipralStatus::Ok, "{}", last_error_text());
        waited.push(since.elapsed());
    }
    over.store(true, Ordering::SeqCst);
    looping.join().unwrap();
    waited.sort_unstable();
    // the loop waits for up to a second; two may meet a busy machine
    let slow = waited[waited.len() - 3];
    assert!(slow < Duration::from_millis(100), "{waited:?}");
}

/// The loop of the sender waits up to a second at a time, on a thread of its own, with nothing to
/// do between two pictures but its RTCP.
#[test]
fn a_picture_handed_in_while_the_loop_waits_leaves_at_once() {
    const PICTURES: u8 = 20;
    const EVERY: Duration = Duration::from_millis(100);
    let (mut alice, mut bob) = (Phone::new(), Phone::new());
    connected(&mut alice, &mut bob);
    crosses(&mut alice, &mut bob, 1);
    let over = Arc::new(std::sync::atomic::AtomicBool::new(false));
    let (stack, origin, still) = (alice.stack, alice.origin, Arc::clone(&over));
    let looping = thread::spawn(move || {
        while !still.load(Ordering::SeqCst) {
            let status = unsafe { sipral_network_run(stack, now(origin), 60_000) };
            assert_eq!(status, SipralStatus::Ok, "{}", last_error_text());
        }
    });
    let mut waited = Vec::new();
    for mark in 2..2 + PICTURES {
        let shown = picture(mark, 3_000);
        let since = Instant::now();
        alice.send(&shown);
        while !bob.pictures.contains(&shown) {
            assert!(since.elapsed() < Duration::from_secs(15), "picture {mark}");
            bob.serve(1_000);
        }
        waited.push(since.elapsed());
        // the next one comes when a camera would give it, the loop long done with this one
        while let Some(left) = EVERY.checked_sub(since.elapsed()) {
            bob.serve(u32::try_from(left.as_millis()).unwrap().max(1));
        }
    }
    over.store(true, Ordering::SeqCst);
    looping.join().unwrap();
    waited.sort_unstable();
    // three packets, paced over a few milliseconds; two may meet a busy machine
    let slow = waited[waited.len() - 3];
    assert!(slow < Duration::from_millis(100), "{waited:?}");
}

#[test]
fn a_video_taken_out_gives_its_ports_back_at_once_and_one_added_later_runs() {
    let ports = free_pair();
    // room for the audio and one video
    let mut alice = Phone::with("127.0.0.1", |settings| {
        settings.rtp_port_min = ports;
        settings.rtp_port_max = ports + 3;
    });
    let mut bob = Phone::new();
    connected(&mut alice, &mut bob);
    crosses(&mut alice, &mut bob, 1);
    assert_eq!(
        media_socket(alice.stack).unwrap_err().0,
        SipralStatus::Exhausted
    );

    let gone = [alice.film.clone(), bob.film.clone()];
    let status = unsafe { sipral_call_remove_video(alice.stack, alice.call, alice.now()) };
    assert_eq!(status, SipralStatus::Ok, "{}", last_error_text());
    both(&mut alice, &mut bob, "the video over", |a, b| {
        a.changes.contains(&ENDED) && b.changes.contains(&ENDED)
    });
    // the port came back with the video, and is not given back again with its socket
    let mut again = 0;
    let reserve =
        |port: &mut u32| unsafe { crate::ports::sipral_stack_rtp_port_reserve(alice.stack, port) };
    assert_eq!(
        reserve(&mut again),
        SipralStatus::Ok,
        "{}",
        last_error_text()
    );
    assert!(gone[0].ends_with(&format!(":{again}")), "{again}");
    both(&mut alice, &mut bob, "its sockets closed", |_, _| {
        gone.iter().all(|film| free(film))
    });
    let reserve =
        |port: &mut u32| unsafe { crate::ports::sipral_stack_rtp_port_reserve(alice.stack, port) };
    assert_eq!(reserve(&mut 0), SipralStatus::Exhausted);
    let status = unsafe { crate::ports::sipral_stack_rtp_port_release(alice.stack, again) };
    assert_eq!(status, SipralStatus::Ok, "{}", last_error_text());
    assert!(
        !alice.observed.kinds().contains(&SipralEventKind::CallEnded),
        "the call went on without it"
    );

    // the pair is there for the next one
    alice.film = media_socket(alice.stack).unwrap();
    assert_eq!(alice.film, gone[0]);
    bob.film = media_socket(bob.stack).unwrap();
    for phone in [&mut alice, &mut bob] {
        phone.changes.clear();
    }
    let added = |phone: &Phone| {
        let video = filmed(&phone.film);
        unsafe { sipral_call_add_video(phone.stack, phone.call, &raw const video, phone.now()) }
    };
    assert_eq!(added(&alice), SipralStatus::Ok, "{}", last_error_text());
    both(&mut alice, &mut bob, "the video offered", |_, bob| {
        bob.changes.contains(&(SipralVideoChange::Offered as u32))
    });
    let deadline = Instant::now() + Duration::from_secs(15);
    // refused while the far end's change is still being answered
    while added(&bob) != SipralStatus::Ok {
        assert!(Instant::now() < deadline, "{}", last_error_text());
        alice.serve(2);
        bob.serve(2);
    }
    both(&mut alice, &mut bob, "the video back", |a, b| {
        a.changes.contains(&STARTED) && b.changes.contains(&STARTED)
    });
    crosses(&mut alice, &mut bob, 2);
}

#[test]
fn a_video_that_moves_is_carried_on_both_sockets_until_the_old_one_is_done_with() {
    let (mut alice, mut bob) = (Phone::new(), Phone::new());
    connected(&mut alice, &mut bob);
    crosses(&mut alice, &mut bob, 1);
    let old = alice.film.clone();
    let new = media_socket(alice.stack).unwrap();
    let (address, len) = text(&new);
    let moved =
        unsafe { sipral_call_move_video(alice.stack, alice.call, address, len, ptr::null(), 0) };
    assert_eq!(moved, SipralStatus::Ok, "{}", last_error_text());
    assert_eq!(
        alice.attach(&new),
        SipralStatus::Ok,
        "{}",
        last_error_text()
    );
    // the far end knows nothing of it yet
    let late = picture(2, 3_000);
    bob.send(&late);
    both(
        &mut alice,
        &mut bob,
        "a picture to the old socket",
        |a, _| a.pictures.contains(&late),
    );
    assert!(!free(&old), "closed while pictures came to it");

    let changed = |phone: &Phone| {
        phone
            .observed
            .kinds()
            .contains(&SipralEventKind::SessionChanged)
    };
    assert_eq!(
        readdress(alice.stack, alice.call, &alice.audio, alice.now()),
        SipralStatus::Ok,
        "{}",
        last_error_text()
    );
    both(&mut alice, &mut bob, "the move agreed", |a, b| {
        changed(a) && changed(b)
    });
    both(&mut alice, &mut bob, "the old socket closed", |_, _| {
        free(&old)
    });
    for mark in 3..6 {
        crosses(&mut alice, &mut bob, mark);
    }
    assert!(!free(&new));
    alice.hang_up();
    both(&mut alice, &mut bob, "the new socket closed", |_, _| {
        free(&new)
    });
}

#[test]
fn a_video_is_attached_only_to_a_socket_of_its_own_while_it_runs() {
    let (mut alice, mut bob) = (Phone::new(), Phone::new());
    connected(&mut alice, &mut bob);
    assert_eq!(alice.attach("127.0.0.1:9"), SipralStatus::InvalidArgument);

    let audio = alice.audio.clone();
    assert_eq!(alice.attach(&audio), SipralStatus::InvalidArgument);
    assert!(last_error_text().contains("audio"), "{}", last_error_text());

    // for a move that is not made: it goes with the call all the same
    let unused = media_socket(alice.stack).unwrap();
    assert_eq!(
        alice.attach(&unused),
        SipralStatus::Ok,
        "{}",
        last_error_text()
    );
    let spare = media_socket(alice.stack).unwrap();
    alice.hang_up();
    // the callback of the call's end closed what carried it
    both(&mut alice, &mut bob, "hung up", |a, _| {
        a.observed.kinds().contains(&SipralEventKind::CallEnded) && free(&unused)
    });
    assert_eq!(alice.attach(&spare), SipralStatus::WrongState);
}

/// A far end written out here: a SIP socket, and a pair for its video.
struct Wire {
    sip: UdpSocket,
    rtp: UdpSocket,
    control: UdpSocket,
}

impl Wire {
    fn new() -> Self {
        let port = u16::try_from(free_pair()).unwrap();
        let [sip, rtp, control] = [0, port, port + 1].map(|port| {
            let socket = UdpSocket::bind(("127.0.0.1", port)).unwrap();
            socket
                .set_read_timeout(Some(Duration::from_secs(15)))
                .unwrap();
            socket
        });
        Self { sip, rtp, control }
    }

    /// The next request of `method`, or response of that code. Others are left unanswered.
    fn request(&self, method: &str) -> (String, String, SocketAddr) {
        let mut buffer = vec![0_u8; 65_535];
        loop {
            let (read, from) = self.sip.recv_from(&mut buffer).expect(method);
            let (head, body, _) = framed(&buffer[..read]).unwrap();
            if head.starts_with(method) {
                return (head, body, from);
            }
        }
    }

    /// 200 to `head`, with `video` behind the audio's line.
    fn accept(&self, head: &str, from: SocketAddr, video: &str) {
        let own = self.sip.local_addr().unwrap();
        // the audio goes nowhere
        let mut response = answer(head, "", own, "127.0.0.1:9".parse().unwrap(), 1).unwrap();
        if !video.is_empty() {
            let port = self.rtp.local_addr().unwrap().port();
            let line = format!(
                "m=video {port} RTP/AVP 97\r\na=rtpmap:97 H264/90000\r\n\
                 a=fmtp:97 profile-level-id=42e01f;packetization-mode=1\r\n{video}"
            );
            let (head, body, _) = framed(response.as_bytes()).unwrap();
            let body = body + &line;
            response = head
                .split("\r\n")
                .map(|line| match line.strip_prefix("Content-Length:") {
                    Some(_) => format!("Content-Length: {}\r\n", body.len()),
                    None => format!("{}\r\n", line.replace(";transport=tls", "")),
                })
                .collect::<String>()
                + "\r\n"
                + &body;
        }
        self.sip.send_to(response.as_bytes(), from).unwrap();
    }

    /// `phone` calls, and its video starts, with `video` as the answer's attributes.
    fn answered(&self, phone: &mut Phone, video: &str) {
        phone.call(&self.sip.local_addr().unwrap().to_string());
        phone.serve(0);
        let (head, _, from) = self.request("INVITE");
        self.accept(&head, from, video);
        let deadline = Instant::now() + Duration::from_secs(15);
        while phone.asked == 0 {
            assert!(Instant::now() < deadline, "{:?}", phone.changes);
            phone.serve(2);
        }
        self.request("ACK");
    }
}

/// The packets that come to `socket` until one `is` what is looked for, and where that came from.
fn heard(socket: &UdpSocket, what: &str, mut is: impl FnMut(&[u8]) -> bool) -> SocketAddr {
    let mut buffer = [0_u8; 2_048];
    loop {
        let (read, from) = socket.recv_from(&mut buffer).expect(what);
        if is(&buffer[..read]) {
            return from;
        }
    }
}

/// Whether a compound RTCP packet holds one of type `kind`.
fn compound_holds(mut compound: &[u8], kind: u8) -> bool {
    while let [_, found, high, low, ..] = *compound {
        if found == kind {
            return true;
        }
        let len = 4 * (usize::from(u16::from_be_bytes([high, low])) + 1);
        compound = compound.get(len..).unwrap_or_default();
    }
    false
}

#[test]
fn rtcp_leaves_from_and_arrives_on_the_port_after_the_videos_to_the_last_goodbye() {
    let wire = Wire::new();
    let mut phone = Phone::new();
    wire.answered(&mut phone, "a=rtcp-fb:97 nack pli\r\n");
    let film: SocketAddr = phone.film.parse().unwrap();
    let control = SocketAddr::new(film.ip(), film.port() + 1);

    phone.send(&picture(1, 100));
    phone.serve(0);
    let mut first = [0_u8; 12];
    let from = heard(&wire.rtp, "a picture", |packet| {
        first.copy_from_slice(&packet[..12]);
        packet[1] & 0x7f == 97
    });
    assert_eq!(from, film);

    // a PLI (RFC 4585 §6.3.1), from the port and to the port RTCP has
    let asked = phone.asked;
    let mut pli = vec![0x81, 206, 0, 2, 1, 2, 3, 4];
    pli.extend_from_slice(&first[8..]);
    wire.control.send_to(&pli, control).unwrap();
    let deadline = Instant::now() + Duration::from_secs(15);
    while phone.asked == asked {
        assert!(
            Instant::now() < deadline,
            "the keyframe was never asked for"
        );
        phone.serve(2);
    }

    let film_closed = phone.film.clone();
    phone.hang_up();
    phone.serve(0);
    let from = heard(&wire.control, "the goodbye", |packet| {
        compound_holds(packet, 203)
    });
    assert_eq!(from, control);
    let deadline = Instant::now() + Duration::from_secs(15);
    while !free(&film_closed) {
        assert!(Instant::now() < deadline, "the sockets stayed open");
        phone.serve(2);
    }
}

/// A far end that takes keyframe requests by SIP alone (RFC 5168): the stack has the request to
/// send, which the video knows and the stack's own deadline does not say. The time to ask again
/// comes between two runs of the loop, the application busy elsewhere.
#[test]
fn a_keyframe_asked_for_by_sip_does_not_wait_for_the_stacks_own_time() {
    // on some calls the stack is due soon for the audio's reports, at a random time, and hides it
    for _ in 0..5 {
        ask_after_an_absence();
    }
}

fn ask_after_an_absence() {
    let wire = Wire::new();
    let mut phone = Phone::new();
    wire.answered(&mut phone, "a=sendrecv\r\n");
    let film: SocketAddr = phone.film.parse().unwrap();
    let give = |sequence: u8| {
        let mut packet = vec![0x80, 97, 0, sequence, 0, 0, 0, 1, 9, 9, 9, 9];
        packet.extend_from_slice(&[0x67, 0x42, 0xe0, 0x1f]);
        wire.rtp.send_to(&packet, film).unwrap();
    };
    // two in a row are a source (RFC 3550 §A.1), and the third never comes
    for sequence in [1, 2, 4] {
        give(sequence);
    }
    let deadline = Instant::now() + Duration::from_secs(15);
    while phone.statistics().keyframes_needed == 0 {
        assert!(Instant::now() < deadline, "nothing was missed");
        phone.serve(2);
    }
    phone.serve(0);
    let (head, _, from) = wire.request("INFO");
    wire.accept(&head, from, "");
    // nor the fifth: noticed now, given up on after the jump
    give(6);
    while phone.statistics().packets_received < 4 {
        assert!(Instant::now() < deadline, "nothing came");
        phone.serve(2);
    }
    // a second between two requests, and no more: the stack's own next deadline is not here yet
    phone.origin -= Duration::from_millis(1_010);
    let since = Instant::now();
    phone.serve(60_000);
    let (_, body, _) = wire.request("INFO");
    let waited = since.elapsed();
    assert!(body.contains("picture_fast_update"), "{body}");
    assert!(waited < Duration::from_millis(500), "{waited:?}");
}

/// A video that has no path but the relay of its socket, over TCP: the far end takes and gives
/// nothing that does not go through the relay.
#[cfg(all(feature = "stun", feature = "ice"))]
mod relay {
    use std::net::TcpStream;

    use sipral_nat::stun::{AttributeType, Class, Message, MessageBuilder, TransactionId};
    use sipral_nat::turn::{ChannelData, ChannelNumber, StreamFraming, Transport, method};

    use super::super::relayed::{success, xored};
    use super::*;
    use crate::media::SipralIce;
    use crate::nat::SipralNat;
    use crate::video::{SipralVideoPacket, sipral_video_poll_transmit, sipral_video_receive};

    /// What the TURN server did.
    #[derive(Default)]
    struct Served {
        /// Where its relays are, in the order they were asked for.
        relays: Vec<SocketAddr>,
        /// Those given back, with a Refresh of lifetime zero (RFC 8656 §8).
        given_back: Vec<SocketAddr>,
        /// Those whose connection the client then closed.
        closed: Vec<SocketAddr>,
    }

    /// An address of this machine's that ICE may use, which loopback is not (RFC 8445 §5.1.1.1).
    /// Nothing is sent to find it, and what goes to it stays on the machine.
    fn own_address() -> String {
        let socket = UdpSocket::bind("0.0.0.0:0").unwrap();
        socket
            .connect("192.0.2.1:9")
            .expect("ICE needs an address other than loopback, and this machine has none");
        socket.local_addr().unwrap().ip().to_string()
    }

    /// The address in an XOR-PEER-ADDRESS (RFC 8656 §18.3), IPv4.
    fn peer_in(message: &Message<'_>) -> SocketAddr {
        let value = message.find(AttributeType::XOR_PEER_ADDRESS).unwrap();
        let cookie = 0x2112_a442_u32.to_be_bytes();
        let port = u16::from_be_bytes([value[2] ^ cookie[0], value[3] ^ cookie[1]]);
        let ip: [u8; 4] = std::array::from_fn(|at| value[4 + at] ^ cookie[at]);
        SocketAddr::from((ip, port))
    }

    /// A TURN server over TCP at `host` that relays.
    fn relaying_server(host: &str) -> (SocketAddr, Arc<Mutex<Served>>) {
        let listener = TcpListener::bind((host, 0)).unwrap();
        let address = listener.local_addr().unwrap();
        let served = Arc::new(Mutex::new(Served::default()));
        let noted = Arc::clone(&served);
        thread::spawn(move || {
            for stream in listener.incoming().flatten() {
                let noted = Arc::clone(&noted);
                thread::spawn(move || serve(stream, &noted));
            }
        });
        (address, served)
    }

    /// One allocation, on the connection it was asked for on.
    fn serve(mut stream: TcpStream, served: &Mutex<Served>) {
        let client = stream.peer_addr().unwrap();
        let relay = UdpSocket::bind((stream.local_addr().unwrap().ip(), 0)).unwrap();
        let relayed = relay.local_addr().unwrap();
        let channels: Arc<Mutex<Vec<(ChannelNumber, SocketAddr)>>> = Arc::default();
        // both threads write whole messages
        let writing = Arc::new(Mutex::new(stream.try_clone().unwrap()));
        {
            let relay = relay.try_clone().unwrap();
            let (channels, writing) = (Arc::clone(&channels), Arc::clone(&writing));
            thread::spawn(move || {
                let mut buffer = [0_u8; 2_048];
                while let Ok((read, from)) = relay.recv_from(&mut buffer) {
                    let channel = channels
                        .lock()
                        .unwrap()
                        .iter()
                        .find(|(_, peer)| *peer == from)
                        .map(|(number, _)| *number);
                    let mut wrapped = Vec::new();
                    if let Some(number) = channel {
                        ChannelData::encode(number, &buffer[..read], Transport::Tcp, &mut wrapped)
                            .unwrap();
                    } else {
                        let id = TransactionId::new([7; 12]);
                        let mut data = MessageBuilder::new(Class::Indication, method::DATA, id);
                        data.add_xor_address(AttributeType::XOR_PEER_ADDRESS, from)
                            .unwrap();
                        data.add(AttributeType::DATA, &buffer[..read]).unwrap();
                        wrapped = data.finish();
                    }
                    if writing.lock().unwrap().write_all(&wrapped).is_err() {
                        return;
                    }
                }
            });
        }
        let mut framing = StreamFraming::default();
        let mut chunk = [0_u8; 4_096];
        while let Ok(read @ 1..) = stream.read(&mut chunk) {
            framing.push(&chunk[..read]);
            while let Some(whole) = framing.next_frame().unwrap() {
                if let Ok(data) = ChannelData::parse_frame(whole) {
                    let channels = channels.lock().unwrap();
                    let bound = channels.iter().find(|(of, _)| *of == data.channel());
                    let _ = relay.send_to(data.data(), bound.unwrap().1);
                    continue;
                }
                let message = Message::parse(whole).unwrap();
                if message.class() == Class::Indication {
                    if message.method() == method::SEND {
                        let data = message.find(AttributeType::DATA).unwrap();
                        let _ = relay.send_to(data, peer_in(&message));
                    }
                    continue;
                }
                let asked = message.find(AttributeType::LIFETIME);
                let mut body = Vec::new();
                if message.method() == method::ALLOCATE {
                    served.lock().unwrap().relays.push(relayed);
                    body.extend(xored(0x0016, relayed));
                    body.extend(xored(0x0020, client));
                }
                if message.method() == method::CHANNEL_BIND {
                    let number = message.find(AttributeType::CHANNEL_NUMBER).unwrap();
                    let number = u16::from_be_bytes([number[0], number[1]]);
                    let bound = (ChannelNumber::new(number).unwrap(), peer_in(&message));
                    channels.lock().unwrap().push(bound);
                }
                if message.method() == method::ALLOCATE || message.method() == method::REFRESH {
                    if asked == Some(&[0; 4]) {
                        served.lock().unwrap().given_back.push(relayed);
                    }
                    body.extend_from_slice(&[0x00, 0x0d, 0x00, 0x04]);
                    body.extend_from_slice(asked.unwrap_or(&600_u32.to_be_bytes()));
                }
                let method = u16::from_be_bytes([whole[0], whole[1]]);
                let answer = success(whole, method, &body);
                let _ = writing.lock().unwrap().write_all(&answer);
            }
        }
        served.lock().unwrap().closed.push(relayed);
    }

    /// Have `settings` offer ICE, with a relay at `turn` over `protocol`.
    fn over_ice(
        settings: &mut SipralStackConfig,
        stun: &str,
        turn: &str,
        protocol: SipralTransport,
    ) {
        settings.ice = SipralIce::Offered as u32;
        settings.nat = SipralNat::Stun as u32;
        (settings.stun_server, settings.stun_server_len) = text(stun);
        (settings.turn_server, settings.turn_server_len) = text(turn);
        (settings.turn_username, settings.turn_username_len) = text("alice");
        (settings.turn_password, settings.turn_password_len) = text("correct horse");
        settings.turn_transport = protocol as u32;
    }

    /// `asked` of `phone` once a turn has named its sockets to the stack, and again while it is
    /// refused because the servers' answers about them have not all come.
    fn once_known(phone: &mut Phone, mut asked: impl FnMut(&mut Phone) -> SipralStatus) {
        let deadline = Instant::now() + Duration::from_secs(15);
        loop {
            phone.serve(2);
            let status = asked(phone);
            if status == SipralStatus::Ok {
                return;
            }
            assert_eq!(status, SipralStatus::WrongState, "{}", last_error_text());
            assert!(Instant::now() < deadline, "{}", last_error_text());
        }
    }

    /// Send what `phone`'s video has for the relay on `film`, a socket of the test's, and hand it
    /// what came from there. Everything else is lost.
    fn through_the_relay(phone: &Phone, film: &UdpSocket, relays: &[SocketAddr]) {
        if phone.video == SIPRAL_HANDLE_NONE {
            return;
        }
        let mut buffer = [0_u8; 2_048];
        while let Ok((read, from)) = film.recv_from(&mut buffer) {
            if !relays.contains(&from) {
                continue;
            }
            let from = from.to_string();
            let (from, from_len) = text(&from);
            let status = unsafe {
                sipral_video_receive(
                    phone.video,
                    buffer.as_ptr(),
                    read,
                    from,
                    from_len,
                    phone.now(),
                    ptr::null_mut(),
                )
            };
            assert_eq!(status, SipralStatus::Ok, "{}", last_error_text());
        }
        loop {
            let mut destination = [0 as c_char; SIPRAL_ADDRESS_BYTES];
            let mut polled = SipralVideoPacket {
                size: size_of::<SipralVideoPacket>(),
                data: buffer.as_mut_ptr(),
                capacity: buffer.len(),
                destination: destination.as_mut_ptr(),
                destination_capacity: destination.len(),
                // Safety: integers
                ..unsafe { std::mem::zeroed() }
            };
            let status =
                unsafe { sipral_video_poll_transmit(phone.video, phone.now(), &raw mut polled) };
            if status != SipralStatus::Ok || polled.len == 0 {
                return;
            }
            // `written` counts the terminator
            let to = written(&destination, polled.destination_len + 1);
            let to: SocketAddr = to.parse().unwrap();
            if relays.contains(&to) {
                film.send_to(&buffer[..polled.len], to).unwrap();
            }
        }
    }

    #[test]
    fn a_video_with_no_other_path_crosses_the_relay_and_gives_it_back_on_its_connection() {
        let host = own_address();
        let (turn, served) = relaying_server(&host);
        let (stun, turn) = (granting_server(&host).0.to_string(), turn.to_string());
        let mut alice = Phone::with(&host, |settings| {
            over_ice(settings, &stun, &turn, SipralTransport::Tcp);
        });
        let mut bob = Phone::with(&host, |settings| settings.ice = SipralIce::Offered as u32);
        let film = UdpSocket::bind((host.as_str(), 0)).unwrap();
        film.set_nonblocking(true).unwrap();
        bob.film = film.local_addr().unwrap().to_string();
        bob.carried = false;

        let relays = || served.lock().unwrap().relays.clone();
        both(&mut alice, &mut bob, "a relay for each socket", |_, _| {
            relays().len() == 2
        });
        let relays = relays();
        once_known(&mut alice, |alice| alice.place(&bob.at));
        answered(&mut alice, &mut bob);
        let mut carry = |what: &str, done: &dyn Fn(&Phone, &Phone) -> bool| {
            let deadline = Instant::now() + Duration::from_secs(15);
            while !done(&alice, &bob) {
                assert!(Instant::now() < deadline, "{what}");
                alice.serve(2);
                bob.serve(2);
                through_the_relay(&bob, &film, &relays);
            }
        };
        carry("the video ready through the relay", &|alice, bob| {
            alice.asked > 0 && bob.asked > 0
        });
        let (there, back) = (picture(1, 6_000), picture(2, 6_000));
        let sent = std::cell::Cell::new(false);
        carry("a picture both ways through the relay", &|alice, bob| {
            if !sent.replace(true) {
                alice.send(&there);
                bob.send(&back);
            }
            alice.pictures.contains(&back) && bob.pictures.contains(&there)
        });
        assert!(served.lock().unwrap().given_back.is_empty());

        let old = alice.film.clone();
        let status = unsafe { sipral_call_remove_video(alice.stack, alice.call, alice.now()) };
        assert_eq!(status, SipralStatus::Ok, "{}", last_error_text());
        both(&mut alice, &mut bob, "the relay given back", |_, _| {
            let served = served.lock().unwrap();
            served.given_back.len() == 1 && served.closed == served.given_back && free(&old)
        });
        assert!(!alice.observed.kinds().contains(&SipralEventKind::CallEnded));
    }

    /// A STUN and TURN server over UDP at `host`, and the sockets whose relays were given back. It
    /// sees each socket where it is, so that an offer has no candidate for it and fits a datagram,
    /// and relays nothing.
    fn granting_server(host: &str) -> (SocketAddr, Arc<Mutex<Vec<SocketAddr>>>) {
        let socket = UdpSocket::bind((host, 0)).unwrap();
        let address = socket.local_addr().unwrap();
        let given_back: Arc<Mutex<Vec<SocketAddr>>> = Arc::default();
        let noted = Arc::clone(&given_back);
        thread::spawn(move || {
            let mut buffer = [0_u8; 2_048];
            while let Ok((read, from)) = socket.recv_from(&mut buffer) {
                let Ok(message) = Message::parse(&buffer[..read]) else {
                    continue;
                };
                if message.class() != Class::Request {
                    continue;
                }
                let asked = message.find(AttributeType::LIFETIME);
                if asked == Some(&[0; 4]) {
                    noted.lock().unwrap().push(from);
                }
                // one relay for each socket, at an address of nobody's
                let mut body = xored(0x0016, SocketAddr::from(([198, 51, 100, 9], from.port())));
                body.extend(xored(0x0020, from));
                body.extend_from_slice(&[0x00, 0x0d, 0x00, 0x04]);
                body.extend_from_slice(asked.unwrap_or(&600_u32.to_be_bytes()));
                let method = u16::from_be_bytes([buffer[0], buffer[1]]);
                let _ = socket.send_to(&success(&buffer[..read], method, &body), from);
            }
        });
        (address, given_back)
    }

    /// The server's answer comes to a socket the video has left, and is the stack's: were it lost,
    /// the socket would stay open for as long as the stack asks again.
    #[test]
    fn a_video_that_moves_gives_the_relay_of_its_old_socket_back_over_udp() {
        let host = own_address();
        let (server, given_back) = granting_server(&host);
        let server = server.to_string();
        let mut alice = Phone::with(&host, |settings| {
            over_ice(settings, &server, &server, SipralTransport::Udp);
        });
        let mut bob = Phone::with(&host, |settings| settings.ice = SipralIce::Offered as u32);
        once_known(&mut alice, |alice| alice.place(&bob.at));
        answered(&mut alice, &mut bob);
        both(&mut alice, &mut bob, "the video over ICE", |a, b| {
            a.asked > 0 && b.asked > 0
        });
        crosses(&mut alice, &mut bob, 1);

        let old = alice.film.clone();
        let new = media_socket(alice.stack).unwrap();
        once_known(&mut alice, |alice| {
            let (address, len) = text(&new);
            unsafe { sipral_call_move_video(alice.stack, alice.call, address, len, ptr::null(), 0) }
        });
        assert_eq!(
            alice.attach(&new),
            SipralStatus::Ok,
            "{}",
            last_error_text()
        );
        let status = readdress(alice.stack, alice.call, &alice.audio, alice.now());
        assert_eq!(status, SipralStatus::Ok, "{}", last_error_text());
        let moved = Instant::now();
        both(&mut alice, &mut bob, "the old socket closed", |_, _| {
            free(&old)
        });
        assert_eq!(*given_back.lock().unwrap(), [old.parse().unwrap()]);
        // a Refresh is asked again only after half a second, and given up on much later
        assert!(moved.elapsed() < Duration::from_secs(6), "{moved:?}");
        both(&mut alice, &mut bob, "the new socket's path", |a, b| {
            a.sending() && b.sending()
        });
        crosses(&mut alice, &mut bob, 2);
    }
}
