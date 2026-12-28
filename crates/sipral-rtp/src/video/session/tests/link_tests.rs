// SPDX-License-Identifier: AGPL-3.0-only OR LicenseRef-Sipral-Commercial
// Copyright (c) 2026 Sipral

//! A film over a link that loses, delays and narrows: how much of it a
//! decoder could show, for how long it had nothing new to show, and what the
//! stream told its encoder to aim for. The clock is the test's own, and so is
//! every draw, so a figure here is the same on every machine.

use std::cmp::Reverse;
use std::collections::BinaryHeap;

use super::follow_tests::{nacked, one};
use super::*;
use crate::video::VideoRtcp;

/// Twenty-five pictures a second.
const PICTURE: Duration = Duration::from_millis(40);
/// The most the encoder is let write, in bits a second.
const CEILING: u32 = 1_500_000;
/// An encoder writes a keyframe by itself this often, and when it is asked.
const KEYFRAME_EVERY: u32 = 250;
/// A keyframe is this many times a picture that leans on the one before it.
const KEYFRAME_WEIGHS: usize = 5;
/// Where a picture's number is written in it.
const NUMBER_AT: usize = 16;
/// A picture is late, and the one before it frozen on the screen, once this
/// long has passed since that one.
const FROZEN_AFTER: Duration = Duration::from_millis(100);

/// The same draws on every run.
struct Draw(u64);

impl Draw {
    fn next(&mut self) -> u64 {
        self.0 ^= self.0 << 13;
        self.0 ^= self.0 >> 7;
        self.0 ^= self.0 << 17;
        self.0
    }

    /// One time in `of` thousand, `share` times.
    fn chance(&mut self, share: u64) -> bool {
        self.next() % 1000 < share
    }

    fn up_to(&mut self, span: Duration) -> Duration {
        let micros = u64::try_from(span.as_micros()).unwrap();
        Duration::from_micros(self.next() % (micros + 1))
    }
}

/// What the way between the two ends does to a packet.
#[derive(Clone, Copy)]
struct Way {
    delay: Duration,
    /// Up to this much more, drawn for every packet.
    jitter: Duration,
    /// Packets lost in a thousand while the link is well.
    loss: u64,
    /// In a thousand, how often a well link turns bad at a packet, and a bad
    /// one well again: a bad link loses every packet.
    turns_bad: u64,
    turns_well: u64,
    /// What it carries, in bits a second, with a third of a second of queue
    /// before it; nothing for a link that carries anything.
    carries: Option<u32>,
}

impl Way {
    const CLEAN: Self = Self {
        delay: Duration::from_millis(20),
        jitter: Duration::from_millis(5),
        loss: 0,
        turns_bad: 0,
        turns_well: 0,
        carries: None,
    };

    const fn losing(self, loss: u64) -> Self {
        Self { loss, ..self }
    }

    const fn in_bursts(self, turns_bad: u64, turns_well: u64) -> Self {
        Self {
            turns_bad,
            turns_well,
            ..self
        }
    }

    const fn carrying(self, bits_per_second: u32) -> Self {
        Self {
            carries: Some(bits_per_second),
            ..self
        }
    }

    const fn delayed(self, delay: Duration, jitter: Duration) -> Self {
        Self {
            delay,
            jitter,
            ..self
        }
    }
}

#[derive(PartialEq, Eq, PartialOrd, Ord)]
struct Flying {
    arrives: Instant,
    order: u64,
    report: bool,
    datagram: Vec<u8>,
}

/// One direction of the link.
struct Lane {
    way: Way,
    draw: Draw,
    bad: bool,
    /// When the narrow part is free again.
    free_at: Instant,
    order: u64,
    flying: BinaryHeap<Reverse<Flying>>,
    lost: u64,
    carried: u64,
}

impl Lane {
    fn new(way: Way, seed: u64, start: Instant) -> Self {
        Self {
            way,
            draw: Draw(seed),
            bad: false,
            free_at: start,
            order: 0,
            flying: BinaryHeap::new(),
            lost: 0,
            carried: 0,
        }
    }

    fn send(&mut self, datagram: Vec<u8>, report: bool, now: Instant) {
        let mut leaves = now;
        if let Some(rate) = self.way.carries {
            let waits = self.free_at.saturating_duration_since(now);
            if waits > Duration::from_millis(330) {
                self.lost += 1;
                return;
            }
            let bits = u64::try_from(datagram.len()).unwrap() * 8;
            let takes = Duration::from_micros(bits * 1_000_000 / u64::from(rate));
            leaves = self.free_at.max(now) + takes;
            self.free_at = leaves;
        }
        self.bad = if self.bad {
            !self.draw.chance(self.way.turns_well)
        } else {
            self.draw.chance(self.way.turns_bad)
        };
        if self.bad || self.draw.chance(self.way.loss) {
            self.lost += 1;
            return;
        }
        self.carried += 1;
        self.order += 1;
        let arrives = leaves + self.way.delay + self.draw.up_to(self.way.jitter);
        self.flying.push(Reverse(Flying {
            arrives,
            order: self.order,
            report,
            datagram,
        }));
    }

    fn arrived(&mut self, now: Instant) -> Option<Flying> {
        if self.flying.peek()?.0.arrives > now {
            return None;
        }
        self.flying.pop().map(|Reverse(flying)| flying)
    }
}

/// What a showing of the film came to.
#[derive(Debug)]
struct Showing {
    /// Pictures the encoder wrote, and those a decoder was handed in order.
    written: u32,
    shown: u32,
    /// Times the picture stood still, for how long in all, and the longest.
    freezes: u32,
    frozen: Duration,
    longest: Duration,
    /// Keyframes the far end asked for.
    asked: u32,
    /// What the encoder aimed for at the end, and on average, in kbit/s.
    rate_at_end: u32,
    rate_mean: u32,
    /// Packets the sender let out, those of them a second time, and those
    /// the link lost.
    packets: u32,
    again: u32,
    lost: u32,
}

impl Showing {
    /// What the pictures `handed` to the decoder, each with its number and
    /// when, came to; the counts are the caller's to fill in.
    fn of(written: u32, handed: &[(u32, Instant)]) -> Self {
        let mut out = Self {
            written,
            shown: u32::try_from(handed.len()).unwrap(),
            freezes: 0,
            frozen: Duration::ZERO,
            longest: Duration::ZERO,
            asked: 0,
            rate_at_end: 0,
            rate_mean: 0,
            packets: 0,
            again: 0,
            lost: 0,
        };
        for pair in handed.windows(2) {
            assert!(pair[1].0 > pair[0].0, "pictures out of order: {pair:?}");
            let stood = pair[1].1.saturating_duration_since(pair[0].1);
            if stood > FROZEN_AFTER {
                let over = stood.saturating_sub(PICTURE);
                out.freezes += 1;
                out.frozen += over;
                out.longest = out.longest.max(over);
            }
        }
        out
    }
}

fn picture(number: u32, key: bool, len: usize) -> Vec<u8> {
    let len = len.max(NUMBER_AT + 4);
    let mut frame = if key {
        vp8_keyframe(len)
    } else {
        vp8_interframe(len)
    };
    frame[NUMBER_AT..NUMBER_AT + 4].copy_from_slice(&number.to_be_bytes());
    frame
}

fn number_of(frame: &EncodedFrame) -> u32 {
    u32::from_be_bytes(frame.data[NUMBER_AT..NUMBER_AT + 4].try_into().unwrap())
}

/// How the film is sent.
#[derive(Clone, Copy)]
struct Sending {
    /// Whether what the far end reports missing goes again.
    again: bool,
    /// The encoder's rate, where the reports are not to settle it.
    fixed: Option<u32>,
    /// The least the encoder writes, whatever it is told: a real one has a
    /// quality it does not go under.
    least: u32,
    /// The least octets of its keyframes, which a busy picture sets.
    least_key: usize,
}

impl Sending {
    /// The octets of a picture, where one between keyframes has `each`.
    fn weighs(&self, each: usize, key: bool) -> usize {
        if key {
            (each * KEYFRAME_WEIGHS).max(self.least_key)
        } else {
            each
        }
    }
}

/// The pictures a decoder can make something of: those that lean on none the
/// stream refused.
#[derive(Default)]
struct Decodable {
    pictures: std::collections::BTreeSet<u32>,
    unbroken: bool,
}

impl Decodable {
    fn note(&mut self, number: u32, key: bool, sent: bool) {
        self.unbroken = sent && (key || self.unbroken);
        if self.unbroken {
            self.pictures.insert(number);
        }
    }
}

/// Thirty seconds of film from Alice to Bob over `way`, both directions, the
/// encoder following what the stream tells it.
fn show(way: Way, seed: u64, sending: Sending) -> Showing {
    const ALL: PictureFeedbackSupport = PictureFeedbackSupport::ALL;
    let start = Instant::now();
    let hers = PictureFeedbackSupport {
        nack: sending.again,
        ..ALL
    };
    let mut alice_end = session(
        &config(0x1111_1111, 96, 1000, 5000, bob(), VideoFormat::Vp8).with_feedback(hers),
        start,
    );
    let mut bob_end = session(
        &config(0x2222_2222, 96, 7000, 9000, alice(), VideoFormat::Vp8).with_feedback(ALL),
        start,
    );
    match sending.fixed {
        Some(rate) => alice_end.set_bit_rate(rate, start),
        None => alice_end.adapt_bit_rate(CEILING, start),
    }
    let mut there = Lane::new(way, seed, start);
    let mut back = Lane::new(way, seed ^ 0x9e37_79b9_7f4a_7c15, start);
    let pictures = 750_u32;
    let mut target = sending.fixed.or(alice_end.target_bit_rate()).unwrap();
    let mut key_next = true;
    let mut since_key = 0;
    let mut written = 0_u32;
    let mut rates = 0_u64;
    let mut handed: Vec<(u32, Instant)> = Vec::new();
    let mut shown = Decodable::default();
    let mut now = start;
    let end = start + PICTURE * pictures + Duration::from_secs(2);
    while now < end {
        if written < pictures && now >= start + PICTURE * written {
            let key = key_next || since_key >= KEYFRAME_EVERY;
            let each = usize::try_from(target.max(sending.least) / 8 / 25).unwrap();
            let len = sending.weighs(each, key);
            let sent = alice_end.send_frame(&picture(written, key, len), now);
            shown.note(written, key, sent.is_ok());
            if sent.is_ok() {
                key_next = false;
                since_key = if key { 0 } else { since_key + 1 };
            }
            written += 1;
            rates += u64::from(target);
            // a call has a picture each way, and so each end the round trip
            let _ = bob_end.send_frame(&picture(written, written % 50 == 1, 400), now);
        }
        while let Some(packet) = alice_end.poll_transmit(now) {
            there.send(packet.datagram, false, now);
        }
        if let Some(report) = alice_end.poll_rtcp(now, ntp(start, now), 0.5) {
            there.send(report.datagram, true, now);
        }
        while let Some(packet) = bob_end.poll_transmit(now) {
            back.send(packet.datagram, false, now);
        }
        if let Some(report) = bob_end.poll_rtcp(now, ntp(start, now), 0.5) {
            back.send(report.datagram, true, now);
        }
        while let Some(flying) = there.arrived(now) {
            if flying.report {
                bob_end.receive_rtcp(&flying.datagram, alice(), now, ntp(start, now));
            } else {
                bob_end.receive(&flying.datagram, alice(), now);
            }
        }
        while let Some(flying) = back.arrived(now) {
            if flying.report {
                alice_end.receive_rtcp(&flying.datagram, bob(), now, ntp(start, now));
            } else {
                alice_end.receive(&flying.datagram, bob(), now);
            }
        }
        alice_end.handle_timeout(now);
        bob_end.handle_timeout(now);
        while let Some(event) = alice_end.poll_event() {
            match event {
                // her own picture is asked for, not the one she is shown
                VideoEvent::KeyframeRequested => key_next = true,
                VideoEvent::BitRate(rate) => target = rate,
                _ => {}
            }
        }
        while let Some(event) = bob_end.poll_event() {
            if let VideoEvent::Frame { frame, .. } = event {
                handed.push((number_of(&frame), now));
            }
        }
        now += Duration::from_millis(1);
    }
    handed.retain(|(number, _)| shown.pictures.contains(number));
    let count = |counted: u64| u32::try_from(counted).unwrap();
    Showing {
        asked: count(bob_end.statistics().keyframes_needed),
        rate_at_end: target / 1000,
        rate_mean: count(rates / u64::from(written) / 1000),
        packets: count(alice_end.statistics().packets_sent),
        again: count(alice_end.statistics().packets_resent),
        lost: count(there.lost),
        ..Showing::of(written, &handed)
    }
}

/// The mean of `of` over five showings.
fn mean(way: Way, sending: Sending, of: impl Fn(&Showing) -> f64) -> f64 {
    (1..=5_u64)
        .map(|seed| of(&show(way, seed * 7919, sending)))
        .sum::<f64>()
        / 5.0
}

const ONCE: Sending = Sending {
    again: false,
    fixed: Some(600_000),
    least: 0,
    least_key: 0,
};
const AGAIN: Sending = Sending {
    again: true,
    fixed: Some(600_000),
    least: 0,
    least_key: 0,
};
const SETTLED: Sending = Sending {
    again: true,
    fixed: None,
    least: 0,
    least_key: 0,
};

fn share(shown: &Showing) -> f64 {
    f64::from(shown.shown) * 100.0 / f64::from(shown.written)
}

fn again(shown: &Showing) -> f64 {
    f64::from(shown.again)
}

#[test]
fn a_clean_link_shows_every_picture_and_nothing_goes_again() {
    assert!(mean(Way::CLEAN, SETTLED, share) > 99.0);
    assert!(mean(Way::CLEAN, SETTLED, again) < 0.5);
    let rate = mean(Way::CLEAN, SETTLED, |shown| f64::from(shown.rate_mean));
    assert!(rate > 1200.0, "{rate} kbit/s");
    assert!(mean(Way::CLEAN, SETTLED, |shown| f64::from(shown.rate_at_end)) > 1400.0);
}

#[test]
fn what_a_link_loses_goes_again_and_the_picture_keeps_moving() {
    for way in [
        Way::CLEAN.losing(10),
        Way::CLEAN.losing(30),
        Way::CLEAN.in_bursts(5, 300),
    ] {
        let (once, twice) = (mean(way, ONCE, share), mean(way, AGAIN, share));
        assert!(twice > 88.0 && twice > once + 8.0, "{once} % and {twice} %");
        let asked = |shown: &Showing| f64::from(shown.asked);
        let (once, twice) = (mean(way, ONCE, asked), mean(way, AGAIN, asked));
        assert!(twice * 3.0 < once, "{once} and {twice} keyframes asked for");
        let frozen = |shown: &Showing| shown.frozen.as_secs_f64();
        let (once, twice) = (mean(way, ONCE, frozen), mean(way, AGAIN, frozen));
        assert!(twice * 2.0 < once, "frozen {once} s and {twice} s");
    }
}

#[test]
fn a_far_end_a_long_way_off_is_given_the_time_to_send_again() {
    let ms = Duration::from_millis;
    for way in [
        Way::CLEAN.delayed(ms(150), ms(10)).losing(20),
        Way::CLEAN.delayed(ms(250), ms(20)).losing(5),
    ] {
        let (once, twice) = (mean(way, ONCE, share), mean(way, AGAIN, share));
        assert!(
            twice > 85.0 && twice > once + 15.0,
            "{once} % and {twice} %"
        );
    }
}

#[test]
fn packets_that_only_changed_places_are_not_asked_for_again() {
    let ms = Duration::from_millis;
    let way = Way::CLEAN.delayed(ms(120), ms(60)).losing(20);
    let (lost, twice) = (
        mean(way, AGAIN, |shown| f64::from(shown.lost)),
        mean(way, AGAIN, again),
    );
    assert!(twice < lost * 1.5, "{twice} sent again for {lost} lost");
    assert!(mean(way, AGAIN, share) > 80.0);
}

#[test]
fn a_link_that_is_full_is_sent_no_more_for_it() {
    let narrow = Way::CLEAN.carrying(500_000);
    let rate = |shown: &Showing| f64::from(shown.rate_mean);
    let once = Sending {
        again: false,
        fixed: None,
        least: 0,
        least_key: 0,
    };
    assert!(mean(narrow, SETTLED, again) < 1.0);
    assert!(mean(narrow, SETTLED, rate) >= mean(narrow, once, rate));
    // and where the round trip has not said so yet, one packet in eight
    let narrower = Way::CLEAN.carrying(200_000);
    let (sent, twice) = (
        mean(narrower, SETTLED, |shown| f64::from(shown.packets)),
        mean(narrower, SETTLED, again),
    );
    assert!(twice < sent / 8.0, "{twice} of {sent}");
    assert!(mean(narrower, SETTLED, share) > mean(narrower, once, share));
}

/// The two ends of a VP8 stream that agreed every kind of feedback.
fn agreed(start: Instant) -> (VideoSession, VideoSession) {
    const ALL: PictureFeedbackSupport = PictureFeedbackSupport::ALL;
    let alice_end = config(0x1111_1111, 96, 1000, 5000, bob(), VideoFormat::Vp8);
    let bob_end = config(0x2222_2222, 96, 7000, 9000, alice(), VideoFormat::Vp8);
    (
        session(&alice_end.with_feedback(ALL), start),
        session(&bob_end.with_feedback(ALL), start),
    )
}

fn sequence(datagram: &[u8]) -> u16 {
    u16::from_be_bytes([datagram[2], datagram[3]])
}

/// Bob's report of the holes left by taking `packets` without those
/// numbered in `lost`, and when it went.
fn holes_reported(
    bob_end: &mut VideoSession,
    start: Instant,
    packets: &[(Vec<u8>, Instant)],
    lost: &[u16],
) -> (Vec<u8>, Instant) {
    let mut at = start;
    for (datagram, left) in packets {
        at = *left;
        if !lost.contains(&sequence(datagram)) {
            bob_end.receive(datagram, alice(), at);
        }
    }
    loop {
        let (report, sent) = next_rtcp(bob_end, start, at);
        if !nacked(&report).is_empty() {
            return (report, sent);
        }
        at = sent + Duration::from_millis(1);
    }
}

#[test]
fn a_packet_reported_missing_goes_again_as_it_left_before_what_waits() {
    let start = Instant::now();
    let (mut alice_end, mut bob_end) = agreed(start);
    alice_end.set_bit_rate(4_000_000, start);
    alice_end.send_frame(&vp8_keyframe(5000), start).unwrap();
    let first = drain(&mut alice_end, start, start + Duration::from_secs(1));
    assert_eq!(frames(&mut bob_end, &first).len(), 1);
    // the next frame, five seconds on, loses its third packet
    let then = start + Duration::from_secs(5);
    alice_end.send_frame(&vp8_interframe(5000), then).unwrap();
    let packets = drain(&mut alice_end, then, then + Duration::from_millis(8));
    assert!(packets.len() >= 4);
    let missing = sequence(&packets[2].0);
    let (report, at) = holes_reported(&mut bob_end, start, &packets, &[missing]);
    assert_eq!(nacked(&report), [missing]);
    assert!(at > then + Duration::from_millis(8), "a hole stands first");
    assert!(at < then + Duration::from_millis(200), "an early report");
    assert!(frames(&mut bob_end, &[]).is_empty());
    alice_end.send_frame(&vp8_interframe(3000), at).unwrap();
    let read = alice_end.receive_rtcp(&report, bob(), at, ntp(start, at));
    assert!(matches!(read, VideoRtcpReceived::Read), "{read:?}");
    // the same report a second time asks for nothing new
    alice_end.receive_rtcp(&report, bob(), at, ntp(start, at));
    let more = drain(&mut alice_end, at, at + Duration::from_millis(400));
    assert_eq!(more[0].0, packets[2].0, "as it left, and first");
    assert!(
        more[1..]
            .iter()
            .all(|(datagram, _)| sequence(datagram) > missing)
    );
    assert_eq!(alice_end.statistics().packets_resent, 1);
    assert_eq!(frames(&mut bob_end, &more).len(), 2);
    // once it could have arrived and did not, it is worth another
    let later = at + Duration::from_millis(450);
    alice_end.receive_rtcp(&report, bob(), later, ntp(start, later));
    let again = drain(&mut alice_end, later, later + Duration::from_millis(100));
    assert_eq!(again.len(), 1);
    assert_eq!(again[0].0, packets[2].0);
}

#[test]
fn a_protected_packet_goes_again_under_the_number_and_the_key_it_left_with() {
    let start = Instant::now();
    let (alice_keys, bob_keys) = keys();
    let (alice_end, bob_end) = agreed(start);
    let mut alice_end = alice_end.with_security(alice_keys);
    let mut bob_end = bob_end.with_security(bob_keys);
    alice_end.set_bit_rate(4_000_000, start);
    alice_end.send_frame(&vp8_keyframe(5000), start).unwrap();
    let first = drain(&mut alice_end, start, start + Duration::from_secs(1));
    assert_eq!(frames(&mut bob_end, &first).len(), 1);
    let then = start + Duration::from_secs(5);
    alice_end.send_frame(&vp8_interframe(5000), then).unwrap();
    let packets = drain(&mut alice_end, then, then + Duration::from_millis(8));
    let mut at = then;
    for (index, (datagram, left)) in packets.iter().enumerate() {
        at = *left;
        if index != 2 {
            bob_end.receive(datagram, alice(), at);
        }
    }
    assert!(frames(&mut bob_end, &[]).is_empty());
    // his reports are read by no one but her: the one that names the hole
    // has her send again
    let again = loop {
        let (report, sent) = next_rtcp(&mut bob_end, start, at);
        assert!(sent < then + Duration::from_millis(200), "an early report");
        alice_end.receive_rtcp(&report, bob(), sent, ntp(start, sent));
        let again = drain(&mut alice_end, sent, sent);
        if !again.is_empty() {
            break again;
        }
        at = sent + Duration::from_millis(1);
    };
    assert_eq!(again.len(), 1);
    assert_eq!(again[0].0, packets[2].0, "the octets that left");
    let got = frames(&mut bob_end, &again);
    assert_eq!(got.len(), 1);
    assert!(!got[0].0.after_loss);
}

#[test]
fn a_stream_that_stopped_sends_nothing_again() {
    // stopped by the descriptions or the application, left with nowhere to
    // send, and gone: each with a report of a hole still on its way
    for stopped in ["stopped", "suspended", "gone"] {
        let start = Instant::now();
        let (mut alice_end, mut bob_end) = agreed(start);
        alice_end.set_bit_rate(4_000_000, start);
        alice_end.send_frame(&vp8_keyframe(5000), start).unwrap();
        let first = drain(&mut alice_end, start, start + Duration::from_secs(1));
        assert_eq!(frames(&mut bob_end, &first).len(), 1);
        let then = start + Duration::from_secs(5);
        alice_end.send_frame(&vp8_interframe(5000), then).unwrap();
        let packets = drain(&mut alice_end, then, then + Duration::from_millis(8));
        let missing = sequence(&packets[2].0);
        let (report, at) = holes_reported(&mut bob_end, start, &packets, &[missing]);
        assert_eq!(nacked(&report), [missing]);
        match stopped {
            "stopped" => alice_end.drop_queued(),
            "suspended" => alice_end.set_suspended(true),
            _ => drop(alice_end.goodbye(at, ntp(start, at))),
        }
        alice_end.receive_rtcp(&report, bob(), at, ntp(start, at));
        let more = drain(&mut alice_end, at, at + Duration::from_secs(1));
        assert!(more.is_empty(), "{stopped}: {} went", more.len());
        assert_eq!(alice_end.statistics().packets_resent, 0, "{stopped}");
    }
}

#[test]
fn a_hole_noticed_before_reports_of_holes_were_given_up_is_not_reported() {
    const NO_HOLES: PictureFeedbackSupport = PictureFeedbackSupport {
        nack: false,
        pli: true,
        fir: true,
    };
    let start = Instant::now();
    let (mut alice_end, mut bob_end) = agreed(start);
    alice_end.set_bit_rate(4_000_000, start);
    alice_end.send_frame(&vp8_keyframe(5000), start).unwrap();
    let first = drain(&mut alice_end, start, start + Duration::from_secs(1));
    assert_eq!(frames(&mut bob_end, &first).len(), 1);
    let then = start + Duration::from_secs(5);
    alice_end.send_frame(&vp8_interframe(5000), then).unwrap();
    let packets = drain(&mut alice_end, then, then + Duration::from_millis(8));
    let missing = sequence(&packets[2].0);
    let mut at = then;
    for (datagram, left) in &packets {
        at = *left;
        if sequence(datagram) != missing {
            bob_end.receive(datagram, alice(), at);
        }
    }
    // the hole stands, not yet reported, when the descriptions drop the reports
    bob_end.set_rtcp(VideoRtcp::Muxed, NO_HOLES, at, 0.5);
    let until = at + Duration::from_secs(12);
    while at < until {
        if let Some(report) = bob_end.poll_rtcp(at, ntp(start, at), 0.5) {
            assert!(nacked(&report.datagram).is_empty(), "a hole was reported");
        }
        at += Duration::from_millis(1);
    }
}

#[test]
fn nothing_goes_again_unless_it_was_agreed_and_is_still_worth_it() {
    let start = Instant::now();
    let (_, mut bob_end) = agreed(start);
    // Alice agreed to no report of holes
    let (mut alice_end, _) = pair(VideoFormat::Vp8, start);
    alice_end.send_frame(&vp8_keyframe(5000), start).unwrap();
    let packets = drain(&mut alice_end, start, start + Duration::from_secs(1));
    let (report, at) = holes_reported(&mut bob_end, start, &packets, &[1002]);
    alice_end.receive_rtcp(&report, bob(), at, ntp(start, at));
    assert!(drain(&mut alice_end, at, at + Duration::from_secs(1)).is_empty());
    // and one that did, of a packet from more than a second ago
    let (mut alice_end, mut bob_end) = agreed(start);
    alice_end.send_frame(&vp8_keyframe(5000), start).unwrap();
    let packets = drain(&mut alice_end, start, start + Duration::from_secs(1));
    let (report, _) = holes_reported(&mut bob_end, start, &packets, &[1002]);
    let late = start + Duration::from_secs(3);
    alice_end.receive_rtcp(&report, bob(), late, ntp(start, late));
    assert!(drain(&mut alice_end, late, late + Duration::from_secs(1)).is_empty());
    assert_eq!(alice_end.statistics().packets_resent, 0);
}

#[test]
fn one_packet_in_eight_goes_again_and_no_more() {
    let start = Instant::now();
    let (mut alice_end, mut bob_end) = agreed(start);
    alice_end.set_bit_rate(4_000_000, start);
    let mut packets = Vec::new();
    let mut at = start;
    for number in 0..10 {
        let frame = if number == 0 {
            vp8_keyframe(9000)
        } else {
            vp8_interframe(9000)
        };
        alice_end.send_frame(&frame, at).unwrap();
        packets.extend(drain(&mut alice_end, at, at + Duration::from_millis(39)));
        at += Duration::from_millis(40);
    }
    let sent = packets.len();
    assert!(sent >= 80, "{sent} packets");
    // every other packet of the last five frames
    let lost: Vec<u16> = packets[sent / 2..]
        .iter()
        .map(|(datagram, _)| sequence(datagram))
        .filter(|number| number % 2 == 0)
        .collect();
    let (report, reported) = holes_reported(&mut bob_end, start, &packets, &lost);
    let named = nacked(&report).len();
    // Alice's clock has run to the end of the last frame's forty milliseconds
    let at = at.max(reported);
    alice_end.receive_rtcp(&report, bob(), at, ntp(start, at));
    let more = drain(&mut alice_end, at, at + Duration::from_secs(1));
    // four to start with, and one for every eight that left
    assert_eq!(more.len(), 4 + sent / 8);
    assert!(named > more.len(), "{named} named");
}

#[test]
fn a_hole_is_waited_for_as_long_as_the_far_end_takes_to_send_again() {
    const KEY: &[u8] = &[0x10, 0x10, 1];
    const INTER: &[u8] = &[0x10, 0x11, 1];
    let start = Instant::now();
    let (_, mut bob_end) = agreed(start);
    let ms = |after: u64| start + Duration::from_millis(after);
    let mut take = |sequence: u16, payload: &[u8], after: u64| {
        bob_end.handle_timeout(ms(after));
        bob_end.receive(&one(0x1111_1111, sequence, payload), alice(), ms(after));
        bob_end.handle_timeout(ms(after));
        core::iter::from_fn(|| bob_end.poll_event())
            .filter_map(|event| match event {
                VideoEvent::Frame { frame, .. } => Some(frame.first_sequence),
                _ => None,
            })
            .collect::<Vec<u16>>()
    };
    // a source is believed at its second packet
    assert_eq!(take(99, KEY, 0), []);
    assert_eq!(take(100, INTER, 1), [99, 100]);
    // 101 is lost, reported, and comes again after the quarter of a second
    // a hole is waited for: too late
    assert_eq!(take(102, INTER, 40), []);
    assert_eq!(take(103, INTER, 80), []);
    assert_eq!(take(101, INTER, 340), []);
    assert_eq!(take(104, KEY, 400), [104]);
    // the next one lost takes as long, and is waited for
    assert_eq!(take(106, INTER, 480), []);
    assert_eq!(take(107, INTER, 520), []);
    assert_eq!(take(105, INTER, 780), [105, 106, 107]);
}

/// The table the design notes cite: `cargo test -p sipral-rtp --features
/// video film_over_bad_links -- --ignored --nocapture`.
#[test]
#[ignore = "prints a table, and asserts nothing"]
fn film_over_bad_links() {
    let ms = Duration::from_millis;
    let ways = [
        ("clean", Way::CLEAN),
        ("loss 1 %", Way::CLEAN.losing(10)),
        ("loss 3 %", Way::CLEAN.losing(30)),
        ("loss 10 %", Way::CLEAN.losing(100)),
        ("bursts", Way::CLEAN.in_bursts(5, 300)),
        (
            "far 150 ms, loss 2 %",
            Way::CLEAN.delayed(ms(150), ms(10)).losing(20),
        ),
        (
            "lossy, 8 % in bursts",
            Way::CLEAN
                .delayed(ms(40), ms(15))
                .losing(20)
                .in_bursts(25, 400),
        ),
        ("mobile", Way::CLEAN.delayed(ms(120), ms(60)).losing(20)),
        ("satellite", Way::CLEAN.delayed(ms(250), ms(20)).losing(5)),
        ("narrow 500k", Way::CLEAN.carrying(500_000)),
        ("narrow 200k", Way::CLEAN.carrying(200_000)),
        (
            "narrow 500k, loss 2 %",
            Way::CLEAN.carrying(500_000).losing(20),
        ),
    ];
    for (fixed, least, least_key) in [
        (Some(600_000), 0, 0),
        (None, 0, 0),
        (None, 200_000, 0),
        (None, 150_000, 30_000),
    ] {
        match fixed {
            Some(rate) => println!("== rate fixed at {} kbit/s", rate / 1000),
            None => println!(
                "== settled, {} kbit/s at least, keyframes {} KB",
                least / 1000,
                least_key / 1000
            ),
        }
        for (name, way) in ways {
            if fixed.is_some() && way.carries.is_some() {
                continue;
            }
            for again in [false, true] {
                let all: Vec<Showing> = (1..=20_u64)
                    .map(|seed| {
                        show(
                            way,
                            seed * 7919,
                            Sending {
                                again,
                                fixed,
                                least,
                                least_key,
                            },
                        )
                    })
                    .collect();
                let mean = |of: &dyn Fn(&Showing) -> f64| all.iter().map(of).sum::<f64>() / 20.0;
                println!(
                    "{name:<22} {} shown {:>5.1} %  freezes {:>5.1}  frozen {:>5.2} s  longest {:>4.2} s  \
                     keyframes asked {:>4.1}  rate {:>4.0} kbit/s  packets {:>5.0}  again {:>4.0}  lost {:>4.0}",
                    if again { "again" } else { "once " },
                    mean(&share),
                    mean(&|shown| f64::from(shown.freezes)),
                    mean(&|shown| shown.frozen.as_secs_f64()),
                    mean(&|shown| shown.longest.as_secs_f64()),
                    mean(&|shown| f64::from(shown.asked)),
                    mean(&|shown| f64::from(shown.rate_mean)),
                    mean(&|shown| f64::from(shown.packets)),
                    mean(&self::again),
                    mean(&|shown| f64::from(shown.lost)),
                );
            }
        }
    }
}
