// SPDX-License-Identifier: AGPL-3.0-only OR LicenseRef-Sipral-Commercial
// Copyright (c) 2026 Sipral

//! What a stream does as its call changes under it: another source, another
//! address, another format or key, losses in the asking itself, and a caller
//! that comes back late.

use std::collections::VecDeque;

use super::*;
use crate::srtp::Rekeyed;
use crate::video::{RateControl, VideoRtcp, VideoStatistics};

const PLI: PictureFeedbackSupport = PictureFeedbackSupport {
    nack: false,
    pli: true,
    fir: false,
};
const FIR: PictureFeedbackSupport = PictureFeedbackSupport {
    nack: false,
    pli: false,
    fir: true,
};
const NACK: PictureFeedbackSupport = PictureFeedbackSupport {
    nack: true,
    pli: false,
    fir: false,
};

/// A VP8 frame in one packet: the descriptor and a payload header with the P
/// bit clear or set.
const KEY: &[u8] = &[0x10, 0x10, 1];
const INTER: &[u8] = &[0x10, 0x11, 1];

fn vp8_bob(feedback: PictureFeedbackSupport) -> VideoStreamConfig {
    config(0x2222_2222, 96, 7000, 9000, alice(), VideoFormat::Vp8).with_feedback(feedback)
}

/// A one-packet frame of `ssrc`, timed by its number.
pub(super) fn one(ssrc: u32, sequence: u16, payload: &[u8]) -> Vec<u8> {
    let header = RtpHeader {
        marker: true,
        payload_type: 96,
        sequence,
        timestamp: u32::from(sequence) * 3000,
        ssrc,
    };
    let builder = PacketBuilder::new(header, payload);
    let mut out = vec![0; builder.encoded_len()];
    let written = builder.write(&mut out).unwrap();
    out.truncate(written);
    out
}

/// The first sequence numbers of the frames `end` has waiting.
fn numbers(end: &mut VideoSession) -> Vec<u16> {
    core::iter::from_fn(|| end.poll_event())
        .filter_map(|event| match event {
            VideoEvent::Frame { frame, .. } => Some(frame.first_sequence),
            _ => None,
        })
        .collect()
}

/// Every RTCP packet `end` sends at `at`, at most `most` of them.
fn reports(end: &mut VideoSession, start: Instant, at: Instant, most: usize) -> Vec<Vec<u8>> {
    core::iter::from_fn(|| end.poll_rtcp(at, ntp(start, at), 0.5))
        .take(most)
        .map(|sent| sent.datagram)
        .collect()
}

/// The sequence numbers the Generic NACKs of an RTCP datagram name.
pub(super) fn nacked(datagram: &[u8]) -> Vec<u16> {
    let read = ReceivedRtcp::parse(datagram, &ReducedSize::new(false)).unwrap();
    read.feedback()
        .flat_map(|message| match message {
            crate::avpf::FeedbackPacket::GenericNack(nack) => nack.lost().collect::<Vec<_>>(),
            crate::avpf::FeedbackPacket::Other { .. } => Vec::new(),
        })
        .collect()
}

/// The source an RTCP datagram reports on.
fn reported(datagram: &[u8]) -> Option<u32> {
    let read = ReceivedRtcp::parse(datagram, &ReducedSize::new(false)).unwrap();
    read.compound()
        .unwrap()
        .packets()
        .find_map(|packet| match packet {
            RtcpPacket::SenderReport(report) => report.reports().next(),
            RtcpPacket::ReceiverReport(report) => report.reports().next(),
            _ => None,
        })
        .map(|block| block.ssrc)
}

#[test]
fn a_new_source_from_the_same_address_takes_the_stream_over() {
    let start = Instant::now();
    let mut bob_end = session(&vp8_bob(PLI), start);
    for sequence in 1..=5 {
        bob_end.receive(&one(7, sequence, KEY), alice(), start);
    }
    assert_eq!(numbers(&mut bob_end), [1, 2, 3, 4, 5]);
    // two of another, then the first again: nothing moves
    for sequence in 100..102 {
        assert_eq!(
            bob_end.receive(&one(9, sequence, KEY), alice(), start),
            VideoReceived::Dropped(VideoDiscard::SecondSource(9))
        );
    }
    bob_end.receive(&one(7, 6, INTER), alice(), start);
    assert_eq!(numbers(&mut bob_end), [6]);
    // three in a row: the stream goes on under it, from the first of them
    for sequence in 200..205 {
        bob_end.receive(&one(9, sequence, KEY), alice(), start);
    }
    assert_eq!(numbers(&mut bob_end), [200, 201, 202, 203, 204]);
    let (report, _) = next_rtcp(&mut bob_end, start, start);
    assert_eq!(reported(&report), Some(9));
}

#[test]
fn a_source_that_said_goodbye_is_followed_by_the_next_at_once() {
    let start = Instant::now();
    let mut bob_end = session(&vp8_bob(PLI), start);
    let (mut alice_end, _) = pair(VideoFormat::Vp8, start);
    carry(&mut alice_end, &mut bob_end, &vp8_keyframe(3000), start);
    assert_eq!(numbers(&mut bob_end).len(), 1);
    let bye = alice_end.goodbye(start, ntp(start, start)).unwrap();
    bob_end.receive_rtcp(&bye.datagram, alice(), start, ntp(start, start));
    for sequence in 50..52 {
        bob_end.receive(&one(9, sequence, KEY), alice(), start);
    }
    assert_eq!(numbers(&mut bob_end), [50, 51]);
}

#[test]
fn one_stray_packet_neither_moves_the_picture_nor_keeps_the_far_end_out() {
    let start = Instant::now();
    let mut bob_end = session(&vp8_bob(PLI), start);
    let stranger: SocketAddr = "198.51.100.9:5004".parse().unwrap();
    assert_eq!(
        bob_end.receive(&one(99, 5, KEY), stranger, start),
        VideoReceived::Held
    );
    assert_eq!(bob_end.destination(), alice());
    // interleaved with more of them, the far end is still believed
    assert_eq!(
        bob_end.receive(&one(7, 100, KEY), alice(), start),
        VideoReceived::Held
    );
    bob_end.receive(&one(98, 900, KEY), stranger, start);
    assert_eq!(
        bob_end.receive(&one(7, 101, INTER), alice(), start),
        VideoReceived::Taken
    );
    assert_eq!(numbers(&mut bob_end), [100, 101]);
    assert_eq!(bob_end.destination(), alice());
}

#[test]
fn a_far_end_that_moved_is_followed_to_its_new_address() {
    let start = Instant::now();
    let mut bob_end = session(&vp8_bob(PLI), start);
    for sequence in 1..=3 {
        bob_end.receive(&one(7, sequence, KEY), alice(), start);
    }
    let moved: SocketAddr = "203.0.113.7:6000".parse().unwrap();
    bob_end.relocate(moved);
    assert_eq!(bob_end.destination(), moved);
    // one more in flight from the old address: taken, and not followed
    assert_eq!(
        bob_end.receive(&one(7, 4, INTER), alice(), start),
        VideoReceived::Taken
    );
    assert_eq!(bob_end.destination(), moved);
    // the same source from the new one goes on where it was
    bob_end.receive(&one(7, 5, INTER), moved, start);
    bob_end.receive(&one(7, 6, INTER), moved, start);
    assert_eq!(numbers(&mut bob_end), [1, 2, 3, 4, 5, 6]);
    assert_eq!(
        bob_end.receive(&one(7, 7, INTER), alice(), start),
        VideoReceived::Dropped(VideoDiscard::ForeignAddress)
    );
}

#[test]
fn a_far_end_that_said_it_moved_and_did_not_is_sent_to_where_it_is() {
    let start = Instant::now();
    let mut bob_end = session(&vp8_bob(PLI), start);
    for sequence in 1..=3 {
        bob_end.receive(&one(7, sequence, KEY), alice(), start);
    }
    bob_end.relocate("203.0.113.7:6000".parse().unwrap());
    for sequence in 4..=28 {
        bob_end.receive(&one(7, sequence, INTER), alice(), start);
    }
    assert_eq!(bob_end.destination(), alice());
    assert_eq!(numbers(&mut bob_end).len(), 28, "and nothing was missed");
}

#[test]
fn the_far_end_may_send_any_format_agreed_and_change_between_them() {
    let start = Instant::now();
    let h264 = VideoFormat::H264(PacketizationMode::NonInterleaved);
    let config =
        config(1, 97, 0, 0, alice(), h264).with_accepted(vec![(97, h264), (96, VideoFormat::Vp8)]);
    let mut bob_end = session(&config, start);
    let with_type = |payload_type: u8, sequence: u16, payload: &[u8]| {
        let mut datagram = one(7, sequence, payload);
        datagram[1] = 0x80 | payload_type;
        datagram
    };
    bob_end.receive(&with_type(96, 1, KEY), alice(), start);
    bob_end.receive(&with_type(96, 2, INTER), alice(), start);
    assert_eq!(numbers(&mut bob_end), [1, 2]);
    bob_end.receive(&with_type(97, 3, &[0x65, 0x88, 1]), alice(), start);
    assert_eq!(numbers(&mut bob_end), [3]);
    // late, and of the format before: it brings that one back for nobody
    bob_end.receive(&with_type(97, 5, &[0x41, 0x9a, 1]), alice(), start);
    bob_end.receive(&with_type(96, 4, INTER), alice(), start);
    bob_end.handle_timeout(start + Duration::from_millis(250));
    bob_end.receive(&with_type(97, 6, &[0x65, 0x88, 1]), alice(), start);
    assert_eq!(numbers(&mut bob_end), [6]);
    assert_eq!(
        bob_end.receive(&with_type(98, 7, KEY), alice(), start),
        VideoReceived::Dropped(VideoDiscard::PayloadType(98))
    );
}

#[test]
fn another_format_is_sent_from_a_keyframe_on_and_nothing_of_the_last() {
    let start = Instant::now();
    let (mut alice_end, _) = pair(VideoFormat::Vp8, start);
    alice_end.send_frame(&vp8_keyframe(5000), start).unwrap();
    let first = alice_end.poll_transmit(start).unwrap();
    let sent = RtpPacket::parse(&first.datagram).unwrap().header().sequence;
    let h264 = VideoFormat::H264(PacketizationMode::NonInterleaved);
    alice_end.reformat(h264, 97, vec![(97, h264)], start);
    assert_eq!(alice_end.queued(), 0);
    assert_eq!(asked(&mut alice_end), 1);
    alice_end
        .send_frame(&annex_b(&[SPS, PPS, &idr(100)]), start)
        .unwrap();
    let packets = drain(&mut alice_end, start, start + Duration::from_secs(1));
    let header = RtpPacket::parse(&packets[0].0).unwrap().header();
    assert_eq!(header.payload_type, 97);
    assert_eq!(
        header.sequence,
        sent.wrapping_add(2),
        "a gap where the frame was cut, so that its half does not pass for all of it"
    );
}

#[test]
fn packets_dropped_whole_leave_no_gap() {
    let start = Instant::now();
    let (mut alice_end, mut bob_end) = pair(VideoFormat::Vp8, start);
    carry(&mut alice_end, &mut bob_end, &vp8_keyframe(100), start);
    alice_end.send_frame(&vp8_interframe(5000), start).unwrap();
    alice_end.drop_queued();
    let later = start + Duration::from_secs(1);
    assert_eq!(
        alice_end.send_frame(&vp8_interframe(100), later),
        Err(VideoSendError::KeyframeOwed),
        "it leans on the one dropped"
    );
    carry(&mut alice_end, &mut bob_end, &vp8_keyframe(100), later);
    assert_eq!(numbers(&mut bob_end), [1000, 1001]);
}

#[test]
fn a_stream_not_receiving_keeps_its_place_and_starts_again_at_a_keyframe() {
    let start = Instant::now();
    let mut bob_end = session(&vp8_bob(PLI), start);
    for sequence in 1..=3 {
        bob_end.receive(&one(7, sequence, KEY), alice(), start);
    }
    assert_eq!(numbers(&mut bob_end), [1, 2, 3]);
    bob_end.set_receiving(false);
    assert_eq!(
        bob_end.receive(&one(7, 4, INTER), alice(), start),
        VideoReceived::Dropped(VideoDiscard::NotReceiving)
    );
    bob_end.set_receiving(true);
    bob_end.receive(&one(7, 5, INTER), alice(), start);
    assert_eq!(numbers(&mut bob_end), [], "it refers to one never seen");
    bob_end.receive(&one(7, 6, KEY), alice(), start);
    assert_eq!(numbers(&mut bob_end), [6]);
}

#[test]
fn new_keys_carry_the_stream_on() {
    let start = Instant::now();
    let (mut alice_end, mut bob_end) = secured_pair(start);
    carry(&mut alice_end, &mut bob_end, &vp8_keyframe(3000), start);
    let policy = Policy::new(Suite::AesCm80);
    let fresh = || Master::new(&[0x55; 16], &[0x66; 14]);
    bob_end.rekey_remote(policy, fresh(), Rekeyed::Key);
    alice_end.rekey_local(policy, fresh(), Rekeyed::Key);
    let later = start + Duration::from_secs(1);
    carry(&mut alice_end, &mut bob_end, &vp8_interframe(3000), later);
    assert_eq!(numbers(&mut bob_end).len(), 2);
}

#[test]
fn a_fir_whose_keyframe_broke_is_a_new_command_the_next_time() {
    let start = Instant::now();
    let mut alice_end = session(
        &config(0x1111_1111, 96, 1000, 5000, bob(), VideoFormat::Vp8).with_feedback(FIR),
        start,
    );
    let mut bob_end = session(&vp8_bob(FIR).with_fir_sequence(41), start);
    carry(&mut alice_end, &mut bob_end, &vp8_interframe(2000), start);
    let (request, sent) = next_rtcp(&mut bob_end, start, start);
    alice_end.receive_rtcp(&request, bob(), sent, ntp(start, sent));
    assert_eq!(asked(&mut alice_end), 1);
    // the keyframe comes without its middle
    let at = start + Duration::from_millis(100);
    alice_end.send_frame(&vp8_keyframe(4000), at).unwrap();
    for (index, (datagram, left)) in drain(&mut alice_end, at, at + Duration::from_millis(100))
        .into_iter()
        .enumerate()
    {
        if index != 1 {
            bob_end.receive(&datagram, alice(), left);
        }
    }
    let at = start + Duration::from_millis(700);
    bob_end.handle_timeout(at);
    carry(&mut alice_end, &mut bob_end, &vp8_interframe(2000), at);
    let (again, sent) = next_rtcp(&mut bob_end, start, at);
    let numbers: Vec<u8> = picture_requests(&again)
        .1
        .iter()
        .map(|entry| entry.sequence)
        .collect();
    assert_eq!(numbers, [42]);
    alice_end.receive_rtcp(&again, bob(), sent, ntp(start, sent));
    assert_eq!(asked(&mut alice_end), 1);
}

#[test]
fn a_fir_repeated_long_after_its_keyframe_left_is_taken_for_another() {
    let start = Instant::now();
    let mut alice_end = session(
        &config(0x1111_1111, 96, 1000, 5000, bob(), VideoFormat::Vp8).with_feedback(FIR),
        start,
    );
    let mut bob_end = session(&vp8_bob(FIR).with_fir_sequence(41), start);
    carry(&mut alice_end, &mut bob_end, &vp8_interframe(2000), start);
    let (request, sent) = next_rtcp(&mut bob_end, start, start);
    alice_end.receive_rtcp(&request, bob(), sent, ntp(start, sent));
    assert_eq!(asked(&mut alice_end), 1);
    let at = start + Duration::from_millis(100);
    alice_end.send_frame(&vp8_keyframe(3000), at).unwrap();
    // lost whole on the way
    let lost = drain(&mut alice_end, at, at + Duration::from_millis(100));
    assert!(!lost.is_empty());
    // a repetition that crossed it says nothing new; one a second later does
    for (after, wanted) in [(300, 0), (1200, 1)] {
        let at = start + Duration::from_millis(after);
        alice_end.receive_rtcp(&request, bob(), at, ntp(start, at));
        assert_eq!(asked(&mut alice_end), wanted, "after {after} ms");
    }
}

#[test]
fn a_far_end_asking_over_and_over_is_answered_at_its_pace_not_its_own() {
    let start = Instant::now();
    let mut alice_end = session(
        &config(0x1111_1111, 96, 1000, 5000, bob(), VideoFormat::Vp8).with_feedback(PLI),
        start,
    );
    let mut bob_end = session(&vp8_bob(PLI), start);
    carry(&mut alice_end, &mut bob_end, &vp8_interframe(2000), start);
    let (request, sent) = next_rtcp(&mut bob_end, start, start);
    for _ in 0..50 {
        alice_end.receive_rtcp(&request, bob(), sent, ntp(start, sent));
    }
    assert_eq!(asked(&mut alice_end), 1);
    // one was held back, and comes when its time does
    let next = alice_end.poll_timeout().unwrap();
    assert!(next <= sent + Duration::from_millis(300));
    let due = sent + Duration::from_millis(300);
    alice_end.handle_timeout(due);
    assert_eq!(asked(&mut alice_end), 1);
    // unless a keyframe went in the meantime
    alice_end.receive_rtcp(&request, bob(), due, ntp(start, due));
    alice_end.send_frame(&vp8_keyframe(100), due).unwrap();
    alice_end.handle_timeout(due + Duration::from_secs(1));
    assert_eq!(asked(&mut alice_end), 0);
}

#[test]
fn a_keyframe_that_came_takes_back_the_request_still_waiting() {
    let start = Instant::now();
    let (mut alice_end, _) = pair(VideoFormat::Vp8, start);
    let mut bob_end = VideoSession::new(&vp8_bob(PLI), start, 0.97);
    let ms = |after: u64| start + Duration::from_millis(after);
    carry(&mut alice_end, &mut bob_end, &vp8_interframe(2000), ms(200));
    assert_eq!(reports(&mut bob_end, start, ms(300), 5).len(), 1);
    carry(&mut alice_end, &mut bob_end, &vp8_interframe(2000), ms(720));
    assert!(
        reports(&mut bob_end, start, ms(830), 5).is_empty(),
        "one Early packet between two Regular ones"
    );
    carry(&mut alice_end, &mut bob_end, &vp8_keyframe(3000), ms(900));
    let (report, _) = next_rtcp(&mut bob_end, start, ms(1000));
    assert_eq!(picture_requests(&report), (0, Vec::new()));
}

#[test]
fn a_caller_that_comes_back_late_sends_one_report() {
    let start = Instant::now();
    for feedback in [PLI, PictureFeedbackSupport::default()] {
        let mut bob_end = session(&vp8_bob(feedback), start);
        for sequence in 1..=2 {
            bob_end.receive(&one(7, sequence, KEY), alice(), start);
        }
        let late = start + Duration::from_secs(60);
        assert_eq!(reports(&mut bob_end, start, late, 10).len(), 1);
        assert!(bob_end.poll_timeout().unwrap() > late);
    }
}

/// RFC 4585 §3.5.3: about a report a second, and a request for a keyframe in between all the same.
#[test]
fn reports_leave_a_second_apart_and_a_request_does_not_wait_for_one() {
    let start = Instant::now();
    for heard in [false, true] {
        let mut bob_end = session(&vp8_bob(PLI), start);
        for sequence in 1..=2_u16 {
            if heard {
                bob_end.receive(&one(7, sequence, KEY), alice(), start);
            }
        }
        let ms = |after: u64| start + Duration::from_millis(after);
        let sent: usize = (0..10_000)
            .map(|at| reports(&mut bob_end, start, ms(at), 5).len())
            .sum();
        assert!((8..=12).contains(&sent), "{sent} in ten seconds");
        if heard {
            let (_, last) = next_rtcp(&mut bob_end, start, ms(10_000));
            let asked_at = last + Duration::from_millis(100);
            bob_end.request_keyframe(asked_at);
            let (request, sent) = next_rtcp(&mut bob_end, start, asked_at);
            assert_eq!(picture_requests(&request).0, 1);
            assert!(sent <= asked_at + Duration::from_millis(200));
        }
    }
}

#[test]
fn a_stream_with_nothing_to_ask_wakes_its_caller_for_little_but_reports() {
    let start = Instant::now();
    let mut bob_end = session(&vp8_bob(PLI), start);
    let (mut now, mut woken, mut sent) = (start, 0_u32, 0_u32);
    while now < start + Duration::from_mins(1) {
        now = bob_end.poll_timeout().unwrap().max(now);
        woken += 1;
        let unit = f64::from(woken % 7) / 7.0;
        sent += u32::from(bob_end.poll_rtcp(now, ntp(start, now), unit).is_some());
    }
    assert!(sent > 40, "{sent}");
    assert!(woken < 8 * sent, "{woken} times for {sent}");
}

#[test]
fn an_h264_keyframe_needs_its_parameter_sets_once() {
    let start = Instant::now();
    let format = VideoFormat::H264(PacketizationMode::NonInterleaved);
    let (sps, pps, idr): (&[u8], &[u8], &[u8]) = (
        &[0x67, 0x42, 0xe0, 0x1f],
        &[0x68, 0xce],
        &[0x65, 0x88, 0x84],
    );
    let mut alice_end = session(&config(1, 96, 0, 0, bob(), format), start);
    assert_eq!(
        alice_end.send_frame(&annex_b(&[idr]), start),
        Err(VideoSendError::NoParameterSets)
    );
    alice_end.send_frame(&annex_b(&[sps, pps]), start).unwrap();
    alice_end.send_frame(&annex_b(&[idr]), start).unwrap();

    // the encoder that gave them with its first frame does not repeat them for a path found later
    let mut alice_end = session(&config(1, 96, 0, 0, bob(), format), start);
    alice_end.set_suspended(true);
    assert_eq!(
        alice_end.send_frame(&annex_b(&[sps, pps, idr]), start),
        Err(VideoSendError::NoPath)
    );
    alice_end.set_suspended(false);
    alice_end.send_frame(&annex_b(&[idr]), start).unwrap();
}

#[test]
fn no_rtcp_bandwidth_is_a_slow_schedule_and_not_a_flood() {
    let start = Instant::now();
    // so little that the first report is a day away
    for (bandwidth, sent) in [(0.0, 1), (f64::INFINITY, 1), (1e-300, 0)] {
        let mut bob_end = session(&vp8_bob(PLI).with_rtcp_bandwidth(bandwidth), start);
        let at = start + Duration::from_secs(5);
        assert_eq!(
            reports(&mut bob_end, start, at, 10).len(),
            sent,
            "{bandwidth:e}"
        );
        assert!(bob_end.poll_timeout().unwrap() > at, "{bandwidth:e}");
    }
}

#[test]
fn while_its_keys_are_awaited_a_stream_asks_to_be_woken_for_nothing() {
    let start = Instant::now();
    let later = start + Duration::from_secs(10);
    for feedback in [PLI, PictureFeedbackSupport::default()] {
        let mut bob_end =
            session(&vp8_bob(feedback), start).awaiting_keys(Policy::new(Suite::AesCm80));
        assert_eq!(bob_end.poll_timeout(), None);
        assert!(reports(&mut bob_end, start, later, 5).is_empty());
        assert!(bob_end.keyed(keys().1));
        assert!(bob_end.poll_timeout().is_some());
        assert_eq!(reports(&mut bob_end, start, later, 5).len(), 1);
    }
}

/// ICE found no path yet, or lost it: nothing leaves, nothing is owed, and what waited is not sent
/// late.
#[test]
fn a_suspended_stream_sends_nothing_and_still_listens() {
    let start = Instant::now();
    let later = start + Duration::from_secs(10);
    let (mut alice_end, _) = pair(VideoFormat::Vp8, start);
    alice_end.send_frame(&vp8_keyframe(5000), start).unwrap();
    alice_end.poll_transmit(start).unwrap();
    alice_end.set_suspended(true);
    assert_eq!(alice_end.queued(), 0);
    assert_eq!(alice_end.poll_transmit(later), None);
    assert_eq!(
        alice_end.send_frame(&vp8_keyframe(100), later),
        Err(VideoSendError::NoPath)
    );
    assert_eq!(alice_end.poll_timeout(), None);
    assert!(reports(&mut alice_end, start, later, 5).is_empty());
    for sequence in 1..=2 {
        alice_end.receive(&one(7, sequence, KEY), bob(), later);
    }
    assert_eq!(numbers(&mut alice_end), [1, 2]);

    alice_end.set_suspended(false);
    assert_eq!(reports(&mut alice_end, start, later, 5).len(), 1);
    alice_end.send_frame(&vp8_keyframe(100), later).unwrap();
    assert!(alice_end.poll_transmit(later).is_some());
    alice_end.set_suspended(true);
    assert_eq!(alice_end.goodbye(later, ntp(start, later)), None);
}

/// RFC 8445 §12.1: before a pair is selected the far end sends on whichever is valid.
#[test]
fn a_stream_that_follows_takes_its_source_from_one_address_to_the_next() {
    let start = Instant::now();
    let mut bob_end = session(&vp8_bob(PLI), start);
    bob_end.set_following(true);
    let other: SocketAddr = "203.0.113.7:6000".parse().unwrap();
    for (sequence, from) in [
        (1, alice()),
        (2, alice()),
        (3, other),
        (4, alice()),
        (5, other),
    ] {
        bob_end.receive(&one(7, sequence, KEY), from, start);
    }
    assert_eq!(numbers(&mut bob_end), [1, 2, 3, 4, 5]);
    assert_eq!(bob_end.destination(), other);
    bob_end.set_following(false);
    assert_eq!(
        bob_end.receive(&one(7, 6, KEY), alice(), start),
        VideoReceived::Dropped(VideoDiscard::ForeignAddress)
    );
}

#[test]
fn a_far_end_that_takes_no_rtcp_is_sent_none() {
    let start = Instant::now();
    let mut bob_end = session(&vp8_bob(PLI).with_rtcp(VideoRtcp::Off), start);
    for sequence in 1..=2 {
        bob_end.receive(&one(7, sequence, KEY), alice(), start);
    }
    assert_eq!(numbers(&mut bob_end), [1, 2]);
    assert_eq!(bob_end.poll_timeout(), None);
    bob_end.request_keyframe(start);
    assert_eq!(bob_end.poll_event(), Some(VideoEvent::KeyframeNeeded));
    let later = start + Duration::from_secs(60);
    assert!(reports(&mut bob_end, start, later, 5).is_empty());
    assert_eq!(bob_end.goodbye(later, ntp(start, later)), None);
}

#[test]
fn rtcp_on_its_own_port_follows_the_far_end_through_its_nat() {
    let start = Instant::now();
    let described: SocketAddr = "192.168.1.20:5004".parse().unwrap();
    let described_rtcp: SocketAddr = "192.168.1.20:5005".parse().unwrap();
    let seen: SocketAddr = "203.0.113.7:61000".parse().unwrap();
    let seen_rtcp: SocketAddr = "203.0.113.7:61001".parse().unwrap();
    let config = config(0x2222_2222, 96, 0, 0, described, VideoFormat::Vp8)
        .with_feedback(PLI)
        .with_rtcp(VideoRtcp::SeparatePort(described_rtcp));
    let mut bob_end = session(&config, start);
    let to = |end: &mut VideoSession, after: u64| {
        let at = start + Duration::from_secs(after);
        end.poll_rtcp(at, ntp(start, at), 0.5).unwrap().to
    };
    assert_eq!(to(&mut bob_end, 5), described_rtcp);
    for sequence in 1..=2 {
        bob_end.receive(&one(7, sequence, KEY), seen, start);
    }
    assert_eq!(to(&mut bob_end, 10), SocketAddr::new(seen.ip(), 5005));
    let (mut alice_end, _) = pair(VideoFormat::Vp8, start);
    let (report, sent) = next_rtcp(&mut alice_end, start, start);
    let stranger: SocketAddr = "198.51.100.9:40005".parse().unwrap();
    for (from, wanted) in [
        (
            stranger,
            VideoRtcpReceived::Dropped(VideoRtcpDiscard::ForeignAddress),
        ),
        (seen_rtcp, VideoRtcpReceived::Read),
    ] {
        assert_eq!(
            bob_end.receive_rtcp(&report, from, sent, ntp(start, sent)),
            wanted
        );
    }
    assert_eq!(to(&mut bob_end, 15), seen_rtcp);
}

#[test]
fn rtcp_from_a_stranger_is_not_read_before_any_rtp_either() {
    let start = Instant::now();
    let mut alice_end = session(
        &config(0x1111_1111, 96, 1000, 5000, bob(), VideoFormat::Vp8).with_feedback(PLI),
        start,
    );
    let mut bob_end = session(&vp8_bob(PLI), start);
    carry(&mut alice_end, &mut bob_end, &vp8_interframe(2000), start);
    let (request, sent) = next_rtcp(&mut bob_end, start, start);
    let stranger: SocketAddr = "198.51.100.9:40005".parse().unwrap();
    assert_eq!(
        alice_end.receive_rtcp(&request, stranger, sent, ntp(start, sent)),
        VideoRtcpReceived::Dropped(VideoRtcpDiscard::ForeignAddress)
    );
    assert_eq!(asked(&mut alice_end), 0);
}

#[test]
fn packets_resent_after_a_hundred_more_still_repair_their_frame() {
    let start = Instant::now();
    let mut bob_end = session(&vp8_bob(NACK), start);
    let slice = |sequence: u16| {
        let payload: &[u8] = if sequence == 1000 {
            &[0x10, 0x10, 1]
        } else {
            &[0x00, 5]
        };
        packet(7, 96, sequence, sequence == 1159, payload)
    };
    let lost = [1005, 1006];
    let mut at = start;
    for sequence in 1000..=1159 {
        at += Duration::from_millis(1);
        if !lost.contains(&sequence) {
            bob_end.receive(&slice(sequence), alice(), at);
        }
        if sequence == 1110 {
            for resent in lost {
                assert_eq!(
                    bob_end.receive(&slice(resent), alice(), at),
                    VideoReceived::Taken
                );
            }
        }
    }
    assert_eq!(numbers(&mut bob_end), [1000]);
    let (report, _) = next_rtcp(&mut bob_end, start, at);
    let read = ReceivedRtcp::parse(&report, &ReducedSize::new(false)).unwrap();
    let packets: Vec<_> = read.compound().unwrap().packets().collect();
    let RtcpPacket::ReceiverReport(rr) = &packets[0] else {
        panic!("{packets:?}");
    };
    assert_eq!(rr.reports().next().unwrap().cumulative_lost, 0);
}

#[test]
fn only_holes_still_open_are_reported_and_never_more_than_a_packet_holds() {
    let start = Instant::now();
    let mut bob_end = session(&vp8_bob(NACK), start);
    let ms = |after: u64| start + Duration::from_millis(after);
    for (sequence, after) in [(100, 0), (101, 0), (103, 10)] {
        bob_end.receive(&one(7, sequence, KEY), alice(), ms(after));
    }
    // a hole stands ten milliseconds, for a packet that only arrived late
    assert!(reports(&mut bob_end, start, ms(19), 5).is_empty());
    let early = reports(&mut bob_end, start, ms(20), 5);
    assert_eq!(early.len(), 1);
    assert_eq!(nacked(&early[0]), [102]);
    for (sequence, after) in [(105, 20), (104, 29)] {
        bob_end.receive(&one(7, sequence, KEY), alice(), ms(after));
    }
    let (report, _) = next_rtcp(&mut bob_end, start, ms(30));
    assert!(!nacked(&report).contains(&104));
    // a far end that sends one number in 512
    let mut sequence = 105_u16;
    for _ in 0..3000 {
        sequence = sequence.wrapping_add(512);
        bob_end.receive(&one(7, sequence, KEY), alice(), ms(40));
    }
    let mut at = ms(40);
    for _ in 0..3 {
        let (report, sent) = next_rtcp(&mut bob_end, start, at);
        assert!(report.len() <= VideoStreamConfig::DEFAULT_MAX_PACKET);
        at = sent + Duration::from_millis(1);
    }
}

#[test]
fn a_source_numbering_again_from_a_little_behind_is_followed() {
    let start = Instant::now();
    let mut bob_end = session(&vp8_bob(PLI), start);
    for sequence in 2990..=2999 {
        bob_end.receive(&one(7, sequence, KEY), alice(), start);
    }
    assert_eq!(numbers(&mut bob_end).len(), 10);
    // past what may be late, and within what the assembler would call so
    let outcomes: Vec<_> = (2400..=2405)
        .map(|sequence| bob_end.receive(&one(7, sequence, KEY), alice(), start))
        .collect();
    assert_eq!(
        outcomes[0],
        VideoReceived::Dropped(VideoDiscard::BadSequence)
    );
    assert_eq!(numbers(&mut bob_end), [2401, 2402, 2403, 2404, 2405]);
}

#[test]
fn a_sender_with_a_report_between_two_frames_is_still_a_sender() {
    let start = Instant::now();
    let mut alice_end = session(
        &config(0x1111_1111, 96, 1000, 5000, bob(), VideoFormat::Vp8).with_feedback(PLI),
        start,
    );
    alice_end.send_frame(&vp8_keyframe(100), start).unwrap();
    alice_end.poll_transmit(start).unwrap();
    let mut at = start;
    let kinds: Vec<bool> = (0..3)
        .map(|_| {
            let (report, sent) = next_rtcp(&mut alice_end, start, at);
            at = sent + Duration::from_millis(1);
            let read = ReceivedRtcp::parse(&report, &ReducedSize::new(false)).unwrap();
            let first = read.compound().unwrap().packets().next();
            matches!(first, Some(RtcpPacket::SenderReport(_)))
        })
        .collect();
    assert_eq!(kinds, [true, true, false]);
}

#[test]
fn a_caller_woken_by_a_coarse_clock_still_sends_at_the_rate() {
    let start = Instant::now();
    let config = config(1, 96, 0, 0, bob(), VideoFormat::Vp8).with_pacing_rate(3_750_000);
    let mut alice_end = session(&config, start);
    // 1.5 Mbit/s of frames, on a clock that ticks every 15.625 ms
    for step in 0..640_u32 {
        let at = start + Duration::from_micros(15_625) * step;
        if step % 2 == 0 {
            alice_end.send_frame(&vp8_keyframe(5859), at).unwrap();
        }
        while alice_end.poll_transmit(at).is_some() {}
    }
    assert!(alice_end.queued() < 10_000, "{}", alice_end.queued());
}

#[test]
fn frames_nobody_takes_are_not_kept_for_ever() {
    let start = Instant::now();
    let mut bob_end = session(&vp8_bob(PLI), start);
    for sequence in 0..2000_u16 {
        let payload = if sequence == 0 { KEY } else { INTER };
        bob_end.receive(&one(7, sequence, payload), alice(), start);
    }
    let waiting = core::iter::from_fn(|| bob_end.poll_event()).count();
    assert!(waiting <= 513, "{waiting}");
    // and the picture comes back at the next keyframe
    bob_end.receive(&one(7, 2000, KEY), alice(), start);
    assert_eq!(numbers(&mut bob_end), [2000]);
}

#[test]
fn a_stream_that_says_goodbye_says_it_once_and_sends_nothing_after() {
    let start = Instant::now();
    let (mut alice_end, mut silent) = pair(VideoFormat::Vp8, start);
    assert_eq!(silent.goodbye(start, ntp(start, start)), None);
    alice_end.send_frame(&vp8_keyframe(5000), start).unwrap();
    alice_end.poll_transmit(start).unwrap();
    let bye = alice_end.goodbye(start, ntp(start, start)).unwrap();
    let read = ReceivedRtcp::parse(&bye.datagram, &ReducedSize::new(false)).unwrap();
    let left: Vec<u32> = read
        .compound()
        .unwrap()
        .packets()
        .filter_map(|packet| match packet {
            RtcpPacket::Goodbye(goodbye) => Some(goodbye.sources().collect::<Vec<_>>()),
            _ => None,
        })
        .flatten()
        .collect();
    assert_eq!(left, [0x1111_1111]);
    assert_eq!(alice_end.queued(), 0);
    assert_eq!(alice_end.poll_timeout(), None);
    let later = start + Duration::from_secs(60);
    assert_eq!(alice_end.poll_rtcp(later, ntp(start, later), 0.5), None);
    assert_eq!(alice_end.goodbye(later, ntp(start, later)), None);
}

/// Alice's encoder follows her target for `seconds`, a picture every 40 ms, over a way that drops
/// every `drops`th packet. Each rate she was told.
fn film(
    (alice_end, bob_end): (&mut VideoSession, &mut VideoSession),
    start: Instant,
    (from, seconds): (u64, u64),
    drops: usize,
) -> Vec<u32> {
    let (mut told, mut target, mut left) = (Vec::new(), RateControl::START, 0);
    for at in from * 1000..(from + seconds) * 1000 {
        let now = start + Duration::from_millis(at);
        if at % 40 == 0 {
            let octets = usize::try_from(target / 200).unwrap();
            alice_end.send_frame(&vp8_keyframe(octets), now).unwrap();
        }
        while let Some(packet) = alice_end.poll_transmit(now) {
            left += 1;
            if left % drops != 0 {
                bob_end.receive(&packet.datagram, alice(), now);
            }
        }
        if let Some(report) = bob_end.poll_rtcp(now, ntp(start, now), 0.5) {
            alice_end.receive_rtcp(&report.datagram, bob(), now, ntp(start, now));
        }
        let _ = alice_end.poll_rtcp(now, ntp(start, now), 0.5);
        while bob_end.poll_event().is_some() {}
        while let Some(event) = alice_end.poll_event() {
            if let VideoEvent::BitRate(rate) = event {
                told.push(rate);
                target = rate;
            }
        }
    }
    told
}

#[test]
fn the_encoder_is_told_a_rate_the_way_to_the_far_end_carries() {
    let start = Instant::now();
    let (mut alice_end, mut bob_end) = pair(VideoFormat::Vp8, start);
    alice_end.adapt_bit_rate(1_000_000, start);
    // without feedback agreed a report comes every few seconds
    let climbed = film((&mut alice_end, &mut bob_end), start, (0, 45), usize::MAX);
    assert_eq!(climbed.first(), Some(&RateControl::START));
    assert_eq!(climbed.last(), Some(&1_000_000));
    // a fifth of it lost
    let lowered = film((&mut alice_end, &mut bob_end), start, (45, 20), 5);
    assert!(lowered.last().unwrap() < &800_000, "{lowered:?}");
    // an encoder with a rate of its own is told nothing
    alice_end.set_bit_rate(400_000, start + Duration::from_secs(65));
    assert_eq!(alice_end.target_bit_rate(), None);
    let after = film((&mut alice_end, &mut bob_end), start, (65, 10), 5);
    assert!(after.is_empty(), "{after:?}");
}

/// A way that carries `rate` bits a second behind a queue of `deep` milliseconds, and takes
/// `trip` milliseconds besides.
struct Narrow {
    rate: u64,
    deep: u64,
    trip: u64,
    /// When the queue is empty, in microseconds.
    free: u64,
    flying: VecDeque<(u64, Vec<u8>, bool)>,
    dropped: u32,
}

impl Narrow {
    fn take(&mut self, now: u64, datagram: Vec<u8>, control: bool) {
        let wait = self.free.saturating_sub(now);
        if wait > self.deep * 1000 {
            self.dropped += 1;
            return;
        }
        // with its IP and UDP headers
        let bits = (datagram.len() as u64 + 28) * 8;
        self.free = now + wait + bits * 1_000_000 / self.rate;
        let there = self.free + self.trip * 1000;
        self.flying.push_back((there, datagram, control));
    }

    fn arrived(&mut self, now: u64) -> Option<(Vec<u8>, bool)> {
        if self.flying.front()?.0 > now {
            return None;
        }
        self.flying
            .pop_front()
            .map(|(_, datagram, control)| (datagram, control))
    }
}

/// What a film over a narrow way was like.
#[derive(Debug, Default)]
struct Watched {
    /// The target at the end of each second.
    targets: Vec<u32>,
    /// The longest a viewer looked at one picture, in milliseconds, once ten seconds had passed.
    frozen: u64,
    dropped: u32,
    worst_queue: u64,
}

/// `seconds` of film over `way`, its encoder following the target and making a keyframe four
/// times the size of a picture whenever one is asked for.
fn narrowed(mut way: Narrow, seconds: u64) -> Watched {
    let start = Instant::now();
    let mut alice_end = session(
        &config(0x1111_1111, 96, 1000, 5000, bob(), VideoFormat::Vp8).with_feedback(PLI),
        start,
    );
    let mut bob_end = session(&vp8_bob(PLI), start);
    alice_end.adapt_bit_rate(1_500_000, start);
    let mut watched = Watched::default();
    let (mut target, mut wanted, mut watching, mut seen) = (0, true, false, 0);
    let mut back: VecDeque<(u64, Vec<u8>)> = VecDeque::new();
    for at in 0..seconds * 1000 {
        let now = start + Duration::from_millis(at);
        while let Some(event) = alice_end.poll_event() {
            match event {
                VideoEvent::BitRate(rate) => target = rate,
                VideoEvent::KeyframeRequested => wanted = true,
                _ => {}
            }
        }
        if at % 40 == 0 {
            let octets = usize::try_from(target / 200).unwrap();
            let frame = if wanted {
                vp8_keyframe(octets * 4)
            } else {
                vp8_interframe(octets)
            };
            wanted = alice_end.send_frame(&frame, now).is_err();
        }
        while let Some(packet) = alice_end.poll_transmit(now) {
            way.take(at * 1000, packet.datagram, false);
        }
        if let Some(report) = alice_end.poll_rtcp(now, ntp(start, now), 0.5) {
            way.take(at * 1000, report.datagram, true);
        }
        while let Some((datagram, control)) = way.arrived(at * 1000) {
            if control {
                bob_end.receive_rtcp(&datagram, alice(), now, ntp(start, now));
            } else {
                bob_end.receive(&datagram, alice(), now);
            }
        }
        bob_end.handle_timeout(now);
        while let Some(event) = bob_end.poll_event() {
            if let VideoEvent::Frame { frame, .. } = event {
                watching = frame.keyframe || (watching && !frame.after_loss);
                if watching {
                    if at > 10_000 {
                        watched.frozen = watched.frozen.max(at - seen);
                    }
                    seen = at;
                }
            }
        }
        if let Some(report) = bob_end.poll_rtcp(now, ntp(start, now), 0.5) {
            back.push_back((at + way.trip, report.datagram));
        }
        while back.front().is_some_and(|(due, _)| *due <= at) {
            let (_, report) = back.pop_front().unwrap();
            alice_end.receive_rtcp(&report, bob(), now, ntp(start, now));
        }
        watched.worst_queue = watched
            .worst_queue
            .max(way.free.saturating_sub(at * 1000) / 1000);
        if at % 1000 == 999 {
            watched.targets.push(target);
        }
    }
    watched.dropped = way.dropped;
    watched
}

#[test]
fn a_narrow_way_is_filled_and_not_flooded() {
    for (rate, deep) in [
        (400_000, 300),
        (400_000, 2_000),
        (800_000, 100),
        (120_000, 500),
    ] {
        let way = Narrow {
            rate,
            deep,
            trip: 40,
            free: 0,
            flying: VecDeque::new(),
            dropped: 0,
        };
        let watched = narrowed(way, 70);
        let settled = &watched.targets[20..];
        let mean = settled.iter().copied().map(u64::from).sum::<u64>() / settled.len() as u64;
        assert!(mean > rate * 65 / 100, "{rate} {deep}: {mean}");
        assert!(mean < rate, "{rate} {deep}: {mean}");
        assert!(watched.frozen < 2_000, "{rate} {deep}: {watched:?}");
        assert!(watched.dropped < 400, "{rate} {deep}: {watched:?}");
        assert!(watched.worst_queue < 1_500, "{rate} {deep}: {watched:?}");
    }
}

#[test]
fn a_stream_counts_what_it_sent_took_and_lost_across_its_sources() {
    let start = Instant::now();
    let mut bob_end = session(&vp8_bob(PLI), start);
    assert_eq!(bob_end.statistics(), VideoStatistics::default());
    for sequence in [1, 2, 3, 6, 7] {
        bob_end.receive(&one(7, sequence, KEY), alice(), start);
    }
    let counted = bob_end.statistics();
    assert_eq!(counted.packets_received, 5);
    assert_eq!(counted.packets_lost, 2);
    // one of the two late
    bob_end.receive(&one(7, 5, KEY), alice(), start);
    assert_eq!(bob_end.statistics().packets_lost, 1);
    // another source starts its own count, and the last one's loss stays
    for sequence in [200, 201, 202, 204] {
        bob_end.receive(&one(9, sequence, KEY), alice(), start);
    }
    let counted = bob_end.statistics();
    assert_eq!(counted.packets_received, 10);
    assert_eq!(counted.packets_lost, 2);

    let (mut alice_end, mut bob_end) = pair(VideoFormat::Vp8, start);
    carry(&mut alice_end, &mut bob_end, &vp8_keyframe(3000), start);
    let sent = alice_end.statistics();
    assert_eq!((sent.frames_sent, sent.keyframes_sent), (1, 1));
    assert_eq!(sent.packets_sent, bob_end.statistics().packets_received);
    assert!(sent.octets_sent > 3000, "{sent:?}");
    assert_eq!(bob_end.statistics().frames_received, 1);
    // the far end's word on it, once it reports
    assert_eq!(sent.far_lost, None);
    let (report, at) = next_rtcp(&mut bob_end, start, start);
    alice_end.receive_rtcp(&report, bob(), at, ntp(start, at));
    assert_eq!(alice_end.statistics().far_lost, Some(0));
    // two asking at once are one keyframe asked of the encoder
    alice_end.keyframe_requested(at);
    alice_end.keyframe_requested(at);
    assert_eq!(alice_end.statistics().keyframes_requested, 1);
}

#[test]
fn a_report_of_the_far_end_ties_its_clock_to_a_wall_clock() {
    let start = Instant::now();
    let (mut alice_end, mut bob_end) = pair(VideoFormat::Vp8, start);
    carry(&mut alice_end, &mut bob_end, &vp8_keyframe(3000), start);
    assert_eq!(bob_end.sender_clock(), None);
    let (report, sent) = next_rtcp(&mut alice_end, start, start);
    bob_end.receive_rtcp(&report, alice(), sent, ntp(start, sent));
    let clock = bob_end.sender_clock().unwrap();
    assert_eq!(clock.timestamp, alice_end.timestamp_at(sent));
    assert_eq!(clock.ntp, ntp(start, sent));
}
