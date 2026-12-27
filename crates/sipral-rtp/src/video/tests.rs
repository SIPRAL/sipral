// SPDX-License-Identifier: AGPL-3.0-only OR LicenseRef-Sipral-Commercial
// Copyright (c) 2026 Sipral

use std::time::{Duration, Instant};

use sipral_core::sdp::video::PacketizationMode;

use super::h264::nal_units;
use super::{
    AssemblerConfig, AssemblerEvent, Depacketizer, DepacketizerEvent, EncodedFrame, FrameAssembler,
    FrameInfo, H264Depacketizer, H264Packetizer, Incomplete, PictureId, VideoPacket, VideoPayload,
    Vp8Depacketizer, Vp8FrameOptions, Vp8Packetizer, even_pieces,
};
use crate::avpf::NackEntry;

/// A packet a test owns.
#[derive(Clone, Debug, PartialEq, Eq)]
struct Sent {
    sequence: u16,
    timestamp: u32,
    marker: bool,
    payload: Vec<u8>,
}

impl Sent {
    fn packet(&self) -> VideoPacket<'_> {
        VideoPacket {
            sequence: self.sequence,
            timestamp: self.timestamp,
            marker: self.marker,
            payload: &self.payload,
        }
    }
}

/// Number payloads from `sequence` on, all at `timestamp`.
fn number(payloads: Vec<VideoPayload>, sequence: &mut u16, timestamp: u32) -> Vec<Sent> {
    payloads
        .into_iter()
        .map(|payload| {
            let sent = Sent {
                sequence: *sequence,
                timestamp,
                marker: payload.marker,
                payload: payload.data,
            };
            *sequence = sequence.wrapping_add(1);
            sent
        })
        .collect()
}

fn drain(depacketizer: &mut impl Depacketizer) -> Vec<DepacketizerEvent> {
    core::iter::from_fn(|| depacketizer.poll()).collect()
}

fn frames(events: &[DepacketizerEvent]) -> Vec<&EncodedFrame> {
    events
        .iter()
        .filter_map(|event| match event {
            DepacketizerEvent::Frame(frame) => Some(frame),
            DepacketizerEvent::Incomplete { .. } => None,
        })
        .collect()
}

/// A VP8 frame: the payload header's P bit says key or inter (RFC 7741 §4.3).
fn vp8_frame(len: usize, key: bool, fill: u8) -> Vec<u8> {
    let mut frame = vec![fill; len];
    frame[0] = if key { 0x10 } else { 0x11 };
    frame
}

/// The fixed-seed generator the property tests draw from: a 64-bit linear
/// congruential sequence (Knuth's MMIX multiplier), its high half taken.
struct Draw(u64);

impl Draw {
    fn next(&mut self) -> u32 {
        self.0 = self
            .0
            .wrapping_mul(6_364_136_223_846_793_005)
            .wrapping_add(1_442_695_040_888_963_407);
        u32::try_from(self.0 >> 32).unwrap()
    }

    fn below(&mut self, bound: usize) -> usize {
        usize::try_from(self.next()).unwrap() % bound.max(1)
    }

    fn chance(&mut self, percent: usize) -> bool {
        self.below(100) < percent
    }
}

#[test]
fn pieces_are_as_even_as_they_go_and_cover_everything() {
    let sizes: Vec<usize> = even_pieces(10, 4).map(|range| range.len()).collect();
    assert_eq!(sizes, [4, 3, 3]);
    let ranges: Vec<_> = even_pieces(9, 3).collect();
    assert_eq!(ranges, [0..3, 3..6, 6..9]);
    let alone: Vec<_> = even_pieces(1, 1000)
        .map(|range| (range.start, range.end))
        .collect();
    assert_eq!(alone, [(0, 1)]);
}

#[test]
fn a_vp8_frame_is_split_to_the_budget_and_numbered() {
    let mut packetizer = Vp8Packetizer::new(Some(PictureId::Short(0x7f)));
    let frame = vp8_frame(100, true, 0xab);
    let out = packetizer
        .packetize(&frame, Vp8FrameOptions::default(), 40)
        .unwrap();
    // three octets of descriptor, 37 of frame a packet: three packets
    assert_eq!(out.len(), 3);
    assert!(out.iter().all(|payload| payload.data.len() <= 40));
    assert_eq!(out[0].data[..3], [0x90, 0x80, 0x7f]);
    assert_eq!(out[1].data[..3], [0x80, 0x80, 0x7f]);
    assert_eq!(
        out.iter().map(|p| p.marker).collect::<Vec<_>>(),
        [false, false, true]
    );
    // the next frame carries the next PictureID, wrapped
    assert_eq!(packetizer.picture_id(), Some(PictureId::Short(0)));
    let without = Vp8Packetizer::new(None)
        .packetize(&frame, Vp8FrameOptions::default(), 1200)
        .unwrap();
    assert_eq!(without.len(), 1);
    assert_eq!(without[0].data[0], 0x10, "X clear, S set, PID 0");
}

#[test]
fn a_vp8_packetizer_refuses_what_it_cannot_send() {
    let mut packetizer = Vp8Packetizer::new(Some(PictureId::Long(5)));
    assert_eq!(
        packetizer.packetize(&[], Vp8FrameOptions::default(), 100),
        Err(super::PacketizeError::EmptyFrame)
    );
    assert_eq!(
        packetizer.packetize(&[1, 2], Vp8FrameOptions::default(), 4),
        Err(super::PacketizeError::BudgetTooSmall { budget: 4, need: 5 })
    );
    let tl0_alone = Vp8FrameOptions {
        tl0_pic_idx: Some(3),
        ..Vp8FrameOptions::default()
    };
    assert_eq!(
        packetizer.packetize(&[1, 2], tl0_alone, 100),
        Err(super::PacketizeError::BadDescriptor)
    );
    assert_eq!(
        packetizer.picture_id(),
        Some(PictureId::Long(5)),
        "nothing sent"
    );
}

#[test]
fn vp8_packets_in_order_make_the_frame_again_with_its_descriptor() {
    let mut packetizer = Vp8Packetizer::new(Some(PictureId::Long(4711)));
    let frame = vp8_frame(500, true, 7);
    let mut sequence = 65_534;
    let sent = number(
        packetizer
            .packetize(&frame, Vp8FrameOptions::default(), 120)
            .unwrap(),
        &mut sequence,
        90_000,
    );
    let mut depacketizer = Vp8Depacketizer::new();
    for packet in &sent {
        depacketizer.push(packet.packet());
    }
    let events = drain(&mut depacketizer);
    let [DepacketizerEvent::Frame(out)] = events.as_slice() else {
        panic!("{events:?}");
    };
    assert_eq!(out.data, frame);
    assert!(out.keyframe);
    assert!(!out.after_loss);
    // four octets of descriptor, 116 of frame a packet: five, across the wrap
    assert_eq!((out.first_sequence, out.last_sequence), (65_534, 2));
    let FrameInfo::Vp8(descriptor) = out.info else {
        panic!("VP8");
    };
    assert_eq!(descriptor.picture_id, Some(PictureId::Long(4711)));
}

#[test]
fn a_vp8_frame_with_a_hole_is_thrown_away_and_the_next_says_so() {
    let mut packetizer = Vp8Packetizer::new(None);
    let mut sequence = 10;
    let first = number(
        packetizer
            .packetize(&vp8_frame(300, true, 1), Vp8FrameOptions::default(), 100)
            .unwrap(),
        &mut sequence,
        0,
    );
    let second = number(
        packetizer
            .packetize(&vp8_frame(50, false, 2), Vp8FrameOptions::default(), 100)
            .unwrap(),
        &mut sequence,
        3000,
    );
    let mut depacketizer = Vp8Depacketizer::new();
    for (index, packet) in first.iter().enumerate() {
        if index != 1 {
            depacketizer.push(packet.packet());
        }
    }
    depacketizer.push(second[0].packet());
    let events = drain(&mut depacketizer);
    assert_eq!(
        events[0],
        DepacketizerEvent::Incomplete {
            timestamp: 0,
            reason: Incomplete::Gap
        }
    );
    let got = frames(&events);
    assert_eq!(got.len(), 1);
    assert!(got[0].after_loss);
    assert!(!got[0].keyframe);
}

#[test]
fn a_vp8_frame_whose_first_packet_is_missing_has_no_start() {
    let mut packetizer = Vp8Packetizer::new(None);
    let mut sequence = 0;
    let sent = number(
        packetizer
            .packetize(&vp8_frame(300, true, 1), Vp8FrameOptions::default(), 100)
            .unwrap(),
        &mut sequence,
        0,
    );
    let mut depacketizer = Vp8Depacketizer::new();
    for packet in &sent[1..] {
        depacketizer.push(packet.packet());
    }
    assert_eq!(
        drain(&mut depacketizer),
        [DepacketizerEvent::Incomplete {
            timestamp: 0,
            reason: Incomplete::NoStart
        }]
    );
}

#[test]
fn repeats_and_stragglers_are_ignored_by_a_depacketizer() {
    let mut packetizer = Vp8Packetizer::new(None);
    let mut sequence = 100;
    let sent = number(
        packetizer
            .packetize(&vp8_frame(30, true, 1), Vp8FrameOptions::default(), 12)
            .unwrap(),
        &mut sequence,
        0,
    );
    let mut depacketizer = Vp8Depacketizer::new();
    depacketizer.push(sent[0].packet());
    depacketizer.push(sent[0].packet());
    depacketizer.push(sent[1].packet());
    depacketizer.push(sent[0].packet());
    for packet in &sent[2..] {
        depacketizer.push(packet.packet());
    }
    let events = drain(&mut depacketizer);
    assert_eq!(frames(&events).len(), 1, "{events:?}");
    assert_eq!(frames(&events)[0].data, vp8_frame(30, true, 1));
}

/// Parameter sets and one IDR slice, NAL unit bodies free of zero octets
/// so that no start code can appear inside one.
fn idr_access_unit(slice_len: usize) -> Vec<Vec<u8>> {
    let mut slice = vec![0x65, 0x88];
    slice.extend((0..slice_len).map(|n| u8::try_from(n % 251).unwrap() + 1));
    vec![
        vec![0x67, 0x42, 0xe0, 0x1f],
        vec![0x68, 0xce, 0x3c, 0x80],
        slice,
    ]
}

fn annex_b(units: &[Vec<u8>]) -> Vec<u8> {
    units
        .iter()
        .flat_map(|unit| [0, 0, 0, 1].into_iter().chain(unit.iter().copied()))
        .collect()
}

#[test]
fn an_h264_access_unit_survives_stap_a_and_fu_a() {
    let units = idr_access_unit(3000);
    let refs: Vec<&[u8]> = units.iter().map(Vec::as_slice).collect();
    let payloads = H264Packetizer::new(PacketizationMode::NonInterleaved)
        .packetize(&refs, 1200)
        .unwrap();
    // the two parameter sets aggregated, then the slice in three fragments
    assert_eq!(payloads.len(), 4);
    assert_eq!(payloads[0].data[0] & 0x1f, 24);
    assert!(payloads[1..].iter().all(|p| p.data[0] & 0x1f == 28));
    let mut sequence = 0;
    let sent = number(payloads, &mut sequence, 1234);
    let mut depacketizer = H264Depacketizer::new();
    for packet in &sent {
        depacketizer.push(packet.packet());
    }
    let events = drain(&mut depacketizer);
    let [DepacketizerEvent::Frame(frame)] = events.as_slice() else {
        panic!("{events:?}");
    };
    assert_eq!(frame.data, annex_b(&units));
    assert!(frame.keyframe);
    let FrameInfo::H264(info) = frame.info else {
        panic!("H.264");
    };
    assert!(info.self_contained());
    let back: Vec<&[u8]> = nal_units(&frame.data).collect();
    assert_eq!(back, refs);
}

#[test]
fn an_h264_frame_ends_at_a_new_timestamp_when_no_marker_came() {
    // RFC 6184 §5.1: a decoder "MUST NOT rely on" the marker bit
    let mut depacketizer = H264Depacketizer::new();
    for (sequence, timestamp, payload) in [
        (1_u16, 10_u32, vec![0x65, 0x88, 1]),
        (2, 10, vec![0x65, 0x08, 2]),
        (3, 20, vec![0x41, 0x9a, 3]),
    ] {
        depacketizer.push(VideoPacket {
            sequence,
            timestamp,
            marker: false,
            payload: &payload,
        });
    }
    let events = drain(&mut depacketizer);
    let got = frames(&events);
    assert_eq!(got.len(), 1);
    assert_eq!(got[0].timestamp, 10);
    assert_eq!(
        got[0].data,
        [0, 0, 0, 1, 0x65, 0x88, 1, 0, 0, 0, 1, 0x65, 0x08, 2]
    );
}

#[test]
fn a_frame_that_never_ends_is_thrown_away_at_the_limit_and_the_next_one_is_taken() {
    // a sender that keeps one timestamp and never sets the marker: without a
    // limit the frame being put together grows for as long as it sends
    let mut depacketizer = H264Depacketizer::new();
    let slice_len = 60_000;
    let packets = super::MAX_FRAME_OCTETS / slice_len + 2;
    let mut sequence = 1_u16;
    for n in 0..packets {
        let mut payload = if n == 0 {
            vec![0x65, 0x88]
        } else {
            vec![0x41, 0x08]
        };
        payload.resize(slice_len, 7);
        depacketizer.push(VideoPacket {
            sequence,
            timestamp: 10,
            marker: false,
            payload: &payload,
        });
        sequence = sequence.wrapping_add(1);
    }
    let events = drain(&mut depacketizer);
    assert!(frames(&events).is_empty());
    assert!(events.contains(&DepacketizerEvent::Incomplete {
        timestamp: 10,
        reason: Incomplete::TooLarge,
    }));
    depacketizer.push(VideoPacket {
        sequence,
        timestamp: 20,
        marker: true,
        payload: &[0x65, 0x88, 1],
    });
    let events = drain(&mut depacketizer);
    let got = frames(&events);
    assert_eq!(got.len(), 1);
    assert_eq!(got[0].timestamp, 20);
    assert_eq!(got[0].data, [0, 0, 0, 1, 0x65, 0x88, 1]);
}

#[test]
fn h264_payloads_that_cannot_be_read_throw_their_frame_away() {
    for (payload, reason) in [
        (vec![0x78, 0x00, 0x05, 0x65], Incomplete::Malformed),
        (vec![0x78, 0x00, 0x00], Incomplete::Malformed),
        (vec![0x78], Incomplete::Malformed),
        (
            vec![0x79, 0x00, 0x01, 0x00, 0x01, 0x65],
            Incomplete::Unsupported,
        ),
        (vec![0x7d, 0x85, 0x00, 0x00, 1], Incomplete::Unsupported),
        // an FU whose type is reserved, 30
        (vec![0x7c, 0b1001_1110, 1], Incomplete::Malformed),
        (vec![0x7c], Incomplete::Malformed),
    ] {
        let mut depacketizer = H264Depacketizer::new();
        depacketizer.push(VideoPacket {
            sequence: 1,
            timestamp: 0,
            marker: false,
            payload: &[0x67, 0x42],
        });
        depacketizer.push(VideoPacket {
            sequence: 2,
            timestamp: 0,
            marker: true,
            payload: &payload,
        });
        assert_eq!(
            drain(&mut depacketizer),
            [DepacketizerEvent::Incomplete {
                timestamp: 0,
                reason
            }],
            "{payload:02x?}"
        );
    }
}

#[test]
fn reserved_nal_unit_types_are_ignored_and_a_frame_of_nothing_else_is_not_one() {
    let mut depacketizer = H264Depacketizer::new();
    for (sequence, payload) in [
        (1_u16, vec![0x67, 0x42]),
        (2, vec![0x1e, 9]),
        (3, vec![0x65, 0x88]),
    ] {
        depacketizer.push(VideoPacket {
            sequence,
            timestamp: 0,
            marker: sequence == 3,
            payload: &payload,
        });
    }
    let events = drain(&mut depacketizer);
    assert_eq!(
        frames(&events)[0].data,
        [0, 0, 0, 1, 0x67, 0x42, 0, 0, 0, 1, 0x65, 0x88]
    );
    depacketizer.push(VideoPacket {
        sequence: 4,
        timestamp: 3000,
        marker: true,
        payload: &[0x1f, 1],
    });
    assert_eq!(
        drain(&mut depacketizer),
        [DepacketizerEvent::Incomplete {
            timestamp: 3000,
            reason: Incomplete::Malformed
        }]
    );
}

/// The NAL units, by their header octets, of the pictures `depacketizer` makes
/// of `packets`: number, payload and marker.
fn made_of(mut depacketizer: H264Depacketizer, packets: &[(u16, &[u8], bool)]) -> Vec<Vec<u8>> {
    for &(sequence, payload, marker) in packets {
        depacketizer.push(VideoPacket {
            sequence,
            timestamp: u32::from(sequence / 10),
            marker,
            payload,
        });
    }
    let events = drain(&mut depacketizer);
    frames(&events)
        .into_iter()
        .map(|frame| nal_units(&frame.data).map(|unit| unit[0]).collect())
        .collect()
}

/// An IDR picture's first slice can begin an access unit, so nothing in it
/// says that the packet before it, with the parameter sets, was lost or came
/// too late. It used to be handed on as whole, and no decoder reads it.
#[test]
fn a_keyframe_whose_parameter_sets_were_lost_is_not_whole() {
    const SETS: &[u8] = &[0x78, 0, 2, 0x67, 0x42, 0, 2, 0x68, 0xce];
    const IDR: &[u8] = &[0x65, 0x88, 1];
    const SLICE: &[u8] = &[0x41, 0x9a, 1];
    let unsaid = || H264Depacketizer::with_sets_known(false);
    let whole = vec![0x67, 0x68, 0x65];

    // overtaken by the slice at the start of the stream, and none after that
    assert!(made_of(unsaid(), &[(11, IDR, true), (10, SETS, false)]).is_empty());
    // lost between two pictures, whether they were said out of band or not
    for depacketizer in [unsaid(), H264Depacketizer::new()] {
        let got = made_of(
            depacketizer,
            &[
                (10, SETS, false),
                (11, IDR, true),
                (12, SLICE, true),
                (21, IDR, true),
                (22, SETS, false),
                (23, IDR, true),
            ],
        );
        assert_eq!(got, [whole.clone(), vec![0x41], whole.clone()]);
    }
    // a far end that said them out of band sends none
    let bare = [(11, IDR, true), (21, IDR, true)];
    assert_eq!(made_of(H264Depacketizer::new(), &bare), [[0x65], [0x65]]);
    // and one that sends them once is believed from the first it sends without
    let once = [
        (10, SETS, false),
        (11, IDR, true),
        (12, IDR, true),
        (21, IDR, true),
    ];
    assert_eq!(made_of(unsaid(), &once), [whole, vec![0x65], vec![0x65]]);
}

#[test]
fn a_keyframe_overtaken_by_its_own_slice_is_asked_for_again() {
    let at = start();
    let config = AssemblerConfig::default().with_sets_known(false);
    let mut assembler =
        FrameAssembler::new(H264Depacketizer::with_sets_known(config.sets_known), config);
    assembler.insert(one_packet(2, &[0x65, 0x88, 1]), at);
    let mut asked = false;
    while let Some(event) = assembler.poll_event() {
        assert!(!matches!(event, AssemblerEvent::Frame(_)), "{event:?}");
        asked |= event == AssemblerEvent::KeyframeRequest;
    }
    assert!(asked, "nothing would repair the picture");
}

#[test]
fn an_fu_a_whose_start_was_lost_cannot_begin_a_frame() {
    // joining in the middle of a fragmented slice, then the next picture
    let mut depacketizer = H264Depacketizer::new();
    depacketizer.push(VideoPacket {
        sequence: 7,
        timestamp: 0,
        marker: false,
        payload: &[0x7c, 0x05, 1, 2],
    });
    depacketizer.push(VideoPacket {
        sequence: 8,
        timestamp: 0,
        marker: true,
        payload: &[0x7c, 0x45, 3, 4],
    });
    depacketizer.push(VideoPacket {
        sequence: 9,
        timestamp: 3000,
        marker: true,
        payload: &[0x41, 0x9a, 5],
    });
    let events = drain(&mut depacketizer);
    assert_eq!(
        events[0],
        DepacketizerEvent::Incomplete {
            timestamp: 0,
            reason: Incomplete::NoStart
        }
    );
    let got = frames(&events);
    assert_eq!(got.len(), 1);
    assert!(got[0].after_loss);
    // after a hole, a slice that is not the picture's first cannot open one
    depacketizer.push(VideoPacket {
        sequence: 11,
        timestamp: 6000,
        marker: true,
        payload: &[0x41, 0x40, 6],
    });
    assert_eq!(
        drain(&mut depacketizer),
        [DepacketizerEvent::Incomplete {
            timestamp: 6000,
            reason: Incomplete::NoStart
        }]
    );
}

#[test]
fn a_fragment_interrupted_by_another_unit_is_malformed() {
    let mut depacketizer = H264Depacketizer::new();
    for (sequence, payload, marker) in [
        (1_u16, vec![0x7c, 0x85, 0x81], false),
        (2, vec![0x65, 0x08, 2], false),
        (3, vec![0x7c, 0x45, 3], true),
    ] {
        depacketizer.push(VideoPacket {
            sequence,
            timestamp: 0,
            marker,
            payload: &payload,
        });
    }
    assert_eq!(
        drain(&mut depacketizer),
        [DepacketizerEvent::Incomplete {
            timestamp: 0,
            reason: Incomplete::Malformed
        }]
    );
}

fn start() -> Instant {
    Instant::now()
}

fn assembler_events<D: Depacketizer>(assembler: &mut FrameAssembler<D>) -> Vec<AssemblerEvent> {
    core::iter::from_fn(|| assembler.poll_event()).collect()
}

/// Three one-packet VP8 frames numbered across the wrap, a key frame first.
fn three_frames() -> Vec<Sent> {
    let mut packetizer = Vp8Packetizer::new(None);
    let mut sequence = 65_534;
    (0..3_u32)
        .flat_map(|n| {
            number(
                packetizer
                    .packetize(
                        &vp8_frame(20, n == 0, u8::try_from(n).unwrap()),
                        Vp8FrameOptions::default(),
                        100,
                    )
                    .unwrap(),
                &mut sequence,
                n * 3000,
            )
        })
        .collect()
}

#[test]
fn packets_out_of_order_across_the_wrap_come_out_as_frames_in_order() {
    let sent = three_frames();
    let at = start();
    let mut assembler = FrameAssembler::new(Vp8Depacketizer::new(), AssemblerConfig::default());
    for index in [0, 2, 1] {
        assembler.insert(sent[index].packet(), at);
    }
    let events = assembler_events(&mut assembler);
    let order: Vec<u32> = events
        .iter()
        .filter_map(|event| match event {
            AssemblerEvent::Frame(frame) => Some(frame.timestamp),
            _ => None,
        })
        .collect();
    assert_eq!(order, [0, 3000, 6000]);
    // the hole at 65535 was reported once, then filled
    assert!(events.contains(&AssemblerEvent::Nack(vec![NackEntry::new(65_535)])));
    assert!(assembler.missing().is_empty());
    assert_eq!(assembler.poll_timeout(), None);
}

#[test]
fn holes_are_packed_into_entries_across_the_wrap() {
    let at = start();
    let mut assembler = FrameAssembler::new(Vp8Depacketizer::new(), AssemblerConfig::default());
    let key = vp8_frame(5, true, 0);
    let mut payload = vec![0x10];
    payload.extend_from_slice(&key);
    for sequence in [65_530_u16, 2] {
        assembler.insert(
            VideoPacket {
                sequence,
                timestamp: u32::from(sequence),
                marker: true,
                payload: &payload,
            },
            at,
        );
    }
    assert_eq!(
        assembler.missing(),
        [65_531, 65_532, 65_533, 65_534, 65_535, 0, 1]
    );
    let nacks: Vec<_> = assembler_events(&mut assembler)
        .into_iter()
        .filter_map(|event| match event {
            AssemblerEvent::Nack(entries) => Some(entries),
            _ => None,
        })
        .collect();
    assert_eq!(
        nacks,
        [vec![NackEntry {
            pid: 65_531,
            blp: 0b11_1111
        }]]
    );
}

#[test]
fn a_hole_that_never_fills_is_given_up_and_a_keyframe_asked_for() {
    let sent = three_frames();
    let at = start();
    let config = AssemblerConfig::default().with_give_up_after(Duration::from_millis(100));
    let mut assembler = FrameAssembler::new(Vp8Depacketizer::new(), config);
    assembler.insert(sent[0].packet(), at);
    assembler.insert(sent[2].packet(), at + Duration::from_millis(10));
    assert_eq!(
        assembler.poll_timeout(),
        Some(at + Duration::from_millis(110))
    );
    assembler.handle_timeout(at + Duration::from_millis(109));
    assert_eq!(assembler.held(), 1);
    assembler.handle_timeout(at + Duration::from_millis(110));
    assert_eq!(assembler.held(), 0);
    let events = assembler_events(&mut assembler);
    assert!(events.contains(&AssemblerEvent::KeyframeRequest));
    // the frame after the hole is an interframe after a loss: held back
    assert!(events.contains(&AssemblerEvent::Incomplete {
        timestamp: 6000,
        reason: Incomplete::NeedsKeyframe
    }));
    // the straggler, when it comes, is too late to matter
    assembler.insert(sent[1].packet(), at + Duration::from_millis(120));
    assert!(assembler_events(&mut assembler).is_empty());
}

#[test]
fn without_nack_no_hole_is_reported_but_each_is_still_waited_for() {
    let sent = three_frames();
    let at = start();
    let mut assembler = FrameAssembler::new(
        Vp8Depacketizer::new(),
        AssemblerConfig::default().with_nack(false),
    );
    assembler.insert(sent[0].packet(), at);
    assembler.insert(sent[2].packet(), at);
    assert_eq!(assembler.missing(), [65_535]);
    assert!(
        !assembler_events(&mut assembler)
            .iter()
            .any(|event| matches!(event, AssemblerEvent::Nack(_)))
    );
}

#[test]
fn a_full_buffer_gives_the_oldest_hole_up() {
    let at = start();
    let config = AssemblerConfig::default().with_capacity(4);
    let mut assembler = FrameAssembler::new(Vp8Depacketizer::new(), config);
    let payload = [0x10, 0x10, 1, 2, 3];
    for sequence in [0_u16, 2, 3, 4, 5, 6] {
        assembler.insert(
            VideoPacket {
                sequence,
                timestamp: u32::from(sequence) * 3000,
                marker: true,
                payload: &payload,
            },
            at,
        );
        assert!(assembler.held() <= 4);
    }
    assert!(assembler.missing().is_empty());
    let events = assembler_events(&mut assembler);
    assert!(
        !events.contains(&AssemblerEvent::KeyframeRequest),
        "the frames behind the hole are keyframes already"
    );
    let delivered = events
        .iter()
        .filter(|event| matches!(event, AssemblerEvent::Frame(_)))
        .count();
    assert_eq!(delivered, 6, "every frame here is a key frame");
}

/// A frame in one packet, numbered and timed by `sequence`.
fn one_packet(sequence: u16, payload: &[u8]) -> VideoPacket<'_> {
    VideoPacket {
        sequence,
        timestamp: u32::from(sequence) * 3000,
        marker: true,
        payload,
    }
}

#[test]
fn a_keyframe_waiting_behind_a_hole_repairs_it_without_another_being_asked_for() {
    let (key, inter) = ([0x10, 0x10, 1], [0x10, 0x11, 1]);
    let at = start();
    let mut assembler = FrameAssembler::new(Vp8Depacketizer::new(), AssemblerConfig::default());
    // 3 is lost; the keyframe 4 and the frame after it wait for it
    for (sequence, payload) in [(1, &key), (2, &inter), (4, &key), (5, &inter)] {
        assembler.insert(one_packet(sequence, payload), at);
    }
    let given_up = at + AssemblerConfig::default().give_up_after;
    assembler.handle_timeout(given_up);
    assembler.insert(one_packet(6, &inter), given_up);
    let events: Vec<_> = core::iter::from_fn(|| assembler.poll_arrived()).collect();
    let frames: Vec<(u16, Instant)> = events
        .iter()
        .filter_map(|(event, arrived)| match event {
            AssemblerEvent::Frame(frame) => Some((frame.first_sequence, *arrived)),
            _ => None,
        })
        .collect();
    assert_eq!(
        frames,
        [(1, at), (2, at), (4, at), (5, at), (6, given_up)],
        "each with when it arrived, not when it was let go"
    );
    assert!(
        !events
            .iter()
            .any(|(event, _)| *event == AssemblerEvent::KeyframeRequest)
    );
}

#[test]
fn a_source_jumping_from_keyframe_to_keyframe_is_never_asked_for_one() {
    let at = start();
    let mut assembler = FrameAssembler::new(Vp8Depacketizer::new(), AssemblerConfig::default());
    keyframes_at(&mut assembler, &[0, 600, 1200, 1800], at);
    let events = assembler_events(&mut assembler);
    assert!(!events.contains(&AssemblerEvent::KeyframeRequest));
    assert_eq!(events.len(), 4, "{events:?}");
}

#[test]
fn a_packet_of_padding_alone_takes_a_number_and_touches_no_frame() {
    let (key, inter) = ([0x10, 0x10, 1], [0x10, 0x11, 1]);
    let mut depacketizer = Vp8Depacketizer::new();
    depacketizer.push(one_packet(1, &key));
    // between two frames, and with the marker its sender may or may not set
    depacketizer.push(VideoPacket {
        marker: false,
        ..one_packet(2, &[])
    });
    depacketizer.push(one_packet(3, &[]));
    depacketizer.push(one_packet(4, &inter));
    // and in the middle of one, which the padding's own marker ends
    let (first, second) = ([0x10, 0x11, 2], [0x00, 3]);
    for (sequence, marker, payload) in [
        (5, false, &first[..]),
        (6, false, &[]),
        (7, false, &second[..]),
        (8, true, &[]),
    ] {
        depacketizer.push(VideoPacket {
            sequence,
            timestamp: 90_000,
            marker,
            payload,
        });
    }
    let frames: Vec<Vec<u8>> = drain(&mut depacketizer)
        .into_iter()
        .map(|event| match event {
            DepacketizerEvent::Frame(frame) => {
                assert!(!frame.after_loss);
                frame.data
            }
            DepacketizerEvent::Incomplete { .. } => panic!("{event:?}"),
        })
        .collect();
    assert_eq!(frames, [vec![0x10, 1], vec![0x11, 1], vec![0x11, 2, 3]]);
}

#[test]
fn a_gap_before_padding_is_still_a_gap_to_the_packet_after_it() {
    let mut depacketizer = H264Depacketizer::new();
    let slice = [0x65, 0x88, 1];
    depacketizer.push(one_packet(1, &slice));
    // 2 is lost, 3 is padding, and 4 is the middle of a picture: a slice whose
    // first_mb_in_slice is not zero
    depacketizer.push(one_packet(3, &[]));
    depacketizer.push(one_packet(4, &[0x65, 0x08, 2]));
    let events = drain(&mut depacketizer);
    assert!(
        matches!(
            events.as_slice(),
            [
                DepacketizerEvent::Frame(_),
                DepacketizerEvent::Incomplete {
                    reason: Incomplete::NoStart,
                    ..
                }
            ]
        ),
        "{events:?}"
    );
}

#[test]
fn a_source_that_numbers_again_from_elsewhere_is_followed() {
    let at = start();
    let mut assembler = FrameAssembler::new(Vp8Depacketizer::new(), AssemblerConfig::default());
    let payload = [0x10, 0x10, 1];
    for sequence in [100_u16, 101, 30_000, 30_001] {
        assembler.insert(
            VideoPacket {
                sequence,
                timestamp: u32::from(sequence),
                marker: true,
                payload: &payload,
            },
            at,
        );
    }
    let frames: Vec<u16> = assembler_events(&mut assembler)
        .into_iter()
        .filter_map(|event| match event {
            AssemblerEvent::Frame(frame) => Some(frame.first_sequence),
            _ => None,
        })
        .collect();
    assert_eq!(frames, [100, 101, 30_000, 30_001]);
    assert!(assembler.missing().is_empty());
}

/// Keyframes, one packet each, at these numbers, all at `at`.
fn keyframes_at(assembler: &mut FrameAssembler<Vp8Depacketizer>, numbers: &[u16], at: Instant) {
    let payload = [0x10, 0x10, 1];
    for &sequence in numbers {
        assembler.insert(
            VideoPacket {
                sequence,
                timestamp: u32::from(sequence),
                marker: true,
                payload: &payload,
            },
            at,
        );
    }
}

#[test]
fn packets_one_capacity_apart_never_open_more_than_a_capacity_of_holes() {
    let at = start();
    let mut assembler = FrameAssembler::new(Vp8Depacketizer::new(), AssemblerConfig::default());
    let spread: Vec<u16> = (0..600_u16).map(|step| step.wrapping_mul(512)).collect();
    keyframes_at(&mut assembler, &spread, at);
    assert!(
        assembler.missing().len() <= 512,
        "{} holes held open",
        assembler.missing().len()
    );
    assert!(assembler.held() <= 512);
}

#[test]
fn a_capacity_of_zero_written_in_the_field_holds_one() {
    let at = start();
    let config = AssemblerConfig {
        capacity: 0,
        ..AssemblerConfig::default()
    };
    let mut assembler = FrameAssembler::new(Vp8Depacketizer::new(), config);
    // one keyframe in two packets, in order
    for (sequence, payload, marker) in [
        (10_u16, [0x10_u8, 0x10, 1], false),
        (11, [0x00, 2, 3], true),
    ] {
        assembler.insert(
            VideoPacket {
                sequence,
                timestamp: 3000,
                marker,
                payload: &payload,
            },
            at,
        );
    }
    let frames = assembler_events(&mut assembler)
        .into_iter()
        .filter(|event| matches!(event, AssemblerEvent::Frame(_)))
        .count();
    assert_eq!(
        frames, 1,
        "a frame of two packets in order never came whole"
    );
}

#[test]
fn a_resend_that_comes_after_its_hole_was_given_up_is_dropped_not_started_again_on() {
    let at = start();
    let config = AssemblerConfig::default().with_capacity(4);
    let mut assembler = FrameAssembler::new(Vp8Depacketizer::new(), config);
    // 1 lost, then the stream runs on until the hole is given up and well past it
    let live: Vec<u16> = std::iter::once(0).chain(2..=12).collect();
    keyframes_at(&mut assembler, &live, at);
    let _ = assembler_events(&mut assembler);
    // the resend of 1, more than a capacity behind, then the stream as it goes on
    keyframes_at(&mut assembler, &[1, 13, 14], at);
    let events = assembler_events(&mut assembler);
    let frames: Vec<u16> = events
        .iter()
        .filter_map(|event| match event {
            AssemblerEvent::Frame(frame) => Some(frame.first_sequence),
            _ => None,
        })
        .collect();
    assert_eq!(frames, [13, 14], "the stream did not go on as it was");
    assert!(
        !events.contains(&AssemblerEvent::KeyframeRequest),
        "a late resend restarted the stream"
    );
}

#[test]
fn a_source_that_numbers_again_from_far_behind_is_followed_from_its_second_packet() {
    let at = start();
    let mut assembler = FrameAssembler::new(Vp8Depacketizer::new(), AssemblerConfig::default());
    keyframes_at(&mut assembler, &[20_000, 20_001, 5_000, 5_001, 5_002], at);
    let frames: Vec<u16> = assembler_events(&mut assembler)
        .into_iter()
        .filter_map(|event| match event {
            AssemblerEvent::Frame(frame) => Some(frame.first_sequence),
            _ => None,
        })
        .collect();
    assert_eq!(frames, [20_000, 20_001, 5_001, 5_002]);
}

#[test]
fn a_stream_joined_on_an_interframe_asks_for_a_keyframe_and_paces_the_asking() {
    let at = start();
    let mut assembler = FrameAssembler::new(Vp8Depacketizer::new(), AssemblerConfig::default());
    let inter = [0x10, 0x11, 1];
    let key = [0x10, 0x10, 1];
    let mut push = |sequence: u16, payload: &[u8], ms: u64| {
        assembler.insert(
            VideoPacket {
                sequence,
                timestamp: u32::from(sequence) * 3000,
                marker: true,
                payload,
            },
            at + Duration::from_millis(ms),
        );
        assembler_events(&mut assembler)
    };
    let first = push(1, &inter, 0);
    assert_eq!(
        first,
        [
            AssemblerEvent::Incomplete {
                timestamp: 3000,
                reason: Incomplete::NeedsKeyframe
            },
            AssemblerEvent::KeyframeRequest
        ]
    );
    // a second interframe soon after: held back, not asked for again
    assert!(!push(2, &inter, 100).contains(&AssemblerEvent::KeyframeRequest));
    // past the retry interval it is asked for again
    assert!(push(3, &inter, 600).contains(&AssemblerEvent::KeyframeRequest));
    let keyed = push(4, &key, 650);
    assert!(matches!(keyed.as_slice(), [AssemblerEvent::Frame(frame)] if frame.keyframe));
    let next = push(5, &inter, 700);
    assert!(matches!(next.as_slice(), [AssemblerEvent::Frame(frame)] if !frame.keyframe));
}

/// One H.264 access unit as RFC 6184 mode 1 sends it, every NAL unit free
/// of zero octets.
fn random_access_unit(draw: &mut Draw, key: bool) -> Vec<Vec<u8>> {
    let mut units = Vec::new();
    if key {
        units.push(vec![0x67, 0x42, 0xe0, 0x1f]);
        units.push(vec![0x68, 0xce, 0x3c, 0x80]);
    }
    let slices = 1 + draw.below(3);
    for slice in 0..slices {
        let longest = if draw.chance(30) { 4000 } else { 300 };
        let len = 1 + draw.below(longest);
        let header = if key { 0x65 } else { 0x41 };
        // first_mb_in_slice zero on the first slice only
        let mut unit = vec![header, if slice == 0 { 0x80 } else { 0x40 }];
        unit.extend((0..len).map(|_| u8::try_from(1 + draw.below(255)).unwrap()));
        units.push(unit);
    }
    units
}

/// What the receiving end of a round trip saw.
struct Received {
    frames: Vec<EncodedFrame>,
    nacked: Vec<u16>,
    keyframe_requests: usize,
}

/// Packets in, after reordering within `window` and dropping `drop_percent`
/// of them, each arriving a millisecond after the last.
///
/// The first packet arrives first and the last `keep_last` always arrive:
/// the assembler starts from the first packet it is given, so one sent
/// before it is late by definition, and a loss at the very end of a stream
/// is one nothing after it can reveal.
fn deliver<D: Depacketizer>(
    draw: &mut Draw,
    sent: &[Sent],
    (window, drop_percent, keep_last): (usize, usize, usize),
    depacketizer: D,
) -> Received {
    let mut order: Vec<(usize, &Sent)> = sent.iter().enumerate().collect();
    for index in 1..order.len() {
        let other = (index + draw.below(window)).min(order.len() - 1);
        order.swap(index, other);
    }
    let kept_from = sent.len().saturating_sub(keep_last);
    let at = start();
    let mut assembler = FrameAssembler::new(depacketizer, AssemblerConfig::default());
    let mut received = Received {
        frames: Vec::new(),
        nacked: Vec::new(),
        keyframe_requests: 0,
    };
    let mut clock = 0;
    let collect = |assembler: &mut FrameAssembler<D>, received: &mut Received| {
        while let Some(event) = assembler.poll_event() {
            match event {
                AssemblerEvent::Frame(frame) => received.frames.push(frame),
                AssemblerEvent::Nack(entries) => {
                    received
                        .nacked
                        .extend(entries.iter().flat_map(NackEntry::lost));
                }
                AssemblerEvent::KeyframeRequest => received.keyframe_requests += 1,
                AssemblerEvent::Incomplete { .. } => {}
            }
        }
    };
    for (index, packet) in order {
        clock += 1;
        let now = at + Duration::from_millis(clock);
        assembler.handle_timeout(now);
        let dropped = index != 0 && index < kept_from && draw.chance(drop_percent);
        if !dropped {
            assembler.insert(packet.packet(), now);
        }
        collect(&mut assembler, &mut received);
    }
    assembler.handle_timeout(at + Duration::from_secs(3600));
    collect(&mut assembler, &mut received);
    assert_eq!(assembler.held(), 0);
    received
}

/// Every frame handed out is one that was sent, whole, and in the order sent.
///
/// Whole, with one allowance: an H.264 packet says nothing about where its
/// access unit starts, so after a loss the picture opened by a parameter set
/// or a first slice may have lost what came before that unit. Such a frame
/// says [`EncodedFrame::after_loss`] and is the tail of what was sent.
fn check_subsequence(sent_frames: &[(u32, Vec<u8>)], received: &[EncodedFrame]) {
    let mut from = 0;
    for frame in received {
        let found = sent_frames.iter().skip(from).position(|(timestamp, data)| {
            *timestamp == frame.timestamp
                && (*data == frame.data || (frame.after_loss && data.ends_with(&frame.data)))
        });
        let Some(offset) = found else {
            panic!(
                "frame at {} was not sent, or came out of order",
                frame.timestamp
            );
        };
        from += offset + 1;
    }
}

/// The first frame handed out after a loss is a keyframe: the picture goes on
/// from one or not at all.
fn check_after_loss(received: &[EncodedFrame]) {
    for frame in received {
        assert!(
            !frame.after_loss || frame.keyframe,
            "the frame at {} refers to one that was lost",
            frame.timestamp
        );
    }
}

#[test]
fn vp8_round_trips_through_reordering_and_loss() {
    let mut draw = Draw(0x5eed_0001);
    let (mut frames_lost, mut nacked, mut requests) = (0, 0, 0);
    for round in 0..40 {
        let mut packetizer = Vp8Packetizer::new(Some(PictureId::Long(0x7ff0)));
        let budget = 30 + draw.below(1200);
        let mut sequence = u16::try_from(65_000 + draw.below(536)).unwrap();
        let mut sent = Vec::new();
        let mut sent_frames = Vec::new();
        for index in 0..30_u32 {
            let key = index % 10 == 0;
            let len = 1 + draw.below(if key { 6000 } else { 800 });
            let frame = vp8_frame(len.max(3), key, u8::try_from(index).unwrap());
            let timestamp = index.wrapping_mul(3000).wrapping_add(u32::MAX - 20_000);
            let payloads = packetizer
                .packetize(&frame, Vp8FrameOptions::default(), budget)
                .unwrap();
            assert!(payloads.iter().all(|p| p.data.len() <= budget));
            sent.extend(number(payloads, &mut sequence, timestamp));
            sent_frames.push((timestamp, frame));
        }
        let window = 1 + draw.below(8);
        let lossy = round % 2 == 1;
        let last_frame = sent
            .iter()
            .rev()
            .take_while(|packet| packet.timestamp == sent_frames[29].0)
            .count();
        let received = deliver(
            &mut draw,
            &sent,
            (window, if lossy { 3 } else { 0 }, last_frame),
            Vp8Depacketizer::new(),
        );
        check_subsequence(&sent_frames, &received.frames);
        if lossy {
            check_after_loss(&received.frames);
            frames_lost += sent_frames.len() - received.frames.len();
            requests += received.keyframe_requests;
        } else {
            assert_eq!(received.frames.len(), sent_frames.len(), "round {round}");
            assert_eq!(received.keyframe_requests, 0, "round {round}");
            assert!(received.frames.iter().all(|frame| !frame.after_loss));
        }
        // every number NACKed was one that was sent
        for number in &received.nacked {
            assert!(sent.iter().any(|packet| packet.sequence == *number));
        }
        nacked += received.nacked.len();
    }
    // the draw did reach all three: losses, holes reported, keyframes asked for
    assert!(
        frames_lost > 0 && nacked > 0 && requests > 0,
        "{frames_lost} {nacked} {requests}"
    );
}

#[test]
fn h264_round_trips_through_reordering_and_loss_in_both_modes() {
    let mut draw = Draw(0x5eed_0264);
    let (mut frames_lost, mut after_loss) = (0, 0);
    for round in 0..40 {
        let mode = if round % 4 < 2 {
            PacketizationMode::NonInterleaved
        } else {
            PacketizationMode::SingleNalUnit
        };
        let budget = match mode {
            PacketizationMode::NonInterleaved => 20 + draw.below(1400),
            _ => 5000,
        };
        let packetizer = H264Packetizer::new(mode);
        let mut sequence = u16::try_from(draw.below(65_536)).unwrap();
        let mut sent = Vec::new();
        let mut sent_frames = Vec::new();
        for index in 0..25_u32 {
            let units = random_access_unit(&mut draw, index % 8 == 0);
            let refs: Vec<&[u8]> = units.iter().map(Vec::as_slice).collect();
            let payloads = packetizer.packetize(&refs, budget).unwrap();
            assert!(payloads.iter().all(|p| p.data.len() <= budget));
            let timestamp = index * 3000;
            sent.extend(number(payloads, &mut sequence, timestamp));
            sent_frames.push((timestamp, annex_b(&units)));
        }
        let lossy = round % 2 == 1;
        let window = 1 + draw.below(6);
        let last_frame = sent
            .iter()
            .rev()
            .take_while(|packet| packet.timestamp == 24 * 3000)
            .count();
        let received = deliver(
            &mut draw,
            &sent,
            (window, if lossy { 3 } else { 0 }, last_frame),
            H264Depacketizer::new(),
        );
        check_subsequence(&sent_frames, &received.frames);
        if lossy {
            check_after_loss(&received.frames);
            frames_lost += sent_frames.len() - received.frames.len();
            after_loss += received.frames.iter().filter(|f| f.after_loss).count();
        } else {
            assert_eq!(received.frames.len(), sent_frames.len(), "round {round}");
            for (frame, (_, data)) in received.frames.iter().zip(&sent_frames) {
                assert_eq!(&frame.data, data);
            }
        }
    }
    // the draw did reach losses, and keyframes handed out after them
    assert!(
        frames_lost > 0 && after_loss > 0,
        "{frames_lost} {after_loss}"
    );
}
