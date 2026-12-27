// SPDX-License-Identifier: AGPL-3.0-only OR LicenseRef-Sipral-Commercial
// Copyright (c) 2026 Sipral

//! A call listened to over a network made up in memory: one session sends the
//! lab's cadenced tone, a second one plays it, and a [`Network`] decides what
//! becomes of each packet between them. A minute of call takes a fraction of
//! a second and comes out the same every time, so two ways of running the
//! jitter buffer can be told apart here before either is taken to the voice
//! lab (`interop/voice`), which is where one of them is judged by ear.

use std::net::SocketAddr;
use std::time::{Duration, Instant};

use sipral_rtp::Quality;

use crate::session::Playback;
use crate::tests::{TICK, plan_pair, session};

const RATE: f64 = 8_000.0;
const FRAME: usize = 160;

/// Uniform numbers in 0..1 from a counter put through the finaliser
/// Steele, Lea and Flood give for SplitMix64 (OOPSLA 2014).
struct Chance(u64);

impl Chance {
    #[allow(clippy::cast_precision_loss)]
    fn next(&mut self) -> f64 {
        self.0 = self.0.wrapping_add(0x9E37_79B9_7F4A_7C15);
        let mut z = self.0;
        z = (z ^ (z >> 30)).wrapping_mul(0xBF58_476D_1CE4_E5B9);
        z = (z ^ (z >> 27)).wrapping_mul(0x94D0_49BB_1331_11EB);
        ((z ^ (z >> 31)) >> 11) as f64 / (1_u64 << 53) as f64
    }

    fn between(&mut self, low: Duration, high: Duration) -> Duration {
        low + high.saturating_sub(low).mul_f64(self.next())
    }
}

/// Loss in bursts: two states, each packet moving between them, each state
/// losing its own share (the Gilbert-Elliott model netem's `gemodel` runs).
#[derive(Clone, Copy)]
pub(crate) struct Bursts {
    pub(crate) into_bad: f64,
    pub(crate) out_of_bad: f64,
    pub(crate) lost_bad: f64,
    pub(crate) lost_good: f64,
}

/// A link that stops for a while and then delivers what it held, as a radio
/// looking for other networks does.
#[derive(Clone, Copy)]
pub(crate) struct Stalls {
    pub(crate) every: Duration,
    pub(crate) shortest: Duration,
    pub(crate) longest: Duration,
}

/// What the packets of a call go through.
#[derive(Clone, Copy)]
pub(crate) struct Network {
    pub(crate) delay: Duration,
    /// Each packet's delay is this far either side of `delay`, evenly.
    pub(crate) jitter: Duration,
    pub(crate) loss: Option<Bursts>,
    /// The share of packets that arrive at once, ahead of those before them.
    pub(crate) reordered: f64,
    pub(crate) stalls: Option<Stalls>,
    /// A path that grew longer: from when, until when, and by how much.
    pub(crate) detour: Option<(Duration, Duration, Duration)>,
}

impl Network {
    pub(crate) const CLEAN: Self = Self {
        delay: Duration::from_millis(20),
        jitter: Duration::ZERO,
        loss: None,
        reordered: 0.0,
        stalls: None,
        detour: None,
    };

    /// `interop/impairment/lossy.sh`, one way.
    pub(crate) const LOSSY: Self = Self {
        delay: Duration::from_millis(40),
        jitter: Duration::from_millis(15),
        loss: Some(Bursts {
            into_bad: 0.04,
            out_of_bad: 0.40,
            lost_bad: 0.60,
            lost_good: 0.02,
        }),
        reordered: 0.01,
        ..Self::CLEAN
    };

    /// When each packet of a call `frames` long arrives, `None` for one lost.
    fn arrivals(&self, frames: u32, seed: u64) -> Vec<Option<Duration>> {
        let mut chance = Chance(seed);
        let mut bad = false;
        let mut stalled = self.stalls.map(|stalls| {
            let from = stalls.every;
            (from, from + chance.between(stalls.shortest, stalls.longest))
        });
        (0..frames)
            .map(|index| {
                let sent = TICK * index;
                let swing = self.jitter.mul_f64(2.0 * chance.next());
                let mut arrival = sent + (self.delay + swing).saturating_sub(self.jitter);
                if chance.next() < self.reordered {
                    arrival = sent;
                }
                if let Some((from, until, by)) = self.detour
                    && (from..until).contains(&sent)
                {
                    arrival += by;
                }
                if let (Some(stalls), Some((from, until))) = (self.stalls, stalled) {
                    if (from..until).contains(&arrival) {
                        arrival = until;
                    } else if arrival >= until {
                        let next = from + stalls.every;
                        let length = chance.between(stalls.shortest, stalls.longest);
                        stalled = Some((next, next + length));
                    }
                }
                let lost = self.loss.is_some_and(|loss| {
                    let turn = chance.next();
                    bad = if bad {
                        turn >= loss.out_of_bad
                    } else {
                        turn < loss.into_bad
                    };
                    chance.next() < if bad { loss.lost_bad } else { loss.lost_good }
                });
                (!lost).then_some(arrival)
            })
            .collect()
    }
}

/// What the listening end played, and what its buffer said.
#[derive(Debug, PartialEq)]
pub(crate) struct Listened {
    pub(crate) played: Vec<Playback>,
    /// How deep the buffer was as each frame was played.
    pub(crate) delays: Vec<Duration>,
    pub(crate) quality: Quality,
    pub(crate) lost: u64,
}

impl Listened {
    pub(crate) fn count(&self, kind: Playback) -> usize {
        self.played.iter().filter(|played| **played == kind).count()
    }

    /// The mean depth of the buffer over the frames of `range`.
    pub(crate) fn mean_delay(&self, range: std::ops::Range<usize>) -> Duration {
        let taken = self.delays.get(range).unwrap_or_default();
        let count = u32::try_from(taken.len()).unwrap_or(u32::MAX).max(1);
        taken.iter().sum::<Duration>() / count
    }
}

/// The lab's cadenced tone, 350 and 440 Hz for 1200 ms and nothing for 600.
#[allow(clippy::cast_precision_loss, clippy::cast_possible_truncation)]
fn tone(frame: usize) -> Vec<i16> {
    (frame * FRAME..(frame + 1) * FRAME)
        .map(|n| {
            if n % (1_800 * 8) >= 1_200 * 8 {
                return 0;
            }
            let turn = core::f64::consts::TAU * n as f64 / RATE;
            (4_900.0 * ((350.0 * turn).sin() + (440.0 * turn).sin())).round() as i16
        })
        .collect()
}

/// `length` of a G.711 call heard over `network`.
pub(crate) fn listen(network: &Network, length: Duration, seed: u64) -> Listened {
    let described = |host: &str, port: u16| {
        format!(
            "v=0\r\no=- 1 1 IN IP4 {host}\r\ns=-\r\nc=IN IP4 {host}\r\nt=0 0\r\n\
             m=audio {port} RTP/AVP 0\r\na=rtpmap:0 PCMU/8000\r\n"
        )
    };
    let from: SocketAddr = "192.0.2.2:40002".parse().expect("an address");
    let now = Instant::now();
    let (ours, theirs) = plan_pair(
        &described("192.0.2.1", 40_000),
        &described("192.0.2.2", 40_002),
    );
    let mut sender = session(&theirs, &ours, now);
    let mut receiver = session(&ours, &theirs, now);

    let frames = u32::try_from(length.as_millis() / TICK.as_millis()).expect("a short call");
    let arrivals = network.arrivals(frames, seed);
    let mut lost = 0;
    let mut flying: Vec<(Duration, Vec<u8>)> = Vec::new();
    for (index, arrival) in arrivals.into_iter().enumerate() {
        let at = TICK * u32::try_from(index).expect("a short call");
        let packet = sender
            .capture(&tone(index), now + at)
            .expect("it encodes")
            .map(|out| out.payload.to_vec());
        match (packet, arrival) {
            (Some(packet), Some(arrival)) => flying.push((arrival, packet)),
            (Some(_), None) => lost += 1,
            (None, _) => {}
        }
    }
    flying.sort_by_key(|(arrival, _)| *arrival);

    let mut flying = flying.into_iter().peekable();
    let mut frame = vec![0_i16; FRAME];
    let mut played = Vec::new();
    let mut delays = Vec::new();
    for index in 0..frames {
        let at = TICK * index;
        while let Some((arrival, mut packet)) = flying.next_if(|(arrival, _)| *arrival <= at) {
            receiver.receive(&mut packet, from, now + arrival);
        }
        played.push(receiver.playback(&mut frame));
        delays.push(receiver.statistics(now + at).quality.delay);
    }
    Listened {
        played,
        delays,
        quality: receiver.statistics(now + length).quality,
        lost,
    }
}

const MINUTE: Duration = Duration::from_secs(60);

#[test]
fn a_clean_network_costs_nothing_once_the_buffer_has_filled() {
    let heard = listen(&Network::CLEAN, MINUTE, 1);
    assert_eq!(heard.lost, 0);
    assert_eq!(heard.quality.lost, 0);
    assert_eq!(heard.quality.underruns, 0);
    assert!(
        heard.played[50..]
            .iter()
            .all(|played| *played == Playback::Packet),
        "{:?}",
        heard.quality
    );
    assert!(heard.mean_delay(500..3_000) <= Duration::from_millis(60));
}

#[test]
fn the_same_seed_is_the_same_call_and_another_is_not() {
    let first = listen(&Network::LOSSY, MINUTE, 7);
    assert_eq!(first, listen(&Network::LOSSY, MINUTE, 7));
    assert_ne!(first.played, listen(&Network::LOSSY, MINUTE, 8).played);
}

/// The buffer's own count of what was lost is what the network lost, and
/// most of it is concealed rather than heard as nothing.
#[test]
fn what_the_network_loses_is_counted_and_concealed() {
    let heard = listen(&Network::LOSSY, MINUTE, 3);
    assert!(heard.lost > 100, "{} lost", heard.lost);
    assert!(
        heard.quality.lost.abs_diff(heard.lost) <= heard.quality.discarded_late + 5,
        "{} lost, {:?}",
        heard.lost,
        heard.quality
    );
    assert!(heard.count(Playback::Concealed) > heard.count(Playback::Silence));
}

/// Across stalls longer than the buffer the audio stops, and after a detour
/// the buffer holds more than it did before: both reach the listener.
#[test]
fn stalls_and_a_detour_reach_the_buffer() {
    let scanning = Network {
        stalls: Some(Stalls {
            every: Duration::from_secs(6),
            shortest: Duration::from_millis(150),
            longest: Duration::from_millis(300),
        }),
        ..Network::CLEAN
    };
    let heard = listen(&scanning, MINUTE, 5);
    assert!(heard.quality.underruns > 0, "{:?}", heard.quality);

    let longer = Network {
        detour: Some((Duration::from_secs(20), MINUTE, Duration::from_millis(300))),
        ..Network::CLEAN
    };
    let heard = listen(&longer, MINUTE, 5);
    assert!(
        heard.quality.underruns > 0,
        "nothing ran dry while the path grew: {:?}",
        heard.quality
    );
}
