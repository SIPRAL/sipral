// SPDX-License-Identifier: AGPL-3.0-only OR LicenseRef-Sipral-Commercial
// Copyright (c) 2026 Sipral

//! A whole call over a network that is only imagined: what the jitter buffer
//! and the decoder behind it do with a link that loses, scatters and holds
//! packets, in seconds and the same on every machine.
//!
//! The voice lab (`interop/voice/`) scores what a call sounds like, and takes
//! hours over it. This does not score anything. It carries one far end's talk
//! through two sessions of this stack over a link drawn from a seed, on the
//! stack's own clock, and says what the listener was given: how long each
//! frame had been under way, how many were made up, how often the buffer
//! moved its delay, and how far what was played after a move is from what a
//! decoder nobody disturbed makes of the same packets. It is for choosing
//! between two buffers before the lab is asked, and for the tests of what the
//! buffer promises.
//!
//! [`the_links_side_by_side`] prints the table:
//!
//! ```text
//! cargo test --release -p sipral --lib imagined_link_tests -- --ignored --nocapture
//! ```

use std::net::SocketAddr;
use std::time::{Duration, Instant};

use crate::codec::Codec;
use crate::pipeline::Coder;
use crate::realtime_tests::allocations;
use crate::session::{Draws, MediaSession, Playback};
use crate::tests::{TICK, plan_pair, session};

/// How packets are lost on the way.
#[derive(Clone, Copy)]
enum Loss {
    None,
    /// Each on its own, with this chance.
    Each(f64),
    /// Two states, as `tc netem loss gemodel` writes them: the chance of
    /// going bad, of coming good again, and of a loss in either.
    Bursts {
        enter: f64,
        leave: f64,
        bad: f64,
        good: f64,
    },
}

/// Something that happens to the link about once in `every` milliseconds,
/// for between `least` and `most`.
#[derive(Clone, Copy)]
struct Spell {
    every: f64,
    least: f64,
    most: f64,
}

/// A link, in the terms `interop/voice/shaper.py` describes one in.
#[derive(Clone, Copy)]
struct Link {
    name: &'static str,
    /// Milliseconds on the way, and how far either side of it.
    delay: f64,
    jitter: f64,
    /// Whether the scatter is normal rather than uniform.
    normal: bool,
    loss: Loss,
    /// The share of packets that jump the queue, and how much of that a
    /// packet has from the one before it.
    reorder: (f64, f64),
    /// Everything is held, and then delivered at once.
    stalls: Option<Spell>,
    /// Everything is lost.
    holes: Option<Spell>,
    /// Held once: from when, and for how long.
    hold: Option<(f64, f64)>,
    /// How much faster the earpiece's clock runs than the far end's, in parts
    /// per million, with the tone of the lab's drift probe for the talk.
    skew: Option<f64>,
}

/// Twenty milliseconds and a little scatter, which the links below differ from.
const CLEAN: Link = Link {
    name: "clean",
    delay: 20.0,
    jitter: 0.5,
    normal: false,
    loss: Loss::None,
    reorder: (0.0, 0.0),
    stalls: None,
    holes: None,
    hold: None,
    skew: None,
};

const WIFI: Link = Link {
    name: "wifi",
    delay: 5.0,
    jitter: 3.0,
    stalls: Some(Spell {
        every: 2_500.0,
        least: 120.0,
        most: 350.0,
    }),
    ..CLEAN
};

const SCAN: Link = Link {
    name: "scan",
    jitter: 5.0,
    stalls: Some(Spell {
        every: 6_000.0,
        least: 150.0,
        most: 300.0,
    }),
    ..CLEAN
};

const MOBILE: Link = Link {
    name: "mobile",
    delay: 60.0,
    jitter: 30.0,
    normal: true,
    loss: Loss::Bursts {
        enter: 0.02,
        leave: 0.40,
        bad: 0.60,
        good: 0.01,
    },
    ..CLEAN
};

const LOSSY: Link = Link {
    name: "lossy",
    delay: 40.0,
    jitter: 15.0,
    loss: Loss::Bursts {
        enter: 0.04,
        leave: 0.40,
        bad: 0.60,
        good: 0.02,
    },
    reorder: (0.01, 0.30),
    ..CLEAN
};

const BURSTS: Link = Link {
    name: "bursts",
    jitter: 5.0,
    holes: Some(Spell {
        every: 2_500.0,
        least: 60.0,
        most: 200.0,
    }),
    ..CLEAN
};

const LOSS10: Link = Link {
    name: "loss10",
    jitter: 5.0,
    loss: Loss::Each(0.10),
    ..CLEAN
};

/// When the hiccup starts, in milliseconds.
const HICCUP_AT: f64 = 8_000.0;

const HICCUP: Link = Link {
    name: "hiccup",
    jitter: 5.0,
    hold: Some((HICCUP_AT, 300.0)),
    ..CLEAN
};

/// The lossy link under an earpiece as fast as USB full speed lets one be
/// (USB 2.0 §7.1.11).
const DRIFT: Link = Link {
    name: "drift",
    skew: Some(2_500.0),
    ..LOSSY
};

const LINKS: [Link; 9] = [
    CLEAN, WIFI, SCAN, MOBILE, LOSSY, BURSTS, LOSS10, HICCUP, DRIFT,
];

/// A number small enough to be exact in a float: every count here is.
fn float(count: usize) -> f64 {
    f64::from(u32::try_from(count).unwrap_or(u32::MAX))
}

/// The same of one of the buffer's counters.
fn whole(value: u64) -> f64 {
    f64::from(u32::try_from(value).unwrap_or(u32::MAX))
}

/// A standard normal draw, by Box and Muller's transform.
fn normal(draws: &mut Draws) -> f64 {
    let radius = (-2.0 * (1.0 - draws.unit()).ln()).sqrt();
    radius * (core::f64::consts::TAU * draws.unit()).cos()
}

impl Spell {
    /// The windows of it in `span` milliseconds: a Poisson process.
    fn windows(self, draws: &mut Draws, span: f64) -> Vec<(f64, f64)> {
        let mut windows = Vec::new();
        let mut at = 0.0;
        loop {
            at += -self.every * (1.0 - draws.unit()).ln();
            if at >= span {
                return windows;
            }
            let length = self.least + (self.most - self.least) * draws.unit();
            windows.push((at, length));
            at += length;
        }
    }
}

impl Link {
    /// How long each of `count` packets takes, or `None` for one that is lost.
    fn fates(&self, seed: u64, count: usize) -> Vec<Option<Duration>> {
        let mut spells = Draws::new(seed ^ 0x5157_4c4c);
        let span = float(count) * 20.0;
        let mut stalls = self
            .stalls
            .map(|spell| spell.windows(&mut spells, span))
            .unwrap_or_default();
        stalls.extend(self.hold);
        let holes = self
            .holes
            .map(|spell| spell.windows(&mut spells, span))
            .unwrap_or_default();
        let mut draws = Draws::new(seed);
        let (mut in_bad, mut jumped) = (false, false);
        (0..count)
            .map(|place| {
                let when = float(place) * 20.0;
                let within = |&(start, length): &(f64, f64)| start <= when && when < start + length;
                let mut lost = holes.iter().any(within);
                match self.loss {
                    Loss::None => {}
                    Loss::Each(share) => lost |= draws.unit() < share,
                    Loss::Bursts {
                        enter,
                        leave,
                        bad,
                        good,
                    } => {
                        lost |= draws.unit() < if in_bad { bad } else { good };
                        let moved = draws.unit();
                        in_bad = if in_bad {
                            moved >= leave
                        } else {
                            moved < enter
                        };
                    }
                }
                let scatter = if self.normal {
                    normal(&mut draws)
                } else {
                    2.0 * draws.unit() - 1.0
                };
                let mut delay = self.delay + self.jitter * scatter;
                let (share, again) = self.reorder;
                if share > 0.0 && draws.unit() >= again {
                    jumped = draws.unit() < share;
                }
                if jumped {
                    delay = 0.0;
                }
                delay = delay.max(0.0);
                for (start, length) in stalls.iter().filter(|window| within(window)) {
                    delay += start + length - when;
                }
                (!lost).then(|| Duration::from_secs_f64(delay / 1_000.0))
            })
            .collect()
    }
}

/// Somebody talking in a room, and which frames are words.
struct Talk {
    samples: Vec<i16>,
    words: Vec<bool>,
}

/// The room's own noise, as its root mean square on the sixteen-bit scale:
/// about -56 dBm0, what a quiet office behind a telephone is.
const ROOM: f64 = 36.0;

/// A stretch of sound added to `out` at `from`, at the level asked, opened
/// and closed over a few milliseconds.
fn say(out: &mut [f64], from: usize, rate: f64, level: f64, mut sound: Vec<f64>) {
    let power = sound.iter().map(|value| value * value).sum::<f64>() / float(sound.len().max(1));
    let gain = level / power.sqrt().max(1e-9);
    let (rise, fall) = (0.015 * rate, 0.045 * rate);
    let length = sound.len();
    for (n, value) in sound.iter_mut().enumerate() {
        let open = (float(n) / rise).min(1.0);
        let close = (float(length - n) / fall).min(1.0);
        *value *= gain * open * close;
    }
    for (slot, value) in out.iter_mut().skip(from).zip(sound) {
        *slot += value;
    }
}

/// Pulses at a voice's pitch, or a hiss, through three resonances.
fn syllable(draws: &mut Draws, rate: f64, length: usize, voiced: bool) -> Vec<f64> {
    let between = |draws: &mut Draws, low: f64, high: f64| low + (high - low) * draws.unit();
    let formants = if voiced {
        [
            (between(draws, 280.0, 760.0), 80.0),
            (between(draws, 900.0, 2_100.0), 110.0),
            (between(draws, 2_300.0, 3_000.0), 160.0),
        ]
    } else {
        [(1_800.0, 900.0), (2_800.0, 900.0), (3_300.0, 900.0)]
    };
    let pitch = between(draws, 95.0, 190.0);
    let glide = between(draws, -0.15, 0.15);
    let mut phase = 0.0;
    let mut memory = [(0.0_f64, 0.0_f64); 3];
    (0..length)
        .map(|n| {
            let mut value = if voiced {
                phase += pitch * (1.0 + glide * float(n) / float(length)) / rate;
                let pulse = phase >= 1.0;
                phase -= if pulse { 1.0 } else { 0.0 };
                f64::from(u8::from(pulse)) + 0.002 * normal(draws)
            } else {
                normal(draws)
            };
            for (&(centre, width), (one, two)) in formants.iter().zip(&mut memory) {
                let radius = (-core::f64::consts::PI * width / rate).exp();
                let turn = 2.0 * radius * (core::f64::consts::TAU * centre / rate).cos();
                value += turn * *one - radius * radius * *two;
                *two = *one;
                *one = value;
            }
            value
        })
        .collect()
}

impl Talk {
    /// `frames` frames of it at `rate`: spurts of syllables with their
    /// consonants and closures, and pauses of a quarter of a second to one.
    fn new(seed: u64, rate: u32, frames: usize) -> Self {
        let mut draws = Draws::new(seed ^ 0x7461_6c6b);
        let frame = usize::try_from(rate / 50).unwrap_or(1);
        let total = frames * frame;
        let hertz = f64::from(rate);
        let count = |seconds: f64| Duration::from_secs_f64(seconds).as_micros() * u128::from(rate);
        let samples = |seconds: f64| usize::try_from(count(seconds) / 1_000_000).unwrap_or(0);
        let mut out = vec![0.0; total];
        let mut words = vec![false; frames];
        let mut at = samples(1.0);
        while at < total {
            let start = at;
            let voice = 1_500.0 + 2_500.0 * draws.unit();
            for _ in 0..4 + draws.word() % 12 {
                if draws.unit() < 0.4 {
                    let length = samples(0.05 + 0.06 * draws.unit());
                    let hiss = syllable(&mut draws, hertz, length, false);
                    say(&mut out, at, hertz, voice * 0.08, hiss);
                    at += length;
                }
                let length = samples(0.11 + 0.15 * draws.unit());
                let vowel = syllable(&mut draws, hertz, length, true);
                let level = voice * (0.5 + draws.unit());
                say(&mut out, at, hertz, level, vowel);
                at += length;
                if draws.unit() < 0.3 {
                    at += samples(0.04 + 0.05 * draws.unit());
                }
            }
            for word in words
                .iter_mut()
                .take(at.div_ceil(frame))
                .skip(start / frame)
            {
                *word = true;
            }
            at += samples(0.25 + 0.75 * draws.unit());
        }
        // the room: noise under a gentle slope, as a fan or a street is
        let slope = (-core::f64::consts::TAU * 900.0 / hertz).exp();
        let level = ROOM * ((1.0 + slope) / (1.0 - slope)).sqrt() * (1.0 - slope);
        let mut hum = 0.0;
        let samples = out
            .into_iter()
            .map(|said| {
                hum = slope * hum + level * normal(&mut draws);
                sample(said + hum)
            })
            .collect();
        Self { samples, words }
    }

    /// The tone the lab's drift probe listens to: 350 and 440 Hz, 1.2 s of
    /// them and 0.6 s of nothing.
    fn tone(rate: u32, frames: usize) -> Self {
        let frame = usize::try_from(rate / 50).unwrap_or(1);
        let words: Vec<bool> = (0..frames).map(|index| index % 90 < 60).collect();
        let samples = words
            .iter()
            .enumerate()
            .flat_map(|(index, &on)| (0..frame).map(move |n| (on, index * frame + n)))
            .map(|(on, n)| {
                let turn = core::f64::consts::TAU * float(n) / f64::from(rate);
                let both = (350.0 * turn).sin() + (440.0 * turn).sin();
                sample(if on { 4_000.0 * both } else { 0.0 })
            })
            .collect();
        Self { samples, words }
    }
}

/// A float to the nearest sample.
fn sample(value: f64) -> i16 {
    #[allow(
        clippy::cast_possible_truncation,
        reason = "clamped to the range of a sample immediately above"
    )]
    let rounded = value.round().clamp(-32_768.0, 32_767.0) as i16;
    rounded
}

/// How much of `played` is not what was `meant`: the root mean square of the
/// difference as a share of the frame's own, whole at most.
fn amiss(played: &[i16], meant: &[i16]) -> f64 {
    let power = |samples: &mut dyn Iterator<Item = f64>| samples.map(|each| each * each).sum();
    let wrong: f64 = power(
        &mut played
            .iter()
            .zip(meant)
            .map(|(&a, &b)| f64::from(a) - f64::from(b)),
    );
    let whole: f64 = power(&mut meant.iter().map(|&said| f64::from(said)));
    (wrong / whole.max(1.0)).sqrt().min(1.0)
}

/// One frame as the earpiece got it.
struct Heard {
    outcome: Playback,
    /// The place in the far end's talk of the packet played, or of the one
    /// concealed.
    place: Option<usize>,
    /// Milliseconds since the frame of that place began at the far end.
    delay: f64,
    target: f64,
    /// How many frames the buffer gave up, and made up, before this one.
    dropped: u64,
    added: u64,
    samples: Vec<i16>,
    /// The step into the frame against the steps inside it.
    step: f64,
}

/// What a call came to.
#[derive(Clone, Copy, Debug, Default)]
struct Report {
    frames: f64,
    /// Packets that were lost on the way, that came too late, and frames
    /// played with nothing behind them while the far end was sending.
    lost: f64,
    late: f64,
    dry: f64,
    /// Frames made up for ones that did not come, less those rebuilt from
    /// the copy Opus sends; frames of silence once the call was heard; and
    /// how many times a word was cut off by silence.
    hidden: f64,
    silent: f64,
    cut: f64,
    /// Milliseconds from the far end's microphone to the earpiece: the mean,
    /// and what nineteen in twenty are under.
    delay: f64,
    most: f64,
    target: f64,
    /// Frames given up and made up, and how many of those were in a word.
    moves: f64,
    in_words: f64,
    /// What a move does to the sound: how many frames' worth of it, a
    /// hundred being one whole frame, is not what an undisturbed decoder
    /// makes of the same packets, from the middle of the frame moved in to
    /// the fifth after it; and the step into that frame, where one is a step
    /// like any other.
    torn: f64,
    step: f64,
}

/// Seconds of a call.
const CALL_SECONDS: usize = 40;

struct Call {
    talk: Talk,
    heard: Vec<Heard>,
    allocated: u64,
    undisturbed: Vec<Vec<i16>>,
    quality: sipral_rtp::Quality,
    recovered: u64,
}

fn far_end() -> SocketAddr {
    "192.0.2.2:40002".parse().expect("an address")
}

fn near_end() -> SocketAddr {
    "192.0.2.1:40000".parse().expect("an address")
}

/// The two ends of a call on `codec`.
fn ends(codec: Codec, now: Instant) -> (MediaSession, MediaSession) {
    let format = match codec {
        Codec::Pcmu => "0\r\na=rtpmap:0 PCMU/8000".to_owned(),
        Codec::G722 => "9\r\na=rtpmap:9 G722/8000".to_owned(),
        Codec::G729 => "18\r\na=rtpmap:18 G729/8000\r\na=fmtp:18 annexb=no".to_owned(),
        _ => "96\r\na=rtpmap:96 opus/48000/2\r\na=fmtp:96 useinbandfec=1".to_owned(),
    };
    let line = |host: u8, port: u16| {
        format!(
            "v=0\r\no=- 1 1 IN IP4 192.0.2.{host}\r\ns=-\r\nc=IN IP4 192.0.2.{host}\r\nt=0 0\r\n\
             m=audio {port} RTP/AVP {format}\r\n"
        )
    };
    let (ours, theirs) = plan_pair(&line(1, 40_000), &line(2, 40_002));
    (session(&theirs, &ours, now), session(&ours, &theirs, now))
}

fn place(index: usize) -> Duration {
    TICK * u32::try_from(index).unwrap_or(u32::MAX)
}

/// The far end: what it sends of its talk, and what a decoder that gets every
/// packet of it, in order, plays.
struct FarEnd<'a> {
    session: MediaSession,
    talk: &'a Talk,
    decoder: Coder,
    undisturbed: Vec<Vec<i16>>,
}

impl FarEnd<'_> {
    /// Its next packet, at `now`.
    fn speak(&mut self, now: Instant) -> Vec<u8> {
        let frame = self.session.frame_samples();
        let from = self.undisturbed.len() * frame;
        let said = self.talk.samples.get(from..from + frame);
        let datagram = self
            .session
            .capture(said.expect("it is still talking"), now)
            .expect("it encodes")
            .expect("it is sent")
            .payload
            .to_vec();
        let mut decoded = vec![0_i16; self.decoder.frame_samples()];
        self.decoder
            .decode(datagram.get(12..).unwrap_or_default(), &mut decoded)
            .expect("it decodes");
        self.undisturbed.push(decoded);
        datagram
    }
}

/// The near end, and what it hears.
struct NearEnd {
    session: MediaSession,
    played: Vec<i16>,
    last: i16,
    before: sipral_rtp::Quality,
    heard: Vec<Heard>,
    /// Allocations made in playing them.
    allocated: u64,
}

impl NearEnd {
    /// One callback of the earpiece, `at` into the call that began at `start`.
    fn listen(&mut self, start: Instant, at: Duration) {
        let due = self.session.next_sequence_for_test();
        let made = allocations();
        let outcome = self.session.playback(&mut self.played);
        // the first second is the buffers of the call growing to a frame
        if at > Duration::from_secs(1) {
            self.allocated += allocations() - made;
        }
        let quality = self.session.statistics(start + at).quality;
        // sequence numbers start at one here, and the first is place zero
        let place = self
            .session
            .next_sequence_for_test()
            .filter(|_| self.session.next_sequence_for_test() != due)
            .and_then(|next| usize::from(next).checked_sub(2));
        let steps: f64 = self
            .played
            .windows(2)
            .map(|pair| (f64::from(pair[1]) - f64::from(pair[0])).powi(2))
            .sum();
        let usual = (steps / float(self.played.len())).sqrt().max(1.0);
        self.heard.push(Heard {
            outcome,
            place,
            delay: place.map_or(0.0, |sent| {
                1_000.0 * (at.as_secs_f64() - self::place(sent).as_secs_f64())
            }),
            target: 1_000.0 * quality.target_delay.as_secs_f64(),
            dropped: quality.shrunk - self.before.shrunk,
            added: quality.stretched - self.before.stretched,
            samples: self.played.clone(),
            step: (f64::from(self.played[0]) - f64::from(self.last)).abs() / usual,
        });
        self.last = self.played.last().copied().unwrap_or(0);
        self.before = quality;
    }
}

fn call(link: &Link, codec: Codec, seed: u64) -> Call {
    carry(link, codec, seed, CALL_SECONDS)
}

/// Carry `seconds` of talk over `link`, and the reports of both ends.
fn carry(link: &Link, codec: Codec, seed: u64, seconds: usize) -> Call {
    let talk = match link.skew {
        None => Talk::new(seed, codec.sample_rate(), seconds * 50),
        Some(_) => Talk::tone(codec.sample_rate(), seconds * 50),
    };
    let period = TICK.div_f64(1.0 + link.skew.unwrap_or(0.0) / 1e6);
    let start = Instant::now();
    let (sender, receiver) = ends(codec, start);
    let mut far = FarEnd {
        session: sender,
        talk: &talk,
        decoder: Coder::new(codec, 20).expect("a decoder"),
        undisturbed: Vec::new(),
    };
    let mut near = NearEnd {
        played: vec![0_i16; receiver.frame_samples()],
        last: 0,
        before: receiver.statistics(start).quality,
        heard: Vec::new(),
        allocated: 0,
        session: receiver,
    };
    let fates = link.fates(seed, talk.words.len());
    // where the earpiece's callbacks fall between the far end's frames
    let phase = TICK.mul_f64(Draws::new(seed ^ 0x7068_6173).unit());
    let across = Duration::from_secs_f64(link.delay / 1_000.0);
    // what is on its way: audio, and the reports each way
    let mut flying: Vec<(Duration, Vec<u8>)> = Vec::new();
    let mut there: Vec<(Duration, Vec<u8>)> = Vec::new();
    let mut back: Vec<(Duration, Vec<u8>)> = Vec::new();
    for (index, fate) in fates.iter().enumerate() {
        let sent = place(index);
        for (_, report) in back.extract_if(.., |(arrival, _)| *arrival <= sent) {
            let mut report = report;
            far.session
                .receive_control(&mut report, near_end(), start + sent);
        }
        let datagram = far.speak(start + sent);
        if let Some(delay) = fate {
            flying.push((sent + *delay, datagram));
        }
        while let Some(report) = far.session.poll_rtcp(start + sent) {
            there.push((sent + across, report.payload.to_vec()));
        }

        let at = phase + period * u32::try_from(index).unwrap_or(u32::MAX);
        flying.sort_by_key(|(arrival, _)| *arrival);
        for (arrival, mut datagram) in flying.extract_if(.., |(arrival, _)| *arrival <= at) {
            near.session
                .receive(&mut datagram, far_end(), start + arrival);
        }
        for (arrival, mut report) in there.extract_if(.., |(arrival, _)| *arrival <= at) {
            near.session
                .receive_control(&mut report, far_end(), start + arrival);
        }
        near.listen(start, at);
        while let Some(report) = near.session.poll_rtcp(start + at) {
            back.push((at + across, report.payload.to_vec()));
        }
    }
    Call {
        undisturbed: far.undisturbed,
        heard: near.heard,
        allocated: near.allocated,
        quality: near.before,
        recovered: near.session.statistics(start).fec_recovered,
        talk,
    }
}

/// Frames after a move whose sound is put down to it.
const AFTER_A_MOVE: usize = 5;

impl Call {
    /// The delay of the packets played between two instants of the call.
    fn delay_between(&self, from: usize, to: usize) -> f64 {
        let mut delays: Vec<f64> = self
            .heard
            .iter()
            .take(to * 50)
            .skip(from * 50)
            .filter(|frame| frame.outcome == Playback::Packet)
            .map(|frame| frame.delay)
            .collect();
        delays.sort_by(f64::total_cmp);
        delays.get(delays.len() / 2).copied().unwrap_or(0.0)
    }

    /// The second of the call from which the delay is back within a frame of
    /// what it was before the hiccup, and stays there; as seconds since it.
    fn back_after_the_hiccup(&self) -> Option<usize> {
        let usual = self.delay_between(3, 8);
        let last = (9..CALL_SECONDS)
            .rev()
            .find(|&second| self.delay_between(second, second + 1) > usual + 20.0);
        match last {
            None => Some(0),
            Some(second) if second + 1 < CALL_SECONDS => Some(second + 1 - 8),
            Some(_) => None,
        }
    }

    /// The share of one frame, `since` frames after a move, that is not as
    /// it was meant.
    fn torn(&self, frame: &Heard, since: usize) -> Option<f64> {
        let meant = self.undisturbed.get(frame.place?)?;
        // the first half of the frame moved in is where the move is made
        let from = if since == 0 { meant.len() / 2 } else { 0 };
        let share = float(meant.len() - from) / float(meant.len());
        Some(share * amiss(frame.samples.get(from..)?, meant.get(from..)?))
    }

    /// Whether the far end was in a word at `place`.
    fn word(&self, place: usize) -> bool {
        self.talk.words.get(place).copied().unwrap_or(false)
    }

    /// What the moves came to: how many, how many in a word, how much of a
    /// frame each cost, and how large a step each opened on.
    fn moves(&self) -> (f64, f64, f64, f64) {
        let (mut moves, mut in_words, mut torn, mut steps) = (0.0, 0.0, 0.0, 0.0);
        let mut since = usize::MAX;
        let mut untouched = 0_usize;
        for frame in &self.heard {
            let here = frame.dropped + frame.added;
            if here > 0 {
                since = 0;
                moves += whole(here);
                steps += frame.step;
                // the frame given up is the one before the one played
                let word = frame
                    .place
                    .is_some_and(|place| self.word(place) || self.word(place.saturating_sub(1)));
                in_words += f64::from(u8::from(word));
            } else {
                since = since.saturating_add(1);
            }
            let made_up = frame.outcome != Playback::Packet && frame.added == 0;
            untouched = if made_up { 0 } else { untouched + 1 };
            if since <= AFTER_A_MOVE && untouched > AFTER_A_MOVE {
                torn += self.torn(frame, since).unwrap_or(0.0);
            }
        }
        let each = f64::max(moves, 1.0);
        (moves, in_words, 100.0 * torn / each, steps / each)
    }

    /// How many of the frames given up held a sound well over the room's.
    fn words_given_up(&self) -> usize {
        let given_up = self.heard.iter().filter(|frame| frame.dropped > 0);
        given_up
            .filter_map(|frame| self.undisturbed.get(frame.place?.checked_sub(1)?))
            .filter(|said| {
                let power: f64 = said.iter().map(|&each| f64::from(each).powi(2)).sum();
                (power / float(said.len())).sqrt() > 3.0 * ROOM
            })
            .count()
    }

    /// The frames of silence once the call was heard, and how many times one
    /// of them cut a word off.
    fn silences(&self) -> (f64, f64) {
        let (mut silent, mut cut) = (0.0, 0.0);
        let mut last = None;
        let mut before = Playback::Silence;
        for frame in &self.heard {
            if let (Playback::Silence, Some(place)) = (frame.outcome, last) {
                silent += 1.0;
                let opens = before != Playback::Silence && self.word(place + 1);
                cut += f64::from(u8::from(opens));
            }
            last = frame.place.or(last);
            before = frame.outcome;
        }
        (silent, cut)
    }

    fn report(&self) -> Report {
        let mut delays: Vec<f64> = self
            .heard
            .iter()
            .filter(|frame| frame.outcome == Playback::Packet)
            .map(|frame| frame.delay)
            .collect();
        delays.sort_by(f64::total_cmp);
        let mean = |values: &[f64]| values.iter().sum::<f64>() / float(values.len().max(1));
        let targets: Vec<f64> = self.heard.iter().map(|frame| frame.target).collect();
        let (moves, in_words, torn, step) = self.moves();
        let (silent, cut) = self.silences();
        let made_up = self
            .heard
            .iter()
            .filter(|frame| frame.outcome == Playback::Concealed && frame.added == 0);
        Report {
            frames: float(self.heard.len()),
            lost: whole(self.quality.lost),
            late: whole(self.quality.discarded_late),
            dry: whole(self.quality.underruns),
            hidden: float(made_up.count()) - whole(self.recovered),
            silent,
            cut,
            delay: mean(&delays),
            most: delays
                .get(delays.len() * 95 / 100)
                .copied()
                .unwrap_or_default(),
            target: mean(&targets),
            moves,
            in_words,
            torn,
            step,
        }
    }
}

/// The mean of several calls.
fn over(reports: &[Report]) -> Report {
    let mean = |of: fn(&Report) -> f64| reports.iter().map(of).sum::<f64>() / float(reports.len());
    // a move's figures weigh by the moves there were
    let moves = reports.iter().map(|each| each.moves).sum::<f64>().max(1.0);
    let each_move = |of: fn(&Report) -> f64| {
        reports
            .iter()
            .map(|each| of(each) * each.moves)
            .sum::<f64>()
            / moves
    };
    Report {
        frames: mean(|each| each.frames),
        lost: mean(|each| each.lost),
        late: mean(|each| each.late),
        dry: mean(|each| each.dry),
        hidden: mean(|each| each.hidden),
        silent: mean(|each| each.silent),
        cut: mean(|each| each.cut),
        delay: mean(|each| each.delay),
        most: mean(|each| each.most),
        target: mean(|each| each.target),
        moves: mean(|each| each.moves),
        in_words: mean(|each| each.in_words),
        torn: each_move(|each| each.torn),
        step: each_move(|each| each.step),
    }
}

impl Report {
    /// The E-model's rating of the delay and the frames not heard together
    /// (ITU-T G.107, with the packet-loss robustness of concealed G.711), as
    /// the voice lab puts its score and its delay on one scale: 40 ms for
    /// what is outside the buffer, and the delay's cost after Cole and
    /// Rosenbluth, "Voice over IP performance monitoring", 2001.
    fn rating(&self) -> f64 {
        let share = 100.0 * (self.hidden + self.silent) / self.frames;
        let delay = self.delay + 40.0;
        93.2 - 95.0 * share / (share + 25.1) - 0.024 * delay - 0.11 * (delay - 177.3).max(0.0)
    }
}

/// The codecs the table is drawn for: one whose frames stand alone and one
/// whose decoder remembers.
#[cfg(feature = "opus")]
const CODECS: [Codec; 2] = [Codec::Pcmu, Codec::Opus];
#[cfg(not(feature = "opus"))]
const CODECS: [Codec; 1] = [Codec::Pcmu];

/// One line of the table: the mean of twenty calls.
fn row(codec: Codec, link: &Link) -> String {
    let calls: Vec<Call> = (1..=20).map(|seed| call(link, codec, seed)).collect();
    let reports: Vec<Report> = calls.iter().map(Call::report).collect();
    let all = over(&reports);
    let mut back: Vec<usize> = calls
        .iter()
        .map(|call| call.back_after_the_hiccup().unwrap_or(99))
        .collect();
    back.sort_unstable();
    let back = if link.hold.is_some() {
        format!("{} s", back[back.len() / 2])
    } else {
        String::new()
    };
    format!(
        "{:5} {:7} | {:5.1} {:4.0} {:6.1} | {:4.1} {:4.1} {:6.1} {:6.1} {:4.1} {:7.1} \
         | {:5.1} {:5.1} {:5.1} {:4.2} | {:6.2} {back}\n",
        codec.name(),
        link.name,
        all.delay,
        all.most,
        all.target,
        all.late,
        all.dry,
        all.hidden,
        all.silent,
        all.cut,
        100.0 * all.cut / all.lost.max(1.0),
        all.moves,
        all.in_words,
        all.torn,
        all.step,
        all.rating(),
    )
}

/// The mean of a few calls on `codec` over `link`: enough of them for what a
/// test asks, and seconds in a debug build.
fn few(link: &Link, codec: Codec) -> Report {
    let calls: Vec<Report> = (1..=3)
        .map(|seed| call(link, codec, seed).report())
        .collect();
    over(&calls)
}

/// The link and the talk are drawn from the seed and the clock is the call's
/// own, so two runs differ in nothing.
#[test]
fn the_same_seed_is_the_same_call() {
    let [one, other] = [(); 2].map(|()| call(&MOBILE, Codec::Pcmu, 7));
    assert!(
        one.heard
            .iter()
            .zip(&other.heard)
            .all(|(a, b)| a.samples == b.samples && a.outcome == b.outcome),
        "sample for sample"
    );
    let another = call(&MOBILE, Codec::Pcmu, 8);
    assert!(one.quality.lost > 0 && one.quality.lost != another.quality.lost);
}

/// What the report calls damage is the link's doing: with a link that does
/// none there is none.
#[test]
fn a_clean_link_costs_a_call_nothing() {
    let clean = few(&CLEAN, Codec::Pcmu);
    let spoiled = clean.hidden + clean.silent + clean.late + clean.dry + clean.moves;
    assert!(spoiled < f64::EPSILON, "{clean:?}");
    assert!((20.0..=65.0).contains(&clean.delay), "{clean:?}");
}

/// The lab's drift probe allows five cuts in its tone for each hundred
/// packets lost.
#[test]
fn a_tone_over_a_lossy_link_is_cut_less_than_the_drift_probe_allows() {
    let drift = few(&DRIFT, Codec::Pcmu);
    assert!(drift.lost > 100.0, "{drift:?}");
    assert!(100.0 * drift.cut / drift.lost < 5.0, "{drift:?}");
}

/// A frame the buffer gives up goes through the decoder like any other and
/// one it adds never does, so a decoder that remembers makes of every packet
/// after a move what it would have made of it anyway. The pauses of a tone
/// are digital silence, and the tone behind one is loud.
#[test]
fn a_decoder_that_remembers_is_not_disturbed_by_a_move_of_the_delay() {
    const HELD_UP: Link = Link {
        skew: Some(0.0),
        ..WIFI
    };
    let codecs = [Codec::G722, Codec::G729];
    for codec in codecs.into_iter().chain(CODECS) {
        let call = carry(&HELD_UP, codec, 1, 20);
        let report = call.report();
        assert!(report.moves > 5.0, "{codec} was not tried: {report:?}");
        assert!(report.torn < 0.5, "{codec}: {report:?}");
        assert_eq!(call.allocated, 0, "{codec}: a frame is played in place");
    }
}

/// One hold of 300 ms, in a room and in ordinary speech, does not leave its
/// delay to the rest of the call.
#[test]
fn the_delay_one_hold_cost_is_given_back_within_half_a_minute() {
    for codec in CODECS {
        for seed in 1..=4 {
            let back = call(&HICCUP, codec, seed).back_after_the_hiccup();
            assert!(
                back.is_some_and(|seconds| seconds < 30),
                "{codec}, seed {seed}: {back:?} s"
            );
        }
    }
}

/// On a path with scatter the queue's length swings by several packets while
/// the delay does not. The pauses used to hold its lowest reading over the
/// target, which kept fifty milliseconds nothing asked for and moved the
/// delay up and down in every one of them.
#[test]
fn a_scattered_path_costs_the_delay_its_target_asks_for_and_little_more() {
    let mobile = few(&MOBILE, Codec::Pcmu);
    assert!(mobile.target > 100.0, "{mobile:?}");
    assert!(mobile.delay < mobile.target + 25.0, "{mobile:?}");
    assert!(mobile.moves < 25.0, "{mobile:?}");
}

/// The verdict the buffer moves on is on the frame before the one it gives
/// up, and a word opens in one frame. The frame due is heard before it goes,
/// and a word is played.
#[test]
fn no_frame_of_a_word_is_given_up_to_shorten_the_delay() {
    let mut given_up = 0;
    for skew in [None, Some(0.0)] {
        let link = Link { skew, ..WIFI };
        for seed in 1..=4 {
            let call = call(&link, Codec::Pcmu, seed);
            given_up += call.quality.shrunk;
            assert_eq!(call.words_given_up(), 0, "skew {skew:?}, seed {seed}");
        }
    }
    assert!(given_up > 50, "only {given_up} frames given up");
}

/// Prints what every link costs a call, for one buffer to be laid beside
/// another by hand.
#[test]
#[ignore = "prints a table to choose between two buffers by; it holds nothing to a figure"]
fn the_links_side_by_side() {
    let mut table = String::from(
        "codec link    | delay  p95 target | late  dry hidden silent  cut per 100 \
         | moves words  torn step | rating back\n",
    );
    let rows: Vec<(Codec, &Link)> = CODECS
        .iter()
        .flat_map(|&codec| LINKS.iter().map(move |link| (codec, link)))
        .collect();
    for some in rows.chunks(4) {
        std::thread::scope(|scope| {
            let drawn: Vec<_> = some
                .iter()
                .map(|&(codec, link)| scope.spawn(move || row(codec, link)))
                .collect();
            for each in drawn {
                table.push_str(&each.join().expect("a row"));
            }
        });
    }
    println!("{table}");
}
