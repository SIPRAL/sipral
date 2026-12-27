// SPDX-License-Identifier: AGPL-3.0-only OR LicenseRef-Sipral-Commercial
// Copyright (c) 2026 Sipral

//! Voice activity detection: is a frame of decoded PCM speech or a pause.
//!
//! Used by the jitter buffer (it adapts only in pauses) and by silence
//! suppression. Speech misread as a pause clips a word, the reverse costs
//! little, so ambiguity resolves to [`Activity::Speech`].
//!
//! Two features, either of which votes speech: energy against an adaptive
//! noise floor, and zero-crossing rate, which catches quiet broadband
//! fricatives.
//!
//! # The noise floor
//!
//! The floor moves only on pause frames: slowly up, so a door or keyboard is
//! not absorbed at once, and quickly down, so the bar for speech does not stay
//! too high. The first frame after construction or [`Vad::reset`] that
//! carries any sound sets the floor outright; otherwise a room louder than
//! `MIN_FLOOR` would read as speech forever. A stream opening mid-word is
//! corrected at the first pause.
//!
//! Digital silence is not that frame: it is what a call plays before its
//! first packet, and says nothing of the room that follows. The first sound
//! after it sets the floor no higher than `SEED_MOST`, the most a line's
//! noise is taken to be unheard, and is itself measured against it: a room
//! is at or under that, is the floor from its first frame and is a pause
//! from that frame, and a word that opens the stream is well over it and is
//! not taken for one. Later in the stream it brings a floor above
//! `SEED_MOST` down to it, and leaves a lower one alone: what a jitter buffer
//! run dry or a far end's mute plays is not the room going quiet, and the
//! room behind it is the one that comes back.
//!
//! A floor every frame clears cannot move at all, and a call makes one: a
//! room louder than that after the silence is louder than the floor for good,
//! and nothing is a pause again. So the quietest ten milliseconds of the last
//! two seconds are kept as well. When not one frame of those two seconds scored
//! as a pause, the floor is raised to twice that quietest stretch, and the
//! adaptation above takes it from there. Twice, because the least of two
//! hundred stretches of a steady noise is well under what they average. Two
//! seconds, because speech has a stop closure or a breath at the level of the
//! room in any two seconds of it, which is the observation minimum-statistics
//! noise estimation rests on (R. Martin, IEEE Trans. Speech and Audio
//! Processing 9(5), 2001); what has none, a tone or music, is a background
//! here already, as it is when a stream opens on it. Ten milliseconds,
//! whatever the length of the caller's frames: a closure is a third of a
//! frame of sixty, and no frame of fluent speech that long is quiet.
//!
//! # Hangover
//!
//! A speech verdict holds for [`DEFAULT_HANGOVER_MS`] after the score drops,
//! so stop-consonant closures do not chop words, and the floor does not adapt
//! meanwhile.
//!
//! Integer arithmetic, no allocation.

/// Whether a frame of decoded audio was speech or a pause.
///
/// The caller maps it onto `sipral-rtp`'s own `Activity`; the crates do not
/// depend on each other.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Activity {
    /// The evidence favoured speech, or there was not enough of it to be
    /// sure — see the module docs for why an unsure frame reads as this one.
    Speech,
    /// A pause: neither feature found speech, and any hangover from the last
    /// frame that did has run out.
    Silence,
}

/// How long a hangover holds [`Activity::Speech`] after the score itself
/// stops finding it, in milliseconds.
///
/// Long enough to bridge a stop-consonant closure and the short pauses inside
/// fluent speech, short enough that a real pause between sentences still
/// reads as one. Chosen from the behaviour wanted, not from a published
/// table.
pub const DEFAULT_HANGOVER_MS: u32 = 200;

/// The ratio short-term energy must clear the noise floor by to be read as
/// speech on energy alone, expressed as `NUMERATOR`/`DENOMINATOR` so the
/// comparison stays exact integer arithmetic. Three over two is fifty
/// percent above the floor, about 1.8 dB — enough that the frame-to-frame
/// variance of stationary background noise does not cross it on its own for
/// a typical packet-length frame, small enough that a quiet voice is not
/// asked to fight the floor as hard as a loud one.
const RATIO_NUMERATOR: i64 = 3;
const RATIO_DENOMINATOR: i64 = 2;

/// The zero-crossing rate, as a fraction of the pairs in a frame, above
/// which a signal that is at least a little above the floor is read as
/// speech even though it failed the energy test. A voiced, low-pitched tone
/// crosses zero a handful of times a frame; broadband material such as a
/// fricative or noise crosses far more often. Three eighths sits well above
/// the voiced case and well below "every other sample", which is as far as
/// crossing can go.
const ZCR_NUMERATOR: usize = 3;
const ZCR_DENOMINATOR: usize = 8;

/// The least the noise floor is ever allowed to sit at, whatever the
/// background does. Without it, a stream of literal digital silence settles
/// the floor at zero and then a single bit of decoder truncation error reads
/// as speech forever after. The value is a mean-square energy corresponding
/// to an amplitude of about five, which is below anything a real microphone
/// puts out even in a quiet room.
const MIN_FLOOR: i64 = 25;

/// How many frames of a step change it takes the floor to close roughly two
/// thirds of the gap when the background is getting louder.
const RISE_DIVISOR: i64 = 32;

/// The same, for a background getting quieter. Smaller, and therefore
/// faster, for the reason in the module docs: a stale, too-high floor is the
/// expensive mistake.
const FALL_DIVISOR: i64 = 8;

/// The most the first sound after digital silence may set the floor to: the
/// mean-square power of a sine at −50 dBm0, amplitude 72 on the 16-bit
/// scale. Chosen from what lines carry; no standard sets it. A room behind a
/// telephone is seldom over it, and speech is seldom within twenty decibels
/// of it.
const SEED_MOST: i64 = 2_600;

/// How long one block of the search for the quietest stretch is, in
/// milliseconds, and how many of them the search looks back over: two
/// seconds, in halves, so the floor is looked at again every half second.
const QUIET_BLOCK_MS: u32 = 500;
const QUIET_BLOCKS: usize = 4;

/// How long a stretch the search measures is, in milliseconds.
const QUIET_STRETCH_MS: u32 = 10;

/// What the quietest stretch of two seconds is multiplied by to stand for
/// the level of the background it was a stretch of.
const QUIET_FACTOR: i64 = 2;

/// The quietest stretch of each of the last few blocks in which every frame
/// scored as speech: what the floor is raised from when it has been left
/// under a background that came after it. See the module docs.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
struct Quietest {
    /// Samples a stretch is long, and a block.
    stretch: usize,
    span: usize,
    /// Samples of the block being filled, its quietest stretch, and whether
    /// one of its frames did not score as speech.
    samples: usize,
    lowest: i64,
    broken: bool,
    /// The blocks before it, oldest overwritten first: `None` for one that
    /// had such a frame, or that has not been filled yet.
    blocks: [Option<i64>; QUIET_BLOCKS],
    cursor: usize,
}

impl Quietest {
    fn new(sample_rate: u32) -> Self {
        let samples = |ms: u32| {
            let samples = u64::from(sample_rate) * u64::from(ms) / 1_000;
            usize::try_from(samples).unwrap_or(usize::MAX).max(1)
        };
        Self::of(samples(QUIET_STRETCH_MS), samples(QUIET_BLOCK_MS))
    }

    /// With nothing taken yet, for stretches of `stretch` samples in blocks
    /// of `span`.
    const fn of(stretch: usize, span: usize) -> Self {
        Self {
            stretch,
            span,
            samples: 0,
            lowest: i64::MAX,
            broken: false,
            blocks: [None; QUIET_BLOCKS],
            cursor: 0,
        }
    }

    /// Take one frame, its energy and how it scored. `Some` at the end of a
    /// block that closes two seconds of nothing but speech: the energy of the
    /// quietest stretch in them.
    fn note(&mut self, frame: &[i16], energy: i64, raw_speech: bool) -> Option<i64> {
        // a frame too short to hold two stretches is one
        let lowest = if frame.len() / self.stretch < 2 {
            energy
        } else {
            let stretches = frame.chunks_exact(self.stretch);
            stretches.map(mean_energy).min().unwrap_or(energy)
        };
        self.lowest = self.lowest.min(lowest);
        self.broken |= !raw_speech;
        self.samples = self.samples.saturating_add(frame.len());
        if self.samples < self.span {
            return None;
        }
        let block = (!self.broken).then_some(self.lowest);
        if let Some(slot) = self.blocks.get_mut(self.cursor) {
            *slot = block;
        }
        self.cursor = (self.cursor + 1) % QUIET_BLOCKS;
        self.samples = 0;
        self.lowest = i64::MAX;
        self.broken = false;
        self.blocks
            .iter()
            .copied()
            .try_fold(i64::MAX, |lowest, block| Some(lowest.min(block?)))
    }
}

/// Energy-and-zero-crossing voice activity detection with an adaptive noise
/// floor and a hangover, one instance per stream.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Vad {
    hangover_span: usize,
    hangover_remaining: usize,
    noise_floor: i64,
    /// Whether the floor has taken its one-time seed from the first frame
    /// that carried sound yet, and whether digital silence came before that
    /// frame — see the module docs' "noise floor" section.
    primed: bool,
    led_by_silence: bool,
    /// The search that raises a floor left under its background, unless the
    /// detector was made without one.
    quietest: Option<Quietest>,
}

impl Vad {
    /// A detector for a stream at `sample_rate`, with [`DEFAULT_HANGOVER_MS`]
    /// of hangover.
    #[must_use]
    pub fn new(sample_rate: u32) -> Self {
        Self::with_hangover_ms(sample_rate, DEFAULT_HANGOVER_MS)
    }

    /// A detector with an explicit hangover instead of the default.
    #[must_use]
    pub fn with_hangover_ms(sample_rate: u32, hangover_ms: u32) -> Self {
        let span = u64::from(sample_rate) * u64::from(hangover_ms) / 1_000;
        Self {
            hangover_span: usize::try_from(span).unwrap_or(usize::MAX),
            hangover_remaining: 0,
            noise_floor: 0,
            primed: false,
            led_by_silence: false,
            quietest: Some(Quietest::new(sample_rate)),
        }
    }

    /// The same detector without the search that raises a floor left under
    /// its background (the module docs): for a listener that decides within
    /// seconds, to which a sound that goes on unbroken is what it hears and
    /// not a background to hear the rest against.
    #[must_use]
    pub(crate) const fn without_floor_search(mut self) -> Self {
        self.quietest = None;
        self
    }

    /// Forget the stream: a new call, or a device change that makes the
    /// current noise floor meaningless. The next frame processed re-seeds the
    /// floor exactly as the first frame after construction would.
    pub fn reset(&mut self) {
        self.hangover_remaining = 0;
        self.noise_floor = 0;
        self.primed = false;
        self.led_by_silence = false;
        self.quietest = self
            .quietest
            .map(|search| Quietest::of(search.stretch, search.span));
    }

    /// The current noise floor: the same mean-square energy [`process`]
    /// compares frames against, never below `MIN_FLOOR` once a frame has
    /// primed it, and zero before that. For diagnostics; nothing in this
    /// module reads it back from the outside.
    ///
    /// [`process`]: Self::process
    #[must_use]
    pub const fn noise_floor(&self) -> i64 {
        self.noise_floor
    }

    /// Whether a hangover is currently in effect, holding the verdict at
    /// [`Activity::Speech`] regardless of what the last frame scored.
    #[must_use]
    pub const fn in_hangover(&self) -> bool {
        self.hangover_remaining > 0
    }

    /// Score one frame of linear PCM and update the detector's state.
    ///
    /// A frame too short to measure a zero crossing in — fewer than two
    /// samples — is read as speech without touching the noise floor or the
    /// hangover: there is no evidence in it either way, and an unsure frame
    /// reads as speech.
    pub fn process(&mut self, frame: &[i16]) -> Activity {
        if frame.len() < 2 {
            return Activity::Speech;
        }

        let energy = mean_energy(frame);
        let crossings = zero_crossings(frame);
        if !self.primed && self.led_by_silence && energy > 0 {
            // the first sound after digital silence is measured against the
            // floor it sets, no higher than a room goes: a room is not a
            // word for being the first thing heard
            self.noise_floor = energy.clamp(MIN_FLOOR, SEED_MOST);
            self.primed = true;
        }
        let raw_speech = self.scores_as_speech(energy, crossings, frame.len());

        if raw_speech {
            self.hangover_remaining = self.hangover_span;
        } else {
            self.hangover_remaining = self.hangover_remaining.saturating_sub(frame.len());
        }

        if self.primed {
            if !raw_speech && self.hangover_remaining == 0 {
                // digital silence says nothing of the room behind it: it
                // brings a floor down to what a line's noise is at most, as
                // the first sound after it would, and no further
                let heard = if energy == 0 {
                    self.noise_floor.min(SEED_MOST)
                } else {
                    energy
                };
                self.adapt_floor(heard);
            }
        } else if energy == 0 {
            // what is played before a stream's first packet, not the stream
            self.led_by_silence = true;
        } else {
            // nothing to compare the first frame against; its own level
            // becomes the starting estimate, regardless of how it scored
            self.noise_floor = energy.max(MIN_FLOOR);
            self.primed = true;
        }
        let search = self.quietest.as_mut();
        if let Some(quietest) = search.and_then(|search| search.note(frame, energy, raw_speech)) {
            // two seconds with not one frame under the bar: the floor is
            // under a background that came after it, and no pause frame will
            // ever come to raise it
            self.noise_floor = self.noise_floor.max(quietest.saturating_mul(QUIET_FACTOR));
        }

        if raw_speech || self.hangover_remaining > 0 {
            Activity::Speech
        } else {
            Activity::Silence
        }
    }

    fn scores_as_speech(&self, energy: i64, crossings: usize, len: usize) -> bool {
        // the stored floor is already held at the minimum; this covers the
        // one frame that arrives before anything has primed it
        let floor = self.noise_floor.max(MIN_FLOOR);
        if energy.saturating_mul(RATIO_DENOMINATOR) >= floor.saturating_mul(RATIO_NUMERATOR) {
            return true;
        }
        // above the floor but not by the energy margin: only a broadband,
        // fast-crossing signal earns the fricative exception, not any old
        // frame that happens to sit just over a rising floor
        if energy <= floor {
            return false;
        }
        let pairs = len.saturating_sub(1);
        crossings.saturating_mul(ZCR_DENOMINATOR) >= pairs.saturating_mul(ZCR_NUMERATOR)
    }

    fn adapt_floor(&mut self, energy: i64) {
        let divisor = if energy >= self.noise_floor {
            RISE_DIVISOR
        } else {
            FALL_DIVISOR
        };
        // held at the minimum here rather than only where it is compared, so
        // that a long run of digital silence cannot walk the stored floor
        // below the value every decision is actually made against
        self.noise_floor = step_toward(self.noise_floor, energy, divisor).max(MIN_FLOOR);
    }
}

/// Move `current` toward `target` by `1/divisor` of the remaining distance,
/// but never by less than one: without the floor on the step, integer
/// division stalls a few units short of the target forever once the
/// remaining distance drops below `divisor`.
fn step_toward(current: i64, target: i64, divisor: i64) -> i64 {
    let diff = target - current;
    if diff == 0 {
        return current;
    }
    let step = diff / divisor;
    if step == 0 {
        current + diff.signum()
    } else {
        current + step
    }
}

/// Mean of the squared samples — average power, not summed power, so a
/// caller that changes frame length does not also change the scale the
/// thresholds are compared at.
fn mean_energy(frame: &[i16]) -> i64 {
    let sum: i64 = frame
        .iter()
        .map(|&sample| {
            let value = i64::from(sample);
            value * value
        })
        .sum();
    let len = i64::try_from(frame.len()).unwrap_or(i64::MAX);
    if len == 0 { 0 } else { sum / len }
}

/// How many adjacent sample pairs have strictly opposite sign. A sample of
/// exactly zero counts toward neither side of a crossing, which keeps a
/// signal that dwells at zero from being scored as crossing on every step.
fn zero_crossings(frame: &[i16]) -> usize {
    frame
        .windows(2)
        .filter(|pair| match (pair.first(), pair.get(1)) {
            (Some(&a), Some(&b)) => i64::from(a) * i64::from(b) < 0,
            _ => false,
        })
        .count()
}

#[cfg(test)]
mod tests {
    use super::{Activity, MIN_FLOOR, SEED_MOST, Vad, mean_energy, step_toward, zero_crossings};

    /// A constant-amplitude frame has an exact mean energy of `amplitude *
    /// amplitude`, which makes it easy to prime the noise floor at a known
    /// value and easy to reason about which side of a threshold a test frame
    /// falls on.
    fn flat(amplitude: i16, len: usize) -> Vec<i16> {
        vec![amplitude; len]
    }

    /// Feeds `frame` to `vad` until [`Vad::process`] stops moving the noise
    /// floor, for priming a test to a known starting point. Panics if that
    /// does not happen well within the number of frames [`step_toward`]'s own
    /// convergence guarantee promises — a test helper, so panicking on a
    /// broken precondition is exactly what should happen.
    fn converge(vad: &mut Vad, frame: &[i16]) {
        for _ in 0..10_000 {
            let before = vad.noise_floor();
            vad.process(frame);
            if vad.noise_floor() == before {
                return;
            }
        }
        panic!("noise floor did not converge");
    }

    #[test]
    fn mean_energy_of_a_flat_frame_is_the_amplitude_squared() {
        assert_eq!(mean_energy(&flat(10, 3)), 100);
        assert_eq!(mean_energy(&flat(-10, 5)), 100);
        assert_eq!(mean_energy(&[]), 0);
        assert_eq!(mean_energy(&[0, 0, 0]), 0);
    }

    #[test]
    fn zero_crossings_counts_sign_changes_and_not_touches_of_zero() {
        assert_eq!(zero_crossings(&[1, -1, 1, -1]), 3);
        assert_eq!(zero_crossings(&[1, 1, 1, 1]), 0);
        assert_eq!(zero_crossings(&[1, 0, -1]), 0);
        assert_eq!(zero_crossings(&[5]), 0);
        assert_eq!(zero_crossings(&[]), 0);
    }

    #[test]
    fn step_toward_moves_at_least_one_unit_and_lands_exactly() {
        assert_eq!(step_toward(0, 100, 32), 3);
        assert_eq!(step_toward(97, 100, 32), 98); // 3/32 truncates to 0, floor of 1 applies
        assert_eq!(step_toward(100, 100, 32), 100);
        assert_eq!(step_toward(500, 400, 8), 488); // -100/8 truncates toward zero to -12
        assert_eq!(step_toward(0, 0, 8), 0);
    }

    #[test]
    fn a_loud_tone_from_a_cold_start_is_speech() {
        let mut vad = Vad::new(8_000);
        let frame: Vec<i16> = (0..160)
            .map(|n| if n % 2 == 0 { 20_000 } else { -20_000 })
            .collect();
        assert_eq!(vad.process(&frame), Activity::Speech);
    }

    #[test]
    fn digital_silence_from_a_cold_start_is_silence() {
        let mut vad = Vad::new(8_000);
        // zero energy against a cold floor clamped to MIN_FLOOR never clears
        // the margin, so this reads as silence on the very first frame
        assert_eq!(vad.process(&flat(0, 160)), Activity::Silence);
        // and it is not what the floor is seeded on
        assert_eq!(vad.noise_floor(), 0);
    }

    #[test]
    fn the_first_sound_after_digital_silence_seeds_the_floor_no_higher_than_a_line_goes() {
        let mut vad = Vad::with_hangover_ms(8_000, 0);
        vad.process(&flat(0, 160));
        // a word that opens the stream is not the room
        assert_eq!(vad.process(&flat(3_000, 160)), Activity::Speech);
        assert_eq!(vad.noise_floor(), SEED_MOST);
        assert_eq!(vad.process(&flat(3_000, 160)), Activity::Speech);
        // a room is, at its own level
        let mut vad = Vad::with_hangover_ms(8_000, 0);
        vad.process(&flat(0, 160));
        assert_eq!(vad.process(&flat(30, 160)), Activity::Silence);
        assert_eq!(vad.noise_floor(), 900);
        assert_eq!(vad.process(&flat(30, 160)), Activity::Silence);
        // and a stream that opens on sound seeds on it whatever its level,
        // as it always did
        let mut vad = Vad::with_hangover_ms(8_000, 0);
        vad.process(&flat(3_000, 160));
        assert_eq!(vad.noise_floor(), 9_000_000);
    }

    #[test]
    fn the_first_frame_seeds_the_floor_from_its_own_energy_however_it_was_scored() {
        let mut vad = Vad::with_hangover_ms(8_000, 0);
        // loud enough that, against the cold floor, it reads as speech --
        // and it does -- but the floor still starts from what this frame
        // measured, not from the classification it happened to get
        assert_eq!(vad.process(&flat(200, 160)), Activity::Speech);
        assert_eq!(vad.noise_floor(), 40_000);
    }

    #[test]
    fn a_background_above_min_floor_still_reaches_its_true_level_from_a_cold_start() {
        // the case the bootstrap exists for: without it, an ordinary
        // background loud enough to clear MIN_FLOOR's margin would score as
        // speech against the cold floor forever and never return a pause for
        // the floor to learn from
        let mut vad = Vad::with_hangover_ms(8_000, 0);
        for _ in 0..5 {
            vad.process(&flat(30, 160)); // energy 900, well past MIN_FLOOR's margin
        }
        assert_eq!(vad.noise_floor(), 900);
    }

    #[test]
    fn the_noise_floor_converges_exactly_to_a_steady_background() {
        let mut vad = Vad::new(8_000);
        converge(&mut vad, &flat(10, 160)); // energy 100
        assert_eq!(vad.noise_floor(), 100);
    }

    #[test]
    fn the_floor_rises_slower_than_it_falls() {
        // no hangover here: a lingering hangover from the priming frame's own
        // classification would gate the single follow-up step this test
        // measures, which is not what it is testing
        let mut rising = Vad::with_hangover_ms(8_000, 0);
        converge(&mut rising, &flat(10, 160));
        assert_eq!(rising.noise_floor(), 100);
        rising.process(&flat(12, 160)); // energy 144, above the floor
        let rise = rising.noise_floor() - 100;

        let mut falling = Vad::with_hangover_ms(8_000, 0);
        converge(&mut falling, &flat(22, 160)); // energy 484
        assert_eq!(falling.noise_floor(), 484);
        falling.process(&flat(20, 160)); // energy 400, below the floor
        let fall = 484 - falling.noise_floor();

        assert_eq!(rise, 1, "44/32 truncates to a single-unit step");
        assert_eq!(fall, 10, "84/8 is an exact ten-unit step");
        assert!(fall > rise, "the floor should fall faster than it rises");
    }

    #[test]
    fn a_tie_at_the_energy_margin_is_read_as_speech() {
        let mut vad = Vad::with_hangover_ms(8_000, 0);
        converge(&mut vad, &[0, 8]); // energy (0+64)/2 = 32
        assert_eq!(vad.noise_floor(), 32);
        // floor 32, margin 3/2: tie at energy 48 exactly (32*3 == 48*2)
        assert_eq!(vad.process(&[0, 0, 12]), Activity::Speech); // energy 144/3 = 48
    }

    #[test]
    fn one_below_the_margin_is_silence() {
        let mut vad = Vad::with_hangover_ms(8_000, 0);
        converge(&mut vad, &[0, 8]); // floor 32
        assert_eq!(vad.noise_floor(), 32);
        // energy (121+16+4)/3 = 47, one short of the tie at 48
        assert_eq!(vad.process(&[11, 4, 2]), Activity::Silence);
    }

    #[test]
    fn a_quiet_fast_crossing_signal_is_read_as_speech_on_zero_crossings_alone() {
        let mut vad = Vad::with_hangover_ms(8_000, 0);
        converge(&mut vad, &flat(10, 160)); // floor 100
        assert_eq!(vad.noise_floor(), 100);
        // amplitude 11 alternating sign: energy 121, well under the 150
        // needed for the energy test, but every pair crosses
        let fricative: Vec<i16> = (0..160)
            .map(|n| if n % 2 == 0 { 11 } else { -11 })
            .collect();
        assert_eq!(mean_energy(&fricative), 121);
        assert_eq!(vad.process(&fricative), Activity::Speech);
    }

    #[test]
    fn the_same_energy_without_crossings_is_not_read_as_speech() {
        let mut vad = Vad::with_hangover_ms(8_000, 0);
        converge(&mut vad, &flat(10, 160)); // floor 100
        let steady = flat(11, 160); // energy 121, same as the fricative above
        assert_eq!(mean_energy(&steady), 121);
        assert_eq!(vad.process(&steady), Activity::Silence);
    }

    #[test]
    fn hangover_holds_speech_through_a_short_gap_and_releases_after_it() {
        let mut vad = Vad::with_hangover_ms(8_000, 200); // 1_600 samples
        let loud = flat(20_000, 160);
        assert_eq!(vad.process(&loud), Activity::Speech);
        assert!(vad.in_hangover());

        let quiet = flat(0, 160);
        for frame in 0..9 {
            assert_eq!(
                vad.process(&quiet),
                Activity::Speech,
                "frame {frame} should still be in hangover"
            );
        }
        // ten silent frames of 160 samples exhausts exactly 1_600 samples
        assert_eq!(vad.process(&quiet), Activity::Silence);
        assert!(!vad.in_hangover());
    }

    #[test]
    fn the_floor_does_not_adapt_while_a_hangover_is_running() {
        let mut vad = Vad::with_hangover_ms(8_000, 200);
        vad.process(&flat(20_000, 160));
        let seeded = vad.noise_floor();
        // strictly within the hangover window: nine frames of 160 samples
        // against a 1_600-sample hangover never brings it to zero
        for _ in 0..9 {
            vad.process(&flat(0, 160));
        }
        assert_eq!(vad.noise_floor(), seeded);
    }

    #[test]
    fn a_gap_shorter_than_the_hangover_never_reports_silence() {
        let mut vad = Vad::with_hangover_ms(8_000, 200);
        vad.process(&flat(20_000, 160));
        let seeded = vad.noise_floor();
        for _ in 0..5 {
            assert_eq!(vad.process(&flat(0, 160)), Activity::Speech);
        }
        // speech resumes before the hangover ran out
        assert_eq!(vad.process(&flat(15_000, 160)), Activity::Speech);
        assert_eq!(vad.noise_floor(), seeded, "the floor was never touched");
    }

    /// A call as the detector meets it: the digital silence played before the
    /// first packet, then `turns` of a second and a half of a voice and six
    /// tenths of a second of the room it is in, about `room` loud. The
    /// verdicts on the room's frames of each turn, and whether any frame of
    /// the voice read as a pause.
    fn a_call_in_a_room(vad: &mut Vad, turns: usize, room: i16) -> (Vec<usize>, bool) {
        for _ in 0..10 {
            assert_eq!(vad.process(&flat(0, 160)), Activity::Silence);
        }
        let mut pauses = Vec::new();
        let mut clipped = false;
        for _ in 0..turns {
            for _ in 0..75 {
                clipped |= vad.process(&flat(3_000, 160)) == Activity::Silence;
            }
            let quiet = (0..30)
                .filter(|frame| {
                    let level = if frame % 2 == 0 { room - 2 } else { room + 2 };
                    vad.process(&flat(level, 160)) == Activity::Silence
                })
                .count();
            pauses.push(quiet);
        }
        (pauses, clipped)
    }

    /// What is played before the first packet is digital silence, and the
    /// floor is not seeded on it: a room is louder than that for the whole
    /// call, every frame would clear the floor, and the call would have no
    /// pause in it. The first sound seeds it, no higher than a line's noise
    /// goes, so a voice that opens the call is not taken for the room and
    /// the room that follows is a pause from its first frames.
    #[test]
    fn a_room_met_after_a_silent_opening_is_a_pause_from_the_first() {
        let mut vad = Vad::new(8_000);
        let (pauses, clipped) = a_call_in_a_room(&mut vad, 4, 40);
        assert!(!clipped, "the voice was never read as a pause");
        for (turn, quiet) in pauses.iter().enumerate() {
            assert_eq!(
                *quiet, 21,
                "turn {turn}: the room, less the hangover, is a pause"
            );
        }
        // and a room met before any voice is one as well
        let mut vad = Vad::new(8_000);
        vad.process(&flat(0, 160));
        for _ in 0..30 {
            assert_eq!(vad.process(&flat(40, 160)), Activity::Silence);
        }
        assert_eq!(vad.noise_floor(), 40 * 40);
    }

    /// A room louder than a line's noise goes is over the floor the first
    /// sound may seed: every frame clears it, so it never moves. The search
    /// for the quietest stretch is what finds such a room.
    #[test]
    fn a_room_louder_than_the_floor_it_met_is_found_and_its_pauses_with_it() {
        let mut vad = Vad::new(8_000);
        let (pauses, clipped) = a_call_in_a_room(&mut vad, 8, 120);
        assert!(!clipped, "the voice was never read as a pause");
        assert_eq!(pauses[0], 0, "nothing under the floor yet");
        // the first two seconds are the search finding there is no pause in them
        for (turn, quiet) in pauses.iter().enumerate().skip(2) {
            assert_eq!(
                *quiet, 21,
                "turn {turn}: the room, less the hangover, is a pause"
            );
        }
        let room = 120 * 120;
        assert!(
            (room - room / 4..=room + room / 4).contains(&vad.noise_floor()),
            "the floor is at the room: {}",
            vad.noise_floor()
        );
    }

    #[test]
    fn a_floor_that_is_at_its_background_is_not_looked_for_again() {
        let mut vad = Vad::new(8_000);
        // seeded on the room itself this time
        vad.process(&flat(40, 160));
        let seeded = vad.noise_floor();
        for _ in 0..12 {
            for _ in 0..75 {
                vad.process(&flat(3_000, 160));
            }
            for _ in 0..30 {
                assert!(vad.process(&flat(40, 160)) == Activity::Silence || vad.in_hangover());
            }
            assert_eq!(vad.noise_floor(), seeded);
        }
    }

    #[test]
    fn unbroken_sound_raises_the_floor_and_the_pause_after_it_brings_it_down_again() {
        let mut vad = Vad::new(8_000);
        vad.process(&flat(0, 160));
        // under two seconds of it says nothing: speech runs that long
        for _ in 0..90 {
            assert_eq!(vad.process(&flat(5_000, 160)), Activity::Speech);
        }
        assert_eq!(vad.noise_floor(), SEED_MOST);
        for _ in 0..60 {
            vad.process(&flat(5_000, 160));
        }
        let level = 5_000 * 5_000;
        assert!(
            (level..level + level / 4).contains(&vad.noise_floor()),
            "three seconds of one level is a background, and the floor is coming down to it: {}",
            vad.noise_floor()
        );
        assert_eq!(vad.process(&flat(5_000, 160)), Activity::Silence);
        // and what follows it is heard against the quiet that follows it
        for _ in 0..50 {
            vad.process(&flat(0, 160));
        }
        assert!(vad.noise_floor() < 300 * 300 / 2, "{}", vad.noise_floor());
        assert_eq!(vad.process(&flat(300, 160)), Activity::Speech);
    }

    /// The search is for the quietest ten milliseconds, however the caller
    /// cuts its frames: in a frame of sixty a stop closure is a third of the
    /// frame, and no frame of fluent speech is quiet.
    #[test]
    fn the_quietest_moment_is_looked_for_inside_a_long_frame_too() {
        let mut vad = Vad::new(8_000);
        vad.process(&flat(0, 480));
        let voice = flat(3_000, 480);
        let mut closure = flat(3_000, 480);
        closure[160..320].fill(40);
        for frame in 0..200 {
            let heard = if frame % 8 == 7 { &closure } else { &voice };
            assert_eq!(vad.process(heard), Activity::Speech, "frame {frame}");
        }
        assert!(
            vad.noise_floor() <= 4 * 40 * 40,
            "the floor is at the room the closures show, not at the voice: {}",
            vad.noise_floor()
        );
    }

    #[test]
    fn a_reset_forgets_the_search_for_the_quietest_frame_as_well() {
        let mut vad = Vad::new(8_000);
        vad.process(&flat(0, 160));
        for _ in 0..99 {
            vad.process(&flat(5_000, 160));
        }
        vad.reset();
        vad.process(&flat(0, 160));
        // one frame short of two seconds before the reset, and one after it
        vad.process(&flat(5_000, 160));
        assert_eq!(vad.noise_floor(), SEED_MOST);
    }

    /// A jitter buffer that ran dry, or a far end that muted, plays digital
    /// silence in the middle of a call. The room is the same room after it,
    /// and still a pause: the floor used to follow the silence down, and a
    /// room whose frames are not all alike then held the detector at speech.
    #[test]
    fn a_room_is_still_a_pause_after_the_digital_silence_of_a_stream_that_stopped() {
        let mut vad = Vad::new(8_000);
        let room = [flat(30, 160), flat(34, 160)];
        for frame in room.iter().cycle().take(200) {
            vad.process(frame);
        }
        for _ in 0..15 {
            assert_eq!(vad.process(&flat(0, 160)), Activity::Silence);
        }
        for (index, frame) in room.iter().cycle().take(200).enumerate() {
            assert_eq!(vad.process(frame), Activity::Silence, "frame {index}");
        }
    }

    #[test]
    fn a_long_run_of_near_silence_stops_the_floor_where_the_comparison_stops() {
        let mut vad = Vad::with_hangover_ms(8_000, 0);
        converge(&mut vad, &flat(30, 160)); // energy 900
        assert_eq!(vad.noise_floor(), 900);

        // a line with a last bit of noise and no more: the floor falls the
        // whole way down, and it has to stop where the comparison stops
        // reading it, or what the accessor reports is not what any decision
        // was made against. `converge` cannot reach this: it stops at the
        // first frame that does not move the floor, which is the same frame
        // either way
        for _ in 0..200 {
            assert_eq!(vad.process(&flat(1, 160)), Activity::Silence);
        }
        assert_eq!(vad.noise_floor(), MIN_FLOOR);

        // and the number it reports is the one frames are judged against:
        // energy 49 clears the margin over 25, energy 25 does not
        assert_eq!(vad.process(&flat(7, 160)), Activity::Speech);
        assert_eq!(vad.process(&flat(5, 160)), Activity::Silence);
    }

    #[test]
    fn frames_too_short_to_measure_are_read_as_speech_and_leave_no_trace() {
        let mut vad = Vad::new(8_000);
        assert_eq!(vad.process(&[]), Activity::Speech);
        assert_eq!(vad.process(&[123]), Activity::Speech);
        assert_eq!(vad.noise_floor(), 0);
        assert!(!vad.in_hangover());
    }

    #[test]
    fn reset_forgets_both_the_floor_and_the_hangover() {
        let mut vad = Vad::new(8_000);
        converge(&mut vad, &flat(30, 160));
        assert_ne!(vad.noise_floor(), 0);
        vad.process(&flat(20_000, 160));
        assert!(vad.in_hangover());

        vad.reset();
        assert_eq!(vad.noise_floor(), 0);
        assert!(!vad.in_hangover());
    }

    #[test]
    fn hangover_span_scales_with_both_rate_and_duration() {
        assert_eq!(Vad::with_hangover_ms(8_000, 200).hangover_span, 1_600);
        assert_eq!(Vad::with_hangover_ms(16_000, 200).hangover_span, 3_200);
        assert_eq!(Vad::with_hangover_ms(8_000, 100).hangover_span, 800);
        assert_eq!(Vad::with_hangover_ms(8_000, 0).hangover_span, 0);
    }

    fn xorshift64(state: &mut u64) -> u64 {
        let mut x = *state;
        x ^= x << 13;
        x ^= x >> 7;
        x ^= x << 17;
        *state = x;
        x
    }

    /// Arbitrary sample rates, arbitrary frame lengths and content — silence,
    /// full-scale runs, a burst after a long silence, and plain noise —
    /// driven through the same detector across many frames. `process` must
    /// never panic, the floor it reports must never fall under [`MIN_FLOOR`]
    /// once it has seen a frame, and it must never move while a hangover is
    /// running, all of which the scenario tests above check once apiece.
    #[test]
    fn arbitrary_frames_never_panic_and_never_break_the_floors_own_rules() {
        let mut seed = 0xACE5_5EED_0BAD_F00D_u64;
        for _ in 0..150 {
            let rate = 1 + u32::try_from(xorshift64(&mut seed) % 96_000).unwrap_or(8_000);
            let mut vad = Vad::new(rate);
            for _ in 0..60 {
                let length = usize::try_from(xorshift64(&mut seed) % 400).unwrap_or(0);
                let pattern = xorshift64(&mut seed) % 4;
                let frame: Vec<i16> = (0..length)
                    .map(|index| match pattern {
                        0 => 0,
                        1 if index % 2 == 0 => i16::MAX,
                        1 => i16::MIN,
                        2 => i16::MAX,
                        _ => {
                            let top = xorshift64(&mut seed) >> 48;
                            let unsigned = u16::try_from(top).unwrap_or(0);
                            i16::try_from(i32::from(unsigned) - 32_768).unwrap_or(0)
                        }
                    })
                    .collect();

                let before = vad.noise_floor();
                let _ = vad.process(&frame);
                let after = vad.noise_floor();
                // a hangover still running once this frame's own decrement has
                // been applied is exactly the condition `process` itself
                // gates adaptation on, so this is the one point a test from
                // outside the module can observe it
                let still_in_hangover = vad.in_hangover();

                if frame.len() >= 2 {
                    if before == 0 {
                        // not seeded yet: digital silence leaves it so
                        let silent = frame.iter().all(|&sample| sample == 0);
                        assert_eq!(after == 0, silent, "the first sound seeds the floor");
                    } else {
                        assert!(after >= MIN_FLOOR, "the floor fell under its own minimum");
                        if still_in_hangover {
                            // up it may go, at the end of two seconds with
                            // nothing but speech in them
                            assert!(
                                after >= before,
                                "the floor fell while a hangover was still running"
                            );
                        }
                    }
                }
            }
        }
    }
}
