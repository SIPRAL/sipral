// SPDX-License-Identifier: AGPL-3.0-only OR LicenseRef-Sipral-Commercial
// Copyright (c) 2026 Sipral

//! When to show a picture for it to match what is heard. A call's two streams
//! count time each on its own clock, and the sender's reports tie both to one
//! (RFC 3550 §6.4.1); the audio's jitter buffer decides when a sample is
//! heard, and the picture follows it.

use std::time::{Duration, Instant};

/// Further than this from when audio that arrived with it is heard, a time is
/// a mistake of the clocks it was worked out from: a server between the two
/// ends may write reports of its own for each stream.
const PLAUSIBLE: Duration = Duration::from_millis(500);

/// No audio waits longer.
const LONGEST: Duration = Duration::from_secs(2);

/// What a sender report says of its stream's clock: that an RTP timestamp and
/// a wall-clock time are the same moment.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct SenderClock {
    /// The RTP timestamp.
    pub timestamp: u32,
    /// The same moment on the sender's wall clock, as a 64-bit NTP timestamp.
    pub ntp: u64,
    /// The RTP clock rate, in hertz.
    pub rate: u32,
}

impl SenderClock {
    /// Nanoseconds on the sender's wall clock at `timestamp`, from the start
    /// of its NTP era.
    fn nanos_at(&self, timestamp: u32) -> i128 {
        let ntp = (i128::from(self.ntp) * 1_000_000_000) >> 32;
        ntp + ticks(timestamp, self.timestamp) * 1_000_000_000 / i128::from(self.rate.max(1))
    }
}

/// How far `to` is past `from` on a 32-bit clock that wraps.
fn ticks(to: u32, from: u32) -> i128 {
    i128::from(to.wrapping_sub(from).cast_signed())
}

/// What is being heard.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Heard {
    /// The RTP timestamp of the audio.
    pub timestamp: u32,
    /// When it is heard, the loudspeaker's own delay included.
    pub at: Instant,
    /// The audio's clock, once the far end reported on it.
    pub clock: Option<SenderClock>,
    /// How long audio waits between arriving and being heard.
    pub delay: Duration,
}

/// When to show the picture at `timestamp`, whose last packet arrived at
/// `arrived`: together with the audio captured at the same moment, where both
/// streams' clocks are known, and otherwise as long after it arrived as audio
/// is. Never before it arrived.
#[must_use]
pub fn shown_at(
    timestamp: u32,
    arrived: Instant,
    clock: Option<SenderClock>,
    heard: Option<Heard>,
) -> Instant {
    let Some(heard) = heard else {
        return arrived;
    };
    let as_audio = arrived + heard.delay.min(LONGEST);
    clock
        .zip(heard.clock)
        .and_then(|(picture, sound)| {
            let ahead = picture.nanos_at(timestamp) - sound.nanos_at(heard.timestamp);
            let by = Duration::from_nanos(u64::try_from(ahead.unsigned_abs()).ok()?);
            if ahead < 0 {
                heard.at.checked_sub(by)
            } else {
                heard.at.checked_add(by)
            }
        })
        .filter(|at| {
            at.saturating_duration_since(as_audio)
                .max(as_audio.saturating_duration_since(*at))
                < PLAUSIBLE
        })
        .unwrap_or(as_audio)
        .max(arrived)
}

#[cfg(test)]
mod tests {
    use super::*;

    const SECOND: u64 = 1 << 32;

    fn picture_clock() -> SenderClock {
        SenderClock {
            timestamp: 90_000,
            ntp: 5000 * SECOND,
            rate: 90_000,
        }
    }

    /// Heard at `at`: what was captured 200 ms after both clocks were read,
    /// the audio's timestamps wrapping in between.
    fn heard(at: Instant) -> Heard {
        Heard {
            timestamp: 1500,
            at,
            clock: Some(SenderClock {
                timestamp: 1500_u32.wrapping_sub(1600),
                ntp: 5000 * SECOND,
                rate: 8000,
            }),
            delay: Duration::from_millis(80),
        }
    }

    #[test]
    fn a_picture_is_shown_with_the_sound_of_its_moment() {
        let now = Instant::now();
        let ms = Duration::from_millis;
        let clock = Some(picture_clock());
        // captured with the audio heard now, and 40 ms after it
        let same = 90_000 + 200 * 90;
        let arrived = now.checked_sub(ms(60)).unwrap();
        assert_eq!(shown_at(same, arrived, clock, Some(heard(now))), now);
        assert_eq!(
            shown_at(same + 40 * 90, arrived, clock, Some(heard(now))),
            now + ms(40)
        );
        // one that came after its sound is shown at once
        let late = now + ms(30);
        assert_eq!(shown_at(same, late, clock, Some(heard(now))), late);
    }

    #[test]
    fn without_both_clocks_it_waits_as_long_as_audio_does() {
        let now = Instant::now();
        let delay = Duration::from_millis(80);
        let unreported = Heard {
            clock: None,
            ..heard(now)
        };
        let clock = Some(picture_clock());
        assert_eq!(shown_at(1, now, None, Some(heard(now))), now + delay);
        assert_eq!(shown_at(1, now, clock, Some(unreported)), now + delay);
        assert_eq!(shown_at(1, now, clock, None), now);
    }

    #[test]
    fn clocks_that_have_nothing_to_do_with_each_other_are_not_believed() {
        let now = Instant::now();
        let adrift = SenderClock {
            ntp: 77 * SECOND,
            ..picture_clock()
        };
        assert_eq!(
            shown_at(108_000, now, Some(adrift), Some(heard(now))),
            now + Duration::from_millis(80)
        );
        let still = SenderClock {
            rate: 0,
            ..picture_clock()
        };
        let _ = shown_at(u32::MAX, now, Some(still), Some(heard(now)));
    }
}
