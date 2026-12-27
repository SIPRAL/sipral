// SPDX-License-Identifier: AGPL-3.0-only OR LicenseRef-Sipral-Commercial
// Copyright (c) 2026 Sipral

//! What bit rate the encoder should aim for, out of the far end's receiver
//! reports: down when packets go missing or queue on the way, up again while
//! neither does.

use std::time::{Duration, Instant};

/// Loss above this lowers the rate, and below [`QUIET_LOSS`] raises it. In
/// between it stays: a radio link loses that much at any rate.
const HEAVY_LOSS: f64 = 0.10;
const QUIET_LOSS: f64 = 0.02;

/// How long reports are gathered before they are judged. Loss over a few
/// packets says nothing.
const JUDGED_OVER: Duration = Duration::from_millis(900);
const JUDGED_PACKETS: u32 = 10;

/// Heavy loss is not waited out, once enough packets show it.
const HURRY_OVER: Duration = Duration::from_millis(250);
const HURRY_PACKETS: u32 = 30;

/// A round trip this much over the shortest seen lately is a queue filling
/// up somewhere, which delays the call's audio as well: no more is sent into
/// it past the first, and less past the second.
const QUEUE_BEGINS: Duration = Duration::from_millis(100);
const QUEUE: Duration = Duration::from_millis(250);
/// The share kept of the target, and of what came out of the queue at the far
/// end if that is less, though never under half the target in one step.
const QUEUE_KEEPS: f64 = 0.85;
const LEAST_KEPT: f64 = 0.5;

/// How long the shortest round trip counts, so that a path that became longer
/// is not taken for a queue for ever.
const SHORTEST_KEPT: Duration = Duration::from_secs(10);

/// Growth a report: quick until something first goes wrong, slow afterwards.
const FIRST_GROWTH: f64 = 1.25;
const GROWTH: f64 = 1.05;

/// Within this share of where it last went wrong, up to as much past it,
/// growth feels its way.
const NEAR_TROUBLE: f64 = 0.15;
const NEAR_GROWTH: f64 = 1.01;

/// How much of the target has to have been used for the lack of loss to say
/// anything about a higher one.
const USED_PERCENT: u128 = 60;

/// The target of one stream's encoder, in bits a second.
#[derive(Clone, Copy, Debug)]
pub struct RateControl {
    ceiling: u32,
    target: u32,
    /// Nothing has gone wrong yet.
    fresh: bool,
    /// What the way carried when it last went wrong, until that is passed.
    trouble: Option<u32>,
    since: Option<Baseline>,
    shortest: Shortest,
    /// How much over the shortest the last round trip was.
    queue: Duration,
}

/// What the last judgement was made at.
#[derive(Clone, Copy, Debug)]
struct Baseline {
    at: Instant,
    highest: u32,
    lost: i32,
    /// Octets sent since, and in how many packets.
    octets: u64,
    packets: u32,
}

impl Baseline {
    /// The bits a second that came out at the far end since, `arrived` packets
    /// of them.
    fn through(&self, arrived: u32, elapsed: Duration) -> u32 {
        let bits = u128::from(self.octets) * 8 * u128::from(arrived);
        let over = u128::from(self.packets.max(1)) * elapsed.as_millis().max(1);
        u32::try_from(bits * 1000 / over).unwrap_or(u32::MAX)
    }
}

/// The shortest round trip of the last one to two windows.
#[derive(Clone, Copy, Debug, Default)]
struct Shortest {
    window: Option<Instant>,
    now: Option<Duration>,
    before: Option<Duration>,
}

impl Shortest {
    fn note(&mut self, trip: Duration, at: Instant) -> Duration {
        let opened = *self.window.get_or_insert(at);
        if at.saturating_duration_since(opened) >= SHORTEST_KEPT {
            self.window = Some(at);
            self.before = self.now.take();
        }
        let shortest = self.now.map_or(trip, |known| known.min(trip));
        self.now = Some(shortest);
        self.before.map_or(shortest, |known| known.min(shortest))
    }
}

impl RateControl {
    /// Where a stream starts: what a call can expect of any link.
    pub const START: u32 = 300_000;
    /// Below this there is no picture worth sending.
    pub const FLOOR: u32 = 60_000;

    /// A stream that may use up to `ceiling`.
    #[must_use]
    pub fn new(ceiling: u32) -> Self {
        let ceiling = ceiling.max(Self::FLOOR);
        Self {
            ceiling,
            target: Self::START.min(ceiling),
            fresh: true,
            trouble: None,
            since: None,
            shortest: Shortest::default(),
            queue: Duration::ZERO,
        }
    }

    /// What the encoder should aim for.
    #[must_use]
    pub const fn target(&self) -> u32 {
        self.target
    }

    /// Use no more than `ceiling` from now on.
    pub fn set_ceiling(&mut self, ceiling: u32) {
        self.ceiling = ceiling.max(Self::FLOOR);
        self.target = self.target.min(self.ceiling);
    }

    /// A packet of this many octets left.
    pub const fn sent(&mut self, octets: usize) {
        if let Some(since) = &mut self.since {
            since.octets = since.octets.saturating_add(octets as u64);
            since.packets = since.packets.saturating_add(1);
        }
    }

    /// The far end moved: the target stands until the next reports, which are
    /// not to be judged against the last ones.
    pub fn start_again(&mut self) {
        self.since = None;
        self.trouble = None;
        self.shortest = Shortest::default();
        self.queue = Duration::ZERO;
    }

    /// Whether the last round trip said a queue is filling up on the way:
    /// what is sent into it then waits behind the rest, or is lost with it.
    #[must_use]
    pub fn is_queueing(&self) -> bool {
        self.queue > QUEUE_BEGINS
    }

    /// The far end reported on this stream: the extended highest sequence
    /// number it has and the packets it misses in all (RFC 3550 §6.4.1), with
    /// the round trip as last measured. `true` when the target moved.
    pub fn on_report(
        &mut self,
        highest: u32,
        lost: i32,
        round_trip: Option<Duration>,
        now: Instant,
    ) -> bool {
        let reported = Baseline {
            at: now,
            highest,
            lost,
            octets: 0,
            packets: 0,
        };
        let queue = round_trip.map_or(Duration::ZERO, |trip| {
            trip.saturating_sub(self.shortest.note(trip, now))
        });
        self.queue = queue;
        let queued = queue > QUEUE;
        let Some(since) = self.since else {
            self.since = Some(reported);
            return false;
        };
        let expected = highest.wrapping_sub(since.highest);
        if expected > u32::MAX / 2 {
            // a far end that counts anew
            self.since = Some(reported);
            return false;
        }
        // duplicates take packets off the count
        let gone = lost.saturating_sub(since.lost).max(0);
        let share = (f64::from(gone) / f64::from(expected.max(1))).min(1.0);
        let elapsed = now.saturating_duration_since(since.at);
        let ripe = elapsed >= JUDGED_OVER && expected >= JUDGED_PACKETS;
        let hurry = share > HEAVY_LOSS && elapsed >= HURRY_OVER && expected >= HURRY_PACKETS;
        if !(ripe || hurry) {
            return false;
        }
        self.since = Some(reported);
        let arrived = expected.saturating_sub(gone.unsigned_abs());
        let heavy = share > HEAVY_LOSS;
        let factor = if heavy {
            share.mul_add(-0.5, 1.0)
        } else if share < QUIET_LOSS && queue <= QUEUE_BEGINS && self.used(&since, elapsed) {
            self.growth()
        } else if queue > QUEUE_BEGINS {
            // as much less as did not come out of it, which stops it growing
            (f64::from(arrived) / f64::from(since.packets.max(1))).clamp(QUEUE_KEEPS, 1.0)
        } else {
            1.0
        };
        let mut moved = scaled(self.target, factor);
        let through = since.through(arrived, elapsed).min(self.target);
        if queued {
            // a full queue drains at what the way carries, and no guess is needed
            let kept = scaled(through, QUEUE_KEEPS);
            moved = moved.min(kept).max(scaled(self.target, LEAST_KEPT));
        }
        if share >= QUIET_LOSS || queue > QUEUE_BEGINS {
            self.fresh = false;
        }
        if queued || heavy {
            self.trouble = Some(through);
        }
        let moved = moved.clamp(Self::FLOOR, self.ceiling);
        core::mem::replace(&mut self.target, moved) != moved
    }

    /// How much more to try after a report with nothing wrong in it.
    fn growth(&mut self) -> f64 {
        if self.fresh {
            return FIRST_GROWTH;
        }
        let Some(trouble) = self.trouble else {
            return GROWTH;
        };
        let of_it = f64::from(self.target) / f64::from(trouble.max(1));
        if of_it > 1.0 + NEAR_TROUBLE {
            self.trouble = None;
            GROWTH
        } else if of_it > 1.0 - NEAR_TROUBLE {
            NEAR_GROWTH
        } else {
            GROWTH
        }
    }

    fn used(&self, since: &Baseline, elapsed: Duration) -> bool {
        // bits times milliseconds, against octets
        let whole = u128::from(self.target) * elapsed.as_millis() / 8000;
        u128::from(since.octets) * 100 >= whole * USED_PERCENT
    }
}

#[expect(
    clippy::cast_possible_truncation,
    clippy::cast_sign_loss,
    reason = "a rate times a factor of zero to two, which a cast saturates"
)]
fn scaled(rate: u32, factor: f64) -> u32 {
    (f64::from(rate) * factor) as u32
}

#[cfg(test)]
mod tests {
    use super::*;

    /// A far end that hears of 50 packets a second, `loss` of them missing,
    /// from a stream that uses all of its target.
    struct Link {
        rate: RateControl,
        now: Instant,
        highest: u32,
        lost: i32,
    }

    impl Link {
        fn new(ceiling: u32) -> Self {
            let mut link = Self {
                rate: RateControl::new(ceiling),
                now: Instant::now(),
                highest: 1000,
                lost: 0,
            };
            assert!(!link.rate.on_report(1000, 0, None, link.now));
            link
        }

        fn second(&mut self, lost: i32, trip: u64, used: usize) -> bool {
            let whole = usize::try_from(self.rate.target() / 8).unwrap();
            self.rate.sent(whole * used / 100);
            self.now += Duration::from_secs(1);
            self.highest += 50;
            self.lost += lost;
            let trip = Some(Duration::from_millis(trip));
            self.rate.on_report(self.highest, self.lost, trip, self.now)
        }
    }

    #[test]
    fn a_clean_link_is_climbed_quickly_and_no_further_than_asked() {
        let mut link = Link::new(1_500_000);
        assert_eq!(link.rate.target(), RateControl::START);
        for _ in 0..8 {
            assert!(link.second(0, 40, 100));
        }
        assert_eq!(link.rate.target(), 1_500_000);
        assert!(!link.second(0, 40, 100));
        link.rate.set_ceiling(400_000);
        assert_eq!(link.rate.target(), 400_000);
    }

    #[test]
    fn heavy_loss_lowers_the_rate_and_it_comes_back_slowly() {
        let mut link = Link::new(1_500_000);
        while link.second(0, 40, 100) {}
        assert!(link.second(20, 40, 100));
        assert_eq!(link.rate.target(), 1_200_000);
        assert!(link.second(0, 40, 100));
        assert_eq!(link.rate.target(), 1_260_000);
        // a little loss leaves it be
        assert!(!link.second(3, 40, 100));
        // and all of it lost does not go under the floor
        for _ in 0..10 {
            link.second(50, 40, 100);
        }
        assert_eq!(link.rate.target(), RateControl::FLOOR);
    }

    #[test]
    fn a_queue_that_builds_up_lowers_it_and_a_longer_path_does_not_for_long() {
        let mut link = Link::new(1_500_000);
        while link.second(0, 40, 100) {}
        assert!(link.second(0, 700, 100));
        assert_eq!(link.rate.target(), 1_275_000);
        for _ in 0..25 {
            link.second(0, 700, 100);
        }
        let settled = link.rate.target();
        assert!(link.second(0, 700, 100));
        assert!(link.rate.target() > settled);
    }

    #[test]
    fn a_queue_that_begins_is_not_fed_and_the_place_is_remembered() {
        let mut link = Link::new(1_500_000);
        while link.rate.target() < 1_000_000 {
            assert!(link.second(0, 40, 100));
        }
        assert!(!link.second(0, 160, 100));
        let held = link.rate.target();
        assert!(link.second(0, 700, 100));
        assert_eq!(link.rate.target(), scaled(held, QUEUE_KEEPS));
        // slowly past where it went wrong, and no longer once it is wider
        assert!(link.second(0, 40, 100));
        assert!(link.rate.target() < held);
        let mut seconds = 0;
        while link.rate.target() < 1_500_000 {
            link.second(0, 40, 100);
            seconds += 1;
        }
        assert!((20..60).contains(&seconds), "{seconds}");
    }

    #[test]
    fn a_picture_that_uses_little_says_nothing_about_more() {
        let mut link = Link::new(1_500_000);
        assert!(!link.second(0, 40, 30));
        assert_eq!(link.rate.target(), RateControl::START);
        assert!(link.second(0, 40, 70));
    }

    #[test]
    fn a_few_packets_are_not_judged_and_many_lost_are_at_once() {
        let mut link = Link::new(1_500_000);
        let soon = link.now + Duration::from_millis(300);
        assert!(!link.rate.on_report(1008, 4, None, soon));
        assert!(link.rate.on_report(1040, 20, None, soon));
        assert_eq!(link.rate.target(), 225_000);
    }

    #[test]
    fn a_far_end_that_counts_anew_is_not_a_loss() {
        let mut link = Link::new(1_500_000);
        link.second(0, 40, 100);
        let before = link.rate.target();
        let later = link.now + Duration::from_secs(1);
        assert!(!link.rate.on_report(3, 0, None, later));
        assert_eq!(link.rate.target(), before);
    }
}
