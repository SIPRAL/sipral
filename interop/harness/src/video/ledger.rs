// SPDX-License-Identifier: AGPL-3.0-only OR LicenseRef-Sipral-Commercial
// Copyright (c) 2026 Sipral

//! What the video probes judge by: every picture that left, matched by its
//! content with what arrived, and the figures over a run of durations.

use std::collections::VecDeque;
use std::path::PathBuf;
use std::time::{Duration, Instant};

use super::{Film, Kind};

/// A film shown over and over, and what of each picture crosses a call.
pub(super) struct Reel {
    film: Film,
    plain: Vec<Vec<u8>>,
}

impl Reel {
    /// The film of `kind` in the directory `SIPRAL_VIDEO_DIR` names.
    ///
    /// # Errors
    /// Without the directory, or a film in it.
    pub(super) fn load(kind: Kind) -> Result<Self, String> {
        let films = std::env::var_os("SIPRAL_VIDEO_DIR")
            .map(PathBuf::from)
            .ok_or("SIPRAL_VIDEO_DIR names no directory of films")?;
        Film::read(&films.join(kind.file()), kind).map(Self::of)
    }

    pub(super) fn of(film: Film) -> Self {
        let plain = film
            .pictures
            .iter()
            .map(|picture| film.kind.plain(picture))
            .collect();
        Self { film, plain }
    }

    pub(super) const fn kind(&self) -> Kind {
        self.film.kind
    }

    /// Write pictures of another film of the same codec.
    pub(super) fn write(&self, path: &std::path::Path, of: &[Vec<u8>]) -> Result<(), String> {
        self.film.write(path, of)
    }

    pub(super) const fn len(&self) -> usize {
        self.film.pictures.len()
    }

    pub(super) fn picture(&self, at: usize) -> &[u8] {
        self.film.pictures.get(at).map_or(&[], Vec::as_slice)
    }

    fn is(&self, at: usize, plain: &[u8]) -> bool {
        self.plain.get(at).is_some_and(|known| known == plain)
    }
}

/// One picture that left.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(super) struct Sent {
    /// Which of the film's.
    pub(super) index: usize,
    /// When it was captured.
    pub(super) at: Instant,
    /// Whether a mark went into the audio at the same instant.
    pub(super) marked: bool,
    /// Whether it went only to push the one before it out of a server that
    /// gives a picture on once the next has come: not owed to anybody.
    pub(super) push: bool,
}

/// Every picture one end sent, and what became of it.
#[derive(Default)]
pub(super) struct Ledger {
    waiting: VecDeque<Sent>,
    pub(super) sent: u32,
    pub(super) arrived: u32,
    missing: u32,
    altered: u32,
}

impl Ledger {
    pub(super) fn went(&mut self, sent: Sent) {
        self.sent += u32::from(!sent.push);
        self.waiting.push_back(sent);
    }

    /// Match a picture that arrived with the first one waiting that has its
    /// content; those sent before that one will not come any more.
    pub(super) fn came(&mut self, reel: &Reel, data: &[u8]) -> Option<Sent> {
        let plain = reel.kind().plain(data);
        let Some(at) = self
            .waiting
            .iter()
            .position(|sent| reel.is(sent.index, &plain))
        else {
            // a server that holds the last picture can cut the push short
            if self.waiting.front().is_some_and(|sent| sent.push) {
                self.waiting.pop_front();
            } else {
                self.altered += 1;
            }
            return None;
        };
        let passed = self.waiting.drain(..at).filter(|sent| !sent.push).count();
        self.missing += u32::try_from(passed).unwrap_or(u32::MAX);
        let sent = self.waiting.pop_front()?;
        self.arrived += u32::from(!sent.push);
        Some(sent)
    }

    /// How many are still on their way.
    pub(super) fn waiting(&self) -> usize {
        self.waiting.iter().filter(|sent| !sent.push).count()
    }

    /// The count so far, for a failure to tell.
    pub(super) fn told(&self) -> String {
        let waiting: Vec<_> = self.waiting.iter().map(|sent| sent.index).collect();
        format!(
            "{} of {} arrived, {} passed over, {} changed, still owed {waiting:?}",
            self.arrived, self.sent, self.missing, self.altered
        )
    }

    /// Start the count here, what is still on its way first in it: what was
    /// lost or cut short so far is not held against the call.
    pub(super) fn count_from_here(&mut self) {
        self.sent = u32::try_from(self.waiting()).unwrap_or(u32::MAX);
        self.arrived = 0;
        self.missing = 0;
        self.altered = 0;
    }

    /// The same, with nothing on its way any more but what a server may hold.
    pub(super) fn start_over(&mut self) {
        self.waiting.retain(|sent| sent.push);
        self.count_from_here();
    }

    /// Whether everything sent up to `patience` before `now` arrived as it
    /// was sent, and in order.
    ///
    /// # Errors
    /// What did not.
    pub(super) fn judge(&self, now: Instant, patience: Duration) -> Result<(), String> {
        let late = self
            .waiting
            .iter()
            .filter(|sent| !sent.push && now.saturating_duration_since(sent.at) > patience)
            .count();
        let missing = self.missing as usize + late;
        if self.altered > 0 {
            return Err(format!(
                "{} of {} pictures arrived changed",
                self.altered, self.sent
            ));
        }
        if missing > 0 {
            return Err(format!("{missing} of {} pictures are missing", self.sent));
        }
        Ok(())
    }
}

/// The value `percent` of `values` are at or under, by nearest rank; zero for
/// none.
pub(super) fn percentile(values: &[Duration], percent: usize) -> Duration {
    let mut sorted = values.to_vec();
    sorted.sort_unstable();
    let rank = (sorted.len() * percent).div_ceil(100).max(1);
    sorted.get(rank - 1).copied().unwrap_or_default()
}

/// "median 12 ms, worst 40 ms" of `values`.
pub(super) fn middle_and_worst(values: &[Duration]) -> String {
    format!(
        "median {} ms, worst {} ms",
        percentile(values, 50).as_millis(),
        percentile(values, 100).as_millis()
    )
}

#[cfg(test)]
pub(super) mod tests {
    use super::*;

    /// A film no encoder made: `len` H.264 pictures that are each their own,
    /// a keyframe with its parameter sets every fifty.
    pub(in super::super) fn synthetic(len: usize) -> Reel {
        let pictures = (0..len)
            .map(|at| {
                let slice = |kind: u8, octets: usize| {
                    let (high, low) = ((at / 100) % 100, at % 100);
                    let mut unit = vec![0, 0, 0, 1, kind];
                    unit.extend([high, low].map(|half| u8::try_from(half).unwrap() | 0x80));
                    unit.extend(std::iter::repeat_n(0xaa, octets));
                    unit
                };
                if at % 50 == 0 {
                    let mut picture = vec![0, 0, 0, 1, 0x67, 0x42, 0xe0, 0x1f];
                    picture.extend([0, 0, 0, 1, 0x68, 0xce, 0x06]);
                    picture.extend(slice(0x65, 3000));
                    picture
                } else {
                    slice(0x41, 700)
                }
            })
            .collect();
        Reel::of(Film {
            kind: Kind::H264,
            header: Vec::new(),
            pictures,
        })
    }

    fn sent(index: usize, at: Instant) -> Sent {
        Sent {
            index,
            at,
            marked: false,
            push: false,
        }
    }

    const PATIENCE: Duration = Duration::from_secs(10);

    fn ledger(reel: &Reel, now: Instant) -> Ledger {
        let mut ledger = Ledger::default();
        for index in 0..reel.len() {
            ledger.went(sent(index, now));
        }
        ledger
    }

    #[test]
    fn a_film_that_arrives_as_it_was_sent_is_whole() {
        let (reel, now) = (synthetic(60), Instant::now());
        let mut ledger = ledger(&reel, now);
        for index in 0..60 {
            let got = ledger.came(&reel, reel.picture(index));
            assert_eq!(got, Some(sent(index, now)));
        }
        assert_eq!((ledger.arrived, ledger.waiting()), (60, 0));
        assert_eq!(ledger.judge(now + PATIENCE * 2, PATIENCE), Ok(()));
    }

    #[test]
    fn a_missing_picture_a_changed_one_and_a_late_one_each_fail() {
        let (reel, now) = (synthetic(60), Instant::now());
        let mut skipped = ledger(&reel, now);
        skipped.came(&reel, reel.picture(0));
        skipped.came(&reel, reel.picture(2));
        let missing = "1 of 60 pictures are missing".to_owned();
        assert_eq!(skipped.judge(now, PATIENCE), Err(missing));

        let mut changed = ledger(&reel, now);
        let mut picture = reel.picture(0).to_vec();
        *picture.last_mut().unwrap() ^= 1;
        assert_eq!(changed.came(&reel, &picture), None);
        let altered = "1 of 60 pictures arrived changed".to_owned();
        assert_eq!(changed.judge(now, PATIENCE), Err(altered));

        let late = ledger(&reel, now);
        assert_eq!(late.judge(now + PATIENCE, PATIENCE), Ok(()));
        let after = now + PATIENCE + Duration::from_millis(1);
        let none = "60 of 60 pictures are missing".to_owned();
        assert_eq!(late.judge(after, PATIENCE), Err(none));
    }

    #[test]
    fn a_picture_that_only_pushed_is_owed_to_nobody_whole_or_cut_short() {
        let (reel, now) = (synthetic(60), Instant::now());
        let push = Sent {
            push: true,
            ..sent(0, now)
        };
        let mut ledger = Ledger::default();
        ledger.went(push);
        ledger.went(sent(1, now));
        assert_eq!(ledger.came(&reel, &[0, 0, 0, 1, 0x65, 1]), None);
        assert!(ledger.came(&reel, reel.picture(1)).is_some());
        ledger.went(push);
        assert_eq!(ledger.judge(now + PATIENCE * 2, PATIENCE), Ok(()));
        assert_eq!((ledger.sent, ledger.arrived), (1, 1));
    }

    #[test]
    fn a_push_that_never_came_costs_the_next_showing_nothing() {
        let (reel, now) = (synthetic(60), Instant::now());
        let mut ledger = Ledger::default();
        ledger.went(Sent {
            push: true,
            ..sent(1, now)
        });
        for index in 0..2 {
            ledger.went(sent(index, now));
            assert!(ledger.came(&reel, reel.picture(index)).is_some());
        }
        assert_eq!(ledger.judge(now + PATIENCE * 2, PATIENCE), Ok(()));
        assert_eq!((ledger.sent, ledger.arrived), (2, 2));
    }

    #[test]
    fn figures_are_taken_by_nearest_rank() {
        let values: Vec<_> = (1..=30).rev().map(Duration::from_millis).collect();
        let at = |percent| percentile(&values, percent).as_millis();
        assert_eq!((at(50), at(95), at(100)), (15, 29, 30));
        assert_eq!(percentile(&[], 95), Duration::ZERO);
    }
}
