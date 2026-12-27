// SPDX-License-Identifier: AGPL-3.0-only OR LicenseRef-Sipral-Commercial
// Copyright (c) 2026 Sipral

//! `--video-long <server:port>|direct [minutes]`: the film over and over in
//! one call to the echo, an hour unless told.
//!
//! Every minute says how many pictures have gone and come back, and the
//! process's resident memory, threads and open files, read from `/proc`.
//!
//! # What fails it
//!
//! A picture missing or changed, a minute without sound, or growth: after the
//! first [`WARM`] minutes (a third of a shorter call) memory may rise by
//! [`MEMORY`] over the most they saw, threads and open files not at all.

use std::fmt;
use std::rc::Rc;
use std::time::{Duration, Instant};

use super::end::PATIENCE;
use super::ledger::Reel;
use super::meeting::{Meeting, Place, Side, Through};
use super::{Kind, Line};

const MINUTES: usize = 60;
const WARM: usize = 5;
/// In kilobytes.
const MEMORY: u64 = 1024;

/// What the process holds at one moment.
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
struct Sample {
    kilobytes: u64,
    threads: u64,
    files: u64,
}

impl Sample {
    /// Read now; `None` where there is no `/proc`.
    fn take() -> Option<Self> {
        let status = std::fs::read_to_string("/proc/self/status").ok()?;
        let files = std::fs::read_dir("/proc/self/fd").ok()?.count();
        Self::read(&status, u64::try_from(files).ok()?)
    }

    fn read(status: &str, files: u64) -> Option<Self> {
        let number = |name: &str| {
            let line = status.lines().find_map(|line| line.strip_prefix(name))?;
            line.split_whitespace().next()?.parse().ok()
        };
        Some(Self {
            kilobytes: number("VmRSS:")?,
            threads: number("Threads:")?,
            files,
        })
    }

    /// The most of each that either saw.
    fn most(self, other: Self) -> Self {
        Self {
            kilobytes: self.kilobytes.max(other.kilobytes),
            threads: self.threads.max(other.threads),
            files: self.files.max(other.files),
        }
    }
}

impl fmt::Display for Sample {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(
            f,
            "{} KB, {} threads, {} open files",
            self.kilobytes, self.threads, self.files
        )
    }
}

pub(super) fn run(args: &[String]) -> Result<u32, String> {
    let (place, rest) = Place::read(args)?;
    let minutes = match rest.first() {
        Some(text) => text.parse().map_err(|_| format!("{text} is no number"))?,
        None => MINUTES,
    };
    let reel = Rc::new(Reel::load(Kind::H264)?);
    let what = format!("a call with video for {minutes} minutes, {place}");
    let outcome = film(&place, &reel, minutes, Duration::from_secs(60));
    Ok(super::verdict(&what, outcome))
}

fn film(
    place: &Place,
    reel: &Rc<Reel>,
    minutes: usize,
    minute: Duration,
) -> Result<String, String> {
    let mut meeting = Meeting::open(place, Through::Echo, Line::Plain, reel)?;
    let leg = meeting.call(true)?;
    let sides = meeting.sides();
    meeting.warm_up(sides, leg)?;
    meeting.roll(sides, leg, None);
    let start = Instant::now();
    let mut samples = Vec::new();
    for (at, end) in (1..=minutes).zip(1_u32..) {
        let heard = meeting.near.audible(leg);
        meeting
            .until("the end of a minute", minute + PATIENCE, |this, now| {
                this.judge(leg, now)?;
                Ok(now >= start + minute * end)
            })
            .map_err(|why| format!("minute {at}: {why}"))?;
        let audible = meeting.near.audible(leg) - heard;
        // the tone sounds for two thirds of the time
        if u128::from(audible) < minute.as_millis() / 20 / 4 {
            return Err(format!("minute {at}: {audible} audible frames"));
        }
        let ledger = meeting.ledger(Side::Near, leg)?;
        let counted = format!("{} pictures sent, {} back", ledger.sent, ledger.arrived);
        let sample = Sample::take();
        let held = sample.map_or_else(String::new, |sample| format!("; {sample}"));
        println!("  note  minute {at}: {counted}{held}");
        samples.extend(sample);
        grown(&samples, minutes)?;
    }
    for end in meeting.ends_mut() {
        end.legs.iter_mut().for_each(super::end::Leg::stop);
    }
    meeting.until("the last pictures", PATIENCE, |this, now| {
        this.judge(leg, now)?;
        Ok(this.ledger(Side::Near, leg)?.waiting() == 0)
    })?;
    let pictures = meeting.ledger(Side::Near, leg)?.arrived;
    meeting.close(place)?;
    let held = match (samples.first(), samples.last()) {
        (Some(first), Some(last)) => format!("; {first} after a minute, {last} at the end"),
        _ => "; no /proc to read what it holds from".to_owned(),
    };
    Ok(format!("{pictures} pictures, every one back{held}"))
}

/// Whether the last sample is past what the warm minutes of a call of
/// `minutes` allow.
fn grown(samples: &[Sample], minutes: usize) -> Result<(), String> {
    let warm = WARM.min(minutes / 3).max(1);
    let (Some((first, rest)), Some(last)) = (
        samples.get(..warm).and_then(<[Sample]>::split_first),
        samples.last(),
    ) else {
        return Ok(());
    };
    let most = rest.iter().copied().fold(*first, Sample::most);
    if last.kilobytes > most.kilobytes + MEMORY
        || last.threads > most.threads
        || last.files > most.files
    {
        return Err(format!(
            "grew by minute {}: {last}, from {most} at most in the first {warm}",
            samples.len()
        ));
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::super::ledger::tests::synthetic;
    use super::*;

    const HELD: Sample = Sample {
        kilobytes: 9000,
        threads: 1,
        files: 12,
    };

    #[test]
    fn a_film_goes_round_and_every_picture_comes_back() {
        let reel = Rc::new(synthetic(60));
        film(&Place::Direct, &reel, 3, Duration::from_secs(1)).unwrap();
    }

    #[test]
    fn growth_past_the_warm_minutes_fails_and_growth_within_them_does_not() {
        let mut samples = vec![HELD; WARM];
        samples[1].kilobytes += 5000;
        assert_eq!(grown(&samples, 60), Ok(()));
        let after = |change: fn(&mut Sample)| {
            let mut last = HELD;
            change(&mut last);
            grown(&[&samples[..], &[last]].concat(), 60)
        };
        assert_eq!(after(|last| last.kilobytes += 5000 + MEMORY), Ok(()));
        for change in [
            |last: &mut Sample| last.kilobytes += 5001 + MEMORY,
            |last: &mut Sample| last.threads += 1,
            |last: &mut Sample| last.files += 1,
        ] {
            let why = after(change).unwrap_err();
            assert!(why.starts_with("grew by minute 6"), "{why}");
        }
    }

    #[test]
    fn a_sample_is_read_from_what_the_kernel_says() {
        let status = "Name:\tharness\nVmRSS:\t    9000 kB\nThreads:\t1\n";
        assert_eq!(Sample::read(status, 12), Some(HELD));
        assert_eq!(Sample::read("Name:\tharness\n", 12), None);
    }
}
