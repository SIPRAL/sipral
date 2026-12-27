// SPDX-License-Identifier: AGPL-3.0-only OR LicenseRef-Sipral-Commercial
// Copyright (c) 2026 Sipral

//! `--video-many <server:port>|direct [calls ...]`: many calls with video at
//! once in one process, and what each costs beside a call without.
//!
//! For each number, twenty and fifty unless told, a process of its own
//! (`--video-many-one`) holds that many calls to the echo with sound alone,
//! and another the same with the film in each, so that neither's memory is
//! what the other left behind. Every picture has to come back in every call.
//! Processor time and resident memory are read from `/proc`, over the hold and
//! against the process before its first call; the cost of the harness's own
//! cameras and of matching every picture is in them.
//!
//! # What fails it
//!
//! A call that does not come up or is silent, or a picture missing or changed.

use std::process::Command;
use std::rc::Rc;
use std::time::{Duration, Instant};

use super::end::PATIENCE;
use super::ledger::Reel;
use super::meeting::{Meeting, Place, Side, Through};
use super::{Kind, Line};
use crate::scale::usage;

const CALLS: [usize; 2] = [20, 50];
const HOLD: Duration = Duration::from_secs(20);
/// Between a call and the next: FreeSWITCH as it comes refuses more than thirty
/// sessions a second.
const APART: Duration = Duration::from_millis(50);
/// How the line of figures of one process starts, for the one that asked.
const FIGURES: &str = "  figures ";

/// What one process's calls cost, each of them.
#[derive(Clone, Copy, PartialEq, Eq, Debug, Default)]
struct Cost {
    /// Processor time, in thousandths of one core.
    millicores: u64,
    kilobytes: u64,
    /// Pictures that came back, all of the calls' together.
    pictures: u64,
}

impl Cost {
    fn write(self) -> String {
        format!(
            "{FIGURES}{} {} {}",
            self.millicores, self.kilobytes, self.pictures
        )
    }

    fn read(line: &str) -> Option<Self> {
        let mut numbers = line.strip_prefix(FIGURES)?.split(' ').map(str::parse);
        let mut next = || numbers.next()?.ok();
        Some(Self {
            millicores: next()?,
            kilobytes: next()?,
            pictures: next()?,
        })
    }

    fn said(self) -> String {
        format!(
            "{}.{} % of a core and {} KB",
            self.millicores / 10,
            self.millicores % 10,
            self.kilobytes
        )
    }
}

pub(super) fn run(args: &[String]) -> Result<u32, String> {
    let (place, rest) = Place::read(args)?;
    let at = args.first().ok_or("where to")?;
    let calls = if rest.is_empty() {
        CALLS.map(|calls| calls.to_string()).to_vec()
    } else {
        rest.to_vec()
    };
    let mut failures = 0;
    for calls in calls {
        let what = format!("{calls} calls with video at once, {place}");
        let outcome = apart(at, &calls, "sound")
            .and_then(|without| Ok((without, apart(at, &calls, "film")?)))
            .map(|(without, with)| compare(with, without));
        failures += super::verdict(&what, outcome);
    }
    Ok(failures)
}

fn compare(with: Cost, without: Cost) -> String {
    let costs = if with.kilobytes == 0 {
        "no /proc to read their cost from".to_owned()
    } else {
        format!(
            "each {} with the film, {} without",
            with.said(),
            without.said()
        )
    };
    format!("{} pictures, every one back; {costs}", with.pictures)
}

/// Hold the calls in another process, and read what they cost.
fn apart(at: &str, calls: &str, what: &str) -> Result<Cost, String> {
    let program = std::env::current_exe().map_err(|why| format!("no program to run: {why}"))?;
    let ran = Command::new(program)
        .args(["--video-many-one", at, calls, what])
        // two processes on one seed would mint the same Call-IDs
        .env_remove("SIPRAL_HARNESS_SEED")
        .output()
        .map_err(|why| format!("cannot run another process: {why}"))?;
    let said = String::from_utf8_lossy(&ran.stdout);
    said.lines()
        .find_map(Cost::read)
        .filter(|_| ran.status.success())
        .ok_or_else(|| {
            let last = said.lines().last().unwrap_or("it said nothing").trim();
            format!("with {what}: {last}")
        })
}

/// `--video-many-one <place> <calls> sound|film`: one of the processes.
pub(super) fn run_one(args: &[String]) -> Result<u32, String> {
    let (place, rest) = Place::read(args)?;
    let [calls, what] = rest else {
        return Err("<place> <calls> sound|film".to_owned());
    };
    let calls = calls.parse().map_err(|_| format!("{calls} is no number"))?;
    let reel = Rc::new(Reel::load(Kind::H264)?);
    let cost = hold(&place, &reel, calls, what == "film", HOLD)?;
    println!("{}", cost.write());
    Ok(0)
}

fn hold(
    place: &Place,
    reel: &Rc<Reel>,
    calls: usize,
    film: bool,
    span: Duration,
) -> Result<Cost, String> {
    let mut meeting = Meeting::open(place, Through::Echo, Line::Plain, reel)?;
    let (_, _, before, _) = usage();
    for at in 1..=calls {
        let placed = Instant::now();
        let leg = meeting
            .place(film)
            .map_err(|why| format!("call {at}: {why}"))?;
        meeting
            .until("a call", PATIENCE, |this, now| {
                Ok(this.is_up(leg, film) && now.saturating_duration_since(placed) >= APART)
            })
            .map_err(|why| format!("call {at}: {why}"))?;
    }
    if film {
        start_all(&mut meeting, calls)?;
    }
    let heard: Vec<u32> = (0..calls).map(|leg| meeting.near.audible(leg)).collect();
    let (start, (user, system, ..)) = (Instant::now(), usage());
    meeting.until("the hold", span + PATIENCE, |this, now| {
        judge_all(this, calls, now)?;
        Ok(now > start + span)
    })?;
    let (user_after, system_after, after, _) = usage();
    let cpu = Duration::from_secs_f64((user_after + system_after - user - system).max(0.0));
    let shared = u128::try_from(calls.max(1)).unwrap_or(1);
    let wall = start.elapsed().as_micros().max(1);
    for (leg, before) in heard.iter().enumerate() {
        // the tone sounds for two thirds of the time
        let wanted = span.as_millis() / 20 / 4;
        let audible = meeting.near.audible(leg) - before;
        if u128::from(audible) < wanted {
            return Err(format!("call {}: {audible} audible frames", leg + 1));
        }
    }
    let pictures = finish_all(&mut meeting, calls)?;
    meeting.close(place)?;
    let whole = |value: u128| u64::try_from(value).unwrap_or(u64::MAX);
    Ok(Cost {
        millicores: whole(cpu.as_micros() * 1000 / wall / shared),
        kilobytes: whole(u128::from(after.saturating_sub(before)) / shared),
        pictures,
    })
}

/// Start the film in every call, and count from when each has a picture.
fn start_all(this: &mut Meeting, calls: usize) -> Result<(), String> {
    let sides = this.sides();
    for leg in 0..calls {
        this.roll(sides, leg, None);
    }
    this.until("a picture in every call", PATIENCE, |this, _| {
        each(this, calls, |this, side, leg| {
            Ok(this.ledger(side, leg)?.arrived > 0)
        })
    })?;
    each(this, calls, |this, side, leg| {
        this.ledger(side, leg)?.count_from_here();
        Ok(true)
    })
    .map(|_| ())
}

/// Whether `is` holds for every call and side pictures arrive at.
fn each(
    this: &mut Meeting,
    calls: usize,
    mut is: impl FnMut(&mut Meeting, Side, usize) -> Result<bool, String>,
) -> Result<bool, String> {
    let mut all = true;
    for side in this.sides() {
        for leg in 0..calls {
            all &= is(this, *side, leg)?;
        }
    }
    Ok(all)
}

fn judge_all(this: &mut Meeting, calls: usize, now: Instant) -> Result<(), String> {
    for leg in 0..calls {
        this.judge(leg, now)
            .map_err(|why| format!("call {}: {why}", leg + 1))?;
    }
    Ok(())
}

/// Stop every camera, wait for the last pictures and count them.
fn finish_all(this: &mut Meeting, calls: usize) -> Result<u64, String> {
    for end in this.ends_mut() {
        end.legs.iter_mut().for_each(super::end::Leg::stop);
    }
    this.until("the last pictures", PATIENCE, |this, now| {
        judge_all(this, calls, now)?;
        each(this, calls, |this, side, leg| {
            Ok(this.ledger(side, leg)?.waiting() == 0)
        })
    })?;
    let mut pictures = 0;
    each(this, calls, |this, side, leg| {
        pictures += u64::from(this.ledger(side, leg)?.arrived);
        Ok(true)
    })?;
    Ok(pictures)
}

#[cfg(test)]
mod tests {
    use super::super::ledger::tests::synthetic;
    use super::*;

    #[test]
    fn several_calls_at_once_have_every_picture_back() {
        let reel = Rc::new(synthetic(60));
        let hold = |film| hold(&Place::Direct, &reel, 3, film, Duration::from_secs(1));
        let with = hold(true).unwrap();
        assert!(with.pictures >= 6, "{with:?}");
        assert_eq!(hold(false).unwrap().pictures, 0);
    }

    #[test]
    fn a_picture_missing_in_one_call_of_several_fails_them_all() {
        let reel = Rc::new(synthetic(60));
        let mut meeting = Meeting::open(&Place::Direct, Through::Echo, Line::Plain, &reel).unwrap();
        for _ in 0..2 {
            meeting.call(true).unwrap();
        }
        start_all(&mut meeting, 2).unwrap();
        finish_all(&mut meeting, 2).unwrap();
        let now = Instant::now();
        assert_eq!(judge_all(&mut meeting, 2, now), Ok(()));
        let ledger = meeting.ledger(Side::Near, 1).unwrap();
        ledger.went(super::super::ledger::Sent {
            index: 3,
            at: now,
            marked: false,
            push: false,
        });
        let why = judge_all(&mut meeting, 2, now + PATIENCE * 2).unwrap_err();
        assert!(why.starts_with("call 2: at the Near end, 1 of"), "{why}");
    }

    #[test]
    fn a_cost_is_read_as_it_was_written() {
        let cost = Cost {
            millicores: 12,
            kilobytes: 345,
            pictures: 6000,
        };
        assert_eq!(Cost::read(&cost.write()), Some(cost));
        assert_eq!(Cost::read("  FAIL  --video-many-one"), None);
        assert_eq!(cost.said(), "1.2 % of a core and 345 KB");
    }
}
