// SPDX-License-Identifier: AGPL-3.0-only OR LicenseRef-Sipral-Commercial
// Copyright (c) 2026 Sipral

//! `--video-sync <server:port>|direct`: whether a picture is shown with the
//! sound of its moment.
//!
//! In a call to the echo, or between two ends, a mark goes into the audio, a
//! frame at full scale, and the next picture of the film leaves as captured
//! at the same instant, known again by its content. Where both arrive, the
//! time the mark is played is set beside the time the stream says to show the
//! picture. The next mark waits for both.
//!
//! # What fails it
//!
//! More than one picture in twenty further than [`BOUND`] from its sound,
//! early or late, or fewer than [`ENOUGH`] marks measured.

use std::rc::Rc;
use std::time::{Duration, Instant};

use super::Line;
use super::end::PATIENCE;
use super::ledger::{Reel, percentile};
use super::meeting::{KINDS, Meeting, Place, Side, Through};

const MARKS: u32 = 40;
const ENOUGH: usize = 30;
const BOUND: Duration = Duration::from_millis(80);
/// Between one mark measured and the next.
const SPACING: Duration = Duration::from_millis(700);
/// How long a mark may be on its way before it is given up as lost.
const LOST: Duration = Duration::from_secs(10);

/// A mark on its way.
#[derive(Default)]
struct Mark {
    /// When its sound was captured, and when it was played.
    captured: Option<Instant>,
    played: Option<Instant>,
    /// When its picture was captured, and when it is to be shown.
    picture: Option<(Instant, Instant)>,
}

/// How far a picture is shown from the sound of its moment.
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
enum Gap {
    /// The picture comes first.
    Ahead(Duration),
    Behind(Duration),
}

impl Gap {
    /// Of a picture and a sound, each captured and then given out: how much
    /// longer the one took than the other.
    fn between(picture: (Instant, Instant), sound: (Instant, Instant)) -> Self {
        let took = |(from, to): (Instant, Instant)| to.saturating_duration_since(from);
        let (picture, sound) = (took(picture), took(sound));
        if picture < sound {
            Self::Ahead(sound.saturating_sub(picture))
        } else {
            Self::Behind(picture.saturating_sub(sound))
        }
    }

    const fn size(self) -> Duration {
        match self {
            Self::Ahead(by) | Self::Behind(by) => by,
        }
    }
}

pub(super) fn run(args: &[String]) -> Result<u32, String> {
    let (place, _) = Place::read(args)?;
    let mut failures = 0;
    for kind in KINDS {
        let what = format!("sound and picture in step in {}, {place}", kind.name());
        let reel = Rc::new(Reel::load(kind)?);
        let outcome =
            measure(&place, &reel, MARKS).and_then(|(gaps, lost)| judge(&gaps, lost, ENOUGH));
        failures += super::verdict(&what, outcome);
    }
    Ok(failures)
}

/// Send `marks` marks, one after another: the gaps, and how many were lost.
fn measure(place: &Place, reel: &Rc<Reel>, marks: u32) -> Result<(Vec<Gap>, u32), String> {
    let mut meeting = Meeting::open(place, Through::Echo, Line::Plain, reel)?;
    let leg = meeting.call(true)?;
    // this end's marks and pictures alone: the far end is only to receive
    let side = meeting.sides().last().copied().unwrap_or(Side::Near);
    meeting.warm_up(&[side], leg)?;
    meeting.roll(&[side], leg, None);
    let mut mark: Option<Mark> = None;
    let mut next = Instant::now();
    let (mut gaps, mut lost) = (Vec::new(), 0);
    let limit = LOST * marks + PATIENCE;
    meeting.until("the last mark", limit, |this, now| {
        this.judge(leg, now)?;
        let played = take_played(this, side, leg);
        let Some(going) = &mut mark else {
            if now >= next {
                audio(this, Side::Near, leg)?.arm_mark(now);
                mark = Some(Mark::default());
                next = now;
            }
            return Ok(false);
        };
        if going.captured.is_none()
            && let Some(at) = audio(this, Side::Near, leg)?.mark_captured()
        {
            going.captured = Some(at);
            this.near.legs.get_mut(leg).ok_or("no call")?.mark(now);
        }
        going.played = going.played.or(played);
        let shown = this.shown.iter().find(|shown| shown.sent.marked);
        going.picture = going
            .picture
            .or_else(|| shown.map(|shown| (shown.sent.at, shown.at)));
        if let (Some(captured), Some(played), Some(picture)) =
            (going.captured, going.played, going.picture)
        {
            gaps.push(Gap::between(picture, (captured, played)));
            mark = None;
            next = now + SPACING;
        } else if now > next + LOST {
            lost += 1;
            mark = None;
            next = now;
        }
        Ok(gaps.len() + lost as usize >= marks as usize)
    })?;
    meeting.near.legs.iter_mut().for_each(super::end::Leg::stop);
    meeting.close(place)?;
    Ok((gaps, lost))
}

fn audio(this: &mut Meeting, side: Side, leg: usize) -> Result<&mut crate::audio::Media, String> {
    let end = match (side, this.far.as_mut()) {
        (Side::Far, Some(far)) => far,
        _ => &mut this.near,
    };
    let call = end.legs.get(leg).ok_or("the call is gone")?.call;
    let media = end.endpoint.media.get_mut(&call);
    media.ok_or_else(|| "the call has no audio".to_owned())
}

fn take_played(this: &mut Meeting, side: Side, leg: usize) -> Option<Instant> {
    let mut played = audio(this, side, leg).ok()?.take_marks_played();
    played.drain(..).next()
}

fn judge(gaps: &[Gap], lost: u32, enough: usize) -> Result<String, String> {
    let sizes: Vec<_> = gaps.iter().map(|gap| gap.size()).collect();
    let ahead = gaps.iter().filter(|gap| matches!(gap, Gap::Ahead(_)));
    let within = percentile(&sizes, 95);
    let said = format!(
        "{} marks: apart by {} ms at the median, {} ms at the 95th percentile, {} ms at worst; \
         the picture first in {}, {lost} marks lost",
        gaps.len(),
        percentile(&sizes, 50).as_millis(),
        within.as_millis(),
        percentile(&sizes, 100).as_millis(),
        ahead.count(),
    );
    if gaps.len() < enough {
        return Err(format!("fewer than {enough} marks were measured [{said}]"));
    }
    if within > BOUND {
        return Err(format!(
            "more than one in twenty is over {} ms [{said}]",
            BOUND.as_millis()
        ));
    }
    Ok(said)
}

#[cfg(test)]
mod tests {
    use super::super::ledger::tests::synthetic;
    use super::*;

    const fn ms(ms: u64) -> Duration {
        Duration::from_millis(ms)
    }

    #[test]
    fn a_gap_is_how_much_longer_one_took_than_the_other() {
        let start = Instant::now();
        let picture = (start + ms(5), start + ms(105));
        let sound = (start, start + ms(70));
        assert_eq!(Gap::between(picture, sound), Gap::Behind(ms(30)));
        assert_eq!(Gap::between(sound, picture), Gap::Ahead(ms(30)));
    }

    #[test]
    fn two_gaps_in_forty_may_be_wide_and_three_may_not_whichever_way() {
        let mut gaps = vec![Gap::Behind(ms(80)); 38];
        gaps.extend([Gap::Ahead(ms(200)); 2]);
        assert!(judge(&gaps, 0, ENOUGH).is_ok());
        gaps.rotate_left(1);
        gaps[0] = Gap::Ahead(ms(81));
        let why = judge(&gaps, 0, ENOUGH).unwrap_err();
        assert!(why.contains("over 80 ms"), "{why}");
        let why = judge(&gaps[..29], 11, ENOUGH).unwrap_err();
        assert!(why.contains("fewer than 30"), "{why}");
    }

    /// Between two ends over the loopback every mark is found again in both
    /// streams.
    #[test]
    fn marks_are_found_in_the_sound_and_in_the_picture() {
        let reel = Rc::new(synthetic(60));
        let (gaps, lost) = measure(&Place::Direct, &reel, 3).unwrap();
        assert_eq!((gaps.len(), lost), (3, 0));
    }
}
