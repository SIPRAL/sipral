// SPDX-License-Identifier: AGPL-3.0-only OR LicenseRef-Sipral-Commercial
// Copyright (c) 2026 Sipral

//! `--video-move <server:port>|direct`: how long a call that loses its
//! sockets is without a picture.
//!
//! In one call, again and again, the audio's and the video's sockets go and
//! the call is offered at new ones. Announced, the application is told at that
//! instant, as a phone's system tells it of another network, and moves the
//! call at once. Unannounced, nobody tells it: what it has to go by is that no
//! packet of the video came for [`SILENCE`], and then it moves the call. A far
//! end that is offered nothing keeps to the address it knows, so there is no
//! third way.
//!
//! Once the far end has agreed, this end asks for a keyframe and sends one,
//! as an application that moved does. The time runs from the loss of the
//! sockets to the first whole keyframe that arrives after it.
//!
//! # What fails it
//!
//! No keyframe or no sound within the wait after a move, or a picture missing
//! or changed in the second after the first keyframe captured since the move.

use std::rc::Rc;
use std::time::{Duration, Instant};

use super::Line;
use super::end::PATIENCE;
use super::ledger::{Reel, middle_and_worst};
use super::meeting::{KINDS, Meeting, Place, Shown, Side, Through};

/// Moves of each sort in a call.
const MOVES: usize = 10;
/// How long nothing has to come before the application takes its network for
/// gone: a dozen pictures.
const SILENCE: Duration = Duration::from_millis(500);
/// How long the picture is watched after it came back.
const AFTER: Duration = Duration::from_secs(1);

pub(super) fn run(args: &[String]) -> Result<u32, String> {
    let (place, _) = Place::read(args)?;
    let mut failures = 0;
    for kind in KINDS {
        let what = format!("a call that changes sockets in {}, {place}", kind.name());
        let outcome = Reel::load(kind).and_then(|reel| moves(&place, &Rc::new(reel), MOVES));
        failures += super::verdict(&what, outcome);
    }
    Ok(failures)
}

fn moves(place: &Place, reel: &Rc<Reel>, count: usize) -> Result<String, String> {
    let mut meeting = Meeting::open(place, Through::Echo, Line::Plain, reel)?;
    let leg = meeting.call(true)?;
    let sides = meeting.sides();
    meeting.warm_up(sides, leg)?;
    meeting.roll(sides, leg, None);
    let mut said = Vec::new();
    for (announced, how) in [(true, "announced"), (false, "unannounced")] {
        let mut without = Vec::new();
        for at in 1..=count {
            let gap = one(&mut meeting, leg, announced)
                .map_err(|why| format!("move {at}, {how}: {why}"))?;
            without.push(gap);
        }
        said.push(format!(
            "{count} moves {how}, without a picture for {}",
            middle_and_worst(&without)
        ));
    }
    meeting.ends_mut().for_each(|end| {
        end.legs.iter_mut().for_each(super::end::Leg::stop);
    });
    meeting.close(place)?;
    Ok(said.join("; "))
}

/// Move the call once: how long it was without a picture.
fn one(this: &mut Meeting, leg: usize, announced: bool) -> Result<Duration, String> {
    let sides = this.sides();
    let start = Instant::now();
    this.near.cut(leg)?;
    for side in sides {
        this.ledger(*side, leg)?.start_over();
    }
    if !announced {
        this.until("the silence", PATIENCE, |this, now| {
            let near = this.near.legs.get(leg).ok_or("the call is gone")?;
            Ok(is_silent(near.heard.max(start), now))
        })?;
    }
    let changes = |this: &Meeting| this.near.legs.get(leg).map_or(0, |leg| leg.changes);
    let before = changes(this);
    this.near.move_call(leg, Instant::now())?;
    let mut back = None;
    let mut agreed = None;
    // whether each side has had a keyframe of after the move: from it on the
    // film has to be whole again, where one of before may have come late, by
    // retransmission, without its neighbours
    let mut regained = vec![false; sides.len()];
    this.until("a keyframe at the new sockets", PATIENCE, |this, now| {
        if agreed.is_none() && changes(this) > before {
            agreed = Some(now);
            ask_and_send(this, leg, now)?;
        }
        for (side, regained) in sides.iter().zip(&mut regained) {
            let shown = this.shown.iter().filter(|shown| shown.side == *side);
            let keyframes: Vec<_> = shown
                .filter(|shown| shown.keyframe && shown.arrived > start)
                .copied()
                .collect();
            if *side == Side::Near {
                back = back.or_else(|| keyframes.first().map(|first| first.arrived));
            }
            let whole = |shown: &Shown| agreed.is_some_and(|agreed| shown.sent.at >= agreed);
            if !*regained && keyframes.iter().any(whole) {
                *regained = true;
                this.ledger(*side, leg)?.count_from_here();
            }
        }
        Ok(regained.iter().all(|regained| *regained))
    })?;
    let watched = Instant::now();
    this.until("a second of film", PATIENCE, |this, now| {
        this.judge(leg, now)?;
        Ok(now > watched + AFTER)
    })?;
    this.listen(leg)?;
    let back = back.ok_or("no picture came back")?;
    Ok(back.saturating_duration_since(start))
}

/// What an application does once its call has moved: ask the far end for a
/// keyframe, and have its own camera send one.
fn ask_and_send(this: &mut Meeting, leg: usize, now: Instant) -> Result<(), String> {
    let near = &mut this.near;
    let leg = near.legs.get_mut(leg).ok_or("the call is gone")?;
    leg.begin_again();
    let share = near.endpoint.engine.video(leg.call).ok_or("no video")?;
    share
        .with(|stream| stream.request_keyframe(now))
        .map_err(|why| format!("the video is out of reach: {why:?}"))
}

fn is_silent(heard: Instant, now: Instant) -> bool {
    now.saturating_duration_since(heard) >= SILENCE
}

#[cfg(test)]
mod tests {
    use super::super::ledger::tests::synthetic;
    use super::*;

    #[test]
    fn the_picture_comes_back_after_a_move_of_each_sort() {
        let reel = Rc::new(synthetic(60));
        let said = moves(&Place::Direct, &reel, 1).unwrap();
        assert!(said.contains("unannounced"), "{said}");
    }

    /// Sockets nobody told the far end of: it goes on sending to the old
    /// ones, and what leaves the new ones is a stranger's.
    #[test]
    fn a_call_cut_off_and_not_moved_has_no_picture() {
        let reel = Rc::new(synthetic(60));
        let mut meeting = Meeting::open(&Place::Direct, Through::Echo, Line::Plain, &reel).unwrap();
        let leg = meeting.call(true).unwrap();
        let sides = meeting.sides();
        meeting.warm_up(sides, leg).unwrap();
        meeting.near.cut(leg).unwrap();
        meeting.roll(sides, leg, Some(10));
        meeting.carry(Duration::from_secs(1)).unwrap();
        for side in sides {
            let ledger = meeting.ledger(*side, leg).unwrap();
            assert_eq!(ledger.arrived, 0);
            let after = Instant::now() + PATIENCE;
            let why = ledger.judge(after, Duration::ZERO).unwrap_err();
            assert!(why.contains("missing"), "{why}");
        }
    }

    #[test]
    fn a_network_is_gone_after_half_a_second_of_silence() {
        let heard = Instant::now();
        assert!(!is_silent(heard, heard + Duration::from_millis(499)));
        assert!(is_silent(heard, heard + SILENCE));
    }
}
