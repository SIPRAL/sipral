// SPDX-License-Identifier: AGPL-3.0-only OR LicenseRef-Sipral-Commercial
// Copyright (c) 2026 Sipral

//! `--video-bridge <server:port>|direct`: two ends through a server that
//! bridges them, not an echo.
//!
//! The near end calls an extension that rings the far end's account. The film
//! then goes both ways at once, and each end in turn asks for a keyframe: the
//! other's camera has to be asked, over RTCP or by SIP INFO as the server
//! passes it on, and the keyframe it answers with has to arrive.
//!
//! # What fails it
//!
//! A picture missing or changed either way, a request that reaches nobody or
//! brings no keyframe, or silence at either end.

use std::rc::Rc;
use std::time::Instant;

use super::Line;
use super::end::PATIENCE;
use super::ledger::Reel;
use super::meeting::{KINDS, Meeting, Place, Side, Through};

/// Six seconds of film.
const PICTURES: u32 = 150;

pub(super) fn run(args: &[String]) -> Result<u32, String> {
    let (place, _) = Place::read(args)?;
    let mut failures = 0;
    for kind in KINDS {
        let what = format!("two ends in {}, {place}", kind.name());
        let outcome = Reel::load(kind).and_then(|reel| cross(&place, &Rc::new(reel), PICTURES));
        failures += super::verdict(&what, outcome);
    }
    Ok(failures)
}

fn cross(place: &Place, reel: &Rc<Reel>, pictures: u32) -> Result<String, String> {
    let mut meeting = Meeting::open(place, Through::Bridge, Line::Plain, reel)?;
    let leg = meeting.call(true)?;
    let sides = meeting.sides();
    meeting.warm_up(sides, leg)?;
    meeting.film(sides, leg, pictures)?;
    let mut said = format!("{pictures} pictures each way as they were sent");
    for side in sides {
        said.push_str(&ask(&mut meeting, *side, leg)?);
    }
    meeting.listen(leg)?;
    meeting.close(place)?;
    Ok(said)
}

/// Have the end at `side` ask for a keyframe, and see it asked of the other
/// and answered.
fn ask(this: &mut Meeting, side: Side, leg: usize) -> Result<String, String> {
    this.ledger(side, leg)?.start_over();
    this.roll(&[side], leg, None);
    this.until("a picture before the request", PATIENCE, |this, _| {
        Ok(this.ledger(side, leg)?.arrived > 0)
    })?;
    let of_sender = |this: &mut Meeting| {
        let leg = this.sender_to(side).legs.get(leg);
        leg.map(|leg| leg.asked).ok_or("the call is gone")
    };
    let before = of_sender(this)?;
    let now = Instant::now();
    let end = match (side, this.far.as_ref()) {
        (Side::Far, Some(far)) => far,
        _ => &this.near,
    };
    let call = end.legs.get(leg).ok_or("the call is gone")?.call;
    let share = end.endpoint.engine.video(call).ok_or("no video")?;
    share
        .with(|stream| stream.request_keyframe(now))
        .map_err(|why| format!("the video is out of reach: {why:?}"))?;
    let what = format!("the keyframe the {side:?} end asked for");
    let mut heard = None;
    this.until(&what, PATIENCE, |this, now| {
        let count = of_sender(this)?;
        if heard.is_none() && count.total > before.total {
            heard = Some((now, count.by_info > before.by_info));
        }
        Ok(heard.is_some_and(|(since, _)| answered(&this.shown, side, since)))
    })?;
    if let Some(leg) = this.sender_to(side).legs.get_mut(leg) {
        leg.stop();
    }
    this.until("the last pictures", PATIENCE, |this, now| {
        this.judge(leg, now)?;
        Ok(this.ledger(side, leg)?.waiting() == 0)
    })?;
    let way = match heard {
        Some((_, true)) => "SIP INFO",
        _ => "RTCP",
    };
    Ok(format!(
        ", a keyframe asked for by the {side:?} end over {way}"
    ))
}

/// Whether a keyframe captured since the request was heard is among what
/// arrived.
fn answered(shown: &[super::meeting::Shown], side: Side, since: Instant) -> bool {
    shown
        .iter()
        .any(|shown| shown.side == side && shown.keyframe && shown.sent.at >= since)
}

#[cfg(test)]
mod tests {
    use std::time::Duration;

    use super::super::ledger::Sent;
    use super::super::ledger::tests::synthetic;
    use super::super::meeting::Shown;
    use super::*;

    #[test]
    fn a_film_and_a_request_cross_both_ways() {
        let said = cross(&Place::Direct, &Rc::new(synthetic(60)), 20).unwrap();
        assert!(said.contains("by the Near end"), "{said}");
        assert!(said.contains("by the Far end"), "{said}");
    }

    #[test]
    fn a_keyframe_answers_a_request_only_if_it_was_captured_after_it() {
        let now = Instant::now();
        let shown = |at, keyframe| Shown {
            side: Side::Near,
            sent: Sent {
                index: 0,
                at,
                marked: false,
                push: false,
            },
            keyframe,
            arrived: now,
            at: now,
        };
        let later = now + Duration::from_millis(1);
        assert!(answered(&[shown(later, true)], Side::Near, now));
        assert!(!answered(&[shown(later, false)], Side::Near, now));
        assert!(!answered(&[shown(now, true)], Side::Near, later));
        assert!(!answered(&[shown(later, true)], Side::Far, now));
    }
}
