// SPDX-License-Identifier: AGPL-3.0-only OR LicenseRef-Sipral-Commercial
// Copyright (c) 2026 Sipral

//! `--video-first <server:port>|direct [calls]`: how long after the answer the
//! first whole picture arrives, on a plain call, under SDES, under DTLS-SRTP
//! and on a WebRTC line, whose video finds a path of its own first.
//!
//! The camera offers its first keyframe from the moment the call has video,
//! and sends it once the call takes it; one lost to a server that has not
//! started its echo is asked for again by whoever misses it, as in any call.
//! The time runs from the 2xx to the last packet of the first picture.
//!
//! # What fails it
//!
//! A call that does not come up, or one without a picture within the wait.

use std::rc::Rc;
use std::time::Duration;

use super::end::PATIENCE;
use super::ledger::{Reel, middle_and_worst};
use super::meeting::{Meeting, Place, Side, Through};
use super::{Kind, Line};

const CALLS: usize = 20;

pub(super) fn run(args: &[String]) -> Result<u32, String> {
    let (place, rest) = Place::read(args)?;
    let calls = match rest.first() {
        Some(text) => text.parse().map_err(|_| format!("{text} is no number"))?,
        None => CALLS,
    };
    // the lab's FreeSWITCH answers these numbers in the clear or under SDES
    let lines: &[Line] = if place.is_freeswitch() {
        &[Line::Plain, Line::Sdes]
    } else {
        &[Line::Plain, Line::Sdes, Line::Dtls, Line::WebRtc]
    };
    let reel = Rc::new(Reel::load(Kind::H264)?);
    let mut failures = 0;
    for line in lines {
        let what = format!("the first picture of a call{}, {place}", line.said());
        let outcome = measure(&place, *line, &reel, calls)
            .and_then(|waits| judge(&waits, calls))
            .map(|said| format!("{calls} calls, {said} after the answer"));
        failures += super::verdict(&what, outcome);
    }
    Ok(failures)
}

fn measure(
    place: &Place,
    line: Line,
    reel: &Rc<Reel>,
    calls: usize,
) -> Result<Vec<Duration>, String> {
    let mut meeting = Meeting::open(place, Through::Echo, line, reel)?;
    let mut waits = Vec::new();
    for at in 1..=calls {
        waits.push(one(&mut meeting).map_err(|why| format!("call {at}: {why}"))?);
    }
    meeting.close(place)?;
    Ok(waits)
}

/// Place a call, wait for its first picture and hang up.
fn one(this: &mut Meeting) -> Result<Duration, String> {
    let leg = this.place(true)?;
    let mut wait = None;
    this.until("a first picture", PATIENCE, |this, now| {
        for end in this.ends_mut() {
            for leg in &mut end.legs {
                if leg.video.is_some() && !leg.is_rolling() {
                    leg.roll(None, now);
                }
            }
        }
        let answered = this.near.legs.get(leg).and_then(|leg| leg.confirmed);
        let arrived = this
            .shown
            .iter()
            .find(|shown| shown.side == Side::Near && shown.keyframe)
            .map(|shown| shown.arrived);
        // a picture may overtake the 2xx, and is then no wait at all
        if let Some(arrived) = arrived
            && wait.is_none()
        {
            wait = Some(answered.map_or(Duration::ZERO, |answered| {
                arrived.saturating_duration_since(answered)
            }));
        }
        Ok(wait.is_some() && answered.is_some())
    })?;
    this.hang_up()?;
    wait.ok_or_else(|| "no picture".to_owned())
}

fn judge(waits: &[Duration], calls: usize) -> Result<String, String> {
    let said = middle_and_worst(waits);
    if waits.len() < calls || calls == 0 {
        return Err(format!(
            "{} of {calls} calls had a picture [{said}]",
            waits.len()
        ));
    }
    Ok(said)
}

#[cfg(test)]
mod tests {
    use super::super::ledger::tests::synthetic;
    use super::*;

    #[test]
    fn every_call_has_a_first_picture_plain_and_keyed() {
        let reel = Rc::new(synthetic(60));
        for line in [Line::Plain, Line::Sdes, Line::Dtls] {
            let waits = measure(&Place::Direct, line, &reel, 2).unwrap();
            judge(&waits, 2).unwrap();
        }
    }

    #[test]
    fn a_call_without_a_picture_fails() {
        let why = judge(&[Duration::from_millis(40)], 2).unwrap_err();
        assert!(why.contains("1 of 2"), "{why}");
        assert!(judge(&[], 0).is_err());
    }
}
