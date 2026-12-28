// SPDX-License-Identifier: AGPL-3.0-only OR LicenseRef-Sipral-Commercial
// Copyright (c) 2026 Sipral

//! `--video-changes <server:port>|direct`: video added to a call that is up,
//! the camera switched off and on, the video taken out, and added again, with
//! the pictures and the sound checked after each step.
//!
//! The near end makes every change, by a re-INVITE a server passes on or
//! answers for the far end. No picture is on its way while one is made, so
//! that every picture sent has to arrive.
//!
//! FreeSWITCH, with the lab's profile, answers a re-INVITE that adds video for
//! itself and sends the other leg nothing, whether that leg was offered video
//! when it was called or not (its SIP trace, 1.10.12). The changes are then
//! checked against its echo, and of a bridged call that the end that asked
//! has its video, the other is told nothing, and both are still heard.
//!
//! # What fails it
//!
//! A change that is refused or never takes effect at either end, a picture
//! missing or changed after it, one that leaves a camera that is off, or
//! silence at either end.

use std::rc::Rc;
use std::time::{Duration, Instant};

use sipral::Direction;

use super::Line;
use super::end::{End, PATIENCE};
use super::ledger::Reel;
use super::meeting::{KINDS, Meeting, Place, Side, Through};

/// Two seconds of film after each change.
const PICTURES: u32 = 50;

/// How long the far end of a bridge is watched for an offer.
const UNTOLD: Duration = Duration::from_secs(5);

/// What the near end does to the call's video.
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
enum Change {
    Add,
    CameraOff,
    CameraOn,
    Remove,
}

const CHANGES: [Change; 5] = [
    Change::Add,
    Change::CameraOff,
    Change::CameraOn,
    Change::Remove,
    Change::Add,
];

impl Change {
    const fn said(self) -> &'static str {
        match self {
            Self::Add => "video added",
            Self::CameraOff => "the camera off",
            Self::CameraOn => "the camera on",
            Self::Remove => "the video taken out",
        }
    }

    fn make(self, near: &mut End, leg: usize, now: Instant) -> Result<(), String> {
        if self == Self::Add {
            return near.add_video(leg, now);
        }
        let call = near.legs.get(leg).ok_or("the call is gone")?.call;
        let (engine, agent) = (&mut near.endpoint.engine, &mut near.endpoint.agent);
        match self {
            Self::Remove | Self::Add => engine.remove_video(agent, call, now),
            Self::CameraOff => engine.direct_video(agent, call, Direction::RecvOnly, now),
            Self::CameraOn => engine.direct_video(agent, call, Direction::SendRecv, now),
        }
        .map_err(|why| why.to_string())
    }

    /// Whether each end's video, the near one's and the far one's if there is
    /// one, is as the change leaves it. A
    /// server that keeps the far end's video through a change of the near
    /// end's camera is as good as one that passes it on; one that passed on
    /// the camera's going off has to pass on its coming back before the far
    /// end takes a picture.
    fn is_made(self, near: Option<Direction>, far: &[Option<Direction>]) -> bool {
        let sends = |way| matches!(way, Direction::SendRecv | Direction::SendOnly);
        match self {
            Self::Add | Self::CameraOn => {
                let both = Some(Direction::SendRecv);
                near == both && far.iter().all(|far| *far == both)
            }
            Self::CameraOff => {
                near.is_some_and(|near| !sends(near)) && far.iter().all(Option::is_some)
            }
            Self::Remove => near.is_none() && far.iter().all(Option::is_none),
        }
    }

    /// Where pictures arrive after it.
    fn shows(self, sides: &'static [Side]) -> &'static [Side] {
        match self {
            Self::Add | Self::CameraOn => sides,
            Self::CameraOff if sides.len() > 1 => &[Side::Near],
            Self::CameraOff | Self::Remove => &[],
        }
    }
}

pub(super) fn run(args: &[String]) -> Result<u32, String> {
    let (place, rest) = Place::read(args)?;
    let echo = rest.first().is_some_and(|word| word == "echo");
    let through = if echo || place.is_freeswitch() {
        Through::Echo
    } else {
        Through::Bridge
    };
    let mut failures = 0;
    for kind in KINDS {
        let what = format!(
            "video that joins and leaves a call in {}, {place}",
            kind.name()
        );
        let outcome =
            Reel::load(kind).and_then(|reel| change(&place, through, &Rc::new(reel), PICTURES));
        failures += super::verdict(&what, outcome);
        if place.is_freeswitch() {
            let what = format!(
                "video added to one leg of a bridge in {}, {place}",
                kind.name()
            );
            let outcome = Reel::load(kind).and_then(|reel| add_to_one(&place, &Rc::new(reel)));
            failures += super::verdict(&what, outcome);
        }
    }
    Ok(failures)
}

/// Add video at the near end of a bridge whose server answers for itself: the
/// near end has video, the far end is told nothing, and both are heard.
fn add_to_one(place: &Place, reel: &Rc<Reel>) -> Result<String, String> {
    let mut meeting = Meeting::open(place, Through::Bridge, Line::Plain, reel)?;
    if let Some(far) = &mut meeting.far {
        far.with_video = false;
    }
    let leg = meeting.call(false)?;
    meeting.listen(leg)?;
    Change::Add.make(&mut meeting.near, leg, Instant::now())?;
    let what = "video at the near end";
    meeting.until(what, PATIENCE, |this, _| {
        let leg = this.near.legs.get(leg);
        Ok(leg.is_some_and(|leg| leg.video == Some(Direction::SendRecv)))
    })?;
    let answered = Instant::now();
    meeting.until("", PATIENCE, |this, now| {
        let far = this.far.as_ref().and_then(|far| far.legs.get(leg));
        let far = far.ok_or("the far end has no call")?;
        if far.changes > 0 || far.video.is_some() {
            return Err("the far end was offered the change: the probe expects none".to_owned());
        }
        Ok(now.saturating_duration_since(answered) > UNTOLD)
    })?;
    meeting.listen(leg)?;
    meeting.close(place)?;
    Ok(format!(
        "the server took it, offered the far end nothing in {} s, and both are heard",
        UNTOLD.as_secs()
    ))
}

fn change(
    place: &Place,
    through: Through,
    reel: &Rc<Reel>,
    pictures: u32,
) -> Result<String, String> {
    let mut meeting = Meeting::open(place, through, Line::Plain, reel)?;
    // the far end takes video when the near end offers it, not before
    if let Some(far) = &mut meeting.far {
        far.with_video = false;
    }
    let leg = meeting.call(false)?;
    meeting.listen(leg)?;
    let mut said = Vec::new();
    for change in CHANGES {
        let step = change.said();
        follow(&mut meeting, change, leg, pictures).map_err(|why| format!("{step}: {why}"))?;
        said.push(step);
    }
    meeting.close(place)?;
    Ok(format!(
        "{}; {pictures} pictures and the sound after each",
        said.join(", ")
    ))
}

/// Make one change, and check the pictures and the sound after it.
fn follow(this: &mut Meeting, change: Change, leg: usize, pictures: u32) -> Result<(), String> {
    change.make(&mut this.near, leg, Instant::now())?;
    this.until("the change at both ends", PATIENCE, |this, _| {
        let video = |end: &End| end.legs.get(leg).and_then(|leg| leg.video);
        let far: Vec<_> = this.far.iter().map(video).collect();
        Ok(change.is_made(video(&this.near), &far))
    })?;
    let shows = change.shows(this.sides());
    if !shows.is_empty() {
        this.warm_up(shows, leg)?;
        this.film(shows, leg, pictures)?;
    }
    if !this.near_sends(leg, change)? {
        return Err("a picture was taken from a camera that is off".to_owned());
    }
    this.listen(leg)
}

impl Meeting {
    /// Whether the near end's camera is taken from only where the change left
    /// it on.
    fn near_sends(&self, leg: usize, change: Change) -> Result<bool, String> {
        if change != Change::CameraOff {
            return Ok(true);
        }
        let call = self.near.legs.get(leg).ok_or("the call is gone")?.call;
        let share = self.near.endpoint.engine.video(call).ok_or("no video")?;
        share
            .with(|stream| {
                stream
                    .send_frame(self.near.reel.picture(0), Instant::now())
                    .is_err()
            })
            .map_err(|why| format!("the video is out of reach: {why:?}"))
    }
}

#[cfg(test)]
mod tests {
    use super::super::ledger::tests::synthetic;
    use super::*;

    #[test]
    fn video_joins_and_leaves_a_call_between_two_ends() {
        let reel = Rc::new(synthetic(60));
        change(&Place::Direct, Through::Bridge, &reel, 10).unwrap();
    }

    #[test]
    fn a_change_is_made_when_both_ends_have_it() {
        use Direction::{Inactive, RecvOnly, SendOnly, SendRecv};
        let both = Some(SendRecv);
        assert!(Change::Add.is_made(both, &[both]));
        assert!(Change::Add.is_made(both, &[]), "an echo has no other end");
        assert!(!Change::Add.is_made(both, &[None]));
        assert!(!Change::CameraOn.is_made(Some(RecvOnly), &[both]));
        assert!(Change::CameraOn.is_made(both, &[both]));
        assert!(
            !Change::CameraOn.is_made(both, &[Some(SendOnly)]),
            "the far end takes no picture yet"
        );
        assert!(Change::CameraOff.is_made(Some(RecvOnly), &[Some(SendOnly)]));
        assert!(!Change::CameraOff.is_made(both, &[both]));
        assert!(Change::Remove.is_made(None, &[None]));
        assert!(!Change::Remove.is_made(None, &[Some(Inactive)]));
    }

    #[test]
    fn a_camera_that_is_off_still_shows_the_far_ends_picture() {
        const ENDS: &[Side] = &[Side::Near, Side::Far];
        assert_eq!(Change::CameraOff.shows(ENDS), [Side::Near]);
        assert_eq!(Change::CameraOff.shows(&ENDS[..1]), []);
        assert_eq!(Change::Remove.shows(ENDS), []);
        assert_eq!(Change::Add.shows(ENDS), ENDS);
    }
}
