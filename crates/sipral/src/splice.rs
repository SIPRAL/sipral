// SPDX-License-Identifier: AGPL-3.0-only OR LicenseRef-Sipral-Commercial
// Copyright (c) 2026 Sipral

//! The jitter buffer's delay moved a frame at a time, without the move being
//! heard.
//!
//! The buffer moves only in a pause, but a pause has a room in it. Three
//! things used to be heard there. A codec that carries state from frame to
//! frame (G.722, G.729, Opus) was never shown the frame given up, so it
//! started the one after it from the wrong place. It was asked to invent the
//! frame added, and then took the invention for what the far end had sent. And
//! the audio either side of a frame given up was laid end to end.
//!
//! So the frame given up is decoded like any other and faded into the one
//! after it ([`Splice::fade_out`]), and the frame added is made of audio
//! already played ([`Splice::again`]): the last ten milliseconds backwards and
//! then forwards again. That joins the frame before it, whose last sample it
//! opens on, and the frame after it, whose neighbour it closes on, without a
//! step at either end and at the level of the room throughout, and the
//! decoder never hears of it.

/// How long the frame given up takes to fade into the one after it, as a
/// share of the frame: a quarter, five milliseconds of twenty. The splice
/// falls in the pause, but the frame after it may be the first of a word.
const FADE_SHARE: usize = 4;

/// The two frames a move is made of.
#[derive(Debug)]
pub(crate) struct Splice {
    /// The frame about to be given up, decoded before it is.
    ahead: Vec<i16>,
    /// The last frame played in a pause.
    last: Vec<i16>,
    /// The frame played last was one added.
    added: bool,
}

impl Splice {
    /// For frames of `samples` samples.
    pub(crate) fn new(samples: usize) -> Self {
        Self {
            ahead: vec![0; samples],
            last: vec![0; samples],
            added: false,
        }
    }

    /// Whether the frame before this one was added, asked once a frame.
    pub(crate) const fn follows_one_added(&mut self) -> bool {
        core::mem::replace(&mut self.added, false)
    }

    /// Where the frame due is decoded before the buffer gives it up.
    pub(crate) fn ahead(&mut self) -> &mut [i16] {
        &mut self.ahead
    }

    /// Open `room`, the frame after the one given up, on the one given up,
    /// whose first sample follows the last one played.
    pub(crate) fn fade_out(&self, room: &mut [i16]) {
        let span = room.len() / FADE_SHARE;
        for (step, (slot, &gone)) in room.iter_mut().zip(&self.ahead).take(span).enumerate() {
            *slot = between(gone, *slot, step + 1, span + 1);
        }
    }

    /// Play the frame decoded ahead after all, whole.
    pub(crate) fn whole(&self, room: &mut [i16]) {
        for (slot, &said) in room.iter_mut().zip(&self.ahead) {
            *slot = said;
        }
    }

    /// Keep `room`, played in a pause, for [`Splice::again`].
    pub(crate) fn keep(&mut self, room: &[i16]) {
        for (slot, &played) in self.last.iter_mut().zip(room) {
            *slot = played;
        }
    }

    /// Fill `room` with the end of the frame last kept, backwards and then
    /// forwards. The turn is on one sample, so there is nothing to fade.
    pub(crate) fn again(&mut self, room: &mut [i16]) {
        self.added = true;
        let half = room.len() / 2;
        let (back, forth) = room.split_at_mut(half);
        for (slot, &played) in back.iter_mut().zip(self.last.iter().rev()) {
            *slot = played;
        }
        let from = self.last.len().saturating_sub(forth.len());
        for (slot, &played) in forth.iter_mut().zip(self.last.iter().skip(from)) {
            *slot = played;
        }
    }
}

/// `step` of `span` of the way from one sample to another.
fn between(from: i16, to: i16, step: usize, span: usize) -> i16 {
    let (Ok(step), Ok(span)) = (i32::try_from(step), i32::try_from(span)) else {
        return to;
    };
    let mixed = (i32::from(from) * (span - step) + i32::from(to) * step) / span.max(1);
    i16::try_from(mixed).unwrap_or(to)
}

#[cfg(test)]
mod tests {
    use super::Splice;

    fn ramp(from: i16, samples: i16) -> Vec<i16> {
        (0..samples).map(|n| from + n).collect()
    }

    /// The first sample is the given-up frame's but for one step of the fade,
    /// and past a quarter of the frame there is nothing of it left.
    #[test]
    fn a_frame_given_up_is_gone_a_quarter_into_the_next() {
        let mut splice = Splice::new(160);
        splice.ahead().fill(4_100);
        let mut room = vec![0_i16; 160];
        splice.fade_out(&mut room);
        assert_eq!(room[0], 4_000, "one of forty-one steps down");
        assert!(
            room[..40].windows(2).all(|pair| pair[0] - pair[1] == 100),
            "a straight line: {:?}",
            &room[..40]
        );
        assert!(room[40..].iter().all(|&said| said == 0));
    }

    /// Opposite extremes are mixed without wrapping.
    #[test]
    fn the_loudest_frames_there_are_fade_without_wrapping() {
        let mut splice = Splice::new(160);
        splice.ahead().fill(i16::MIN);
        let mut room = vec![i16::MAX; 160];
        splice.fade_out(&mut room);
        assert!(room.windows(2).all(|pair| pair[0] <= pair[1]), "{room:?}");
        assert_eq!(room[159], i16::MAX);
    }

    /// Opens on the last sample played, turns on one sample, and closes on
    /// the last sample again, which the next frame carries on from.
    #[test]
    fn a_frame_added_joins_the_frames_either_side_of_it() {
        let mut splice = Splice::new(160);
        splice.keep(&ramp(0, 160));
        let mut room = vec![0_i16; 160];
        splice.again(&mut room);
        assert_eq!((room[0], room[79]), (159, 80));
        assert_eq!((room[80], room[159]), (80, 159));
        assert!(room.windows(2).all(|pair| (pair[0] - pair[1]).abs() <= 1));
        assert!(splice.follows_one_added(), "and the next frame is told");
        assert!(!splice.follows_one_added(), "but not the one after it");
    }

    /// A frame of an odd number of samples, and one shorter than the frames
    /// it was made for, are filled to the end all the same.
    #[test]
    fn a_frame_of_another_length_is_still_filled() {
        let mut splice = Splice::new(161);
        splice.keep(&ramp(1, 161));
        for samples in [161, 80, 1] {
            let mut room = vec![0_i16; samples];
            splice.again(&mut room);
            assert!(room.iter().all(|&said| said != 0), "{samples}: {room:?}");
            splice.fade_out(&mut room);
        }
        splice.fade_out(&mut []);
        splice.again(&mut []);
    }
}
