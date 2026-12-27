// SPDX-License-Identifier: AGPL-3.0-only OR LicenseRef-Sipral-Commercial
// Copyright (c) 2026 Sipral

//! VP8 over RTP (RFC 7741 §4): the payload descriptor in front of every
//! packet's share of a frame, a packetizer that splits a frame to a budget,
//! and a depacketizer that puts it back.
//!
//! The packetizer does not look for partition boundaries: §4.4 makes that
//! optional, and without it "the PID field MAY be set to 0 for all packets
//! and the S bit MUST NOT be set to 1 for any other packet than the first".
//! The depacketizer takes either kind, since a frame is complete when no
//! packet is missing whatever the partitions were (§4.5.1).

use core::fmt;

use super::framer::{FrameBuilder, Framer};
use super::{
    Depacketizer, DepacketizerEvent, FrameInfo, Incomplete, PacketizeError, VideoPacket,
    VideoPayload, even_pieces,
};

/// X: the extension octet follows (§4.2).
const X: u8 = 0b1000_0000;
/// N: a non-reference frame.
const N: u8 = 0b0010_0000;
/// S: the packet starts a partition.
const S: u8 = 0b0001_0000;
/// PID: the partition index, three bits.
const PID: u8 = 0b0000_0111;
/// I: a PictureID follows.
const I: u8 = 0b1000_0000;
/// L: a TL0PICIDX follows.
const L: u8 = 0b0100_0000;
/// T: the TID and Y of the TID/Y/KEYIDX octet are meant.
const T: u8 = 0b0010_0000;
/// K: the KEYIDX of that octet is meant.
const K: u8 = 0b0001_0000;
/// M: the PictureID is fifteen bits, not seven.
const LONG: u8 = 0b1000_0000;
/// Y: the frame depends only on the base layer frame of its TL0PICIDX.
const Y: u8 = 0b0010_0000;
/// The KEYIDX's five bits.
const KEYIDX: u8 = 0b0001_1111;
/// The P bit of the payload header: clear on a key frame (§4.3).
const INTER_FRAME: u8 = 0b0000_0001;
/// The largest seven-bit and fifteen-bit PictureIDs.
const SHORT_MAX: u8 = 0x7f;
const LONG_MAX: u16 = 0x7fff;

/// A PictureID and its width, which "the receiver MUST NOT assume ... stays
/// the same through the session" (§4.2).
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub enum PictureId {
    /// Seven bits, M clear.
    Short(u8),
    /// Fifteen bits, M set.
    Long(u16),
}

impl PictureId {
    /// The number.
    #[must_use]
    pub fn value(self) -> u16 {
        match self {
            Self::Short(id) => u16::from(id),
            Self::Long(id) => id,
        }
    }

    /// The next one: up by one, wrapping to zero after all bits set, at the
    /// same width (§4.2).
    #[must_use]
    pub const fn next(self) -> Self {
        match self {
            Self::Short(id) if id >= SHORT_MAX => Self::Short(0),
            Self::Short(id) => Self::Short(id + 1),
            Self::Long(id) if id >= LONG_MAX => Self::Long(0),
            Self::Long(id) => Self::Long(id + 1),
        }
    }

    const fn fits(self) -> bool {
        match self {
            Self::Short(id) => id <= SHORT_MAX,
            Self::Long(id) => id <= LONG_MAX,
        }
    }
}

/// The temporal layer fields of the TID/Y/KEYIDX octet, present when T is
/// set (§4.2).
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Hash)]
pub struct TemporalLayer {
    /// TID, two bits: zero for the base layer.
    pub tid: u8,
    /// Y: the frame depends only on the base layer frame with its TL0PICIDX.
    pub layer_sync: bool,
}

/// The VP8 payload descriptor (§4.2).
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Hash)]
pub struct Vp8Descriptor {
    /// N: the frame can be discarded without affecting any other.
    pub non_reference: bool,
    /// S: the first payload octet starts a VP8 partition.
    pub start_of_partition: bool,
    /// PID: the partition the first payload octet belongs to, 0 to 7.
    pub partition_index: u8,
    /// The PictureID, when I is set.
    pub picture_id: Option<PictureId>,
    /// TL0PICIDX, when L is set.
    pub tl0_pic_idx: Option<u8>,
    /// TID and Y, when T is set.
    pub temporal: Option<TemporalLayer>,
    /// KEYIDX, when K is set.
    pub key_index: Option<u8>,
}

impl Vp8Descriptor {
    /// Whether the packet starts a frame: S set and PID zero (§4.2, §4.5.1).
    #[must_use]
    pub const fn starts_frame(&self) -> bool {
        self.start_of_partition && self.partition_index == 0
    }

    /// Read the descriptor at the front of a payload, returning it and what
    /// follows it. The reserved bits are ignored, as §4.2 asks; so is a TID
    /// written with T clear.
    ///
    /// # Errors
    /// [`Vp8Error`] when the payload ends inside the descriptor.
    pub fn parse(payload: &[u8]) -> Result<(Self, &[u8]), Vp8Error> {
        let (&first, mut rest) = payload.split_first().ok_or(Vp8Error)?;
        let mut out = Self {
            non_reference: first & N != 0,
            start_of_partition: first & S != 0,
            partition_index: first & PID,
            ..Self::default()
        };
        if first & X == 0 {
            return Ok((out, rest));
        }
        let extension;
        (extension, rest) = take(rest)?;
        if extension & I != 0 {
            let high;
            (high, rest) = take(rest)?;
            out.picture_id = Some(if high & LONG == 0 {
                PictureId::Short(high)
            } else {
                let low;
                (low, rest) = take(rest)?;
                PictureId::Long(u16::from_be_bytes([high & !LONG, low]))
            });
        }
        if extension & L != 0 {
            let index;
            (index, rest) = take(rest)?;
            out.tl0_pic_idx = Some(index);
        }
        if extension & (T | K) != 0 {
            let octet;
            (octet, rest) = take(rest)?;
            if extension & T != 0 {
                out.temporal = Some(TemporalLayer {
                    tid: octet >> 6,
                    layer_sync: octet & Y != 0,
                });
            }
            if extension & K != 0 {
                out.key_index = Some(octet & KEYIDX);
            }
        }
        Ok((out, rest))
    }

    /// Whether X has to be set: any of the optional fields is present.
    const fn extended(&self) -> bool {
        self.picture_id.is_some()
            || self.tl0_pic_idx.is_some()
            || self.temporal.is_some()
            || self.key_index.is_some()
    }

    /// Octets [`Vp8Descriptor::write`] writes.
    #[must_use]
    pub const fn encoded_len(&self) -> usize {
        if !self.extended() {
            return 1;
        }
        let mut len = 2;
        match self.picture_id {
            Some(PictureId::Short(_)) => len += 1,
            Some(PictureId::Long(_)) => len += 2,
            None => {}
        }
        if self.tl0_pic_idx.is_some() {
            len += 1;
        }
        if self.temporal.is_some() || self.key_index.is_some() {
            len += 1;
        }
        len
    }

    /// Whether every field fits the width §4.2 gives it, and TL0PICIDX
    /// comes with a TID: "the T bit MUST be set to 1" when L is.
    #[must_use]
    pub fn is_writable(&self) -> bool {
        self.partition_index <= PID
            && self.picture_id.is_none_or(PictureId::fits)
            && (self.tl0_pic_idx.is_none() || self.temporal.is_some())
            && self.temporal.is_none_or(|layer| layer.tid <= 0b11)
            && self.key_index.is_none_or(|index| index <= KEYIDX)
    }

    /// Append the descriptor to `out`. A field wider than its bits is cut to
    /// them; [`Vp8Descriptor::is_writable`] says whether one is.
    pub fn write(&self, out: &mut Vec<u8>) {
        let mut first = self.partition_index & PID;
        if self.non_reference {
            first |= N;
        }
        if self.start_of_partition {
            first |= S;
        }
        if !self.extended() {
            out.push(first);
            return;
        }
        out.push(first | X);
        let mut extension = 0;
        if self.picture_id.is_some() {
            extension |= I;
        }
        if self.tl0_pic_idx.is_some() {
            extension |= L;
        }
        if self.temporal.is_some() {
            extension |= T;
        }
        if self.key_index.is_some() {
            extension |= K;
        }
        out.push(extension);
        match self.picture_id {
            Some(PictureId::Short(id)) => out.push(id & SHORT_MAX),
            Some(PictureId::Long(id)) => {
                let [high, low] = (id & LONG_MAX).to_be_bytes();
                out.extend_from_slice(&[high | LONG, low]);
            }
            None => {}
        }
        if let Some(index) = self.tl0_pic_idx {
            out.push(index);
        }
        if self.temporal.is_some() || self.key_index.is_some() {
            let mut octet = self.key_index.unwrap_or_default() & KEYIDX;
            if let Some(layer) = self.temporal {
                octet |= (layer.tid & 0b11) << 6;
                if layer.layer_sync {
                    octet |= Y;
                }
            }
            out.push(octet);
        }
    }
}

/// One octet off the front.
fn take(bytes: &[u8]) -> Result<(u8, &[u8]), Vp8Error> {
    bytes
        .split_first()
        .map(|(&octet, rest)| (octet, rest))
        .ok_or(Vp8Error)
}

/// A payload that ends inside its descriptor.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Vp8Error;

impl fmt::Display for Vp8Error {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("a VP8 payload that ends inside its descriptor")
    }
}

impl core::error::Error for Vp8Error {}

/// What a frame's descriptors say beyond the PictureID, which the
/// packetizer numbers itself: the layer fields of §4.2 and the N bit.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct Vp8FrameOptions {
    /// N: nothing else depends on this frame.
    pub non_reference: bool,
    /// TL0PICIDX; needs `temporal`.
    pub tl0_pic_idx: Option<u8>,
    /// TID and Y.
    pub temporal: Option<TemporalLayer>,
    /// KEYIDX.
    pub key_index: Option<u8>,
}

/// Splits VP8 frames into payloads (§4.4), numbering frames with a PictureID
/// when it was given one to start from.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct Vp8Packetizer {
    picture_id: Option<PictureId>,
}

impl Vp8Packetizer {
    /// A packetizer whose first frame carries `first` as its PictureID, or
    /// that writes none. "MAY start at a random value": the caller draws it.
    #[must_use]
    pub const fn new(first: Option<PictureId>) -> Self {
        Self { picture_id: first }
    }

    /// The PictureID the next frame will carry.
    #[must_use]
    pub const fn picture_id(&self) -> Option<PictureId> {
        self.picture_id
    }

    /// Split one encoded frame into payloads of at most `budget` octets,
    /// descriptor included, as evenly as they go. The first starts the
    /// frame (S set, PID zero); the last carries the marker bit (§4.1).
    ///
    /// # Errors
    /// [`PacketizeError::EmptyFrame`], [`PacketizeError::BadDescriptor`],
    /// or [`PacketizeError::BudgetTooSmall`] when the descriptor alone fills
    /// the budget.
    pub fn packetize(
        &mut self,
        frame: &[u8],
        options: Vp8FrameOptions,
        budget: usize,
    ) -> Result<Vec<VideoPayload>, PacketizeError> {
        if frame.is_empty() {
            return Err(PacketizeError::EmptyFrame);
        }
        let mut descriptor = Vp8Descriptor {
            non_reference: options.non_reference,
            start_of_partition: true,
            partition_index: 0,
            picture_id: self.picture_id,
            tl0_pic_idx: options.tl0_pic_idx,
            temporal: options.temporal,
            key_index: options.key_index,
        };
        if !descriptor.is_writable() {
            return Err(PacketizeError::BadDescriptor);
        }
        let overhead = descriptor.encoded_len();
        let room = budget.saturating_sub(overhead);
        if room == 0 {
            return Err(PacketizeError::BudgetTooSmall {
                budget,
                need: overhead + 1,
            });
        }
        let pieces: Vec<_> = even_pieces(frame.len(), room).collect();
        let count = pieces.len();
        let mut out = Vec::with_capacity(count);
        for (index, range) in pieces.into_iter().enumerate() {
            let mut data = Vec::with_capacity(overhead + range.len());
            descriptor.write(&mut data);
            data.extend_from_slice(frame.get(range).unwrap_or_default());
            out.push(VideoPayload {
                data,
                marker: index + 1 == count,
            });
            descriptor.start_of_partition = false;
        }
        self.picture_id = self.picture_id.map(PictureId::next);
        Ok(out)
    }
}

/// The VP8 half of the walk in `framer`.
#[derive(Debug, Default)]
struct Vp8Builder {
    data: Vec<u8>,
    first: Option<Vp8Descriptor>,
    keyframe: bool,
}

impl FrameBuilder for Vp8Builder {
    fn opens(&self, payload: &[u8], _uncertain: bool) -> Result<bool, Incomplete> {
        let (descriptor, _) = Vp8Descriptor::parse(payload).map_err(|_| Incomplete::Malformed)?;
        Ok(descriptor.starts_frame())
    }

    fn begin(&mut self, _uncertain: bool) {
        self.data.clear();
        self.first = None;
        self.keyframe = false;
    }

    fn add(&mut self, payload: &[u8]) -> Result<(), Incomplete> {
        let (descriptor, rest) =
            Vp8Descriptor::parse(payload).map_err(|_| Incomplete::Malformed)?;
        if self.first.is_none() {
            // the payload header is in this packet alone (§4.3)
            let &header = rest.first().ok_or(Incomplete::Malformed)?;
            self.keyframe = header & INTER_FRAME == 0;
            self.first = Some(descriptor);
        } else if descriptor.starts_frame() {
            // a second start under one timestamp: two frames in one
            return Err(Incomplete::Malformed);
        }
        self.data.extend_from_slice(rest);
        Ok(())
    }

    fn finish(&mut self) -> Result<(Vec<u8>, bool, FrameInfo), Incomplete> {
        let first = self.first.take().ok_or(Incomplete::Malformed)?;
        Ok((
            core::mem::take(&mut self.data),
            self.keyframe,
            FrameInfo::Vp8(first),
        ))
    }
}

/// VP8 packets in sequence order in, frames out.
#[derive(Debug)]
pub struct Vp8Depacketizer {
    framer: Framer<Vp8Builder>,
}

impl Default for Vp8Depacketizer {
    fn default() -> Self {
        Self::new()
    }
}

impl Vp8Depacketizer {
    /// One with nothing taken yet.
    #[must_use]
    pub const fn new() -> Self {
        Self {
            framer: Framer::new(Vp8Builder {
                data: Vec::new(),
                first: None,
                keyframe: false,
            }),
        }
    }
}

impl Depacketizer for Vp8Depacketizer {
    fn push(&mut self, packet: VideoPacket<'_>) {
        self.framer.push(packet);
    }

    fn poll(&mut self) -> Option<DepacketizerEvent> {
        self.framer.poll()
    }

    fn reset(&mut self) {
        self.framer.reset();
    }
}

#[cfg(test)]
mod tests {
    use super::{PictureId, TemporalLayer, Vp8Descriptor, Vp8Error};

    fn read(bytes: &[u8]) -> (Vp8Descriptor, &[u8]) {
        Vp8Descriptor::parse(bytes).unwrap()
    }

    fn written(descriptor: &Vp8Descriptor) -> Vec<u8> {
        let mut out = Vec::new();
        descriptor.write(&mut out);
        assert_eq!(out.len(), descriptor.encoded_len());
        out
    }

    /// §4.6.1: X = 1, S = 1, PID = 0, I = 1, PictureID = 17, then a key
    /// frame's payload header with P = 0.
    #[test]
    fn section_4_6_1_a_key_frame_in_one_packet() {
        let packet = [0b1001_0000, 0b1000_0000, 17, 0b0001_0000, 0x02, 0x00, 0x9d];
        let (descriptor, rest) = read(&packet);
        assert!(descriptor.starts_frame());
        assert_eq!(descriptor.picture_id, Some(PictureId::Short(17)));
        assert_eq!(rest, [0b0001_0000, 0x02, 0x00, 0x9d]);
        assert_eq!(rest[0] & 1, 0, "P = 0: a key frame");
        assert_eq!(written(&descriptor), packet[..3]);
    }

    /// §4.6.2: X = 0, S = 1, PID = 0, and nothing else in the descriptor.
    #[test]
    fn section_4_6_2_an_interframe_with_no_picture_id() {
        let packet = [0b0001_0000, 0b0001_0001, 0x00, 0x00];
        let (descriptor, rest) = read(&packet);
        assert_eq!(
            descriptor,
            Vp8Descriptor {
                start_of_partition: true,
                ..Vp8Descriptor::default()
            }
        );
        assert_eq!(rest.len(), 3);
        assert_eq!(written(&descriptor), [0b0001_0000]);
    }

    /// §4.6.3 and §4.6.4: the second partition starts with S = 1, PID = 1;
    /// its later fragments with S = 0.
    #[test]
    fn sections_4_6_3_and_4_6_4_partitions_and_their_fragments() {
        let (second, _) = read(&[0b1001_0001, 0b1000_0000, 17, 0xaa]);
        assert!(second.start_of_partition);
        assert_eq!(second.partition_index, 1);
        assert!(!second.starts_frame());
        let (middle, rest) = read(&[0b1000_0001, 0b1000_0000, 17, 0xbb]);
        assert!(!middle.start_of_partition);
        assert_eq!(middle.partition_index, 1);
        assert_eq!(rest, [0xbb]);
    }

    /// §4.6.5: PictureID 4711 in fifteen bits, 1 0010010 then 01100111.
    #[test]
    fn section_4_6_5_a_long_picture_id() {
        let packet = [0b1001_0000, 0b1000_0000, 0b1001_0010, 0b0110_0111, 0x01];
        let (descriptor, rest) = read(&packet);
        assert_eq!(descriptor.picture_id, Some(PictureId::Long(4711)));
        assert_eq!(rest, [0x01]);
        assert_eq!(written(&descriptor), packet[..4]);
    }

    #[test]
    fn every_optional_field_reads_back_as_written() {
        let descriptor = Vp8Descriptor {
            non_reference: true,
            start_of_partition: false,
            partition_index: 5,
            picture_id: Some(PictureId::Long(0x7fff)),
            tl0_pic_idx: Some(200),
            temporal: Some(TemporalLayer {
                tid: 2,
                layer_sync: true,
            }),
            key_index: Some(31),
        };
        assert!(descriptor.is_writable());
        let bytes = written(&descriptor);
        assert_eq!(
            bytes,
            [0b1010_0101, 0b1111_0000, 0xff, 0xff, 200, 0b1011_1111]
        );
        assert_eq!(read(&bytes), (descriptor, &[][..]));
    }

    #[test]
    fn a_tid_without_t_and_the_reserved_bits_are_ignored() {
        // R bits set in both octets, K alone, a TID written anyway
        let (descriptor, rest) = read(&[0b1101_1000, 0b0001_1111, 0b1110_0011, 0x55]);
        assert_eq!(descriptor.temporal, None);
        assert_eq!(descriptor.key_index, Some(3));
        assert!(descriptor.start_of_partition);
        assert_eq!(rest, [0x55]);
    }

    #[test]
    fn a_payload_that_ends_inside_its_descriptor_is_refused() {
        for short in [
            &[][..],
            &[0b1000_0000],
            &[0b1000_0000, 0b1000_0000],
            &[0b1000_0000, 0b1000_0000, 0b1000_0001],
            &[0b1000_0000, 0b0100_0000],
            &[0b1000_0000, 0b0001_0000],
        ] {
            assert_eq!(Vp8Descriptor::parse(short), Err(Vp8Error), "{short:?}");
        }
    }

    #[test]
    fn what_section_4_2_forbids_is_not_written() {
        let without_tid = Vp8Descriptor {
            tl0_pic_idx: Some(1),
            ..Vp8Descriptor::default()
        };
        assert!(!without_tid.is_writable());
        let wide = Vp8Descriptor {
            picture_id: Some(PictureId::Short(0x80)),
            ..Vp8Descriptor::default()
        };
        assert!(!wide.is_writable());
        let key = Vp8Descriptor {
            key_index: Some(32),
            ..Vp8Descriptor::default()
        };
        assert!(!key.is_writable());
    }

    #[test]
    fn a_picture_id_wraps_at_its_own_width() {
        assert_eq!(PictureId::Short(0x7f).next(), PictureId::Short(0));
        assert_eq!(PictureId::Long(0x7fff).next(), PictureId::Long(0));
        assert_eq!(PictureId::Long(0x7f).next(), PictureId::Long(0x80));
        assert_eq!(PictureId::Short(5).value(), 5);
    }
}
