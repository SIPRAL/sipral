// SPDX-License-Identifier: AGPL-3.0-only OR LicenseRef-Sipral-Commercial
// Copyright (c) 2026 Sipral

//! H.264 over RTP (RFC 6184 §5-§7) in the two modes a conversation uses:
//! single NAL unit mode (0), one NAL unit per packet, and non-interleaved
//! mode (1), which adds STAP-A to carry several small NAL units in one
//! packet and FU-A to carry one large NAL unit across several.
//!
//! The interleaved mode's structures — STAP-B, MTAPs, FU-B — are recognised
//! and refused. A receiver here takes STAP-A and FU-A in either mode, since
//! a sender that uses them in mode 0 still sends a stream that can be read.

use sipral_core::sdp::video::PacketizationMode;

use super::framer::{FrameBuilder, Framer};
use super::{
    Depacketizer, DepacketizerEvent, FrameInfo, Incomplete, PacketizeError, VideoPacket,
    VideoPayload, even_pieces,
};

/// The NAL unit type field of the header octet (§5.3).
const TYPE: u8 = 0b0001_1111;
/// F and NRI, the rest of the header octet.
const F_NRI: u8 = 0b1110_0000;
/// F, the forbidden_zero_bit.
const F: u8 = 0b1000_0000;
/// NRI, nal_ref_idc.
const NRI: u8 = 0b0110_0000;
/// The packet types of Table 1 in §5.2 that are not NAL units themselves.
const STAP_A: u8 = 24;
const STAP_B: u8 = 25;
const MTAP16: u8 = 26;
const MTAP24: u8 = 27;
const FU_A: u8 = 28;
const FU_B: u8 = 29;
/// The S and E bits of an FU header (§5.8).
const FU_START: u8 = 0b1000_0000;
const FU_END: u8 = 0b0100_0000;
/// NAL unit types of H.264 Table 7-1 that matter to a receiver here.
const SLICE: u8 = 1;
const PARTITION_A: u8 = 2;
const IDR: u8 = 5;
const SEI: u8 = 6;
const SPS: u8 = 7;
const PPS: u8 = 8;
const ACCESS_UNIT_DELIMITER: u8 = 9;
/// Octets of the size field in front of each NAL unit of a STAP-A (§5.7.1).
const SIZE_LEN: usize = 2;
/// The start code each NAL unit of an output frame sits behind (H.264
/// Annex B).
const START_CODE: [u8; 4] = [0, 0, 0, 1];

/// The NAL unit types an H.264 access unit carried (H.264 Table 7-1).
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Hash)]
pub struct H264FrameInfo {
    /// A slice of an IDR picture, type 5: the frame decodes on its own.
    pub idr: bool,
    /// A sequence parameter set, type 7.
    pub sps: bool,
    /// A picture parameter set, type 8.
    pub pps: bool,
}

impl H264FrameInfo {
    /// Whether the frame decodes with nothing before it: an IDR picture with
    /// its parameter sets. An IDR picture without them needs the ones from
    /// `sprop-parameter-sets` or from an earlier frame.
    #[must_use]
    pub const fn self_contained(&self) -> bool {
        self.idr && self.sps && self.pps
    }
}

/// The type of a NAL unit, from its header octet.
fn nal_type(nal: &[u8]) -> Option<u8> {
    nal.first().map(|header| header & TYPE)
}

/// Whether a NAL unit can begin an access unit: an access unit delimiter,
/// an SEI message or a parameter set, all of which come before the first
/// slice of a picture (H.264 §7.4.1.2.3), or a slice whose
/// `first_mb_in_slice` is zero. That field is the first of the slice header,
/// an Exp-Golomb code whose value zero is the single bit `1` (H.264 §9.1).
fn begins_access_unit(nal: &[u8]) -> bool {
    match nal_type(nal) {
        Some(ACCESS_UNIT_DELIMITER | SPS | PPS | SEI) => true,
        Some(SLICE | PARTITION_A | IDR) => nal.get(1).is_some_and(|octet| octet & 0x80 != 0),
        _ => false,
    }
}

/// Splits H.264 access units into payloads (§6.2, §6.3).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct H264Packetizer {
    mode: PacketizationMode,
}

impl H264Packetizer {
    /// A packetizer for the mode the descriptions agreed on.
    #[must_use]
    pub const fn new(mode: PacketizationMode) -> Self {
        Self { mode }
    }

    /// Split one access unit, given as its NAL units in decoding order, into
    /// payloads of at most `budget` octets; the last carries the marker bit
    /// (§5.1).
    ///
    /// In mode 0 each NAL unit is a packet of its own (§5.6). In mode 1 a
    /// run of NAL units that fits the budget together goes in one STAP-A
    /// (§5.7.1), a NAL unit that fits alone goes alone, and one that does not
    /// is cut into FU-As of even size (§5.8).
    ///
    /// # Errors
    /// [`PacketizeError`]: no NAL unit, one that is not a NAL unit, one too
    /// large for mode 0, a budget with no room for a fragment, or the
    /// interleaved mode.
    pub fn packetize(
        &self,
        nal_units: &[&[u8]],
        budget: usize,
    ) -> Result<Vec<VideoPayload>, PacketizeError> {
        if nal_units.is_empty() {
            return Err(PacketizeError::EmptyFrame);
        }
        for (index, nal) in nal_units.iter().enumerate() {
            if !nal_type(nal).is_some_and(|kind| (1..=23).contains(&kind)) {
                return Err(PacketizeError::NotANalUnit { index });
            }
        }
        let mut out: Vec<Vec<u8>> = Vec::new();
        match self.mode {
            PacketizationMode::SingleNalUnit => {
                for (index, nal) in nal_units.iter().enumerate() {
                    if nal.len() > budget {
                        return Err(PacketizeError::TooLarge {
                            index,
                            len: nal.len(),
                        });
                    }
                    out.push(nal.to_vec());
                }
            }
            PacketizationMode::NonInterleaved => non_interleaved(nal_units, budget, &mut out)?,
            PacketizationMode::Interleaved => return Err(PacketizeError::UnsupportedMode),
        }
        let count = out.len();
        Ok(out
            .into_iter()
            .enumerate()
            .map(|(index, data)| VideoPayload {
                data,
                marker: index + 1 == count,
            })
            .collect())
    }
}

/// Mode 1's choice for each NAL unit: aggregated, alone, or fragmented.
fn non_interleaved(
    nal_units: &[&[u8]],
    budget: usize,
    out: &mut Vec<Vec<u8>>,
) -> Result<(), PacketizeError> {
    let mut at = 0;
    while let Some(&nal) = nal_units.get(at) {
        if nal.len() > budget {
            fragment(nal, budget, out)?;
            at += 1;
            continue;
        }
        // as many of the following NAL units as fit one STAP-A with this one
        let mut size = 1 + SIZE_LEN + nal.len();
        let mut end = at + 1;
        while let Some(next) = nal_units.get(end) {
            let grown = size + SIZE_LEN + next.len();
            if grown > budget || next.len() > usize::from(u16::MAX) {
                break;
            }
            size = grown;
            end += 1;
        }
        let run = nal_units.get(at..end).unwrap_or_default();
        if run.len() < 2 || nal.len() > usize::from(u16::MAX) {
            out.push(nal.to_vec());
            at += 1;
            continue;
        }
        let mut packet = Vec::with_capacity(size);
        // §5.7: F set if any F is, NRI the largest, type 24
        let forbidden = run
            .iter()
            .any(|unit| unit.first().is_some_and(|h| h & F != 0));
        let nri = run
            .iter()
            .filter_map(|unit| unit.first().map(|h| h & NRI))
            .max()
            .unwrap_or_default();
        let forbidden = if forbidden { F } else { 0 };
        packet.push(forbidden | nri | STAP_A);
        for unit in run {
            let len = u16::try_from(unit.len()).unwrap_or(u16::MAX);
            packet.extend_from_slice(&len.to_be_bytes());
            packet.extend_from_slice(unit);
        }
        out.push(packet);
        at = end;
    }
    Ok(())
}

/// One NAL unit larger than the budget, as FU-As (§5.8). The NAL unit's
/// header octet is not sent as such: its F and NRI go in each FU
/// indicator, its type in each FU header.
fn fragment(nal: &[u8], budget: usize, out: &mut Vec<Vec<u8>>) -> Result<(), PacketizeError> {
    let room = budget.saturating_sub(2);
    if room == 0 {
        return Err(PacketizeError::BudgetTooSmall { budget, need: 3 });
    }
    let Some((&header, body)) = nal.split_first() else {
        return Err(PacketizeError::EmptyFrame);
    };
    let indicator = header & F_NRI | FU_A;
    let pieces: Vec<_> = even_pieces(body.len(), room).collect();
    let count = pieces.len();
    for (index, range) in pieces.into_iter().enumerate() {
        let mut fu_header = header & TYPE;
        if index == 0 {
            fu_header |= FU_START;
        }
        if index + 1 == count {
            fu_header |= FU_END;
        }
        let mut packet = Vec::with_capacity(2 + range.len());
        packet.push(indicator);
        packet.push(fu_header);
        packet.extend_from_slice(body.get(range).unwrap_or_default());
        out.push(packet);
    }
    Ok(())
}

/// The NAL units of an Annex B byte stream, without their start codes and
/// the zero octets that trail them (H.264 §B.2), in order. What
/// [`H264Depacketizer`] writes reads back through this, and so does what an
/// encoder writes in that form.
pub fn nal_units(stream: &[u8]) -> impl Iterator<Item = &[u8]> {
    let mut rest = stream;
    core::iter::from_fn(move || {
        loop {
            let start = find_start_code(rest)?;
            let body = rest.get(start..).unwrap_or_default();
            let end = find_start_code(body).map_or(body.len(), |next| next - 3);
            let nal = body.get(..end).unwrap_or_default();
            rest = body.get(end..).unwrap_or_default();
            let trimmed_len = nal.len() - nal.iter().rev().take_while(|&&b| b == 0).count();
            let nal = nal.get(..trimmed_len).unwrap_or_default();
            if !nal.is_empty() {
                return Some(nal);
            }
        }
    })
}

/// Where the octet after the next `00 00 01` is.
fn find_start_code(bytes: &[u8]) -> Option<usize> {
    bytes
        .windows(3)
        .position(|window| window == [0, 0, 1])
        .map(|at| at + 3)
}

/// The H.264 half of the walk in `framer`.
#[derive(Debug, Default)]
struct H264Builder {
    /// The access unit so far, in Annex B form.
    data: Vec<u8>,
    /// A NAL unit arriving in FU-As, its header octet first.
    fragment: Option<Vec<u8>>,
    info: H264FrameInfo,
    /// How many NAL units were added.
    units: usize,
    /// Whether what came before the first packet of this one is unknown.
    uncertain: bool,
    /// Whether a keyframe without parameter sets is whole: the far end wrote
    /// them out of band, or sends some keyframes without. One that sends them
    /// with every keyframe lost them on the way.
    bare: bool,
}

impl H264Builder {
    fn push_nal(&mut self, nal: &[u8]) {
        match nal_type(nal) {
            Some(IDR) => self.info.idr = true,
            Some(SPS) => self.info.sps = true,
            Some(PPS) => self.info.pps = true,
            _ => {}
        }
        self.data.extend_from_slice(&START_CODE);
        self.data.extend_from_slice(nal);
        self.units += 1;
    }

    /// The NAL units of a STAP-A, after its header octet.
    fn aggregated(mut body: &[u8]) -> Result<Vec<&[u8]>, Incomplete> {
        let mut units = Vec::new();
        while !body.is_empty() {
            let Some((size, rest)) = body.split_first_chunk::<SIZE_LEN>() else {
                return Err(Incomplete::Malformed);
            };
            let size = usize::from(u16::from_be_bytes(*size));
            let Some((unit, rest)) = rest.split_at_checked(size) else {
                return Err(Incomplete::Malformed);
            };
            if unit.is_empty() {
                return Err(Incomplete::Malformed);
            }
            units.push(unit);
            body = rest;
        }
        if units.is_empty() {
            return Err(Incomplete::Malformed);
        }
        Ok(units)
    }
}

impl FrameBuilder for H264Builder {
    fn opens(&self, payload: &[u8], uncertain: bool) -> Result<bool, Incomplete> {
        let Some(&header) = payload.first() else {
            return Err(Incomplete::Malformed);
        };
        if !uncertain {
            return Ok(true);
        }
        Ok(match header & TYPE {
            1..=23 => begins_access_unit(payload),
            STAP_A => Self::aggregated(payload.get(1..).unwrap_or_default())?
                .first()
                .is_some_and(|unit| begins_access_unit(unit)),
            FU_A => match payload.get(1..) {
                Some([fu_header, body @ ..]) if fu_header & FU_START != 0 => {
                    let mut first = vec![header & F_NRI | fu_header & TYPE];
                    first.extend_from_slice(body.get(..1).unwrap_or_default());
                    begins_access_unit(&first)
                }
                _ => false,
            },
            _ => false,
        })
    }

    fn begin(&mut self, uncertain: bool) {
        self.uncertain = uncertain;
        self.data.clear();
        self.fragment = None;
        self.info = H264FrameInfo::default();
        self.units = 0;
    }

    fn add(&mut self, payload: &[u8]) -> Result<(), Incomplete> {
        let Some((&header, body)) = payload.split_first() else {
            return Err(Incomplete::Malformed);
        };
        let kind = header & TYPE;
        // §5.8: the fragments of one NAL unit go in consecutive packets
        if self.fragment.is_some() && kind != FU_A {
            return Err(Incomplete::Malformed);
        }
        match kind {
            1..=23 => self.push_nal(payload),
            STAP_A => {
                for unit in Self::aggregated(body)? {
                    self.push_nal(unit);
                }
            }
            FU_A => {
                let Some((&fu_header, piece)) = body.split_first() else {
                    return Err(Incomplete::Malformed);
                };
                if !(1..=23).contains(&(fu_header & TYPE)) {
                    return Err(Incomplete::Malformed);
                }
                if fu_header & FU_START != 0 {
                    if self.fragment.is_some() {
                        return Err(Incomplete::Malformed);
                    }
                    self.fragment = Some(vec![header & F_NRI | fu_header & TYPE]);
                }
                let Some(fragment) = self.fragment.as_mut() else {
                    // a continuation whose start was never seen
                    return Err(Incomplete::NoStart);
                };
                fragment.extend_from_slice(piece);
                if fu_header & FU_END != 0
                    && let Some(whole) = self.fragment.take()
                {
                    self.push_nal(&whole);
                }
            }
            STAP_B | MTAP16 | MTAP24 | FU_B => return Err(Incomplete::Unsupported),
            // 0, 30 and 31 are reserved: "MUST be ignored by a receiver" (§5.4)
            _ => {}
        }
        Ok(())
    }

    fn finish(&mut self) -> Result<(Vec<u8>, bool, FrameInfo), Incomplete> {
        // a NAL unit whose last fragment never came, with nothing lost: the
        // sender ended the picture inside it
        if self.fragment.take().is_some() || self.units == 0 {
            return Err(Incomplete::Malformed);
        }
        if self.info.idr {
            // the slice of an IDR picture can begin an access unit, so nothing
            // else says that the packet with its parameter sets is missing
            if self.uncertain && !self.info.sps && !self.bare {
                return Err(Incomplete::NoStart);
            }
            self.bare = !self.info.sps;
        }
        Ok((
            core::mem::take(&mut self.data),
            self.info.idr,
            FrameInfo::H264(self.info),
        ))
    }
}

/// H.264 packets in sequence order in, access units out.
#[derive(Debug)]
pub struct H264Depacketizer {
    framer: Framer<H264Builder>,
}

impl Default for H264Depacketizer {
    fn default() -> Self {
        Self::new()
    }
}

impl H264Depacketizer {
    /// One with nothing taken yet, for a far end whose parameter sets are
    /// known out of band.
    #[must_use]
    pub const fn new() -> Self {
        Self::with_sets_known(true)
    }

    /// One with nothing taken yet. Unless the parameter sets are `known` out
    /// of band (RFC 6184 §8.1), a first keyframe without them, or one that
    /// follows a loss, is [`Incomplete::NoStart`]: they were in a packet that
    /// was lost or overtaken, and nothing decodes without them. A far end that
    /// is seen to send keyframes without is taken at its word from there on.
    #[must_use]
    pub const fn with_sets_known(known: bool) -> Self {
        Self {
            framer: Framer::new(H264Builder {
                data: Vec::new(),
                fragment: None,
                info: H264FrameInfo {
                    idr: false,
                    sps: false,
                    pps: false,
                },
                units: 0,
                uncertain: false,
                bare: known,
            }),
        }
    }
}

impl Depacketizer for H264Depacketizer {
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
    use super::{H264Packetizer, begins_access_unit, nal_units};
    use crate::video::{PacketizeError, VideoPayload};
    use sipral_core::sdp::video::PacketizationMode;

    fn mode1() -> H264Packetizer {
        H264Packetizer::new(PacketizationMode::NonInterleaved)
    }

    /// Figure 7 of §5.7.1: a STAP-A header, then each NAL unit behind its
    /// sixteen-bit size.
    #[test]
    fn small_units_are_aggregated_as_figure_7_draws_it() {
        let sps = [0x67, 0x42, 0xe0, 0x1f];
        let pps = [0x68, 0xce, 0x3c, 0x80];
        let out = mode1().packetize(&[&sps, &pps], 1200).unwrap();
        assert_eq!(
            out,
            [VideoPayload {
                data: vec![
                    0x78, 0x00, 0x04, 0x67, 0x42, 0xe0, 0x1f, 0x00, 0x04, 0x68, 0xce, 0x3c, 0x80
                ],
                marker: true,
            }]
        );
    }

    /// §5.7: the aggregate's F is set when any unit's is, its NRI is the
    /// largest of theirs.
    #[test]
    fn an_aggregate_takes_the_largest_nri_and_any_f() {
        let low = [0x06, 0x05]; // SEI, NRI 00
        let high = [0x65, 0x88]; // IDR slice, NRI 11
        let flagged = [0x81, 0x00]; // F set, type 1, NRI 00
        let out = mode1().packetize(&[&low, &high, &flagged], 1200).unwrap();
        assert_eq!(out[0].data[0], 0b1111_1000, "F, NRI 11, type 24");
    }

    /// Figure 14 of §5.8: FU indicator with the unit's F and NRI and type 28,
    /// FU header with S on the first, E on the last and the unit's type.
    #[test]
    fn a_large_unit_is_fragmented_as_figure_14_draws_it() {
        let mut idr = vec![0x65];
        idr.extend((0..20u8).map(|n| n.wrapping_mul(7)));
        let out = mode1().packetize(&[&idr], 9).unwrap();
        assert_eq!(out.len(), 3, "20 octets of body, 7 a packet");
        assert_eq!(out[0].data[..2], [0x7c, 0x85]);
        assert_eq!(out[1].data[..2], [0x7c, 0x05]);
        assert_eq!(out[2].data[..2], [0x7c, 0x45]);
        assert!(out.iter().all(|payload| payload.data.len() <= 9));
        assert_eq!(
            out.iter().map(|payload| payload.marker).collect::<Vec<_>>(),
            [false, false, true]
        );
        let body: Vec<u8> = out.iter().flat_map(|p| p.data[2..].to_vec()).collect();
        assert_eq!(body, idr[1..]);
    }

    #[test]
    fn mode_0_sends_one_unit_a_packet_and_never_splits_one() {
        let packetizer = H264Packetizer::new(PacketizationMode::SingleNalUnit);
        let sps = [0x67, 0x42];
        let slice = [0x65, 0x88, 0x84];
        let out = packetizer.packetize(&[&sps, &slice], 3).unwrap();
        assert_eq!(out.len(), 2);
        assert_eq!(out[0].data, sps);
        assert!(!out[0].marker && out[1].marker);
        assert_eq!(
            packetizer.packetize(&[&slice], 2),
            Err(PacketizeError::TooLarge { index: 0, len: 3 })
        );
    }

    #[test]
    fn what_is_not_a_nal_unit_or_cannot_fit_is_refused() {
        assert_eq!(
            mode1().packetize(&[], 1200),
            Err(PacketizeError::EmptyFrame)
        );
        for not in [&[][..], &[0x00, 1], &[0x7c, 0x85], &[0x78, 0, 1, 0x65]] {
            assert_eq!(
                mode1().packetize(&[not], 1200),
                Err(PacketizeError::NotANalUnit { index: 0 })
            );
        }
        assert_eq!(
            mode1().packetize(&[&[0x65, 1, 2, 3]], 2),
            Err(PacketizeError::BudgetTooSmall { budget: 2, need: 3 })
        );
        assert_eq!(
            H264Packetizer::new(PacketizationMode::Interleaved).packetize(&[&[0x65]], 100),
            Err(PacketizeError::UnsupportedMode)
        );
    }

    #[test]
    fn an_annex_b_stream_splits_on_three_and_four_octet_start_codes() {
        let stream = [
            0, 0, 0, 1, 0x67, 0x42, 0, 0, 1, 0x68, 0xce, 0, 0, 0, 0, 1, 0x65, 0x88, 0, 0,
        ];
        let units: Vec<&[u8]> = nal_units(&stream).collect();
        assert_eq!(units, [&[0x67, 0x42][..], &[0x68, 0xce], &[0x65, 0x88]]);
        assert_eq!(nal_units(&[1, 2, 3]).count(), 0);
        assert_eq!(nal_units(&[0, 0, 1]).count(), 0);
    }

    #[test]
    fn an_access_unit_begins_with_its_delimiter_its_sets_or_its_first_macroblock() {
        assert!(begins_access_unit(&[0x09, 0xf0]));
        assert!(begins_access_unit(&[0x67, 0x42]));
        assert!(begins_access_unit(&[0x06, 0x05]));
        // first_mb_in_slice = 0 is the bit 1
        assert!(begins_access_unit(&[0x65, 0x88]));
        assert!(begins_access_unit(&[0x41, 0x9a]));
        // first_mb_in_slice = 1 is 010
        assert!(!begins_access_unit(&[0x41, 0x40]));
        assert!(!begins_access_unit(&[0x41]));
        assert!(!begins_access_unit(&[0x7c, 0x85]));
    }
}
