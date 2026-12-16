// SPDX-License-Identifier: AGPL-3.0-only OR LicenseRef-Sipral-Commercial
// Copyright (c) 2026 Sipral

//! Feedback about pictures, behind the `video` feature: the Picture Loss
//! Indication (RFC 4585 §6.3.1) and the Full Intra Request (RFC 5104
//! §4.3.1), both payload-specific messages ([`PSFB`]), read through the
//! same common format as every other feedback message and written beside
//! the Generic NACK's builder.
//!
//! A PLI says pictures were lost and leaves the sender to decide what to do;
//! a FIR orders a decoder refresh point, and is for when a decoder has
//! nothing to start from at all. Each FIR entry carries a sequence number
//! per pair of requester and target so a repeat is told from a new request;
//! [`FirSequence`] keeps the requester's side of it and [`FirSeen`] the
//! target's.

use core::fmt;
use std::collections::HashMap;

use super::feedback::{COMMON_LEN, Common, FeedbackBuildError, FeedbackError, PSFB};
use crate::wire::{VERSION, put};

/// The FMT of a Picture Loss Indication inside a [`PSFB`] packet (§6.3.1).
pub const FMT_PLI: u8 = 1;
/// The FMT of a Full Intra Request inside a [`PSFB`] packet (RFC 5104
/// §4.3.1).
pub const FMT_FIR: u8 = 4;
/// Octets in one FIR entry: the target's SSRC, the sequence number and
/// twenty-four reserved bits (RFC 5104 §4.3.1.1).
const FIR_ENTRY_LEN: usize = 8;
/// What the RTCP length field counts in.
const WORD_LEN: usize = 4;
/// The most words the 16-bit length field can describe, header included.
const MAX_WORDS: usize = 1 << 16;

/// A Picture Loss Indication: "PLI does not require parameters", so the
/// two SSRCs are the whole of it (§6.3.1.2).
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub struct PictureLossIndication {
    /// Whoever sends it: this participant's own SSRC.
    pub sender_ssrc: u32,
    /// The source whose pictures were lost.
    pub media_ssrc: u32,
}

impl PictureLossIndication {
    /// Octets the packet takes: the common part and nothing more.
    #[must_use]
    pub const fn encoded_len(&self) -> usize {
        COMMON_LEN
    }

    /// Write the packet, "the length field MUST be 2", returning how many
    /// octets it took.
    ///
    /// # Errors
    /// [`FeedbackBuildError::Short`] when `out` is smaller than the packet.
    pub fn write(&self, out: &mut [u8]) -> Result<usize, FeedbackBuildError> {
        let need = self.encoded_len();
        let Some(out) = out.get_mut(..need) else {
            return Err(FeedbackBuildError::Short {
                need,
                got: out.len(),
            });
        };
        let mut at = put(out, 0, &[(VERSION << 6) | FMT_PLI, PSFB]);
        at = put(out, at, &2_u16.to_be_bytes());
        at = put(out, at, &self.sender_ssrc.to_be_bytes());
        Ok(put(out, at, &self.media_ssrc.to_be_bytes()))
    }
}

/// One FIR entry (RFC 5104 §4.3.1.1): the media sender asked for a decoder
/// refresh point, and the command's sequence number.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub struct FirEntry {
    /// The SSRC of the media sender asked.
    pub ssrc: u32,
    /// "Command sequence number": up by one, modulo 256, for each new
    /// command to this sender; the same for a repetition.
    pub sequence: u8,
}

/// A Full Intra Request as read off the wire.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct FullIntraRequest<'a> {
    sender_ssrc: u32,
    media_ssrc: u32,
    fci: &'a [u8],
}

impl<'a> FullIntraRequest<'a> {
    /// Whoever asks.
    #[must_use]
    pub const fn sender_ssrc(&self) -> u32 {
        self.sender_ssrc
    }

    /// The common header's media SSRC, which a FIR "is not used and SHALL
    /// be set to 0" (§4.3.1.2): read, for whoever wants to see it, and
    /// ignored by everything here.
    #[must_use]
    pub const fn media_ssrc(&self) -> u32 {
        self.media_ssrc
    }

    /// The entries, one per media sender asked; at least one.
    pub fn entries(&self) -> impl Iterator<Item = FirEntry> + use<'a> {
        self.fci
            .as_chunks::<FIR_ENTRY_LEN>()
            .0
            .iter()
            .map(|&[s0, s1, s2, s3, sequence, ..]| FirEntry {
                ssrc: u32::from_be_bytes([s0, s1, s2, s3]),
                sequence,
            })
    }

    /// The entry for `ssrc`, when the request names that sender.
    #[must_use]
    pub fn entry_for(&self, ssrc: u32) -> Option<FirEntry> {
        self.entries().find(|entry| entry.ssrc == ssrc)
    }
}

/// Writes one Full Intra Request (RFC 5104 §4.3.1).
#[derive(Clone, Copy, Debug)]
pub struct FullIntraRequestBuilder<'a> {
    /// Whoever asks: this participant's own SSRC.
    pub sender_ssrc: u32,
    /// One entry per media sender asked, at least one.
    pub entries: &'a [FirEntry],
}

impl FullIntraRequestBuilder<'_> {
    /// Octets [`FullIntraRequestBuilder::write`] needs: "2+2*N" words.
    #[must_use]
    pub fn encoded_len(&self) -> usize {
        self.entries
            .len()
            .saturating_mul(FIR_ENTRY_LEN)
            .saturating_add(COMMON_LEN)
    }

    /// Write the packet, the media SSRC of the common part zero as §4.3.1.2
    /// asks, returning how many octets it took.
    ///
    /// # Errors
    /// [`FeedbackBuildError`]: no entries, more than the length field can
    /// count, or a buffer too small.
    pub fn write(&self, out: &mut [u8]) -> Result<usize, FeedbackBuildError> {
        if self.entries.is_empty() {
            return Err(FeedbackBuildError::NoEntries);
        }
        let need = self.encoded_len();
        let words = need / WORD_LEN;
        if words > MAX_WORDS {
            return Err(FeedbackBuildError::TooManyEntries(self.entries.len()));
        }
        let Some(out) = out.get_mut(..need) else {
            return Err(FeedbackBuildError::Short {
                need,
                got: out.len(),
            });
        };
        let length = u16::try_from(words.saturating_sub(1)).unwrap_or(u16::MAX);
        let mut at = put(out, 0, &[(VERSION << 6) | FMT_FIR, PSFB]);
        at = put(out, at, &length.to_be_bytes());
        at = put(out, at, &self.sender_ssrc.to_be_bytes());
        at = put(out, at, &0_u32.to_be_bytes());
        for entry in self.entries {
            at = put(out, at, &entry.ssrc.to_be_bytes());
            at = put(out, at, &[entry.sequence, 0, 0, 0]);
        }
        Ok(at)
    }
}

/// A feedback message about pictures.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum PictureFeedback<'a> {
    /// Pictures were lost (RFC 4585 §6.3.1).
    Pli(PictureLossIndication),
    /// A decoder refresh point is ordered (RFC 5104 §4.3.1).
    Fir(FullIntraRequest<'a>),
}

impl<'a> PictureFeedback<'a> {
    /// Read one individual feedback packet; `Ok(None)` for feedback of any
    /// other kind, which is left to [`FeedbackPacket`](super::FeedbackPacket)
    /// or ignored.
    ///
    /// # Errors
    /// [`PictureError`]: the common part does not read, a PLI carries
    /// feedback control information, or a FIR's is empty or not a whole
    /// number of entries.
    pub fn parse(packet: &'a [u8]) -> Result<Option<Self>, PictureError> {
        let common = Common::parse(packet).map_err(PictureError::Feedback)?;
        if common.packet_type != PSFB {
            return Ok(None);
        }
        match common.fmt {
            FMT_PLI => {
                // "there MUST NOT be any Feedback Control Information"
                if !common.fci.is_empty() {
                    return Err(PictureError::PliLength(common.fci.len()));
                }
                Ok(Some(Self::Pli(PictureLossIndication {
                    sender_ssrc: common.sender_ssrc,
                    media_ssrc: common.media_ssrc,
                })))
            }
            FMT_FIR => {
                // "The FCI field MUST contain one or more FIR entries"
                if common.fci.is_empty() || !common.fci.len().is_multiple_of(FIR_ENTRY_LEN) {
                    return Err(PictureError::FirLength(common.fci.len()));
                }
                Ok(Some(Self::Fir(FullIntraRequest {
                    sender_ssrc: common.sender_ssrc,
                    media_ssrc: common.media_ssrc,
                    fci: common.fci,
                })))
            }
            _ => Ok(None),
        }
    }

    /// Whether the message asks `media_ssrc` for a picture that decodes on
    /// its own: a PLI about it, or a FIR with an entry for it.
    #[must_use]
    pub fn asks(&self, media_ssrc: u32) -> bool {
        match self {
            Self::Pli(pli) => pli.media_ssrc == media_ssrc,
            Self::Fir(fir) => fir.entry_for(media_ssrc).is_some(),
        }
    }
}

/// Why a picture feedback message was not accepted.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum PictureError {
    /// The common part of every feedback message did not read.
    Feedback(FeedbackError),
    /// A PLI with feedback control information after its SSRCs.
    PliLength(usize),
    /// A FIR whose FCI is empty or not a whole number of entries.
    FirLength(usize),
}

impl fmt::Display for PictureError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match *self {
            Self::Feedback(error) => write!(f, "{error}"),
            Self::PliLength(len) => write!(f, "a PLI with {len} octets of FCI"),
            Self::FirLength(len) => write!(f, "FIR FCI of {len} octets"),
        }
    }
}

impl core::error::Error for PictureError {}

/// The requester's side of the FIR sequence numbers: one per media sender,
/// "increased by 1 modulo 256 for each new command", the same for a
/// repetition (RFC 5104 §4.3.1.1). "The initial value is arbitrary"; the
/// caller gives it.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct FirSequence {
    initial: u8,
    last: HashMap<u32, u8>,
}

impl FirSequence {
    /// Numbering that starts at `initial` for every sender.
    #[must_use]
    pub fn new(initial: u8) -> Self {
        Self {
            initial,
            last: HashMap::new(),
        }
    }

    /// The entry for a new request to `ssrc`.
    pub fn request(&mut self, ssrc: u32) -> FirEntry {
        let sequence = self
            .last
            .get(&ssrc)
            .map_or(self.initial, |last| last.wrapping_add(1));
        self.last.insert(ssrc, sequence);
        FirEntry { ssrc, sequence }
    }

    /// The entry that repeats the last request to `ssrc`, when there was
    /// one: "A repetition SHALL NOT increase the sequence number."
    #[must_use]
    pub fn repeat(&self, ssrc: u32) -> Option<FirEntry> {
        self.last
            .get(&ssrc)
            .map(|&sequence| FirEntry { ssrc, sequence })
    }
}

/// The target's side: which FIR entries are new commands and which are a
/// requester repeating one already acted on. The sequence space is "unique
/// for each pairing of the SSRC of command source and the SSRC of the
/// command target" (RFC 5104 §4.3.1.1).
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct FirSeen {
    last: HashMap<(u32, u32), u8>,
}

impl FirSeen {
    /// Nothing seen yet.
    #[must_use]
    pub fn new() -> Self {
        Self::default()
    }

    /// Whether `entry`, from the requester `sender_ssrc`, is a new command
    /// to act on, remembering it either way. The first from a requester is
    /// new; after that, a number other than the last one is.
    ///
    /// At most [`FirSeen::PAIRINGS`] pairings are remembered: the requester
    /// names itself, and one naming a new SSRC in every packet would
    /// otherwise grow this for the whole call. Past it everything is
    /// forgotten, which costs one repeat taken as a new command, as RFC 5104
    /// §4.3.1.2 has a target do with a requester it does not know.
    pub fn is_new(&mut self, sender_ssrc: u32, entry: FirEntry) -> bool {
        let pairing = (sender_ssrc, entry.ssrc);
        if !self.last.contains_key(&pairing) && self.last.len() >= Self::PAIRINGS {
            self.last.clear();
        }
        self.last
            .insert(pairing, entry.sequence)
            .is_none_or(|last| last != entry.sequence)
    }

    /// The most requester and target pairings remembered at once.
    pub const PAIRINGS: usize = 64;

    /// Forget a requester, gone by BYE or silent past its timeout.
    pub fn forget(&mut self, sender_ssrc: u32) {
        self.last
            .retain(|&(requester, _), _| requester != sender_ssrc);
    }
}

#[cfg(test)]
mod tests {
    use super::{
        FirEntry, FirSeen, FirSequence, FullIntraRequestBuilder, PictureError, PictureFeedback,
        PictureLossIndication,
    };
    use crate::avpf::{FeedbackBuildError, FeedbackError, FeedbackPacket, PSFB};

    fn pli() -> Vec<u8> {
        let message = PictureLossIndication {
            sender_ssrc: 0x0102_0304,
            media_ssrc: 0x0a0b_0c0d,
        };
        let mut out = vec![0; message.encoded_len()];
        assert_eq!(message.write(&mut out), Ok(12));
        out
    }

    fn fir(entries: &[FirEntry]) -> Vec<u8> {
        let builder = FullIntraRequestBuilder {
            sender_ssrc: 0x0102_0304,
            entries,
        };
        let mut out = vec![0; builder.encoded_len()];
        assert_eq!(builder.write(&mut out), Ok(out.len()));
        out
    }

    /// §6.1's common format with FMT 1 and PT 206, "the length field MUST
    /// be 2".
    #[test]
    fn a_pli_is_twelve_octets_with_a_length_of_two() {
        assert_eq!(pli(), [0x81, 206, 0, 2, 1, 2, 3, 4, 0x0a, 0x0b, 0x0c, 0x0d]);
        let Ok(Some(PictureFeedback::Pli(read))) = PictureFeedback::parse(&pli()) else {
            panic!("a PLI");
        };
        assert_eq!(read.media_ssrc, 0x0a0b_0c0d);
        assert!(
            PictureFeedback::parse(&pli())
                .unwrap()
                .unwrap()
                .asks(0x0a0b_0c0d)
        );
        // and the audio reader still walks past it
        assert!(matches!(
            FeedbackPacket::parse(&pli()),
            Ok(FeedbackPacket::Other {
                packet_type: PSFB,
                fmt: 1,
                ..
            })
        ));
    }

    /// RFC 5104 §4.3.1.1: "2+2*N" words, media SSRC zero, each entry the
    /// target's SSRC, the sequence number and three zero octets.
    #[test]
    fn a_fir_carries_one_entry_per_target_and_a_zero_media_ssrc() {
        let entries = [
            FirEntry {
                ssrc: 0xaabb_ccdd,
                sequence: 7,
            },
            FirEntry {
                ssrc: 0x1122_3344,
                sequence: 255,
            },
        ];
        let bytes = fir(&entries);
        assert_eq!(
            bytes,
            [
                0x84, 206, 0, 6, 1, 2, 3, 4, 0, 0, 0, 0, 0xaa, 0xbb, 0xcc, 0xdd, 7, 0, 0, 0, 0x11,
                0x22, 0x33, 0x44, 255, 0, 0, 0
            ]
        );
        let Ok(Some(PictureFeedback::Fir(read))) = PictureFeedback::parse(&bytes) else {
            panic!("a FIR");
        };
        assert!(read.entries().eq(entries));
        assert_eq!(read.media_ssrc(), 0);
        assert_eq!(read.entry_for(0x1122_3344).map(|e| e.sequence), Some(255));
        assert_eq!(read.entry_for(5), None);
    }

    #[test]
    fn the_reserved_bits_of_a_fir_entry_are_ignored_on_reception() {
        let mut bytes = fir(&[FirEntry {
            ssrc: 9,
            sequence: 1,
        }]);
        bytes[17..20].copy_from_slice(&[0xff, 0xff, 0xff]);
        let Ok(Some(PictureFeedback::Fir(read))) = PictureFeedback::parse(&bytes) else {
            panic!("a FIR");
        };
        assert_eq!(
            read.entries().collect::<Vec<_>>(),
            [FirEntry {
                ssrc: 9,
                sequence: 1
            }]
        );
    }

    #[test]
    fn a_pli_with_fci_or_a_fir_without_whole_entries_is_refused() {
        let mut long_pli = pli();
        long_pli[3] = 3;
        long_pli.extend_from_slice(&[0; 4]);
        assert_eq!(
            PictureFeedback::parse(&long_pli),
            Err(PictureError::PliLength(4))
        );
        let mut empty_fir = pli();
        empty_fir[0] = 0x84;
        assert_eq!(
            PictureFeedback::parse(&empty_fir),
            Err(PictureError::FirLength(0))
        );
        let mut half = fir(&[FirEntry {
            ssrc: 1,
            sequence: 1,
        }]);
        half.truncate(16);
        half[3] = 3;
        assert_eq!(
            PictureFeedback::parse(&half),
            Err(PictureError::FirLength(4))
        );
        assert_eq!(
            PictureFeedback::parse(&[0x81, 206, 0]),
            Err(PictureError::Feedback(FeedbackError::TooShort { got: 3 }))
        );
    }

    #[test]
    fn other_feedback_is_not_about_pictures() {
        // a Generic NACK, and an SLI (PSFB FMT 2)
        let nack = [0x81, 205, 0, 3, 0, 0, 0, 1, 0, 0, 0, 2, 0, 10, 0, 0];
        assert_eq!(PictureFeedback::parse(&nack), Ok(None));
        let sli = [0x82, 206, 0, 3, 0, 0, 0, 1, 0, 0, 0, 2, 0, 0, 0, 0];
        assert_eq!(PictureFeedback::parse(&sli), Ok(None));
    }

    #[test]
    fn a_fir_needs_an_entry_and_room() {
        let builder = FullIntraRequestBuilder {
            sender_ssrc: 1,
            entries: &[],
        };
        assert_eq!(
            builder.write(&mut [0; 64]),
            Err(FeedbackBuildError::NoEntries)
        );
        let one = [FirEntry {
            ssrc: 1,
            sequence: 0,
        }];
        let builder = FullIntraRequestBuilder {
            sender_ssrc: 1,
            entries: &one,
        };
        assert_eq!(
            builder.write(&mut [0; 19]),
            Err(FeedbackBuildError::Short { need: 20, got: 19 })
        );
        let message = PictureLossIndication {
            sender_ssrc: 1,
            media_ssrc: 2,
        };
        assert_eq!(
            message.write(&mut [0; 11]),
            Err(FeedbackBuildError::Short { need: 12, got: 11 })
        );
    }

    /// RFC 5104 §4.3.1.1: up by one for a new command, modulo 256, the same
    /// for a repeat, one space per pair of requester and target.
    #[test]
    fn the_fir_sequence_counts_per_target_and_repeats_unchanged() {
        let mut ours = FirSequence::new(254);
        assert_eq!(ours.repeat(1), None);
        assert_eq!(ours.request(1).sequence, 254);
        assert_eq!(ours.request(1).sequence, 255);
        assert_eq!(ours.repeat(1).map(|e| e.sequence), Some(255));
        assert_eq!(ours.request(1).sequence, 0);
        assert_eq!(ours.request(2).sequence, 254);

        let mut theirs = FirSeen::new();
        let first = FirEntry {
            ssrc: 7,
            sequence: 3,
        };
        assert!(theirs.is_new(100, first));
        assert!(!theirs.is_new(100, first), "a repetition");
        assert!(theirs.is_new(200, first), "another requester's space");
        assert!(theirs.is_new(
            100,
            FirEntry {
                ssrc: 7,
                sequence: 4
            }
        ));
    }

    /// A requester naming a new SSRC in every packet does not grow the
    /// memory of what was seen for the whole call; one forgotten is new again.
    #[test]
    fn what_a_target_remembers_of_its_requesters_is_bounded() {
        let mut theirs = FirSeen::new();
        let entry = FirEntry {
            ssrc: 7,
            sequence: 3,
        };
        for requester in 0..100_000_u32 {
            assert!(theirs.is_new(requester, entry));
        }
        assert!(theirs.last.len() <= FirSeen::PAIRINGS);

        let mut theirs = FirSeen::new();
        assert!(theirs.is_new(100, entry));
        assert!(!theirs.is_new(100, entry));
        theirs.forget(100);
        assert!(
            theirs.is_new(100, entry),
            "a forgotten requester starts afresh"
        );
    }
}
