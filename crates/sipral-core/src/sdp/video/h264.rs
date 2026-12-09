// SPDX-License-Identifier: AGPL-3.0-only OR LicenseRef-Sipral-Commercial
// Copyright (c) 2026 Sipral

//! H.264 in a session description: the `a=fmtp` parameters of RFC 6184 §8.1
//! that decide whether two ends can exchange a stream, and the offer/answer
//! rules of §8.2.2 that settle the level each direction is sent at.
//!
//! Two parameters name a configuration, `profile-level-id` and
//! `packetization-mode`, and an answerer keeps both or drops the payload
//! type; only the level part of `profile-level-id` may change (§8.2.2).
//! Everything else here is a receiver's capability or the sender's own
//! parameter sets, carried through as written.

use core::cmp::Ordering;
use core::fmt::{self, Write as _};

use super::parameters;
use crate::sdp::crypto::{base64_decode, base64_encode};

/// The media subtype, as written in `a=rtpmap` (§8.2.1).
pub const H264: &str = "H264";

/// `profile_idc` of the Baseline, Main and Extended profiles: the three in
/// which Level 1b is written as `level_idc` 11 with `constraint_set3_flag`
/// (§8.1).
const ONE_B_BY_FLAG: [u8; 3] = [0x42, 0x4d, 0x58];
/// Bit 4 of `profile-iop`, `constraint_set3_flag`.
const CONSTRAINT_SET3: u8 = 0x10;
/// The `level_idc` other profiles write Level 1b as (§8.1, the note under
/// §8.2.2).
const ONE_B_IDC: u8 = 9;
/// The `level_idc` Level 1b shares with Level 1.1 in the three profiles above.
const ONE_ONE_IDC: u8 = 11;

/// One H.264 level. Every level but 1b is its `level_idc` divided by ten;
/// 1b sits between Level 1 and Level 1.1 and is signalled ad hoc, which is
/// why this is not a bare number (§8.1).
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub struct Level {
    /// Twice the `level_idc`, plus one for 1b: an order in which 1b falls
    /// between 10 and 11.
    rank: u16,
}

impl Level {
    /// Level 1b.
    pub const ONE_B: Self = Self { rank: 21 };

    /// The level a `level_idc` names on its own, outside the three profiles
    /// that write 1b with a flag: 9 is 1b, anything else is itself.
    #[must_use]
    pub fn from_idc(level_idc: u8) -> Self {
        if level_idc == ONE_B_IDC {
            Self::ONE_B
        } else {
            Self {
                rank: u16::from(level_idc) * 2,
            }
        }
    }

    /// Whether this is Level 1b.
    #[must_use]
    pub const fn is_one_b(self) -> bool {
        self.rank == Self::ONE_B.rank
    }

    /// The `level_idc` of any level but 1b; `None` for 1b, whose octet
    /// depends on the profile.
    #[must_use]
    pub fn idc(self) -> Option<u8> {
        if self.is_one_b() {
            None
        } else {
            u8::try_from(self.rank / 2).ok()
        }
    }
}

impl Ord for Level {
    fn cmp(&self, other: &Self) -> Ordering {
        self.rank.cmp(&other.rank)
    }
}

impl PartialOrd for Level {
    fn partial_cmp(&self, other: &Self) -> Option<Ordering> {
        Some(self.cmp(other))
    }
}

impl fmt::Display for Level {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self.idc() {
            None => f.write_str("1b"),
            Some(idc) => write!(f, "{}.{}", idc / 10, idc % 10),
        }
    }
}

/// The sub-profiles of Table 5 in §8.1: each a set of coding tools, which
/// more than one pair of `profile_idc` and `profile-iop` can name.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub enum Profile {
    /// Constrained Baseline (CB).
    ConstrainedBaseline,
    /// Baseline (B).
    Baseline,
    /// Main (M).
    Main,
    /// Extended (E).
    Extended,
    /// High (H).
    High,
    /// High 10 (H10).
    High10,
    /// High 4:2:2 (H42).
    High422,
    /// High 4:4:4 Predictive (H44).
    High444,
    /// High 10 Intra (H10I).
    High10Intra,
    /// High 4:2:2 Intra (H42I).
    High422Intra,
    /// High 4:4:4 Intra (H44I).
    High444Intra,
    /// CAVLC 4:4:4 Intra (C44I).
    Cavlc444Intra,
}

/// Table 5 as data: a `profile_idc`, the bits of `profile-iop` the table
/// fixes (a mask) and their values, and the sub-profile they name. Read top
/// to bottom; the first row that matches wins, which is why the
/// Constrained Baseline rows come before the Baseline ones.
const TABLE_5: [(u8, u8, u8, Profile); 15] = [
    (0x42, 0b0100_1111, 0b0100_0000, Profile::ConstrainedBaseline),
    (0x4d, 0b1000_1111, 0b1000_0000, Profile::ConstrainedBaseline),
    (0x58, 0b1100_1111, 0b1100_0000, Profile::ConstrainedBaseline),
    (0x42, 0b0100_1111, 0b0000_0000, Profile::Baseline),
    (0x58, 0b1100_1111, 0b1000_0000, Profile::Baseline),
    (0x4d, 0b1010_1111, 0b0000_0000, Profile::Main),
    (0x58, 0b1100_1111, 0b0000_0000, Profile::Extended),
    (0x64, 0b1111_1111, 0b0000_0000, Profile::High),
    (0x6e, 0b1111_1111, 0b0000_0000, Profile::High10),
    (0x7a, 0b1111_1111, 0b0000_0000, Profile::High422),
    (0xf4, 0b1111_1111, 0b0000_0000, Profile::High444),
    (0x6e, 0b1111_1111, 0b0001_0000, Profile::High10Intra),
    (0x7a, 0b1111_1111, 0b0001_0000, Profile::High422Intra),
    (0xf4, 0b1111_1111, 0b0001_0000, Profile::High444Intra),
    (0x2c, 0b1111_1111, 0b0001_0000, Profile::Cavlc444Intra),
];

/// The three octets of `profile-level-id` (§8.1): `profile_idc`,
/// `profile-iop` and `level_idc`.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub struct ProfileLevelId {
    /// The profile, as the sequence parameter set names it.
    pub profile_idc: u8,
    /// `constraint_set0_flag` to `constraint_set5_flag` and two reserved
    /// bits, most significant first.
    pub profile_iop: u8,
    /// The level, ten times its number, except for 1b.
    pub level_idc: u8,
}

impl ProfileLevelId {
    /// What is inferred when no `profile-level-id` is written: "the
    /// Baseline profile, without additional constraints at Level 1" (§8.1).
    pub const DEFAULT: Self = Self {
        profile_idc: 0x42,
        profile_iop: 0x00,
        level_idc: 10,
    };

    /// Constrained Baseline at Level 3.1, `42e01f`: what a softphone with a
    /// hardware encoder can promise both ways.
    pub const CONSTRAINED_BASELINE_3_1: Self = Self {
        profile_idc: 0x42,
        profile_iop: 0xe0,
        level_idc: 31,
    };

    /// Read the six hexadecimal digits of the parameter's value, in either
    /// case (base16, RFC 4648 §8).
    #[must_use]
    pub fn parse(value: &str) -> Option<Self> {
        let [profile_idc, profile_iop, level_idc] = hex_octets::<3>(value)?;
        Some(Self {
            profile_idc,
            profile_iop,
            level_idc,
        })
    }

    /// Whether the profile writes 1b as `level_idc` 11 with a flag.
    fn one_b_by_flag(self) -> bool {
        ONE_B_BY_FLAG.contains(&self.profile_idc)
    }

    /// The default level (§8.1). In the Baseline, Main and Extended profiles
    /// `level_idc` 11 with `constraint_set3_flag` set is Level 1b.
    #[must_use]
    pub fn level(self) -> Level {
        if self.one_b_by_flag()
            && self.level_idc == ONE_ONE_IDC
            && self.profile_iop & CONSTRAINT_SET3 != 0
        {
            Level::ONE_B
        } else {
            Level::from_idc(self.level_idc)
        }
    }

    /// The same profile at another level: the one part an answer may change
    /// (§8.2.2). Where the flag is part of the level, it is set for 1b and
    /// cleared for anything else.
    #[must_use]
    pub fn with_level(self, level: Level) -> Self {
        let mut out = self;
        if self.one_b_by_flag() {
            out.profile_iop &= !CONSTRAINT_SET3;
            match level.idc() {
                None => {
                    out.level_idc = ONE_ONE_IDC;
                    out.profile_iop |= CONSTRAINT_SET3;
                }
                Some(idc) => out.level_idc = idc,
            }
        } else {
            out.level_idc = level.idc().unwrap_or(ONE_B_IDC);
        }
        out
    }

    /// The sub-profile of Table 5 these octets name, `None` for a pair the
    /// table does not list (Constrained High, `640c`, is one).
    #[must_use]
    pub fn profile(self) -> Option<Profile> {
        TABLE_5
            .iter()
            .find(|(idc, mask, bits, _)| {
                *idc == self.profile_idc && self.profile_iop & mask == *bits
            })
            .map(|&(_, _, _, profile)| profile)
    }

    /// Whether two values name the same sub-profile, levels aside: the
    /// same row of Table 5, or for a pair the table does not list, the same
    /// two octets (with the level's flag left out where it is the level's).
    #[must_use]
    pub fn same_profile(self, other: Self) -> bool {
        match (self.profile(), other.profile()) {
            (Some(left), Some(right)) => left == right,
            (None, None) => {
                let iop = |id: Self| {
                    if id.one_b_by_flag() {
                        id.profile_iop & !CONSTRAINT_SET3
                    } else {
                        id.profile_iop
                    }
                };
                self.profile_idc == other.profile_idc && iop(self) == iop(other)
            }
            _ => false,
        }
    }
}

impl fmt::Display for ProfileLevelId {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(
            f,
            "{:02x}{:02x}{:02x}",
            self.profile_idc, self.profile_iop, self.level_idc
        )
    }
}

/// Which payload structures a stream may use (§5.4, §6).
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Hash)]
pub enum PacketizationMode {
    /// 0, or the parameter absent: one NAL unit per packet (§6.2). Every
    /// receiver supports it.
    #[default]
    SingleNalUnit,
    /// 1: single NAL unit packets, STAP-A and FU-A, in decoding order
    /// (§6.3).
    NonInterleaved,
    /// 2: STAP-B, MTAPs and FUs, out of decoding order (§6.4). Read so that
    /// it can be declined; this stack does not send or receive it.
    Interleaved,
}

impl PacketizationMode {
    /// The value written in `a=fmtp`.
    #[must_use]
    pub const fn value(self) -> u8 {
        match self {
            Self::SingleNalUnit => 0,
            Self::NonInterleaved => 1,
            Self::Interleaved => 2,
        }
    }

    /// Read the value: "an integer in the range of 0 to 2, inclusive".
    #[must_use]
    pub fn from_value(value: &str) -> Option<Self> {
        Some(match value {
            "0" => Self::SingleNalUnit,
            "1" => Self::NonInterleaved,
            "2" => Self::Interleaved,
            _ => return None,
        })
    }
}

/// The parameters of one H.264 payload type that decide the negotiation,
/// and the sender's parameter sets (§8.1). The rest of an `a=fmtp` line
/// is receiver capability this stack does not act on, and an answer
/// written from this does not repeat it.
#[derive(Clone, Debug, PartialEq, Eq)]
#[non_exhaustive]
pub struct H264Format {
    /// The sub-profile and the default level.
    pub profile_level_id: ProfileLevelId,
    /// Which payload structures are used.
    pub packetization_mode: PacketizationMode,
    /// `level-asymmetry-allowed=1`: each direction may run at the level its
    /// receiver supports (§8.2.2).
    pub level_asymmetry_allowed: bool,
    /// `max-recv-level`: a receiving level above the default one, when
    /// written.
    pub max_recv_level: Option<Level>,
    /// `sprop-parameter-sets`, as written: base64 parameter set NAL units,
    /// comma-separated, that the writer will send with.
    pub sprop_parameter_sets: Option<String>,
    /// `in-band-parameter-sets=1`: the writer ignores parameter sets out of
    /// band, so a sender must put them in the stream.
    pub in_band_parameter_sets: bool,
}

impl Default for H264Format {
    fn default() -> Self {
        Self::new(ProfileLevelId::DEFAULT, PacketizationMode::SingleNalUnit)
    }
}

impl H264Format {
    /// A configuration with nothing but its two defining parameters.
    #[must_use]
    pub const fn new(
        profile_level_id: ProfileLevelId,
        packetization_mode: PacketizationMode,
    ) -> Self {
        Self {
            profile_level_id,
            packetization_mode,
            level_asymmetry_allowed: false,
            max_recv_level: None,
            sprop_parameter_sets: None,
            in_band_parameter_sets: false,
        }
    }

    /// The same, saying whether the levels of the two directions may differ.
    #[must_use]
    pub const fn with_level_asymmetry(mut self, allowed: bool) -> Self {
        self.level_asymmetry_allowed = allowed;
        self
    }

    /// The same, with the parameter sets this end sends written out of band.
    #[must_use]
    pub fn with_parameter_sets(mut self, sets: &[&[u8]]) -> Self {
        let encoded: Vec<String> = sets.iter().map(|set| base64_encode(set)).collect();
        self.sprop_parameter_sets = (!encoded.is_empty()).then(|| encoded.join(","));
        self
    }

    /// Read the parameters of an `a=fmtp` line, or the defaults when there is
    /// none. `None` when a defining parameter is malformed: a payload type
    /// whose configuration cannot be read cannot be matched either.
    /// Parameters RFC 6184 does not define are ignored (§8.2).
    #[must_use]
    pub fn parse(fmtp: Option<&str>) -> Option<Self> {
        let mut out = Self::default();
        for (name, value) in parameters(fmtp.unwrap_or_default()) {
            if name.eq_ignore_ascii_case("profile-level-id") {
                out.profile_level_id = ProfileLevelId::parse(value)?;
            } else if name.eq_ignore_ascii_case("packetization-mode") {
                out.packetization_mode = PacketizationMode::from_value(value)?;
            } else if name.eq_ignore_ascii_case("level-asymmetry-allowed") {
                out.level_asymmetry_allowed = value == "1";
            } else if name.eq_ignore_ascii_case("max-recv-level") {
                out.max_recv_level = hex_octets::<2>(value).map(|[iop, idc]| {
                    if (idc == ONE_ONE_IDC && iop & CONSTRAINT_SET3 != 0) || idc == ONE_B_IDC {
                        Level::ONE_B
                    } else {
                        Level::from_idc(idc)
                    }
                });
            } else if name.eq_ignore_ascii_case("sprop-parameter-sets") {
                out.sprop_parameter_sets = (!value.is_empty()).then(|| value.to_owned());
            } else if name.eq_ignore_ascii_case("in-band-parameter-sets") {
                out.in_band_parameter_sets = value == "1";
            }
        }
        Some(out)
    }

    /// The `a=fmtp` value: the configuration always, the rest when set.
    #[must_use]
    pub fn to_fmtp(&self) -> String {
        let mut out = format!(
            "profile-level-id={};packetization-mode={}",
            self.profile_level_id,
            self.packetization_mode.value()
        );
        if self.level_asymmetry_allowed {
            out.push_str(";level-asymmetry-allowed=1");
        }
        if let Some(level) = self.max_recv_level {
            let max = self.profile_level_id.with_level(level);
            let _ = write!(
                out,
                ";max-recv-level={:02x}{:02x}",
                max.profile_iop, max.level_idc
            );
        }
        if self.in_band_parameter_sets {
            out.push_str(";in-band-parameter-sets=1");
        }
        if let Some(sets) = &self.sprop_parameter_sets {
            out.push_str(";sprop-parameter-sets=");
            out.push_str(sets);
        }
        out
    }

    /// The highest level this end receives at: `max-recv-level` when it is
    /// written and higher, the default level otherwise (§8.2.2).
    #[must_use]
    pub fn receive_level(&self) -> Level {
        let default = self.profile_level_id.level();
        self.max_recv_level.map_or(default, |max| max.max(default))
    }

    /// The parameter set NAL units of `sprop-parameter-sets`, decoded;
    /// `None` when there are none or one is not base64.
    #[must_use]
    pub fn parameter_sets(&self) -> Option<Vec<Vec<u8>>> {
        decode_sets(self.sprop_parameter_sets.as_deref()?)
    }

    /// Whether `other` is the same configuration: the packetization mode and
    /// the sub-profile, levels aside (§8.2.2).
    #[must_use]
    pub fn same_configuration(&self, other: &Self) -> bool {
        self.packetization_mode == other.packetization_mode
            && self.profile_level_id.same_profile(other.profile_level_id)
    }

    /// The answer this end, configured as `self`, gives to an offered
    /// configuration; `None` when it cannot take it (§8.2.2).
    ///
    /// The configuration is the offer's, octet for octet, but for the level:
    /// with `level-asymmetry-allowed` on both sides the answer names the
    /// highest level this end receives, and otherwise the lower of that and
    /// the offer's, since "level upgrade is not allowed". The parameter sets
    /// are this end's, unless the offer said it takes none out of band.
    #[must_use]
    pub fn answer_to(&self, offered: &Self) -> Option<Self> {
        if !self.same_configuration(offered)
            || self.packetization_mode == PacketizationMode::Interleaved
        {
            return None;
        }
        let ours = self.receive_level();
        let level = if self.level_asymmetry_allowed && offered.level_asymmetry_allowed {
            ours
        } else {
            ours.min(offered.profile_level_id.level())
        };
        Some(Self {
            profile_level_id: offered.profile_level_id.with_level(level),
            packetization_mode: offered.packetization_mode,
            level_asymmetry_allowed: self.level_asymmetry_allowed,
            max_recv_level: None,
            sprop_parameter_sets: self
                .sprop_parameter_sets
                .clone()
                .filter(|_| !offered.in_band_parameter_sets),
            in_band_parameter_sets: self.in_band_parameter_sets,
        })
    }

    /// What this end, having written `self`, agreed with a peer that wrote
    /// `theirs` for the same payload type, whichever of the two was the
    /// offer; `None` when the configurations differ (§8.2.2).
    #[must_use]
    pub fn agree(&self, theirs: &Self) -> Option<H264Agreement> {
        if !self.same_configuration(theirs)
            || self.packetization_mode == PacketizationMode::Interleaved
        {
            return None;
        }
        let (send_level, receive_level) =
            if self.level_asymmetry_allowed && theirs.level_asymmetry_allowed {
                (theirs.receive_level(), self.receive_level())
            } else {
                let common = self
                    .profile_level_id
                    .level()
                    .min(theirs.profile_level_id.level());
                (common, common)
            };
        // §8.2.2: out-of-band sets are for the level they were written at,
        // and only when the receiver takes them out of band at all
        let remote_parameter_sets = theirs
            .sprop_parameter_sets
            .clone()
            .filter(|_| !self.in_band_parameter_sets)
            .filter(|_| theirs.profile_level_id.level() == receive_level);
        let send_in_band = theirs.in_band_parameter_sets
            || self.sprop_parameter_sets.is_none()
            || send_level != self.profile_level_id.level();
        Some(H264Agreement {
            packetization_mode: self.packetization_mode,
            profile_level_id: theirs.profile_level_id,
            send_level,
            receive_level,
            remote_parameter_sets,
            send_in_band,
        })
    }
}

/// What two ends agreed for one H.264 payload type.
#[derive(Clone, Debug, PartialEq, Eq)]
#[non_exhaustive]
pub struct H264Agreement {
    /// The payload structures both ends use.
    pub packetization_mode: PacketizationMode,
    /// The peer's `profile-level-id`, whose profile both ends share.
    pub profile_level_id: ProfileLevelId,
    /// The highest level this end may send at.
    pub send_level: Level,
    /// The highest level the peer may send at.
    pub receive_level: Level,
    /// The peer's `sprop-parameter-sets`, when the decoder of what it sends
    /// is to use them: only at the level they were written for (§8.2.2).
    pub remote_parameter_sets: Option<String>,
    /// Whether this end has to put its parameter sets in the stream: the
    /// peer asked for it, this end wrote none out of band, or it sends at a
    /// level other than the one it wrote them for.
    pub send_in_band: bool,
}

impl H264Agreement {
    /// The peer's parameter set NAL units, decoded.
    #[must_use]
    pub fn remote_parameter_sets(&self) -> Option<Vec<Vec<u8>>> {
        decode_sets(self.remote_parameter_sets.as_deref()?)
    }
}

/// `sprop-parameter-sets`: base64 NAL units separated by commas.
fn decode_sets(value: &str) -> Option<Vec<Vec<u8>>> {
    value
        .split(',')
        .map(|set| {
            let decoded = base64_decode(set.trim())?;
            (!decoded.is_empty()).then(|| decoded.take())
        })
        .collect()
}

/// `N` octets written as `2N` hexadecimal digits, either case.
fn hex_octets<const N: usize>(value: &str) -> Option<[u8; N]> {
    let digits = value.as_bytes();
    if digits.len() != N * 2 {
        return None;
    }
    let mut out = [0_u8; N];
    for (octet, &[high, low]) in out.iter_mut().zip(digits.as_chunks::<2>().0) {
        *octet = nibble(high)? << 4 | nibble(low)?;
    }
    Some(out)
}

/// One hexadecimal digit's value.
fn nibble(digit: u8) -> Option<u8> {
    char::from(digit)
        .to_digit(16)
        .and_then(|value| u8::try_from(value).ok())
}

#[cfg(test)]
mod tests {
    use super::{H264Format, Level, PacketizationMode, Profile, ProfileLevelId};

    fn id(text: &str) -> ProfileLevelId {
        ProfileLevelId::parse(text).unwrap()
    }

    fn fmtp(text: &str) -> H264Format {
        H264Format::parse(Some(text)).unwrap()
    }

    #[test]
    fn the_three_octets_are_read_in_either_case_and_nothing_else_is() {
        assert_eq!(
            id("42A01E"),
            ProfileLevelId {
                profile_idc: 0x42,
                profile_iop: 0xa0,
                level_idc: 30
            }
        );
        assert_eq!(id("42a01e"), id("42A01E"));
        for bad in ["42A01", "42A01E0", "42A0 E", "+2A01E", "", "zzzzzz"] {
            assert_eq!(ProfileLevelId::parse(bad), None, "{bad}");
        }
        assert_eq!(id("42e01f").to_string(), "42e01f");
    }

    #[test]
    fn every_row_of_table_5_names_its_sub_profile() {
        for (text, profile) in [
            ("42400a", Profile::ConstrainedBaseline),
            ("42e01f", Profile::ConstrainedBaseline),
            ("4d800a", Profile::ConstrainedBaseline),
            ("58c00a", Profile::ConstrainedBaseline),
            ("42000a", Profile::Baseline),
            ("42a01e", Profile::Baseline),
            ("42101e", Profile::Baseline),
            ("58800a", Profile::Baseline),
            ("4d001f", Profile::Main),
            ("4d401f", Profile::Main),
            ("58000a", Profile::Extended),
            ("64001f", Profile::High),
            ("6e001f", Profile::High10),
            ("7a001f", Profile::High422),
            ("f4001f", Profile::High444),
            ("6e101f", Profile::High10Intra),
            ("7a101f", Profile::High422Intra),
            ("f4101f", Profile::High444Intra),
            ("2c101f", Profile::Cavlc444Intra),
        ] {
            assert_eq!(id(text).profile(), Some(profile), "{text}");
        }
        // Main with constraint_set2 is not a row of the table, nor is
        // Constrained High
        assert_eq!(id("4d201f").profile(), None);
        assert_eq!(id("640c1f").profile(), None);
    }

    #[test]
    fn the_equivalent_pairs_of_table_5_are_one_profile_at_any_level() {
        // §8.1: Extended with 11xx0000 is Baseline with x1xx0000
        assert!(id("58c00a").same_profile(id("42e01f")));
        assert!(id("4d8028").same_profile(id("42400a")));
        assert!(!id("42001f").same_profile(id("42e01f")));
        assert!(!id("4d001f").same_profile(id("64001f")));
        // a pair outside the table matches only itself
        assert!(id("640c1f").same_profile(id("640c28")));
        assert!(!id("640c1f").same_profile(id("64001f")));
    }

    #[test]
    fn level_1b_is_a_flag_in_three_profiles_and_9_in_the_rest() {
        // §8.1: profile_idc 66, 77 or 88 with level_idc 11 and bit 4 set
        assert_eq!(id("42B00B").level(), Level::ONE_B);
        assert_eq!(id("42A00B").level(), Level::from_idc(11));
        assert_eq!(id("4d100b").level(), Level::ONE_B);
        assert_eq!(id("640009").level(), Level::ONE_B);
        // the flag means nothing in High
        assert_eq!(id("64100b").level(), Level::from_idc(11));
        assert!(Level::from_idc(10) < Level::ONE_B);
        assert!(Level::ONE_B < Level::from_idc(11));
        assert_eq!(Level::ONE_B.to_string(), "1b");
        assert_eq!(Level::from_idc(31).to_string(), "3.1");
    }

    #[test]
    fn a_new_level_keeps_the_profile_and_sets_the_flag_only_for_1b() {
        // the RFC's own pair, §8.3: 42A00B accepted at 1b is 42B00B
        assert_eq!(id("42A00B").with_level(Level::ONE_B), id("42B00B"));
        assert_eq!(id("42B00B").with_level(Level::from_idc(10)), id("42A00A"));
        assert_eq!(id("42A01E").with_level(Level::from_idc(20)), id("42A014"));
        assert_eq!(id("64001f").with_level(Level::ONE_B), id("640009"));
    }

    #[test]
    fn no_parameters_at_all_is_baseline_level_1_single_nal() {
        let read = H264Format::parse(None).unwrap();
        assert_eq!(read.profile_level_id, ProfileLevelId::DEFAULT);
        assert_eq!(read.profile_level_id.profile(), Some(Profile::Baseline));
        assert_eq!(read.packetization_mode, PacketizationMode::SingleNalUnit);
        assert!(!read.level_asymmetry_allowed);
    }

    #[test]
    fn the_parameters_are_read_with_spaces_any_case_and_unknown_ones_ignored() {
        // the shape of §8.2.1's example, with the RFC's spaces after semicolons
        let read = fmtp(
            "profile-level-id=42A01E; packetization-mode=1; \
             sprop-parameter-sets=Z0IACpZTBYmI,aMljiA==; max-rcmd-nalu-size=3980",
        );
        assert_eq!(read.profile_level_id, id("42a01e"));
        assert_eq!(read.packetization_mode, PacketizationMode::NonInterleaved);
        assert_eq!(
            read.sprop_parameter_sets.as_deref(),
            Some("Z0IACpZTBYmI,aMljiA==")
        );
        let sets = read.parameter_sets().unwrap();
        assert_eq!(sets.len(), 2);
        assert_eq!(sets[0][0] & 0x1f, 7, "a sequence parameter set");
        assert_eq!(sets[1][0] & 0x1f, 8, "a picture parameter set");
        let shouted = fmtp("PROFILE-LEVEL-ID=42e01f;Packetization-Mode=1");
        assert_eq!(shouted.profile_level_id, id("42e01f"));
        assert_eq!(
            shouted.packetization_mode,
            PacketizationMode::NonInterleaved
        );
    }

    #[test]
    fn a_configuration_that_cannot_be_read_is_not_a_configuration() {
        assert_eq!(H264Format::parse(Some("packetization-mode=3")), None);
        assert_eq!(H264Format::parse(Some("profile-level-id=42e0")), None);
        // a capability that cannot be read is only ignored
        assert!(H264Format::parse(Some("max-mbps=lots")).is_some());
    }

    #[test]
    fn what_is_written_reads_back() {
        let ours = H264Format::new(id("42e01f"), PacketizationMode::NonInterleaved)
            .with_level_asymmetry(true)
            .with_parameter_sets(&[&[0x67, 0x42, 0xe0, 0x1f], &[0x68, 0xce, 0x3c, 0x80]]);
        let written = ours.to_fmtp();
        assert_eq!(
            written,
            "profile-level-id=42e01f;packetization-mode=1;level-asymmetry-allowed=1;\
             sprop-parameter-sets=Z0LgHw==,aM48gA=="
        );
        assert_eq!(H264Format::parse(Some(&written)), Some(ours));
        let mut higher = H264Format::new(id("42e01f"), PacketizationMode::NonInterleaved);
        higher.max_recv_level = Some(Level::from_idc(40));
        assert_eq!(H264Format::parse(Some(&higher.to_fmtp())), Some(higher));
    }

    #[test]
    fn max_recv_level_raises_the_receiving_level_only() {
        let read = fmtp("profile-level-id=42e01f;max-recv-level=e028");
        assert_eq!(read.receive_level(), Level::from_idc(40));
        assert_eq!(read.profile_level_id.level(), Level::from_idc(31));
        // §8.1: iop with bit 4 and level_idc 11 is 1b
        assert_eq!(
            fmtp("profile-level-id=42000a;max-recv-level=100b").receive_level(),
            Level::ONE_B
        );
    }

    /// §8.3, the example accepted with level downgrading to 1b: the
    /// answer's `profile-level-id` is 42B00B.
    #[test]
    fn an_answer_lowers_the_level_and_keeps_the_profile_octets() {
        let ours = H264Format::new(id("42B00B"), PacketizationMode::NonInterleaved);
        let offered = fmtp("profile-level-id=42A00B; packetization-mode=1");
        let answer = ours.answer_to(&offered).unwrap();
        assert_eq!(answer.profile_level_id, id("42B00B"));
        assert_eq!(answer.packetization_mode, PacketizationMode::NonInterleaved);
    }

    #[test]
    fn an_answer_never_raises_the_level_without_asymmetry_on_both_sides() {
        let ours = H264Format::new(id("42a028"), PacketizationMode::NonInterleaved);
        let offered = fmtp("profile-level-id=42A01E;packetization-mode=1");
        let answer = ours.answer_to(&offered).unwrap();
        // the offer's octets, the offer's level
        assert_eq!(answer.profile_level_id, id("42a01e"));
        // §8.3's downgrade: Level 3.0 offered, 2.0 answered
        let smaller = H264Format::new(id("42a014"), PacketizationMode::NonInterleaved);
        assert_eq!(
            smaller.answer_to(&offered).unwrap().profile_level_id,
            id("42a014")
        );
    }

    /// §8.3, the last unicast example: 2.0 offered with asymmetry, 3.0
    /// answered with it; each end then sends at the other's level.
    #[test]
    fn with_asymmetry_on_both_sides_each_direction_takes_its_receivers_level() {
        let offer = fmtp("profile-level-id=42A014;packetization-mode=1;level-asymmetry-allowed=1");
        let answerer = H264Format::new(id("42a01e"), PacketizationMode::NonInterleaved)
            .with_level_asymmetry(true);
        let answer = answerer.answer_to(&offer).unwrap();
        assert_eq!(answer.profile_level_id, id("42a01e"));
        assert!(answer.level_asymmetry_allowed);

        let at_offerer = offer.agree(&answer).unwrap();
        assert_eq!(at_offerer.send_level, Level::from_idc(30));
        assert_eq!(at_offerer.receive_level, Level::from_idc(20));
        let at_answerer = answer.agree(&offer).unwrap();
        assert_eq!(at_answerer.send_level, Level::from_idc(20));
        assert_eq!(at_answerer.receive_level, Level::from_idc(30));
    }

    #[test]
    fn asymmetry_on_one_side_only_is_one_level_both_ways() {
        let offer = fmtp("profile-level-id=42e01f;packetization-mode=1;level-asymmetry-allowed=1");
        let answer = fmtp("profile-level-id=42e016;packetization-mode=1");
        for agreed in [offer.agree(&answer).unwrap(), answer.agree(&offer).unwrap()] {
            assert_eq!(agreed.send_level, Level::from_idc(22));
            assert_eq!(agreed.receive_level, Level::from_idc(22));
        }
    }

    #[test]
    fn the_configuration_is_kept_or_the_payload_type_is_dropped() {
        let ours = H264Format::new(id("42e01f"), PacketizationMode::NonInterleaved);
        // another packetization mode is another configuration
        assert_eq!(ours.answer_to(&fmtp("profile-level-id=42e01f")), None);
        // another profile likewise
        assert_eq!(
            ours.answer_to(&fmtp("profile-level-id=64001f;packetization-mode=1")),
            None
        );
        // the interleaved mode is read and declined
        let interleaved = H264Format::new(id("42e01f"), PacketizationMode::Interleaved);
        assert_eq!(interleaved.answer_to(&interleaved.clone()), None);
        assert_eq!(interleaved.agree(&interleaved.clone()), None);
    }

    #[test]
    fn the_peers_parameter_sets_are_used_only_at_the_level_they_were_written_for() {
        let offer =
            fmtp("profile-level-id=42A01E;packetization-mode=1;sprop-parameter-sets=Z0IACpZTBYmI");
        // accepted at 3.0: the answerer keeps the offer's sets
        let same = fmtp("profile-level-id=42A01E;packetization-mode=1");
        assert_eq!(
            same.agree(&offer).unwrap().remote_parameter_sets.as_deref(),
            Some("Z0IACpZTBYmI")
        );
        // accepted at 2.0: "The answerer MUST ignore sprop-parameter-sets"
        let lower = fmtp("profile-level-id=42A014;packetization-mode=1");
        let agreed = lower.agree(&offer).unwrap();
        assert_eq!(agreed.remote_parameter_sets, None);
        // and the answerer wrote none, so it sends its own in band
        assert!(agreed.send_in_band);
    }

    #[test]
    fn an_offer_that_takes_no_sets_out_of_band_gets_none_in_the_answer() {
        let ours = H264Format::new(id("42e01f"), PacketizationMode::NonInterleaved)
            .with_parameter_sets(&[&[0x67, 0x42]]);
        let offer = fmtp("profile-level-id=42e01f;packetization-mode=1;in-band-parameter-sets=1");
        assert_eq!(ours.answer_to(&offer).unwrap().sprop_parameter_sets, None);
        assert!(ours.agree(&offer).unwrap().send_in_band);
        let plain = fmtp("profile-level-id=42e01f;packetization-mode=1");
        assert!(
            ours.answer_to(&plain)
                .unwrap()
                .sprop_parameter_sets
                .is_some()
        );
        assert!(!ours.agree(&plain).unwrap().send_in_band);
    }

    #[test]
    fn parameter_sets_that_are_not_base64_are_not_parameter_sets() {
        assert_eq!(fmtp("sprop-parameter-sets=Z0IA,!!").parameter_sets(), None);
        assert_eq!(fmtp("sprop-parameter-sets=Z0IA,").parameter_sets(), None);
    }
}
