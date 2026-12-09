// SPDX-License-Identifier: AGPL-3.0-only OR LicenseRef-Sipral-Commercial
// Copyright (c) 2026 Sipral

//! VP8 in a session description (RFC 7741 §6): two optional parameters,
//! both a receiver's limits, and no configuration to agree on.

use core::fmt::Write as _;

use super::parameters;

/// The media subtype, as written in `a=rtpmap` (§6.2.1).
pub const VP8: &str = "VP8";

/// The two parameters of `video/VP8` (§6.1). "If the implementation is
/// willing to receive media, both parameters MUST be provided."
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Hash)]
#[non_exhaustive]
pub struct Vp8Format {
    /// `max-fr`: the most frames a second the writer decodes.
    pub max_fr: Option<u32>,
    /// `max-fs`: the largest frame it decodes, in 16x16 macroblocks.
    pub max_fs: Option<u32>,
}

impl Vp8Format {
    /// A receiver that decodes up to `max_fr` frames a second of up to
    /// `max_fs` macroblocks: 30 and 3600 are 1280x720 at 30 frames a second.
    #[must_use]
    pub const fn new(frame_rate: u32, macroblocks: u32) -> Self {
        Self {
            max_fr: Some(frame_rate),
            max_fs: Some(macroblocks),
        }
    }

    /// Read an `a=fmtp` value. "The receiver MUST ignore any fmtp parameter
    /// unspecified in this memo" (§6.2), and a value that is not a number is
    /// treated as absent rather than as a reason to refuse the codec.
    #[must_use]
    pub fn parse(fmtp: Option<&str>) -> Self {
        let mut out = Self::default();
        for (name, value) in parameters(fmtp.unwrap_or_default()) {
            let number = value
                .parse()
                .ok()
                .filter(|_| value.bytes().all(|b| b.is_ascii_digit()));
            if name.eq_ignore_ascii_case("max-fr") {
                out.max_fr = number;
            } else if name.eq_ignore_ascii_case("max-fs") {
                out.max_fs = number;
            }
        }
        out
    }

    /// The `a=fmtp` value, when there is anything to write.
    #[must_use]
    pub fn to_fmtp(&self) -> Option<String> {
        let mut out = String::new();
        for (name, value) in [("max-fr", self.max_fr), ("max-fs", self.max_fs)] {
            if let Some(value) = value {
                if !out.is_empty() {
                    out.push(';');
                }
                let _ = write!(out, "{name}={value}");
            }
        }
        (!out.is_empty()).then_some(out)
    }

    /// The largest width or height in macroblocks a decoder of `max-fs`
    /// takes: `int(sqrt(max-fs * 8))` (§6.1). The text says "less than" that
    /// figure and its own example then allows it, 97 macroblocks for a
    /// `max-fs` of 1200; the example is what is followed here.
    #[must_use]
    pub fn max_dimension(&self) -> Option<u32> {
        let limit = u64::from(self.max_fs?).saturating_mul(8);
        // the integer square root, by bisection: no float in a protocol crate
        let (mut low, mut high) = (0_u64, limit.min(u64::from(u32::MAX)) + 1);
        while high - low > 1 {
            let middle = low + (high - low) / 2;
            if middle.saturating_mul(middle) <= limit {
                low = middle;
            } else {
                high = middle;
            }
        }
        u32::try_from(low).ok()
    }
}

#[cfg(test)]
mod tests {
    use super::Vp8Format;

    #[test]
    fn the_rfcs_own_example_is_read_trailing_semicolon_and_all() {
        // §6.2.1.1: "a=fmtp:98 max-fr=30; max-fs=3600;"
        let read = Vp8Format::parse(Some("max-fr=30; max-fs=3600;"));
        assert_eq!(read, Vp8Format::new(30, 3600));
        assert_eq!(read.to_fmtp().as_deref(), Some("max-fr=30;max-fs=3600"));
    }

    #[test]
    fn unknown_parameters_and_bad_numbers_are_ignored() {
        let read = Vp8Format::parse(Some("x-google-start-bitrate=800;max-fr=+30;max-fs=1200"));
        assert_eq!(read.max_fr, None);
        assert_eq!(read.max_fs, Some(1200));
        assert_eq!(Vp8Format::parse(None), Vp8Format::default());
        assert_eq!(Vp8Format::default().to_fmtp(), None);
    }

    #[test]
    fn the_largest_side_follows_section_6_1() {
        // §6.1: "a max-fs of 1200 ... will support widths and heights up to
        // 1552 pixels (97 macroblocks)"
        assert_eq!(Vp8Format::new(30, 1200).max_dimension(), Some(97));
        assert_eq!(Vp8Format::default().max_dimension(), None);
        assert_eq!(Vp8Format::new(30, 0).max_dimension(), Some(0));
    }
}
