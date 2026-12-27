// SPDX-License-Identifier: AGPL-3.0-only OR LicenseRef-Sipral-Commercial
// Copyright (c) 2026 Sipral

//! The smallest WAV writer for what a call heard: mono 16-bit PCM at the call's rate. A RIFF header
//! is nine fields, so no dependency is pulled in for it.
//!
//! [`write()`] takes a whole call at once; [`Stream`] writes a call as it is played, a frame a write,
//! and [`read`] takes a file in to play one.
//!
//! Included into each example's binary, and no example uses all of it, so `dead_code` is allowed
//! here as it is in `udp_endpoint.rs`.
#![allow(dead_code)]

use std::fs::File;
use std::io::{self, Read, Seek, SeekFrom, Write};

/// The length of the header [`write()`] and [`Stream`] put before the samples.
const HEADER: u64 = 44;

/// Write `samples` as a mono, sixteen-bit PCM WAV file at `sample_rate_hz`.
pub(crate) fn write(path: &str, sample_rate_hz: u32, samples: &[i16]) -> io::Result<()> {
    let mut file = File::create(path)?;
    let sample_count = u32::try_from(samples.len()).unwrap_or(u32::MAX);
    header(&mut file, sample_rate_hz, sample_count.saturating_mul(2))?;
    for sample in samples {
        file.write_all(&sample.to_le_bytes())?;
    }
    Ok(())
}

/// The forty-four bytes before the samples, for `data_len` bytes of them.
fn header(file: &mut File, sample_rate_hz: u32, data_len: u32) -> io::Result<()> {
    let byte_rate = sample_rate_hz.saturating_mul(2);

    file.write_all(b"RIFF")?;
    file.write_all(&36_u32.saturating_add(data_len).to_le_bytes())?;
    file.write_all(b"WAVE")?;

    file.write_all(b"fmt ")?;
    file.write_all(&16_u32.to_le_bytes())?; // this chunk's own length
    file.write_all(&1_u16.to_le_bytes())?; // PCM, uncompressed
    file.write_all(&1_u16.to_le_bytes())?; // one channel
    file.write_all(&sample_rate_hz.to_le_bytes())?;
    file.write_all(&byte_rate.to_le_bytes())?;
    file.write_all(&2_u16.to_le_bytes())?; // block align: bytes per frame
    file.write_all(&16_u16.to_le_bytes())?; // bits per sample

    file.write_all(b"data")?;
    file.write_all(&data_len.to_le_bytes())
}

/// A WAV file written while the call is up: every frame goes to the file in one write as it is
/// played, so the file grows at the pace of the earpiece, and the lengths in its header are set
/// when it is finished. A file that never is holds every sample all the same, after a header that
/// says there are none.
pub(crate) struct Stream {
    file: File,
    sample_rate_hz: u32,
    written: u64,
}

impl Stream {
    /// Start the file at `path`, replacing what was there.
    pub(crate) fn create(path: &str, sample_rate_hz: u32) -> io::Result<Self> {
        let mut file = File::create(path)?;
        header(&mut file, sample_rate_hz, 0)?;
        Ok(Self {
            file,
            sample_rate_hz,
            written: 0,
        })
    }

    /// The rate the file was started at.
    pub(crate) const fn sample_rate_hz(&self) -> u32 {
        self.sample_rate_hz
    }

    /// One frame, in one write.
    pub(crate) fn push(&mut self, frame: &[i16]) -> io::Result<()> {
        let bytes: Vec<u8> = frame
            .iter()
            .flat_map(|sample| sample.to_le_bytes())
            .collect();
        self.file.write_all(&bytes)?;
        self.written = self
            .written
            .saturating_add(u64::try_from(bytes.len()).unwrap_or(u64::MAX));
        Ok(())
    }

    /// Write the lengths the header left open.
    pub(crate) fn finish(mut self) -> io::Result<()> {
        let data_len = u32::try_from(self.written).unwrap_or(u32::MAX);
        self.file.seek(SeekFrom::Start(0))?;
        header(&mut self.file, self.sample_rate_hz, data_len)?;
        self.file
            .seek(SeekFrom::Start(HEADER.saturating_add(self.written)))?;
        self.file.flush()
    }
}

/// A mono sixteen-bit PCM WAV file: its rate and its samples.
///
/// # Errors
///
/// The file cannot be read, is not RIFF/WAVE, or holds anything but one channel of sixteen-bit
/// PCM.
pub(crate) fn read(path: &str) -> io::Result<(u32, Vec<i16>)> {
    let refuse = |what: &str| io::Error::new(io::ErrorKind::InvalidData, format!("{path}: {what}"));
    let mut bytes = Vec::new();
    File::open(path)?.read_to_end(&mut bytes)?;
    if bytes.get(..4) != Some(b"RIFF".as_slice()) || bytes.get(8..12) != Some(b"WAVE".as_slice()) {
        return Err(refuse("not a WAV file"));
    }
    let word = |at: usize| -> Option<u32> {
        let field = bytes.get(at..at.checked_add(4)?)?;
        Some(u32::from_le_bytes(field.try_into().ok()?))
    };
    let mut rate = None;
    let mut at = 12_usize;
    // chunks, each a four-letter name, a length and that many bytes, padded to an even count
    while let (Some(name), Some(length)) = (
        bytes.get(at..at.saturating_add(4)),
        word(at.saturating_add(4)),
    ) {
        let body = at.saturating_add(8);
        let length = usize::try_from(length).unwrap_or(usize::MAX);
        if name == b"fmt " {
            let format = word(body).ok_or_else(|| refuse("a format chunk cut short"))?;
            let bits = word(body.saturating_add(12))
                .ok_or_else(|| refuse("a format chunk cut short"))?
                >> 16;
            // format 1 is PCM, and the channel count shares its word
            if format != 0x0001_0001 || bits != 16 {
                return Err(refuse("not one channel of sixteen-bit PCM"));
            }
            rate = word(body.saturating_add(4));
        } else if name == b"data" {
            let rate = rate.ok_or_else(|| refuse("samples before a format"))?;
            // a file still being written says zero here, and one piped says the most a field holds
            let end = body.saturating_add(length).min(bytes.len());
            let end = if length == 0 { bytes.len() } else { end };
            let samples = bytes
                .get(body..end)
                .unwrap_or_default()
                .as_chunks::<2>()
                .0
                .iter()
                .map(|pair| i16::from_le_bytes(*pair))
                .collect();
            return Ok((rate, samples));
        }
        at = body.saturating_add(length).saturating_add(length % 2);
    }
    Err(refuse("no samples"))
}
