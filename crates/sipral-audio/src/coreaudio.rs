// SPDX-License-Identifier: AGPL-3.0-only OR LicenseRef-Sipral-Commercial
// Copyright (c) 2026 Sipral

//! macOS and iOS, over `sipral-io-coreaudio`'s units.
//!
//! Microphone and loudspeaker are the two halves of the process's single
//! voice-processing unit, opened together ([`Backend::open_duplex`]); on
//! macOS each half can sit on its own device. The landed devices are read
//! back from the unit.
//!
//! A ringer on another device is a plain output unit
//! ([`StreamKind::Playback`]), since a second voice unit is unsupported. A
//! ringer on the loudspeaker's device is mixed by the engine.
//!
//! On iOS the route belongs to the audio session: the list is empty and
//! only the loudspeaker role can be chosen.

use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Mutex, MutexGuard, PoisonError};
use std::time::{Duration, Instant};

use sipral_io_common::level::Controls;
use sipral_io_coreaudio::{Stream, StreamConfig, StreamEvent, StreamFormat, StreamKind};

use crate::backend::{
    Backend, BackendError, CaptureStream, Duplex, Format, Notice, PlaybackStream, Preparation,
    Promote, Promoted, RawDevice, StreamCommon,
};
use crate::device::Role;

/// The pump's time-constraint request: a few ms of work per frame. An
/// overrunning tick is demoted by the kernel rather than starving the machine.
const PUMP_COMPUTATION: Duration = Duration::from_millis(6);
const PUMP_CONSTRAINT: Duration = Duration::from_millis(16);

/// How long an open waits for released halves to free the voice unit.
/// Shorter than the probe wait, so a unit held elsewhere is a refusal, not a hang.
const ROOM_WAIT: Duration = Duration::from_secs(2);

/// The platform's backend.
pub(crate) struct CoreAudioBackend {
    #[cfg(target_os = "macos")]
    monitor: Option<sipral_io_coreaudio::DeviceMonitor>,
    /// Whether the voice unit runs its echo canceller, or is opened with
    /// its processing bypassed.
    voice_processing: bool,
}

/// One unit, shared by its halves: two for the voice unit, one for a unit
/// that only plays.
struct Unit {
    stream: Mutex<Option<Stream>>,
    lost: AtomicBool,
    format: Format,
    output: String,
    input: String,
    latency: Duration,
    voice: bool,
    /// Whether the voice unit's processing runs: false for a unit opened
    /// with it bypassed, and for one that only plays.
    processing: bool,
}

impl Unit {
    fn stream(&self) -> MutexGuard<'_, Option<Stream>> {
        self.stream.lock().unwrap_or_else(PoisonError::into_inner)
    }

    fn lost(&self) -> bool {
        if self.lost.load(Ordering::Acquire) {
            return true;
        }
        let gone = self
            .stream()
            .as_mut()
            .is_some_and(|stream| stream.poll() == Some(StreamEvent::DeviceLost));
        if gone {
            self.lost.store(true, Ordering::Release);
        }
        gone
    }
}

impl CoreAudioBackend {
    pub(crate) fn new() -> Self {
        Self {
            #[cfg(target_os = "macos")]
            monitor: sipral_io_coreaudio::DeviceMonitor::new().ok(),
            voice_processing: true,
        }
    }

    /// Open a unit of `kind`, the loudspeaker's half on `speaker` and — for
    /// the voice unit — the microphone's on `microphone`.
    fn open_unit(
        kind: StreamKind,
        speaker: Option<&str>,
        microphone: Option<&str>,
        wanted: Format,
        voice_processing: bool,
    ) -> Result<Arc<Unit>, BackendError> {
        let config = Self::config_for(kind, speaker, microphone, wanted, voice_processing)?;
        let voice = kind == StreamKind::Voice;
        if voice {
            wait_for_room();
        }
        let mut stream = Stream::open(config).map_err(|error| refused(&error))?;
        stream.start().map_err(|error| refused(&error))?;
        let (output, input) = landed(&stream, voice);
        let latency = stream.latency();
        Ok(Arc::new(Unit {
            stream: Mutex::new(Some(stream)),
            lost: AtomicBool::new(false),
            format: wanted,
            output,
            input,
            latency,
            voice,
            processing: voice && voice_processing,
        }))
    }

    /// What a unit of `kind` on these devices is opened with.
    fn config_for(
        kind: StreamKind,
        speaker: Option<&str>,
        microphone: Option<&str>,
        wanted: Format,
        voice_processing: bool,
    ) -> Result<StreamConfig, BackendError> {
        let frame = u32::try_from(wanted.frame_samples).unwrap_or(960);
        let format = StreamFormat::new(wanted.sample_rate_hz, frame).ok_or_else(|| {
            BackendError::Refused(format!(
                "{} Hz in frames of {} is not a format the unit takes",
                wanted.sample_rate_hz, wanted.frame_samples
            ))
        })?;
        let mut config = StreamConfig::new(format);
        config.kind = kind;
        config.voice_processing = voice_processing;
        #[cfg(target_os = "macos")]
        {
            use sipral_io_coreaudio::DeviceChoice;
            let preferred = |identity: Option<&str>| {
                identity.map_or(DeviceChoice::System, |uid| {
                    DeviceChoice::Preferred(uid.to_owned())
                })
            };
            config.device = preferred(speaker);
            config.capture_device = preferred(microphone);
        }
        // iOS has no device to name: the route is the session's
        #[cfg(not(target_os = "macos"))]
        let _ = (speaker, microphone);
        Ok(config)
    }
}

/// Wait, bounded, for the voice unit to be free; past that the open goes
/// ahead and the unit itself refuses if still taken.
fn wait_for_room() {
    let started = Instant::now();
    while sipral_io_coreaudio::voice_units_open() > 0 && started.elapsed() < ROOM_WAIT {
        std::thread::sleep(Duration::from_millis(5));
    }
}

fn refused(error: &sipral_io_coreaudio::Error) -> BackendError {
    BackendError::Refused(error.to_string())
}

/// The identities of the devices each half landed on, on macOS; on iOS the
/// session's route, unnamed. A unit that only plays has no microphone half.
#[cfg(target_os = "macos")]
fn landed(stream: &Stream, voice: bool) -> (String, String) {
    let identity = |device: Result<sipral_io_coreaudio::DeviceId, _>| {
        device
            .ok()
            .and_then(|id| {
                sipral_io_coreaudio::devices()
                    .ok()?
                    .into_iter()
                    .find(|device| device.id == id)
            })
            .map(identity_of)
            .unwrap_or_default()
    };
    let input = if voice {
        identity(stream.capture_device())
    } else {
        String::new()
    };
    (identity(stream.device()), input)
}

#[cfg(not(target_os = "macos"))]
fn landed(_: &Stream, _: bool) -> (String, String) {
    (String::new(), String::new())
}

#[cfg(target_os = "macos")]
fn identity_of(device: sipral_io_coreaudio::Device) -> String {
    device
        .uid
        .unwrap_or_else(|| format!("coreaudio:{}", device.id.get()))
}

impl Backend for CoreAudioBackend {
    fn devices(&mut self) -> Result<Vec<RawDevice>, BackendError> {
        #[cfg(target_os = "macos")]
        {
            use sipral_io_coreaudio::Direction;
            let default_input = sipral_io_coreaudio::default_device(Direction::Input)
                .map_err(|error| refused(&error))?;
            let default_output = sipral_io_coreaudio::default_device(Direction::Output)
                .map_err(|error| refused(&error))?;
            Ok(sipral_io_coreaudio::devices()
                .map_err(|error| refused(&error))?
                .into_iter()
                .map(|device| RawDevice {
                    default_input: default_input == Some(device.id),
                    default_output: default_output == Some(device.id),
                    name: device.name.clone(),
                    input_channels: device.input_channels,
                    output_channels: device.output_channels,
                    identity: identity_of(device),
                })
                .collect())
        }
        #[cfg(not(target_os = "macos"))]
        {
            Ok(Vec::new())
        }
    }

    fn poll_notice(&mut self) -> Option<Notice> {
        #[cfg(target_os = "macos")]
        {
            use sipral_io_coreaudio::{DeviceEvent, Direction};
            match self.monitor.as_ref()?.poll()? {
                DeviceEvent::ListChanged => Some(Notice::ListChanged),
                DeviceEvent::DefaultChanged(Direction::Input) => {
                    Some(Notice::DefaultChanged(crate::device::Direction::Input))
                }
                DeviceEvent::DefaultChanged(Direction::Output) => {
                    Some(Notice::DefaultChanged(crate::device::Direction::Output))
                }
                _ => None,
            }
        }
        #[cfg(not(target_os = "macos"))]
        {
            None
        }
    }

    fn open_duplex(
        &mut self,
        microphone: Option<&str>,
        speaker: Option<&str>,
        wanted: Format,
    ) -> Duplex {
        match Self::open_unit(
            StreamKind::Voice,
            speaker,
            microphone,
            wanted,
            self.voice_processing,
        ) {
            Ok(unit) => (
                Ok(Box::new(Half {
                    unit: Arc::clone(&unit),
                    capture: true,
                })),
                Ok(Box::new(Half {
                    unit,
                    capture: false,
                })),
            ),
            Err(error) => (Err(error.clone()), Err(error)),
        }
    }

    fn open_capture(
        &mut self,
        identity: Option<&str>,
        wanted: Format,
    ) -> Result<Box<dyn CaptureStream>, BackendError> {
        // a microphone is only ever the voice unit's, whose loudspeaker half
        // is let go of here and plays nothing
        self.open_duplex(identity, None, wanted).0
    }

    fn open_playback(
        &mut self,
        identity: Option<&str>,
        wanted: Format,
    ) -> Result<Box<dyn PlaybackStream>, BackendError> {
        // an output on its own — the ringer's — is a unit that only plays,
        // beside the call's voice unit rather than a second one of those
        let unit = Self::open_unit(StreamKind::Playback, identity, None, wanted, false)?;
        Ok(Box::new(Half {
            unit,
            capture: false,
        }))
    }

    /// The voice unit built and parked on these devices. A Mac only: on
    /// iOS the unit is not to be touched before the session is active.
    #[cfg(target_os = "macos")]
    fn preparation(
        &self,
        microphone: Option<&str>,
        speaker: Option<&str>,
        wanted: Format,
    ) -> Option<Preparation> {
        let config = Self::config_for(
            StreamKind::Voice,
            speaker,
            microphone,
            wanted,
            self.voice_processing,
        )
        .ok()?;
        Some(Box::new(move || {
            // a unit that could not be built is built by the open, as before
            let _ = sipral_io_coreaudio::prepare(&config);
        }))
    }

    fn release(&self) -> Option<Preparation> {
        Some(Box::new(|| {
            // a unit that would not go is gone all the same
            let _ = sipral_io_coreaudio::release();
        }))
    }

    fn set_system_echo_cancellation(&mut self, on: bool) {
        self.voice_processing = on;
    }

    fn pump_scheduling(&self) -> Option<Promote> {
        Some(Arc::new(|| {
            sipral_io_coreaudio::run_as_audio(crate::pump::FRAME, PUMP_COMPUTATION, PUMP_CONSTRAINT)
                .ok()
                .map(|()| Box::new(()) as Promoted)
        }))
    }

    fn duplex_only(&self) -> bool {
        true
    }

    fn chooses(&self, role: Role) -> bool {
        // iOS routes by the audio session, and a ringer there is the
        // application's to play; a Mac names every device
        cfg!(target_os = "macos") || role == Role::Speaker
    }
}

/// One half of a unit.
struct Half {
    unit: Arc<Unit>,
    capture: bool,
}

impl Drop for Half {
    fn drop(&mut self) {
        // the unit closes when its last half goes, and closes cleanly: a
        // stream dropped inside a lock is still a stream dropped
        if Arc::strong_count(&self.unit) == 1
            && let Some(stream) = self.unit.stream().take()
        {
            let _ = stream.close();
        }
    }
}

impl StreamCommon for Half {
    fn format(&self) -> Format {
        self.unit.format
    }

    fn identity(&self) -> &str {
        if self.capture {
            &self.unit.input
        } else {
            &self.unit.output
        }
    }

    fn lost(&mut self) -> bool {
        self.unit.lost()
    }

    fn controls(&self) -> Controls {
        let stream = self.unit.stream();
        match stream.as_ref() {
            Some(stream) if self.capture => stream.capture_controls(),
            Some(stream) => stream.playback_controls(),
            None => Controls::new(&Arc::new(sipral_io_common::level::Channel::new(1))),
        }
    }

    fn latency(&self) -> Duration {
        // the voice unit reports the loop once; its capture half carries it
        // so that the sum of the two halves is the loop and not twice it. A
        // unit that only plays has the one half, which carries its own.
        if self.capture || !self.unit.voice {
            self.unit.latency
        } else {
            Duration::ZERO
        }
    }
}

impl CaptureStream for Half {
    fn read(&mut self, frame: &mut [i16]) -> bool {
        self.unit
            .stream()
            .as_mut()
            .is_some_and(|stream| stream.read(frame))
    }

    fn system_echo_cancellation(&self) -> bool {
        self.unit.processing
    }
}

impl PlaybackStream for Half {
    fn write(&mut self, frame: &[i16]) -> bool {
        self.unit
            .stream()
            .as_mut()
            .is_some_and(|stream| stream.write(frame))
    }

    fn queued(&self) -> usize {
        // the ring's own count: it is sized for the slowest device's slice,
        // not for a number of frames this side could work it out from
        self.unit
            .stream()
            .as_mut()
            .map_or(0, |stream| stream.split().1.queued())
    }

    fn burst(&self) -> usize {
        self.unit
            .stream()
            .as_mut()
            .map_or(0, |stream| stream.split().1.burst())
    }

    fn starved(&self) -> u64 {
        self.unit
            .stream()
            .as_ref()
            .map_or(0, |stream| stream.counters().playback_starved)
    }
}
