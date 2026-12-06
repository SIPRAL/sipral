// SPDX-License-Identifier: AGPL-3.0-only OR LicenseRef-Sipral-Commercial
// Copyright (c) 2026 Sipral

//! The thread that carries audio between the devices and the calls.
//!
//! One tick per frame: the microphone is resampled and encoded per call;
//! each call's playback is resampled and summed into the loudspeaker. The
//! ring goes to its own stream or into that sum.
//!
//! The pump owns the streams; the engine sends commands and reads flags.
//! No lock is shared with a platform wait, and the engine never waits for a
//! tick.

use std::collections::VecDeque;
use std::sync::atomic::{AtomicBool, AtomicU8, AtomicU64, Ordering};
use std::sync::mpsc::{Receiver, Sender, TryRecvError};
use std::sync::{Arc, Condvar, Mutex, PoisonError};
use std::time::{Duration, Instant};

use sipral_io_common::level::{Channel, window_samples};
use sipral_media::resample::Resampler;

use crate::backend::{CaptureStream, Format, PlaybackStream, Promote, Scheduling};
use crate::call::{CallAudio, CallGone, CallId, Transmit};
use crate::device::Role;

/// One frame's worth of time, which is the tick.
pub(crate) const FRAME: Duration = Duration::from_millis(20);

/// How many frames the pump keeps queued at a loudspeaker: enough to ride
/// out a late tick, few enough that the mouth-to-ear budget does not pay for
/// buffering nobody asked for.
const TARGET_QUEUED_FRAMES: usize = 2;

/// The most of a call's far end kept while it has no loudspeaker, its
/// newest part: a greeting that starts while the device is still opening
/// is played from its start once it has.
const HELD_MOST: Duration = Duration::from_millis(1_500);

/// How long what was held may run behind the far end. It catches up by
/// skipping its quiet frames; whatever a far end with no pause in it (music)
/// has left behind by then is dropped at once.
const CATCH_UP_MOST: Duration = Duration::from_secs(8);

/// The mean magnitude under which a frame is quiet enough to skip while
/// catching up: about 46 dB under full scale, below speech and above a
/// line's own noise.
const QUIET_MEAN: u64 = 164;

/// Samples of `span` at `rate_hz`.
fn samples_of(span: Duration, rate_hz: u32) -> usize {
    usize::try_from(span.as_millis().saturating_mul(u128::from(rate_hz)) / 1_000).unwrap_or(0)
}

/// Whether a frame is quiet enough to skip.
fn quiet(frame: &[i16]) -> bool {
    let total: u64 = frame
        .iter()
        .map(|sample| u64::from(sample.unsigned_abs()))
        .sum();
    let len = u64::try_from(frame.len()).unwrap_or(u64::MAX).max(1);
    total / len < QUIET_MEAN
}

/// Whether a loudspeaker takes another frame this tick, `written` being how
/// many it has already been given in it.
///
/// The first frame goes in below target plus the device's pull size, a
/// second only below target. Refilling a long-slice device at once would
/// pull calls in bursts faster than the far end sends, so the queue
/// rebuilds one frame per tick; the second frame only covers a missed tick.
fn takes_frame(stream: &dyn PlaybackStream, frame_samples: usize, written: usize) -> bool {
    let target = TARGET_QUEUED_FRAMES.saturating_mul(frame_samples);
    let limit = if written == 0 {
        target.saturating_add(stream.burst())
    } else {
        target
    };
    stream.queued() < limit
}

/// A ring tone: the application's own samples, at their own rate, looped or
/// played once.
#[derive(Clone, Debug)]
pub(crate) struct Ring {
    /// Mono sixteen-bit samples.
    pub(crate) tone: Arc<Vec<i16>>,
    /// Their rate.
    pub(crate) sample_rate_hz: u32,
    /// Whether to start again at the end.
    pub(crate) looped: bool,
}

/// Calls' audio by the engine's name for them: what a pump that finished
/// hands back, and what the engine keeps while no pump runs.
pub(crate) type Carried = Vec<(CallId, Box<dyn CallAudio>)>;

/// What a pump's thread hands back when it finishes, before it lets go of
/// its devices: the transmit function it was given and the calls it was
/// still carrying.
pub(crate) type Finished = (Transmit, Carried);

/// One call's controls: `up` for what the microphone sends it, `down` for
/// what it plays. Shared with the engine; they outlive a detach.
#[derive(Clone, Debug)]
pub(crate) struct CallChannels {
    pub(crate) up: Arc<Channel>,
    pub(crate) down: Arc<Channel>,
}

impl CallChannels {
    pub(crate) fn new(rate_hz: u32) -> Self {
        Self {
            up: Arc::new(Channel::new(window_samples(rate_hz))),
            down: Arc::new(Channel::new(window_samples(rate_hz))),
        }
    }
}

/// One call's controls for a local conference to apply
/// ([`sipral::LocalConference::filter`]), from
/// [`Engine::call_controls`](crate::Engine::call_controls).
///
/// Input acts on what the conference sends the call (its far end hears
/// it); output on what the call says into the conference. Meters read after
/// gain and mute, and go silent once the conference lets go.
#[derive(Debug)]
pub struct CallControls {
    channels: CallChannels,
}

impl CallControls {
    pub(crate) const fn new(channels: CallChannels) -> Self {
        Self { channels }
    }
}

impl sipral::MemberFilter for CallControls {
    fn said(&mut self, frame: &mut [i16], hertz: u32) {
        let covered = frame.len();
        self.channels.down.set_window(window_samples(hertz));
        self.channels.down.apply(frame, covered);
    }

    fn heard(&mut self, frame: &mut [i16], hertz: u32) {
        let covered = frame.len();
        self.channels.up.set_window(window_samples(hertz));
        self.channels.up.apply(frame, covered);
    }
}

impl Drop for CallControls {
    fn drop(&mut self) {
        // what carried the call has let go: the meters stop reading the
        // last frame it had
        self.channels.up.quiet();
        self.channels.down.quiet();
    }
}

/// What the engine asks the pump to do.
pub(crate) enum Command {
    /// Carry this call's audio from here on, through its own controls.
    Attach(CallId, Box<dyn CallAudio>, CallChannels),
    /// Stop carrying it.
    Detach(CallId),
    /// Run this role on this stream from here on, or on nothing.
    Replace(Role, Option<Stream>),
    /// Play this to the ringer.
    Ring(Ring),
    /// Stop playing it.
    StopRing,
    /// Say so, once every command sent before this one has been acted on.
    Settled(Sender<()>),
    /// Finish.
    Quit,
}

/// A stream of either direction, boxed.
pub(crate) enum Stream {
    /// A microphone.
    Capture(Box<dyn CaptureStream>),
    /// A loudspeaker.
    Playback(Box<dyn PlaybackStream>),
}

/// What the pump reports, readable from any thread.
#[derive(Default)]
pub(crate) struct Report {
    /// Set when the device under a role has gone; one flag per role, in
    /// [`Role::ALL`]'s order.
    lost: [AtomicBool; 3],
    /// Calls whose media ended under the pump, which it has let go of.
    ended: Mutex<Vec<CallId>>,
    /// Ticks run, so that a test can wait for the thread to have turned.
    ticks: AtomicU64,
    /// Whether the ring finished by itself.
    ring_done: AtomicBool,
    /// Frames carried with no device while calls were up, input first.
    stand_in: [AtomicU64; 2],
    /// What the pump's thread got from the scheduler: nothing reported yet,
    /// then one of [`Scheduling`]'s answers.
    scheduling: AtomicU8,
    /// What the loudspeaker running now has played silence for, for want
    /// of anything queued, as of the last tick.
    starved: AtomicU64,
}

impl Report {
    /// Frames the pump stood in for a device that was not there, while it
    /// carried calls: `input` for the microphone's, otherwise the
    /// loudspeaker's.
    pub(crate) fn stand_in(&self, input: bool) -> u64 {
        self.stand_in
            .get(usize::from(!input))
            .map_or(0, |count| count.load(Ordering::Acquire))
    }

    fn count_stand_in(&self, input: bool) {
        if let Some(count) = self.stand_in.get(usize::from(!input)) {
            count.fetch_add(1, Ordering::AcqRel);
        }
    }

    /// What the loudspeaker running now has starved for, as of the last
    /// tick.
    pub(crate) fn starved(&self) -> u64 {
        self.starved.load(Ordering::Acquire)
    }

    /// What the pump's thread got from the scheduler, once it has asked.
    pub(crate) fn scheduling(&self) -> Option<Scheduling> {
        match self.scheduling.load(Ordering::Acquire) {
            1 => Some(Scheduling::Ordinary),
            2 => Some(Scheduling::Granted),
            3 => Some(Scheduling::Refused),
            _ => None,
        }
    }

    fn note_scheduling(&self, answer: Scheduling) {
        let code = match answer {
            Scheduling::Ordinary => 1,
            Scheduling::Granted => 2,
            Scheduling::Refused => 3,
        };
        self.scheduling.store(code, Ordering::Release);
    }

    /// Whether a role's device went, cleared by asking.
    pub(crate) fn take_lost(&self, role: Role) -> bool {
        self.lost
            .get(index(role))
            .is_some_and(|flag| flag.swap(false, Ordering::AcqRel))
    }

    /// The calls whose media ended since last asked.
    pub(crate) fn take_ended(&self) -> Vec<CallId> {
        std::mem::take(&mut *self.ended.lock().unwrap_or_else(PoisonError::into_inner))
    }

    /// Whether a ring that was not looped reached its end, cleared by asking.
    pub(crate) fn take_ring_done(&self) -> bool {
        self.ring_done.swap(false, Ordering::AcqRel)
    }

    /// How many ticks have run.
    pub(crate) fn ticks(&self) -> u64 {
        self.ticks.load(Ordering::Acquire)
    }
}

/// Set once, by the thread that has finished letting go of devices; waited
/// on, a bounded time, by whoever must not open the next ones before then.
#[derive(Default)]
pub(crate) struct Done {
    done: Mutex<bool>,
    changed: Condvar,
}

impl Done {
    pub(crate) fn set(&self) {
        *self.done.lock().unwrap_or_else(PoisonError::into_inner) = true;
        self.changed.notify_all();
    }

    pub(crate) fn is_set(&self) -> bool {
        *self.done.lock().unwrap_or_else(PoisonError::into_inner)
    }

    /// Whether it was set within `within`.
    pub(crate) fn wait(&self, within: Duration) -> bool {
        let done = self.done.lock().unwrap_or_else(PoisonError::into_inner);
        let (done, _) = self
            .changed
            .wait_timeout_while(done, within, |done| !*done)
            .unwrap_or_else(PoisonError::into_inner);
        *done
    }
}

const fn index(role: Role) -> usize {
    match role {
        Role::Microphone => 0,
        Role::Speaker => 1,
        Role::Ringer => 2,
    }
}

/// Samples on their way from one rate to another, with a queue on the far
/// side because a resampler does not produce whole frames.
struct Lane {
    resampler: Option<Resampler>,
    queue: VecDeque<i16>,
    scratch: Vec<i16>,
}

impl Lane {
    fn between(from_hz: u32, to_hz: u32) -> Self {
        Self {
            resampler: (from_hz != to_hz)
                .then(|| Resampler::new(from_hz, to_hz).ok())
                .flatten(),
            queue: VecDeque::new(),
            scratch: Vec::new(),
        }
    }

    /// Put `samples` in at the source rate.
    fn push(&mut self, samples: &[i16]) {
        match self.resampler.as_mut() {
            Some(resampler) => {
                let capacity = resampler.output_capacity(samples.len());
                self.scratch.clear();
                self.scratch.resize(capacity, 0);
                let produced = resampler.process(samples, &mut self.scratch).unwrap_or(0);
                self.queue
                    .extend(self.scratch.iter().take(produced).copied());
            }
            None => self.queue.extend(samples.iter().copied()),
        }
    }

    /// Whether a whole frame of `len` is waiting.
    fn has(&self, len: usize) -> bool {
        self.queue.len() >= len
    }

    /// Take `out.len()` samples, or say there are not that many.
    fn take(&mut self, out: &mut [i16]) -> bool {
        let wanted = out.len();
        if !self.has(wanted) {
            return false;
        }
        for (slot, sample) in out.iter_mut().zip(self.queue.drain(..wanted)) {
            *slot = sample;
        }
        true
    }

    /// Whatever is queued, and silence after it: `false` when nothing was.
    fn take_padded(&mut self, out: &mut [i16]) -> bool {
        if self.queue.is_empty() {
            return false;
        }
        for slot in out.iter_mut() {
            *slot = self.queue.pop_front().unwrap_or(0);
        }
        true
    }

    /// Everything queued, forgotten.
    fn clear(&mut self) {
        self.queue.clear();
        if let Some(resampler) = self.resampler.as_mut() {
            resampler.reset();
        }
    }
}

/// One call, with its two lanes.
struct Call {
    id: CallId,
    audio: Box<dyn CallAudio>,
    channels: CallChannels,
    rate_hz: u32,
    /// Microphone to call.
    up: Lane,
    /// Call to loudspeaker.
    down: Lane,
    /// Which device rate each lane was built for, so that a device change
    /// rebuilds them.
    up_from_hz: u32,
    down_to_hz: u32,
    frame: Vec<i16>,
    /// The far end while there was no loudspeaker, at the call's rate.
    held: VecDeque<i16>,
    /// Samples the call owes the held queue, so that it is pulled at the
    /// pace the far end sends whatever its frame length.
    owed: usize,
    /// Samples played out of the held queue since it last emptied.
    caught_up: usize,
    /// How far behind the call was when its canceller was last told.
    told_behind: Duration,
}

impl Call {
    /// A call carried between a microphone at `microphone_hz` and a
    /// loudspeaker at `speaker_hz`, or `None` for one whose media has
    /// already ended.
    fn new(
        id: CallId,
        audio: Box<dyn CallAudio>,
        channels: CallChannels,
        microphone_hz: u32,
        speaker_hz: u32,
    ) -> Option<Self> {
        let rate_hz = audio.sample_rate().ok()?;
        let frame_samples = audio.frame_samples().ok()?;
        channels.up.set_window(window_samples(rate_hz));
        channels.down.set_window(window_samples(speaker_hz));
        Some(Self {
            id,
            audio,
            channels,
            rate_hz,
            up: Lane::between(microphone_hz, rate_hz),
            down: Lane::between(rate_hz, speaker_hz),
            up_from_hz: microphone_hz,
            down_to_hz: speaker_hz,
            frame: vec![0; frame_samples],
            held: VecDeque::new(),
            owed: 0,
            caught_up: 0,
            told_behind: Duration::ZERO,
        })
    }

    /// One tick's worth of the far end, kept for a loudspeaker that is not
    /// there yet; past [`HELD_MOST`] the oldest goes.
    fn hold(&mut self) -> Result<(), CallGone> {
        self.owed = self.owed.saturating_add(samples_of(FRAME, self.rate_hz));
        while self.owed >= self.frame.len() && !self.frame.is_empty() {
            self.audio.playback(&mut self.frame)?;
            self.held.extend(self.frame.iter().copied());
            self.owed -= self.frame.len();
        }
        let most = samples_of(HELD_MOST, self.rate_hz);
        let over = self.held.len().saturating_sub(most);
        self.held.drain(..over);
        self.caught_up = 0;
        Ok(())
    }

    /// The next frame for the loudspeaker, into `frame`: the far end's
    /// own, or while something is held, the oldest held frame that is not
    /// quiet, with the far end's own queued behind it.
    fn next_frame(&mut self) -> Result<(), CallGone> {
        self.owed = 0;
        self.audio.playback(&mut self.frame)?;
        if self.held.is_empty() {
            return Ok(());
        }
        self.held.extend(self.frame.iter().copied());
        let len = self.frame.len();
        loop {
            for (slot, sample) in self.frame.iter_mut().zip(self.held.drain(..len)) {
                *slot = sample;
            }
            self.caught_up = self.caught_up.saturating_add(len);
            if self.held.len() < len || !quiet(&self.frame) {
                break;
            }
        }
        if self.caught_up >= samples_of(CATCH_UP_MOST, self.rate_hz) {
            self.held.clear();
        }
        Ok(())
    }

    /// How far behind the far end the loudspeaker runs.
    fn behind(&self) -> Duration {
        let rate = u64::from(self.rate_hz.max(1));
        let held = u64::try_from(self.held.len()).unwrap_or(u64::MAX);
        Duration::from_micros(held.saturating_mul(1_000_000) / rate)
    }

    fn lanes_for(&mut self, microphone_hz: u32, speaker_hz: u32) {
        if microphone_hz != self.up_from_hz {
            self.up = Lane::between(microphone_hz, self.rate_hz);
            self.up_from_hz = microphone_hz;
        }
        if speaker_hz != self.down_to_hz {
            self.down = Lane::between(self.rate_hz, speaker_hz);
            self.down_to_hz = speaker_hz;
            self.channels.down.set_window(window_samples(speaker_hz));
        }
    }

    /// Follow the call's own rate and frame length, which a re-negotiation
    /// onto another codec moves under a live call.
    fn follow_format(&mut self) -> Result<(), CallGone> {
        let rate_hz = self.audio.sample_rate()?;
        let frame_samples = self.audio.frame_samples()?;
        if rate_hz != self.rate_hz {
            self.rate_hz = rate_hz;
            self.up = Lane::between(self.up_from_hz, rate_hz);
            self.down = Lane::between(rate_hz, self.down_to_hz);
            self.channels.up.set_window(window_samples(rate_hz));
            // held at the old rate
            self.held.clear();
        }
        if frame_samples != self.frame.len() {
            self.frame.resize(frame_samples, 0);
        }
        Ok(())
    }
}

/// The ring tone, on its way out.
struct Ringing {
    ring: Ring,
    at: usize,
    lane: Lane,
    lane_to_hz: u32,
}

impl Ringing {
    fn new(ring: Ring) -> Self {
        Self {
            lane: Lane::between(ring.sample_rate_hz, ring.sample_rate_hz),
            lane_to_hz: ring.sample_rate_hz,
            ring,
            at: 0,
        }
    }

    /// The next `out.len()` samples at `to_hz`, or `false` once a ring that
    /// is not looped has been played to the end.
    fn next(&mut self, to_hz: u32, out: &mut [i16]) -> bool {
        if to_hz != self.lane_to_hz {
            self.lane = Lane::between(self.ring.sample_rate_hz, to_hz);
            self.lane_to_hz = to_hz;
        }
        while !self.lane.has(out.len()) {
            let tone = &self.ring.tone;
            if tone.is_empty() {
                return false;
            }
            if self.at >= tone.len() {
                if !self.ring.looped {
                    // the end of a ring played once: what the lane still
                    // holds goes out, padded to the frame, and then nothing
                    return self.lane.take_padded(out);
                }
                self.at = 0;
            }
            // one source frame's worth at a time, from where the tone left off
            let want = usize::try_from(self.ring.sample_rate_hz / 50)
                .unwrap_or(160)
                .max(1);
            let end = self.at.saturating_add(want).min(tone.len());
            let Some(chunk) = tone.get(self.at..end) else {
                return false;
            };
            self.lane.push(chunk);
            self.at = end;
        }
        self.lane.take(out)
    }
}

/// The pump itself: the state the thread runs on, and what a test runs by
/// hand.
pub(crate) struct Pump {
    commands: Receiver<Command>,
    report: Arc<Report>,
    microphone: Option<Box<dyn CaptureStream>>,
    speaker: Option<Box<dyn PlaybackStream>>,
    ringer: Option<Box<dyn PlaybackStream>>,
    calls: Vec<Call>,
    ringing: Option<Ringing>,
    transmit: Transmit,
    now: Arc<dyn Fn() -> Instant + Send + Sync>,
    device_hz: u32,
    /// The microphone's frame, at its rate.
    captured: Vec<i16>,
    /// One loudspeaker frame, summed wide and then narrowed.
    sum: Vec<i32>,
    out: Vec<i16>,
    /// The ring tone's frame.
    ring_frame: Vec<i16>,
    quit: bool,
    /// How this thread asks for the scheduling class audio runs in.
    promote: Option<Promote>,
}

impl Pump {
    pub(crate) fn new(
        commands: Receiver<Command>,
        report: Arc<Report>,
        transmit: Transmit,
        now: Arc<dyn Fn() -> Instant + Send + Sync>,
        device_hz: u32,
        promote: Option<Promote>,
    ) -> Self {
        Self {
            commands,
            report,
            microphone: None,
            speaker: None,
            ringer: None,
            calls: Vec::new(),
            ringing: None,
            transmit,
            now,
            device_hz,
            captured: Vec::new(),
            sum: Vec::new(),
            out: Vec::new(),
            ring_frame: Vec::new(),
            quit: false,
            promote,
        }
    }

    /// Run until told to quit; hand back the transmit function and calls via
    /// `finished`, and only then release the devices and signal `closed`.
    ///
    /// The order matters: teardown can be slow (macOS VPIO may wait on the
    /// main thread), and whoever stopped the pump must not wait for it.
    pub(crate) fn run(mut self, finished: &Sender<Finished>, closed: &Done) {
        // asked from this thread, which is the one it applies to, and held
        // for as long as the thread runs
        let held = self.promote.take().map(|ask| ask());
        self.report.note_scheduling(match held {
            None => Scheduling::Ordinary,
            Some(Some(_)) => Scheduling::Granted,
            Some(None) => Scheduling::Refused,
        });
        let mut next = Instant::now();
        while !self.quit {
            self.tick();
            next += FRAME;
            let now = Instant::now();
            if next > now {
                std::thread::sleep(next - now);
            } else {
                // behind by more than a frame: do not try to catch up by
                // running ticks back to back, the rings have what they have
                next = now;
            }
        }
        let devices = (
            self.microphone.take(),
            self.speaker.take(),
            self.ringer.take(),
        );
        let calls = self
            .calls
            .into_iter()
            .map(|call| (call.id, call.audio))
            .collect();
        // an engine that stopped waiting is not this thread's concern: the
        // devices go all the same
        let _ = finished.send((self.transmit, calls));
        drop(devices);
        drop(held);
        closed.set();
    }

    /// One frame's worth of work.
    pub(crate) fn tick(&mut self) {
        self.take_commands();
        self.check_lost();
        self.follow_formats();
        self.capture();
        self.play();
        self.ring();
        let starved = self.speaker.as_ref().map_or(0, |stream| stream.starved());
        self.report.starved.store(starved, Ordering::Release);
        self.report.ticks.fetch_add(1, Ordering::AcqRel);
    }

    fn take_commands(&mut self) {
        loop {
            match self.commands.try_recv() {
                Ok(Command::Attach(id, audio, channels)) => {
                    self.calls.retain(|call| call.id != id);
                    if let Some(mut call) =
                        Call::new(id, audio, channels, self.microphone_hz(), self.speaker_hz())
                    {
                        call.audio.set_render_delay(self.render_delay());
                        self.calls.push(call);
                    } else {
                        self.note_ended(id);
                    }
                }
                Ok(Command::Detach(id)) => self.calls.retain(|call| {
                    let carried = call.id != id;
                    if !carried {
                        // its controls outlive the detach, and its meter
                        // reads silence rather than the last frame it had
                        call.channels.up.quiet();
                        call.channels.down.quiet();
                    }
                    carried
                }),
                Ok(Command::Replace(role, stream)) => self.replace(role, stream),
                Ok(Command::Ring(ring)) => self.ringing = Some(Ringing::new(ring)),
                Ok(Command::StopRing) => self.ringing = None,
                Ok(Command::Settled(done)) => {
                    // a caller that stopped waiting is not this pump's concern
                    let _ = done.send(());
                }
                Ok(Command::Quit) | Err(TryRecvError::Disconnected) => {
                    self.quit = true;
                    return;
                }
                Err(TryRecvError::Empty) => return,
            }
        }
    }

    fn replace(&mut self, role: Role, stream: Option<Stream>) {
        match (role, stream) {
            (Role::Microphone, Some(Stream::Capture(stream))) => {
                self.microphone = Some(stream);
            }
            (Role::Speaker, Some(Stream::Playback(stream))) => self.speaker = Some(stream),
            (Role::Ringer, Some(Stream::Playback(stream))) => self.ringer = Some(stream),
            (Role::Microphone, _) => self.microphone = None,
            (Role::Speaker, _) => self.speaker = None,
            (Role::Ringer, _) => self.ringer = None,
        }
        let (microphone_hz, speaker_hz) = (self.microphone_hz(), self.speaker_hz());
        let delay = self.render_delay();
        for call in &mut self.calls {
            call.lanes_for(microphone_hz, speaker_hz);
            // what was queued was on its way to a device that is not there
            call.up.clear();
            call.down.clear();
            // and the new device's own delay is what a canceller now needs,
            // with what is held still to play ahead of the far end's own
            call.told_behind = call.behind();
            call.audio
                .set_render_delay(delay.saturating_add(call.told_behind));
        }
    }

    /// The loudspeaker-to-microphone delay the two streams report, which is
    /// what a canceller attached to a call looks back by.
    fn render_delay(&self) -> Duration {
        self.microphone
            .as_ref()
            .map_or(Duration::ZERO, |stream| stream.latency())
            + self
                .speaker
                .as_ref()
                .map_or(Duration::ZERO, |stream| stream.latency())
    }

    /// The rate the microphone side runs at: the stream's, or the device
    /// rate the silence stands in at when there is no microphone.
    fn microphone_hz(&self) -> u32 {
        self.microphone
            .as_ref()
            .map_or(self.device_hz, |stream| stream.format().sample_rate_hz)
    }

    /// The same for the loudspeaker side.
    fn speaker_hz(&self) -> u32 {
        self.speaker
            .as_ref()
            .map_or(self.device_hz, |stream| stream.format().sample_rate_hz)
    }

    /// Every call at its own current rate, and a call whose media ended let
    /// go of.
    fn follow_formats(&mut self) {
        let mut ended = Vec::new();
        for call in &mut self.calls {
            if call.follow_format().is_err() {
                ended.push(call.id);
            }
        }
        self.let_go(&ended);
    }

    fn check_lost(&mut self) {
        let lost = [
            self.microphone.as_mut().is_some_and(|stream| stream.lost()),
            self.speaker.as_mut().is_some_and(|stream| stream.lost()),
            self.ringer.as_mut().is_some_and(|stream| stream.lost()),
        ];
        for (flag, gone) in self.report.lost.iter().zip(lost) {
            if gone {
                flag.store(true, Ordering::Release);
            }
        }
    }

    fn note_ended(&self, id: CallId) {
        self.report
            .ended
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .push(id);
    }

    /// Everything the microphone has, into every call.
    fn capture(&mut self) {
        let format = match self.microphone.as_ref() {
            Some(stream) => stream.format(),
            // no microphone: the far end still hears a stream, of silence,
            // so that its own watchdog does not declare this end gone
            None => Format::twenty_ms(self.device_hz),
        };
        let mut ended = Vec::new();
        loop {
            self.captured.clear();
            self.captured.resize(format.frame_samples, 0);
            let got = if let Some(stream) = self.microphone.as_mut() {
                stream.read(&mut self.captured)
            } else {
                if !self.calls.is_empty() {
                    self.report.count_stand_in(true);
                }
                true
            };
            if !got {
                break;
            }
            let now = (self.now)();
            let transmit = &mut self.transmit;
            for call in &mut self.calls {
                call.up.push(&self.captured);
                while call.up.take(&mut call.frame) {
                    // the call's own gain and mute, after the stack's,
                    // which the microphone stream already applied
                    let covered = call.frame.len();
                    call.channels.up.apply(&mut call.frame, covered);
                    let captured =
                        call.audio
                            .capture_each(call.id, &call.frame, now, &mut |id, packet| {
                                transmit(id, packet);
                            });
                    if captured.is_err() {
                        ended.push(call.id);
                        break;
                    }
                }
            }
            if self.microphone.is_none() {
                // one silent frame a tick, not a loop of them
                break;
            }
        }
        self.let_go(&ended);
    }

    fn let_go(&mut self, ended: &[CallId]) {
        for id in ended {
            self.calls.retain(|call| call.id != *id);
            self.note_ended(*id);
        }
    }

    /// Every call's playback summed into the loudspeaker; without one,
    /// pulled at the far end's pace and held ([`HELD_MOST`]) for the
    /// loudspeaker to come.
    fn play(&mut self) {
        let format = match self.speaker.as_ref() {
            Some(stream) => stream.format(),
            None => Format::twenty_ms(self.device_hz),
        };
        let mut ended = Vec::new();
        if self.speaker.is_none() {
            for call in &mut self.calls {
                if call.hold().is_err() {
                    ended.push(call.id);
                }
            }
        }
        let mut frames = 0_usize;
        loop {
            let room = match self.speaker.as_ref() {
                Some(stream) => takes_frame(stream.as_ref(), format.frame_samples, frames),
                None => frames == 0,
            };
            if !room || frames >= TARGET_QUEUED_FRAMES {
                break;
            }
            frames += 1;
            self.sum.clear();
            self.sum.resize(format.frame_samples, 0);
            self.out.clear();
            self.out.resize(format.frame_samples, 0);
            for call in &mut self.calls {
                if self.speaker.is_none() {
                    continue;
                }
                while !call.down.has(format.frame_samples) {
                    match call.next_frame() {
                        Ok(()) => call.down.push(&call.frame),
                        Err(CallGone::Ended) => {
                            ended.push(call.id);
                            break;
                        }
                    }
                }
                if call.down.take(&mut self.out) {
                    call.channels
                        .down
                        .apply(&mut self.out, format.frame_samples);
                    for (total, sample) in self.sum.iter_mut().zip(&self.out) {
                        *total += i32::from(*sample);
                    }
                }
            }
            // the ring joins the loudspeaker's own frame when the ringer is
            // that same stream, which is what "no ringer of its own" means
            if self.ringer.is_none()
                && let Some(ringing) = self.ringing.as_mut()
            {
                self.ring_frame.clear();
                self.ring_frame.resize(format.frame_samples, 0);
                if ringing.next(format.sample_rate_hz, &mut self.ring_frame) {
                    for (total, sample) in self.sum.iter_mut().zip(&self.ring_frame) {
                        *total += i32::from(*sample);
                    }
                } else {
                    self.ringing = None;
                    self.report.ring_done.store(true, Ordering::Release);
                }
            }
            for (slot, total) in self.out.iter_mut().zip(&self.sum) {
                *slot =
                    i16::try_from(*total).unwrap_or(if *total < 0 { i16::MIN } else { i16::MAX });
            }
            let Some(stream) = self.speaker.as_mut() else {
                if !self.calls.is_empty() {
                    self.report.count_stand_in(false);
                }
                break;
            };
            if !stream.write(&self.out) {
                break;
            }
        }
        // what a canceller hears as the loudspeaker is what was pulled, which
        // runs ahead of what plays by whatever is held
        if self.speaker.is_some() {
            let base = self.render_delay();
            for call in &mut self.calls {
                let behind = call.behind();
                if behind != call.told_behind {
                    call.told_behind = behind;
                    call.audio.set_render_delay(base.saturating_add(behind));
                }
            }
        }
        self.let_go(&ended);
    }

    /// The ring tone into the ringer's own stream.
    fn ring(&mut self) {
        let Some(stream) = self.ringer.as_mut() else {
            return;
        };
        let format = stream.format();
        let Some(ringing) = self.ringing.as_mut() else {
            return;
        };
        let mut frames = 0_usize;
        while frames < TARGET_QUEUED_FRAMES
            && takes_frame(stream.as_ref(), format.frame_samples, frames)
        {
            frames += 1;
            self.ring_frame.clear();
            self.ring_frame.resize(format.frame_samples, 0);
            if !ringing.next(format.sample_rate_hz, &mut self.ring_frame) {
                self.ringing = None;
                self.report.ring_done.store(true, Ordering::Release);
                return;
            }
            if !stream.write(&self.ring_frame) {
                return;
            }
        }
    }
}
