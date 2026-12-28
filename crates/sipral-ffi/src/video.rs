// SPDX-License-Identifier: AGPL-3.0-only OR LicenseRef-Sipral-Commercial
// Copyright (c) 2026 Sipral

//! Video in a call, behind the `video` feature. Not published: neither the
//! committed header nor a shipped library has it, and it may change without a
//! version.
//!
//! The application owns the camera, the encoder, the decoder and the screen;
//! what crosses here is encoded frames. A call gets a video socket and formats
//! when it is placed, answered, or later ([`sipral_call_add_video`]), and
//! [`sipral_stack_poll_video_event`] says what became of it. A running video
//! has a handle of its own ([`sipral_call_video`]), used from any thread
//! without the stack's lock or the audio's: frames in, frames out, and the
//! datagrams of its socket both ways.

use std::collections::VecDeque;
use std::ffi::c_char;
use std::slice;
use std::time::{Duration, Instant};

use sipral::{
    CallHandle, CallVideo, FrameInfo, H264Format, H264Input, H264Level, MediaEvent,
    PacketizationMode, ProfileLevelId, VideoAgreement, VideoCodec, VideoDatagram, VideoEvent,
    VideoFormat, VideoFrameRefused, VideoSendError, VideoShare, VideoStream, Vp8Format,
};

use crate::abi::{Number, codes, record};
use crate::call::{Reply, SipralCallConfig, described, place};
use crate::error::{Fail, entry, fail};
use crate::handle::{HandleTable, Kind, SIPRAL_HANDLE_NONE, SipralHandle};
use crate::media::{
    SipralDirection, SipralMediaFault, SipralMediaPacket, address, direction_of, fault_of,
    media_failed, names_in, prepare, put,
};
use crate::stack::{
    FAREWELL_CEILING, SipralTransport, StackState, handle_failed, instant_at, media_port_allowed,
    with_stack, with_stack_at,
};
use crate::status::SipralStatus;
use crate::text::{copy_bytes_out, text};
use crate::versioned::{Versioned, pin, read_versioned, write_versioned};

/// The payload types an offer names the two codecs by.
const VP8_PAYLOAD: u8 = 96;
const H264_PAYLOAD: u8 = 97;

/// The largest encoded frame taken: past any picture a call carries.
const FRAME_CEILING: usize = 16 * 1024 * 1024;

codes! {
    /// A video codec.
    #[derive(Clone, Copy, Debug, PartialEq, Eq)]
    pub enum SipralVideoCodec: u32 {
        /// None yet, or one this ABI has no number for.
        Unknown = 0,
        /// VP8 (RFC 7741).
        Vp8 = 1,
        /// H.264, packetization mode 1 (RFC 6184).
        H264 = 2,
    }
}

codes! {
    /// How the application's H.264 encoder writes a frame.
    #[derive(Clone, Copy, Debug, PartialEq, Eq)]
    pub enum SipralH264Input: u32 {
        /// Annex B.
        Default = 0,
        /// NAL units behind start codes, as Android's MediaCodec writes them.
        AnnexB = 1,
        /// Each NAL unit behind its length in four bytes, big-endian, as
        /// VideoToolbox writes them. It leaves the parameter sets in the format
        /// description: put them in front of the keyframes, in the same form.
        LengthPrefixed = 2,
    }
}

codes! {
    /// What a video handle has to say ([`sipral_video_next`]).
    #[derive(Clone, Copy, Debug, PartialEq, Eq)]
    pub enum SipralVideoNews: u32 {
        /// Nothing.
        None = 0,
        /// A frame for the decoder.
        Frame = 1,
        /// The far end needs a keyframe: the encoder's next frame should be one.
        KeyframeRequested = 2,
        /// The encoder is to aim for `bit_rate` from now on
        /// ([`sipral_video_adapt_bit_rate`]).
        BitRate = 3,
    }
}

codes! {
    /// What became of a call's video ([`sipral_stack_poll_video_event`]).
    #[derive(Clone, Copy, Debug, PartialEq, Eq)]
    pub enum SipralVideoChange: u32 {
        /// Nothing happened.
        None = 0,
        /// The call has video: [`sipral_call_video`] gives its handle.
        Started = 1,
        /// It was agreed again: a camera on or off, a hold, another format.
        /// [`sipral_video_info`] has what stands now.
        Changed = 2,
        /// The call goes on without video. Not said for a call that ends. A
        /// [`SipralVideoChange::Started`] right after it is the same video under
        /// other keys, on the same socket: release the handle, take the new one,
        /// and keep the socket until both were read.
        Ended = 3,
        /// The far end took the call, or the change, without the video offered.
        /// The offer stands: should the far end add its video later, it is
        /// answered with this one, at the same socket. A phone that asks its
        /// user first does so within seconds, so give the offer that long before
        /// taking it back. An application that closes the socket or gives the
        /// camera up says so with [`sipral_call_remove_video`], which nothing
        /// answers here.
        Refused = 4,
        /// The far end added video to a call this end gave none.
        /// [`sipral_call_add_video`] offers it back.
        Offered = 5,
        /// The video could not start or go on; `fault` says why. The audio is
        /// not touched. With `SIPRAL_MEDIA_FAULT_ICE`, of a video that had
        /// started, its path is lost and its handle stays good:
        /// `sipral_call_restart_ice` looks for another. After any other fault,
        /// and for one that never started, it is over: the library takes it out
        /// of the call with a re-INVITE of its own, nothing is left to remove,
        /// and [`sipral_call_add_video`] offers another once that is answered.
        Failed = 6,
        /// The far end asked for a keyframe by SIP: [`sipral_video_next`] says
        /// it, and no datagram of the video's came to wake its thread.
        KeyframeRequested = 7,
        /// A video whose path was lost has another, after an ICE restart of
        /// either end: its pictures go on under the same handle.
        PathFound = 8,
    }
}

record! {
    /// Where a call's video goes and what it may be.
    ///
    /// Set `size` and zero the rest before filling it in.
    #[derive(Clone, Copy)]
    pub struct SipralVideoConfig {
        /// `sizeof` this struct, as the caller's header declares it.
        pub size: usize,
        /// The socket video arrives at, as `host:port`: one of its own, never
        /// the audio's. RTCP uses the port after it unless the ends agree to
        /// share one.
        ///
        /// With `SIPRAL_NAT_STUN`, name it to `sipral_stack_nat_map` first, as
        /// the audio's: the video is then described by its public address, and
        /// in a call with ICE by its TURN relay too. Until both are answered the
        /// call is `SIPRAL_STATUS_WRONG_STATE`, with full trickle as well: the
        /// video's candidates all go in its description.
        pub address: *const c_char,
        /// How many bytes of it.
        pub address_len: usize,
        /// The codecs, most preferred first, comma separated: `H264`, `VP8`.
        /// Null for both in that order.
        pub codecs: *const c_char,
        /// How many bytes of it.
        pub codecs_len: usize,
        /// The H.264 `profile-level-id` as a number, `0x42e01f` for constrained
        /// baseline at level 3.1, which zero stands for.
        pub h264_profile_level_id: u32,
        /// How the H.264 encoder writes a frame.
        pub h264_input: Number<SipralH264Input>,
        /// Which way pictures may flow. Zero for both;
        /// `SIPRAL_DIRECTION_RECV_ONLY` shows the far end's picture with this
        /// end's camera off.
        pub direction: Number<SipralDirection>,
        /// Zero.
        pub reserved: u32,
    }
}

// Safety: plain data, and all-zero is refused when read, not undefined.
unsafe impl Versioned for SipralVideoConfig {
    const NAME: &'static str = "sipral_video_config";
    const PIN: crate::versioned::Pin = pin!(SipralVideoConfig, reserved);

    fn set_declared_size(&mut self, bytes: usize) {
        self.size = bytes;
    }
}

record! {
    /// What a call's video runs with now. Set `size` first.
    #[derive(Clone, Copy)]
    pub struct SipralVideoInfo {
        /// How many bytes of this struct the library filled in.
        pub size: usize,
        /// The codec to send. The far end may send any other the two agreed:
        /// each frame of its says which.
        pub codec: Number<SipralVideoCodec>,
        /// Which way pictures may flow, as seen from here.
        pub direction: Number<SipralDirection>,
        /// Whether frames are taken for sending. Zero while the call is held or
        /// the direction does not send, and until the video has its keys (DTLS)
        /// and its path (ICE): `SIPRAL_VIDEO_NEWS_KEYFRAME_REQUESTED` says when.
        pub sending: u32,
        /// Whether the stream is encrypted.
        pub encrypted: u32,
        /// The far end's H.264 `profile-level-id`; zero for VP8.
        pub h264_profile_level_id: u32,
        /// The highest H.264 level to encode at, as a `level_idc`: 31 for level
        /// 3.1, 9 for level 1b. Zero for VP8.
        pub h264_send_level: u32,
        /// The most VP8 frames a second the far end decodes; zero for no limit
        /// said, and for H.264.
        pub vp8_max_frame_rate: u32,
        /// The most 16x16 macroblocks in a VP8 frame it decodes; zero for no
        /// limit said, and for H.264.
        pub vp8_max_macroblocks: u32,
        /// Whether `round_trip_us` is known.
        pub has_round_trip: u32,
        /// Zero.
        pub reserved: u32,
        /// The round trip to the far end, from its last report.
        pub round_trip_us: u64,
    }
}

// Safety: integers, and zero is a valid value of each.
unsafe impl Versioned for SipralVideoInfo {
    const NAME: &'static str = "sipral_video_info";
    const PIN: crate::versioned::Pin = pin!(SipralVideoInfo, round_trip_us);

    fn set_declared_size(&mut self, bytes: usize) {
        self.size = bytes;
    }
}

record! {
    /// What a call's video has counted since it started. Set `size` first.
    #[derive(Clone, Copy)]
    pub struct SipralVideoStats {
        /// How many bytes of this struct the library filled in.
        pub size: usize,
        /// RTP packets sent.
        pub packets_sent: u64,
        /// Their bytes, headers included and encryption's own left out.
        pub bytes_sent: u64,
        /// Frames taken for sending.
        pub frames_sent: u64,
        /// Those of them that were keyframes.
        pub keyframes_sent: u64,
        /// Times the encoder was asked for a keyframe.
        pub keyframes_requested: u64,
        /// RTP packets of the far end's taken.
        pub packets_received: u64,
        /// Packets that never came. One that arrives late, or is sent again, is
        /// taken back out of the count.
        pub packets_lost: u64,
        /// Frames of the far end's put together whole.
        pub frames_received: u64,
        /// Frames given up on: a packet missing, or a keyframe waited for.
        pub frames_dropped: u64,
        /// Times this end needed a keyframe of the far end's.
        pub keyframes_needed: u64,
        /// The interarrival jitter of what the far end sends (RFC 3550 §6.4.1).
        pub jitter_us: u64,
        /// Packets of this end's the far end counted lost, as of its last
        /// report.
        pub far_lost: u32,
        /// Whether it has reported.
        pub has_far_lost: u32,
    }
}

// Safety: integers, and zero is a valid value of each.
unsafe impl Versioned for SipralVideoStats {
    const NAME: &'static str = "sipral_video_stats";
    const PIN: crate::versioned::Pin = pin!(SipralVideoStats, has_far_lost);

    fn set_declared_size(&mut self, bytes: usize) {
        self.size = bytes;
    }
}

record! {
    /// One datagram of a call's video on its way out.
    ///
    /// The caller fills in `size`, the two pointers and the two capacities.
    #[derive(Clone, Copy)]
    pub struct SipralVideoPacket {
        /// `sizeof` this struct, as the caller's header declares it.
        pub size: usize,
        /// Where to write the packet. At least `SIPRAL_MEDIA_PACKET_BYTES`.
        pub data: *mut u8,
        /// How much room `data` has.
        pub capacity: usize,
        /// How much was written. Zero: nothing is due.
        pub len: usize,
        /// Where to write the destination, as `host:port` with a trailing NUL,
        /// or null.
        pub destination: *mut c_char,
        /// How much room it has. At least `SIPRAL_ADDRESS_BYTES` when not null.
        pub destination_capacity: usize,
        /// How many bytes of it were written, the NUL not counted.
        pub destination_len: usize,
        /// Milliseconds until something may be due, when `len` is zero and
        /// `has_deadline` is one. Never zero then.
        pub next_poll_in_ms: u64,
        /// Whether there is such a time. Zero: wait for a frame or a datagram.
        pub has_deadline: u32,
        /// One for a packet that leaves from the port after the video socket's:
        /// RTCP, where the ends did not agree to share the port.
        pub control: u32,
        /// One when [`sipral_video_next`] has something to say. Not all of it
        /// comes with a datagram.
        pub has_news: u32,
        /// One when the stack is to be polled at once, whatever its own time
        /// says: the far end takes keyframe requests by SIP alone, and there is
        /// one to send. Said once.
        pub poll_stack: u32,
        /// How the packet leaves: UDP for a datagram, or TCP or TLS for bytes
        /// to write, in order, on the video socket's connection to the TURN
        /// server (`SIPRAL_EVENT_KIND_TURN_STREAM`).
        pub protocol: Number<SipralTransport>,
        /// The port of the socket it leaves from, `control` counted in: which of
        /// a call's sockets, once its video moved or came back on another.
        pub from_port: u32,
    }
}

// Safety: plain data; the pointers are the caller's buffers, and all-zero is
// refused when read, not undefined.
unsafe impl Versioned for SipralVideoPacket {
    const NAME: &'static str = "sipral_video_packet";
    const PIN: crate::versioned::Pin = pin!(SipralVideoPacket, from_port);

    fn set_declared_size(&mut self, bytes: usize) {
        self.size = bytes;
    }
}

record! {
    /// What [`sipral_video_next`] hands over: a frame, or word of the far end.
    ///
    /// The caller fills in `size`, `data` and `capacity`.
    #[derive(Clone, Copy)]
    pub struct SipralVideoFrame {
        /// `sizeof` this struct, as the caller's header declares it.
        pub size: usize,
        /// Where to write the frame.
        pub data: *mut u8,
        /// How much room `data` has.
        pub capacity: usize,
        /// The frame's length, written also when there was no room for it.
        pub len: usize,
        /// When its last packet arrived, on the caller's clock.
        pub arrived_ms: u64,
        /// When to show it for the picture to match the sound, on the same
        /// clock: as long after it arrived as audio takes to be heard, set
        /// right by the far end's reports. Never before `arrived_ms`; the audio
        /// does not wait for a picture shown later. It may be hundreds of
        /// milliseconds away: keep frames as they came until shortly before,
        /// since a decoder has room for few decoded ones.
        pub show_at_ms: u64,
        /// What this is. `bit_rate` is [`SipralVideoNews::BitRate`]'s, and the
        /// other members a frame's.
        pub kind: Number<SipralVideoNews>,
        /// The codec it is in, which may change from one to the next where the
        /// ends agreed several.
        pub codec: Number<SipralVideoCodec>,
        /// Whether it decodes on its own.
        pub keyframe: u32,
        /// Its RTP timestamp, on the 90 kHz clock.
        pub timestamp: u32,
        /// Whether something was lost since the last frame handed over, so that
        /// what this one depends on may never have arrived.
        pub after_loss: u32,
        /// What the encoder is to aim for, in bits a second.
        pub bit_rate: u32,
    }
}

// Safety: plain data; the pointer is the caller's buffer, and all-zero is
// refused when read, not undefined.
unsafe impl Versioned for SipralVideoFrame {
    const NAME: &'static str = "sipral_video_frame";
    const PIN: crate::versioned::Pin = pin!(SipralVideoFrame, bit_rate);

    fn set_declared_size(&mut self, bytes: usize) {
        self.size = bytes;
    }
}

record! {
    /// What became of one call's video. Set `size` first.
    #[derive(Clone, Copy)]
    pub struct SipralVideoEvent {
        /// How many bytes of this struct the library filled in.
        pub size: usize,
        /// The call.
        pub call: SipralHandle,
        /// What happened. `SIPRAL_VIDEO_CHANGE_NONE`: nothing left to tell.
        pub change: Number<SipralVideoChange>,
        /// Why, for `SIPRAL_VIDEO_CHANGE_FAILED`.
        pub fault: Number<SipralMediaFault>,
    }
}

// Safety: integers, and zero is a valid value of each.
unsafe impl Versioned for SipralVideoEvent {
    const NAME: &'static str = "sipral_video_event";
    const PIN: crate::versioned::Pin = pin!(SipralVideoEvent, fault);

    fn set_declared_size(&mut self, bytes: usize) {
        self.size = bytes;
    }
}

/// What a stack has to say about its calls' videos.
#[derive(Default)]
pub(crate) struct Told {
    events: VecDeque<(SipralHandle, SipralVideoChange, SipralMediaFault)>,
    farewells: VecDeque<(SipralHandle, VideoDatagram)>,
}

/// Keep a media event about video for [`sipral_stack_poll_video_event`]. False
/// for one that is not about video.
pub(crate) fn told(state: &mut StackState, call: CallHandle, event: &MediaEvent) -> bool {
    let (change, fault) = match event {
        MediaEvent::VideoStarted { .. } => (SipralVideoChange::Started, SipralMediaFault::None),
        MediaEvent::VideoChanged { .. } => (SipralVideoChange::Changed, SipralMediaFault::None),
        MediaEvent::VideoEnded => (SipralVideoChange::Ended, SipralMediaFault::None),
        MediaEvent::VideoRefused => (SipralVideoChange::Refused, SipralMediaFault::None),
        MediaEvent::VideoOffered => (SipralVideoChange::Offered, SipralMediaFault::None),
        MediaEvent::VideoFailed(error) => (SipralVideoChange::Failed, fault_of(error)),
        MediaEvent::VideoPathFound => (SipralVideoChange::PathFound, SipralMediaFault::None),
        MediaEvent::VideoKeyframeRequested => {
            (SipralVideoChange::KeyframeRequested, SipralMediaFault::None)
        }
        _ => return false,
    };
    let handle = state.calls.name_of(call).unwrap_or(SIPRAL_HANDLE_NONE);
    let events = &mut state.video.events;
    if events.len() >= FAREWELL_CEILING {
        events.pop_front();
    }
    events.push_back((handle, change, fault));
    true
}

/// Forget what was not read of a call that ended: its handle names nothing now.
pub(crate) fn forget(state: &mut StackState, call: SipralHandle) {
    state.video.events.retain(|(of, ..)| *of != call);
}

/// Keep the RTCP goodbyes of the videos that ended, while their calls are still
/// known.
pub(crate) fn farewells(state: &mut StackState, now: Instant) {
    while let Some((call, datagram)) = state.engine.poll_video(now) {
        let handle = state.calls.name_of(call).unwrap_or(SIPRAL_HANDLE_NONE);
        let farewells = &mut state.video.farewells;
        if farewells.len() >= FAREWELL_CEILING {
            farewells.pop_front();
            state.farewells_dropped = state.farewells_dropped.saturating_add(1);
        }
        farewells.push_back((handle, datagram));
    }
}

/// `video`, described by the address the stack learned for its socket. Refused while that, or a
/// relay for the socket, is still waited for: a video line names all its candidates at once.
pub(crate) fn outside(state: &StackState, video: CallVideo) -> Result<CallVideo, Fail> {
    media_port_allowed(state, video.address)?;
    let public = crate::nat::Nat::public_for(state, video.address)?;
    #[cfg(all(feature = "stun", feature = "ice"))]
    crate::nat::Nat::relay_ready(state, video.address)?;
    Ok(match public {
        Some(public) => video.with_public_address(public),
        None => video,
    })
}

/// The direction a caller names, zero standing for both ways.
fn direction(asked: u32) -> Result<sipral::Direction, Fail> {
    use sipral::Direction;
    match asked {
        0 | 1 => Ok(Direction::SendRecv),
        2 => Ok(Direction::SendOnly),
        3 => Ok(Direction::RecvOnly),
        4 => Ok(Direction::Inactive),
        other => Err(fail(
            SipralStatus::InvalidArgument,
            format!("direction is {other}, which names no direction"),
        )),
    }
}

/// The formats a caller's codec names stand for.
fn formats(list: Option<&str>, profile_level_id: u32) -> Result<Vec<VideoFormat>, Fail> {
    let level = match profile_level_id.to_be_bytes() {
        [0, 0, 0, 0] => ProfileLevelId::CONSTRAINED_BASELINE_3_1,
        [0, profile_idc, profile_iop, level_idc] => ProfileLevelId {
            profile_idc,
            profile_iop,
            level_idc,
        },
        _ => {
            return Err(fail(
                SipralStatus::InvalidArgument,
                format!("h264_profile_level_id is {profile_level_id:#x}, and it is three bytes"),
            ));
        }
    };
    let h264 = H264Format::new(level, PacketizationMode::NonInterleaved);
    let named = match list {
        Some(list) => names_in(list)?,
        None => vec!["H264", "VP8"],
    };
    named
        .into_iter()
        .map(|name| {
            if name.eq_ignore_ascii_case("H264") {
                Ok(VideoFormat::new(
                    H264_PAYLOAD,
                    VideoCodec::H264(h264.clone()),
                ))
            } else if name.eq_ignore_ascii_case("VP8") {
                Ok(VideoFormat::new(
                    VP8_PAYLOAD,
                    VideoCodec::Vp8(Vp8Format::default()),
                ))
            } else {
                Err(fail(
                    SipralStatus::NotSupported,
                    format!("codecs names {name}, and this build carries H264 and VP8"),
                ))
            }
        })
        .collect()
}

/// What a caller's configuration asks for.
///
/// # Safety
///
/// `video` must point at a `sipral_video_config_t` whose `size` member says how
/// long it is, with every pointer in it readable for the length beside it.
unsafe fn asked(video: *const SipralVideoConfig) -> Result<CallVideo, Fail> {
    let config = unsafe { read_versioned(video) }?;
    let socket = unsafe { address(config.address, config.address_len, "address") }?;
    let list = unsafe { text(config.codecs, config.codecs_len, "codecs") }?;
    let formats = formats(list, config.h264_profile_level_id)?;
    let input = match config.h264_input {
        0 | 1 => H264Input::AnnexB,
        2 => H264Input::LengthPrefixed,
        other => {
            return Err(fail(
                SipralStatus::InvalidArgument,
                format!("h264_input is {other}, which names no way of writing a frame"),
            ));
        }
    };
    Ok(CallVideo::new(socket, formats)
        .with_h264_input(input)
        .with_direction(direction(config.direction)?))
}

entry! {
    /// `sipral_call_place` with video offered beside the audio.
    ///
    /// `config.media_address` is required. A far end without video takes the
    /// call without it (`SIPRAL_VIDEO_CHANGE_REFUSED`), and the call keeps the
    /// offer until `sipral_call_remove_video` or its end.
    ///
    /// # Safety
    ///
    /// `config` and `out_call` as for `sipral_call_place`. `video` must point at
    /// a `sipral_video_config_t` whose `size` member says how long it is, with
    /// every pointer in it readable for the length beside it.
    fn sipral_call_place_with_video(
        stack: SipralHandle,
        account: SipralHandle,
        config: *const SipralCallConfig,
        video: *const SipralVideoConfig,
        out_call: *mut SipralHandle,
        now_ms: u64,
    ) {
        let video = unsafe { asked(video) }?;
        unsafe { place(stack, account, config, Some(video), out_call, now_ms) }
    }
}

entry! {
    /// `sipral_call_ring_media`, describing the video too. The call keeps the
    /// video it rang with, answered with `sipral_call_answer_with` or with
    /// `sipral_call_answer_with_video`.
    ///
    /// # Safety
    ///
    /// `config` as for `sipral_call_ring_media`, and `video` as for
    /// `sipral_call_place_with_video`.
    fn sipral_call_ring_media_with_video(
        stack: SipralHandle,
        call: SipralHandle,
        config: *const SipralCallConfig,
        video: *const SipralVideoConfig,
        now_ms: u64,
    ) {
        let video = unsafe { asked(video) }?;
        unsafe { described(stack, call, config, Some(video), now_ms, Reply::Ring) }
    }
}

entry! {
    /// `sipral_call_answer_with`, answering the video the far end offers too.
    ///
    /// A call without video in its offer is answered without, and video the far
    /// end adds later is then answered with `video`.
    ///
    /// `SIPRAL_STATUS_WRONG_STATE`, with nothing sent, for a call rung with
    /// media and no video: what it was told stands, so answer without and call
    /// `sipral_call_add_video`. One rung with video keeps the video it rang
    /// with.
    ///
    /// # Safety
    ///
    /// `config` as for `sipral_call_answer_with`, and `video` as for
    /// `sipral_call_place_with_video`.
    fn sipral_call_answer_with_video(
        stack: SipralHandle,
        call: SipralHandle,
        config: *const SipralCallConfig,
        video: *const SipralVideoConfig,
        now_ms: u64,
    ) {
        let video = unsafe { asked(video) }?;
        unsafe { described(stack, call, config, Some(video), now_ms, Reply::Answer) }
    }
}

entry! {
    /// Whether the far end's last description has video: for a call that came
    /// in, whether to answer it with some, and for a running one without video,
    /// whether the far end wanted it.
    ///
    /// # Safety
    ///
    /// `out_offers` must point at one `uint32_t`.
    fn sipral_call_offers_video(
        stack: SipralHandle,
        call: SipralHandle,
        out_offers: *mut u32,
    ) {
        if out_offers.is_null() {
            return Err(fail(SipralStatus::InvalidArgument, "out_offers is null"));
        }
        let offers = with_stack(stack, |state| {
            let id = state.calls.get(call).map_err(handle_failed)?;
            Ok(state.engine.far_end_offers_video(id))
        })?;
        unsafe { out_offers.write(u32::from(offers)) };
        Ok(())
    }
}

entry! {
    /// Add video to a call that has none, with a re-INVITE.
    ///
    /// `SIPRAL_STATUS_WRONG_STATE` for a call that has video or can have none,
    /// or with another change of it still unanswered.
    ///
    /// # Safety
    ///
    /// `video` as for `sipral_call_place_with_video`.
    fn sipral_call_add_video(
        stack: SipralHandle,
        call: SipralHandle,
        video: *const SipralVideoConfig,
        now_ms: u64,
    ) {
        let video = unsafe { asked(video) }?;
        with_stack_at(stack, now_ms, |state, now| {
            let id = state.calls.get(call).map_err(handle_failed)?;
            let video = outside(state, video)?;
            let socket = video.address;
            #[cfg(all(feature = "stun", feature = "ice"))]
            let relay = crate::nat::Nat::take_relay(state, socket);
            let (engine, agent) = (&mut state.engine, &mut state.agent);
            #[cfg(all(feature = "stun", feature = "ice"))]
            let added = match relay {
                Some(relay) => engine.add_video_with_relay(agent, id, video, relay, now),
                None => engine.add_video(agent, id, video, now),
            };
            #[cfg(not(all(feature = "stun", feature = "ice")))]
            let added = engine.add_video(agent, id, video, now);
            // a refused offer's relay goes back onto its socket
            crate::nat::Nat::take_back(state, now);
            added.map_err(|error| media_failed(&error))?;
            crate::nat::Nat::spent(state, socket, now);
            Ok(())
        })
    }
}

entry! {
    /// Take the video out of a call and leave its audio. For a call whose video
    /// the far end refused, take back what it was offered: video the far end
    /// adds later is then `SIPRAL_VIDEO_CHANGE_OFFERED`.
    ///
    /// # Safety
    ///
    /// Safe to call with any handle values.
    fn sipral_call_remove_video(stack: SipralHandle, call: SipralHandle, now_ms: u64) {
        with_stack_at(stack, now_ms, |state, now| {
            let id = state.calls.get(call).map_err(handle_failed)?;
            state
                .engine
                .remove_video(&mut state.agent, id, now)
                .map_err(|error| media_failed(&error))
        })
    }
}

entry! {
    /// Change which way a call's video may flow, as a `sipral_direction_t`:
    /// `SIPRAL_DIRECTION_RECV_ONLY` turns this end's camera off.
    /// `SIPRAL_VIDEO_CHANGE_CHANGED` follows once the far end agrees. A far end
    /// that refuses is `SIPRAL_EVENT_KIND_SESSION_CHANGE_FAILED`, as for a hold,
    /// and the direction stays what [`sipral_video_info`] says.
    ///
    /// # Safety
    ///
    /// Safe to call with any handle values.
    fn sipral_call_direct_video(
        stack: SipralHandle,
        call: SipralHandle,
        direction: Number<SipralDirection>,
        now_ms: u64,
    ) {
        let wanted = self::direction(direction)?;
        with_stack_at(stack, now_ms, |state, now| {
            let id = state.calls.get(call).map_err(handle_failed)?;
            state
                .engine
                .direct_video(&mut state.agent, id, wanted, now)
                .map_err(|error| media_failed(&error))
        })
    }
}

entry! {
    /// Give a call's video another socket, before the
    /// `sipral_call_media_readdress` that tells the far end of both.
    /// `public_address` is that socket as seen from outside, or empty for what
    /// `sipral_stack_nat_map` learned of it.
    ///
    /// A video over ICE takes the socket's TURN relay too, and stays on its old
    /// socket until that re-INVITE goes. If the video ends before, the new
    /// socket carried no call: `sipral_stack_nat_unmap` gives its relay back.
    /// `SIPRAL_STATUS_WRONG_STATE` while its mapping, or its relay under ICE,
    /// is still awaited.
    ///
    /// # Safety
    ///
    /// `address` must be readable for `address_len` bytes, and
    /// `public_address` null or readable for `public_address_len`.
    fn sipral_call_move_video(
        stack: SipralHandle,
        call: SipralHandle,
        address: *const c_char,
        address_len: usize,
        public_address: *const c_char,
        public_address_len: usize,
    ) {
        let local = unsafe { self::address(address, address_len, "address") }?;
        let public = if public_address_len == 0 {
            None
        } else {
            Some(unsafe {
                self::address(public_address, public_address_len, "public_address")
            }?)
        };
        with_stack(stack, |state| {
            let id = state.calls.get(call).map_err(handle_failed)?;
            let (public, relay) = crate::call::outside_next(state, id, (local, public))?;
            #[cfg(feature = "ice")]
            let moved = match relay {
                Some(relay) => state
                    .engine
                    .move_video_with_relay(id, (local, public), relay),
                None => state.engine.move_video(id, local, public),
            };
            #[cfg(not(feature = "ice"))]
            let moved = {
                let _: crate::nat::HeldRelay = relay;
                state.engine.move_video(id, local, public)
            };
            let now = state.last_instant();
            crate::nat::Nat::take_back(state, now);
            moved.map_err(|error| media_failed(&error))?;
            crate::nat::Nat::spent(state, local, now);
            Ok(())
        })
    }
}

entry! {
    /// The next thing that happened to a call's video. Call after every
    /// `sipral_stack_poll` until `change` is `SIPRAL_VIDEO_CHANGE_NONE`.
    ///
    /// # Safety
    ///
    /// `event` must point at a `sipral_video_event_t` whose `size` member says
    /// how long it is.
    fn sipral_stack_poll_video_event(stack: SipralHandle, event: *mut SipralVideoEvent) {
        let mut out = unsafe { read_versioned(event) }?;
        let next = with_stack(stack, |state| Ok(state.video.events.pop_front()))?;
        let (call, change, fault) = next.unwrap_or((
            SIPRAL_HANDLE_NONE,
            SipralVideoChange::None,
            SipralMediaFault::None,
        ));
        out.call = call;
        out.change = change as u32;
        out.fault = fault as u32;
        unsafe { write_versioned(event, out) }
    }
}

entry! {
    /// The last packets of a video that ended, from the socket the call named by
    /// `out_call` gave it: its RTCP goodbye, and the request that gives its TURN
    /// relay back. Call after every `sipral_stack_poll` until `packet` has `len`
    /// zero, and before closing the connection a `SIPRAL_TURN_STREAM_CLOSE`
    /// names. The socket is still needed while `sipral_stack_nat_held` says so.
    ///
    /// # Safety
    ///
    /// `out_call` must point at one `sipral_handle_t`, and `packet` at a
    /// `sipral_video_packet_t` as `sipral_video_poll_transmit` describes.
    fn sipral_stack_poll_video_farewell(
        stack: SipralHandle,
        out_call: *mut SipralHandle,
        packet: *mut SipralVideoPacket,
    ) {
        if out_call.is_null() {
            return Err(fail(SipralStatus::InvalidArgument, "out_call is null"));
        }
        let mut out = unsafe { read_versioned(packet) }?;
        let mut room = room_in(&mut out)?;
        let call = with_stack(stack, |state| {
            let Some((call, datagram)) = state.video.farewells.pop_front() else {
                return Ok(SIPRAL_HANDLE_NONE);
            };
            unsafe { filled(&mut out, &mut room, &datagram) }?;
            Ok(call)
        })?;
        unsafe { out_call.write(call) };
        unsafe { write_versioned(packet, out) }
    }
}

/// Every video handle this process has handed out.
static VIDEOS: HandleTable<VideoEntry> = HandleTable::new(Kind::Video);

/// What a video handle names.
struct VideoEntry {
    share: VideoShare,
    /// The minting stack's clock origin, copied so video never touches it.
    origin: Instant,
    /// The minting stack, for its networking component to be told of what there is to send.
    stack: SipralHandle,
}

impl VideoEntry {
    /// `at` in milliseconds on the caller's clock.
    fn millis(&self, at: Instant) -> u64 {
        let since = at.saturating_duration_since(self.origin);
        u64::try_from(since.as_millis()).unwrap_or(u64::MAX)
    }
}

/// Do something with one call's video, taking its own lock alone.
fn with_video<R>(
    video: SipralHandle,
    act: impl FnOnce(&mut VideoStream, &VideoEntry) -> Result<R, Fail>,
) -> Result<R, Fail> {
    let entry = VIDEOS.get(video).map_err(handle_failed)?;
    entry
        .share
        .with(|stream| act(stream, &entry))
        .map_err(|_| {
            fail(
                SipralStatus::WrongState,
                "this video has ended: the call is over, its video was removed or its stack was \
                 destroyed, and all that is left to do with the handle is release it",
            )
        })?
}

/// [`with_video`], for what leaves the video something to send: the networking component's loop,
/// where it carries the video, may be waiting on another thread.
fn with_video_to_send<R>(
    video: SipralHandle,
    act: impl FnOnce(&mut VideoStream, &VideoEntry) -> Result<R, Fail>,
) -> Result<R, Fail> {
    let (done, stack) = with_video(video, |stream, entry| {
        Ok((act(stream, entry)?, entry.stack))
    })?;
    crate::network::wake(stack);
    Ok(done)
}

/// Whether `video` names a video that runs, and if not why.
#[cfg(feature = "network")]
pub(crate) fn running(video: SipralHandle) -> Result<(), Fail> {
    with_video(video, |_, _| Ok(()))
}

entry! {
    /// A handle on one call's running video, written to `out_video`.
    ///
    /// `SIPRAL_VIDEO_CHANGE_STARTED` says when there is one. Any thread may use
    /// it: no `sipral_video_` entry point takes the stack's lock or the audio's.
    /// Holds and changes keep it valid; once the video ends they answer
    /// `SIPRAL_STATUS_WRONG_STATE`, except `sipral_video_statistics`. Several handles on one call are the same
    /// video, and what one reads the others do not. Release each with
    /// `sipral_video_release`.
    ///
    /// `SIPRAL_STATUS_WRONG_STATE` for a call without video.
    ///
    /// # Safety
    ///
    /// `out_video` must point at one `sipral_handle_t`.
    fn sipral_call_video(stack: SipralHandle, call: SipralHandle, out_video: *mut SipralHandle) {
        if out_video.is_null() {
            return Err(fail(SipralStatus::InvalidArgument, "out_video is null"));
        }
        let (entry, tag) = with_stack(stack, |state| {
            let id = state.calls.get(call).map_err(handle_failed)?;
            let share = state
                .engine
                .video(id)
                .ok_or_else(|| fail(SipralStatus::WrongState, "this call has no video running"))?;
            let entry = VideoEntry {
                share,
                origin: state.origin(),
                stack,
            };
            Ok((entry, state.tag.tag()))
        })?;
        let handle = VIDEOS
            .insert(tag, entry)
            .map_err(|status| fail(status, "no room for another video handle"))?;
        unsafe { out_video.write(handle) };
        Ok(())
    }
}

entry! {
    /// Let a video handle go. The video itself is not touched.
    ///
    /// # Safety
    ///
    /// Safe to call with any handle value.
    fn sipral_video_release(video: SipralHandle) {
        VIDEOS.remove(video).map_err(handle_failed)?;
        Ok(())
    }
}

/// A level as the `level_idc` this ABI writes it as.
fn level_idc(level: H264Level) -> u32 {
    level.idc().map_or(9, u32::from)
}

entry! {
    /// What the video runs with now.
    ///
    /// # Safety
    ///
    /// `info` must point at a `sipral_video_info_t` whose `size` member says how
    /// long it is.
    fn sipral_video_info(video: SipralHandle, info: *mut SipralVideoInfo) {
        // size first, so a wrong size is reported before anything about the call
        unsafe { crate::versioned::declared_size(info.cast_const()) }?;
        let mut out = SipralVideoInfo {
            size: size_of::<SipralVideoInfo>(),
            codec: SipralVideoCodec::Unknown as u32,
            direction: 0,
            sending: 0,
            encrypted: 0,
            h264_profile_level_id: 0,
            h264_send_level: 0,
            vp8_max_frame_rate: 0,
            vp8_max_macroblocks: 0,
            has_round_trip: 0,
            reserved: 0,
            round_trip_us: 0,
        };
        with_video(video, |stream, _| {
            match stream.codec() {
                Some(VideoAgreement::Vp8(limits)) => {
                    out.codec = SipralVideoCodec::Vp8 as u32;
                    out.vp8_max_frame_rate = limits.max_fr.unwrap_or(0);
                    out.vp8_max_macroblocks = limits.max_fs.unwrap_or(0);
                }
                Some(VideoAgreement::H264(agreed)) => {
                    out.codec = SipralVideoCodec::H264 as u32;
                    let theirs = agreed.profile_level_id;
                    out.h264_profile_level_id = u32::from_be_bytes([
                        0,
                        theirs.profile_idc,
                        theirs.profile_iop,
                        theirs.level_idc,
                    ]);
                    out.h264_send_level = level_idc(agreed.send_level);
                }
                _ => {}
            }
            out.direction = direction_of(stream.direction()) as u32;
            out.sending = u32::from(
                stream.is_sending() && !stream.is_awaiting_keys() && !stream.is_awaiting_path(),
            );
            out.encrypted = u32::from(stream.is_encrypted());
            if let Some(trip) = stream.round_trip_time() {
                out.has_round_trip = 1;
                out.round_trip_us = u64::try_from(trip.as_micros()).unwrap_or(u64::MAX);
            }
            Ok(())
        })?;
        unsafe { write_versioned(info, out) }
    }
}

entry! {
    /// What the video has counted since it started, whatever holds, moves and
    /// changes of format came between. Once it ended, what it had counted by
    /// then, until the handle is released.
    ///
    /// # Safety
    ///
    /// `stats` must point at a `sipral_video_stats_t` whose `size` member says
    /// how long it is.
    fn sipral_video_statistics(video: SipralHandle, stats: *mut SipralVideoStats) {
        // size first, so a wrong size is reported before anything about the call
        unsafe { crate::versioned::declared_size(stats.cast_const()) }?;
        let entry = VIDEOS.get(video).map_err(handle_failed)?;
        let counted = entry.share.statistics();
        let out = SipralVideoStats {
            size: size_of::<SipralVideoStats>(),
            packets_sent: counted.packets_sent,
            bytes_sent: counted.octets_sent,
            frames_sent: counted.frames_sent,
            keyframes_sent: counted.keyframes_sent,
            keyframes_requested: counted.keyframes_requested,
            packets_received: counted.packets_received,
            packets_lost: counted.packets_lost,
            frames_received: counted.frames_received,
            frames_dropped: counted.frames_dropped,
            keyframes_needed: counted.keyframes_needed,
            jitter_us: u64::try_from(counted.jitter.as_micros()).unwrap_or(u64::MAX),
            far_lost: counted.far_lost.unwrap_or(0),
            has_far_lost: u32::from(counted.far_lost.is_some()),
        };
        unsafe { write_versioned(stats, out) }
    }
}

entry! {
    /// The H.264 parameter sets the far end described, as an Annex B stream to
    /// give the decoder before its first frame. `out_len` zero: it described
    /// none, and sends them in its stream.
    ///
    /// Always writes the length needed; `SIPRAL_STATUS_BUFFER_TOO_SMALL` when
    /// `capacity` is less.
    ///
    /// # Safety
    ///
    /// `buffer` must be writable for `capacity` bytes, or null with a capacity
    /// of zero, and `out_len` must point at one `size_t`.
    fn sipral_video_parameter_sets(
        video: SipralHandle,
        buffer: *mut u8,
        capacity: usize,
        out_len: *mut usize,
    ) {
        let sets = with_video(video, |stream, _| {
            Ok(match stream.codec() {
                Some(VideoAgreement::H264(agreed)) => agreed.remote_parameter_sets(),
                _ => None,
            })
        })?;
        let mut stream = Vec::new();
        for set in sets.unwrap_or_default() {
            stream.extend_from_slice(&[0, 0, 0, 1]);
            stream.extend_from_slice(&set);
        }
        unsafe { copy_bytes_out(&stream, buffer, capacity, out_len) }
    }
}

/// Why a frame was not taken.
fn refused(why: &VideoFrameRefused) -> Fail {
    let status = match why {
        VideoFrameRefused::NotSending
        | VideoFrameRefused::Stream(VideoSendError::NotKeyed | VideoSendError::NoPath) => {
            SipralStatus::WrongState
        }
        VideoFrameRefused::Stream(
            VideoSendError::QueueFull { .. } | VideoSendError::KeyframeOwed,
        ) => SipralStatus::Exhausted,
        _ => SipralStatus::InvalidArgument,
    };
    fail(status, why.to_string())
}

entry! {
    /// Send one encoded frame, captured at `captured_ms` on the clock every
    /// other call here is given. `out_packets`, when not null, gets how many
    /// packets it made; `sipral_video_poll_transmit` gives them.
    ///
    /// H.264 parameter sets go in front of the first keyframe, in the same
    /// form, and of any keyframe they changed at; the ones after it carry them
    /// whether the encoder repeats them or not.
    ///
    /// `SIPRAL_STATUS_WRONG_STATE` while the video is not sending, or has no
    /// keys or no path yet (`sending` in [`sipral_video_info`]): the frame is
    /// gone, its parameter sets are kept for the keyframe asked for next.
    /// `SIPRAL_STATUS_EXHAUSTED` when the encoder writes faster than the rate
    /// set, with nothing of the frame queued: the next to send is a keyframe,
    /// since the ones that refer to this one no longer decode, and
    /// `SIPRAL_VIDEO_NEWS_KEYFRAME_REQUESTED` asks for it;
    /// `SIPRAL_STATUS_INVALID_ARGUMENT` for bytes that are no frame, and for a
    /// keyframe with no parameter sets in it or before it on this video.
    ///
    /// # Safety
    ///
    /// `data` must be readable for `len` bytes, and `out_packets` null or
    /// pointing at one `uint32_t`.
    fn sipral_video_send_frame(
        video: SipralHandle,
        data: *const u8,
        len: usize,
        captured_ms: u64,
        out_packets: *mut u32,
    ) {
        if data.is_null() || len == 0 || len > FRAME_CEILING {
            return Err(fail(
                SipralStatus::InvalidArgument,
                format!("data says it is {len} bytes, and a frame is 1 to {FRAME_CEILING}"),
            ));
        }
        let frame = unsafe { slice::from_raw_parts(data, len) };
        let packets = with_video_to_send(video, |stream, entry| {
            let captured = instant_at(entry.origin, captured_ms)?;
            stream.send_frame(frame, captured).map_err(|why| refused(&why))
        })?;
        if !out_packets.is_null() {
            unsafe { out_packets.write(u32::try_from(packets).unwrap_or(u32::MAX)) };
        }
        Ok(())
    }
}

entry! {
    /// Have the far end's reports settle the encoder's bit rate, up to `most`:
    /// `SIPRAL_VIDEO_NEWS_BIT_RATE` says what to aim for, now and whenever it
    /// moves. It starts at 300 kbit/s, or at `most` if that is less, falls when
    /// packets are lost or pile up on the way, and rises again after; for a far
    /// end that sends no reports it stays where it starts.
    ///
    /// # Safety
    ///
    /// Safe to call with any handle value.
    fn sipral_video_adapt_bit_rate(video: SipralHandle, most: u32, now_ms: u64) {
        if most == 0 {
            return Err(fail(SipralStatus::InvalidArgument, "most is zero"));
        }
        with_video_to_send(video, |stream, entry| {
            stream.adapt_bit_rate(most, instant_at(entry.origin, now_ms)?);
            Ok(())
        })
    }
}

entry! {
    /// The bit rate the encoder was set to, which paces the packets, whatever
    /// the way to the far end carries.
    ///
    /// # Safety
    ///
    /// Safe to call with any handle value.
    fn sipral_video_set_bit_rate(video: SipralHandle, bits_per_second: u32, now_ms: u64) {
        if bits_per_second == 0 {
            return Err(fail(SipralStatus::InvalidArgument, "bits_per_second is zero"));
        }
        with_video_to_send(video, |stream, entry| {
            stream.set_bit_rate(bits_per_second, instant_at(entry.origin, now_ms)?);
            Ok(())
        })
    }
}

entry! {
    /// Hand in a datagram that arrived on the video socket, or on the port after
    /// it, whatever it is: ICE checks, the handshake and the TURN server's
    /// answers come here too. `out_taken`, when not null, is 1 when it was this
    /// video's. What arrives before there is a handle goes to
    /// `sipral_stack_receive_stun`, and bytes of a connection to the TURN server
    /// to `sipral_stack_turn_receive`; poll this video after both.
    ///
    /// # Safety
    ///
    /// `data` must be readable for `len` bytes, `from` for `from_len`, and
    /// `out_taken` null or pointing at one `uint32_t`.
    fn sipral_video_receive(
        video: SipralHandle,
        data: *const u8,
        len: usize,
        from: *const c_char,
        from_len: usize,
        now_ms: u64,
        out_taken: *mut u32,
    ) {
        if data.is_null() || len == 0 || len > usize::from(u16::MAX) {
            return Err(fail(
                SipralStatus::InvalidArgument,
                format!("data says it is {len} bytes, which is not a datagram"),
            ));
        }
        let from = unsafe { address(from, from_len, "from") }?;
        let datagram = unsafe { slice::from_raw_parts(data, len) };
        let taken = with_video(video, |stream, entry| {
            let now = instant_at(entry.origin, now_ms)?;
            Ok(stream.receive(datagram, from, now))
        })?;
        if !out_taken.is_null() {
            unsafe { out_taken.write(u32::from(taken)) };
        }
        Ok(())
    }
}

/// The caller's buffers in the shape the audio's packets are written to, both
/// checked and every length cleared.
fn room_in(packet: &mut SipralVideoPacket) -> Result<SipralMediaPacket, Fail> {
    packet.len = 0;
    packet.destination_len = 0;
    packet.next_poll_in_ms = 0;
    packet.has_deadline = 0;
    packet.control = 0;
    packet.has_news = 0;
    packet.poll_stack = 0;
    packet.protocol = SipralTransport::Udp as u32;
    packet.from_port = 0;
    let mut room = SipralMediaPacket {
        size: size_of::<SipralMediaPacket>(),
        data: packet.data,
        capacity: packet.capacity,
        len: 0,
        destination: packet.destination,
        destination_capacity: packet.destination_capacity,
        destination_len: 0,
        protocol: 0,
        reserved: 0,
    };
    prepare(&mut room)?;
    Ok(room)
}

/// Put one datagram in the caller's buffers.
///
/// # Safety
///
/// `room` must be what [`room_in`] made of `packet`.
unsafe fn filled(
    packet: &mut SipralVideoPacket,
    room: &mut SipralMediaPacket,
    datagram: &VideoDatagram,
) -> Result<(), Fail> {
    #[cfg(feature = "ice")]
    let protocol = crate::nat::protocol_of(datagram.transport);
    #[cfg(not(feature = "ice"))]
    let protocol = SipralTransport::Udp as u32;
    unsafe { put(room, datagram.destination, &datagram.payload, protocol) }?;
    packet.len = room.len;
    packet.destination_len = room.destination_len;
    packet.protocol = room.protocol;
    packet.control = u32::from(datagram.from_next_port);
    packet.from_port = u32::from(datagram.local.port());
    Ok(())
}

/// How long until `at` in whole milliseconds, never zero: a caller that comes
/// back within the same millisecond would find nothing due.
fn whole_millis(until: Duration) -> u64 {
    u64::try_from(until.as_micros().div_ceil(1_000))
        .unwrap_or(u64::MAX)
        .max(1)
}

entry! {
    /// The next packet the video has to send, from its socket, or from the port
    /// after it when `control` is one, the way `protocol` says. Loop until `len`
    /// is zero, then again when `next_poll_in_ms` has passed, a frame or
    /// datagram went in, or the rate or a keyframe was asked for. It starts at
    /// once: the checks and the handshake that come before the first picture
    /// leave here. Read `has_news` and `poll_stack` every
    /// time. One thread at a time, so that packets leave in order.
    ///
    /// # Safety
    ///
    /// `packet` must point at a `sipral_video_packet_t` whose `size` member says
    /// how long it is, with `data` writable for `capacity` bytes and
    /// `destination` null or writable for `destination_capacity`.
    fn sipral_video_poll_transmit(
        video: SipralHandle,
        now_ms: u64,
        packet: *mut SipralVideoPacket,
    ) {
        let mut out = unsafe { read_versioned(packet) }?;
        let mut room = room_in(&mut out)?;
        with_video(video, |stream, entry| {
            let now = instant_at(entry.origin, now_ms)?;
            stream.handle_timeout(now);
            out.poll_stack = u32::from(stream.take_engine_call());
            out.has_news = u32::from(stream.has_events());
            if let Some(datagram) = stream.poll_transmit(now) {
                return unsafe { filled(&mut out, &mut room, &datagram) };
            }
            if let Some(at) = stream.poll_timeout() {
                out.has_deadline = 1;
                out.next_poll_in_ms = whole_millis(at.saturating_duration_since(now));
            }
            Ok(())
        })?;
        unsafe { write_versioned(packet, out) }
    }
}

entry! {
    /// The next frame for the decoder, or word for the encoder: a keyframe the
    /// far end needs, or another bit rate. Loop until `kind` is
    /// `SIPRAL_VIDEO_NEWS_NONE`: once the video starts or changes, after every
    /// datagram taken in, and when `sipral_video_poll_transmit` sets
    /// `has_news`. H.264 comes as an Annex B stream. Until a second packet came
    /// the source is not believed, so a first picture that fits one packet
    /// waits for the next.
    ///
    /// `SIPRAL_STATUS_BUFFER_TOO_SMALL` writes `len`, and the frame waits for a
    /// call with room for it, on this handle or another of the same call.
    ///
    /// # Safety
    ///
    /// `frame` must point at a `sipral_video_frame_t` whose `size` member says
    /// how long it is, with `data` writable for `capacity` bytes or null with a
    /// capacity of zero.
    fn sipral_video_next(video: SipralHandle, frame: *mut SipralVideoFrame) {
        let mut out = unsafe { read_versioned(frame) }?;
        out.len = 0;
        out.arrived_ms = 0;
        out.kind = SipralVideoNews::None as u32;
        out.keyframe = 0;
        out.timestamp = 0;
        out.after_loss = 0;
        out.show_at_ms = 0;
        out.codec = SipralVideoCodec::Unknown as u32;
        out.bit_rate = 0;
        if out.data.is_null() && out.capacity != 0 {
            return Err(fail(
                SipralStatus::InvalidArgument,
                "data is null and capacity is not zero",
            ));
        }
        let read = with_video(video, |stream, entry| {
            Ok(unsafe { read_news(stream, entry, &mut out) })
        })?;
        unsafe { write_versioned(frame, out) }?;
        read
    }
}

/// Put the next thing the stream says in `out`. A frame there is no room for
/// goes back to the front of the queue.
///
/// # Safety
///
/// `out.data` must be writable for `out.capacity` bytes, or null with a
/// capacity of zero.
unsafe fn read_news(
    stream: &mut VideoStream,
    entry: &VideoEntry,
    out: &mut SipralVideoFrame,
) -> Result<(), Fail> {
    let news = loop {
        match stream.poll_event() {
            // the stream asks again for what a lost packet cost
            Some(VideoEvent::Incomplete { .. }) => {}
            news => break news,
        }
    };
    match news {
        Some(VideoEvent::Frame { frame, arrived }) => {
            out.kind = SipralVideoNews::Frame as u32;
            out.codec = match frame.info {
                FrameInfo::Vp8(_) => SipralVideoCodec::Vp8,
                FrameInfo::H264(_) => SipralVideoCodec::H264,
                _ => SipralVideoCodec::Unknown,
            } as u32;
            out.keyframe = u32::from(frame.keyframe);
            out.timestamp = frame.timestamp;
            out.after_loss = u32::from(frame.after_loss);
            out.arrived_ms = entry.millis(arrived);
            out.show_at_ms = entry.millis(stream.shown_at(frame.timestamp, arrived));
            let copied =
                unsafe { copy_bytes_out(&frame.data, out.data, out.capacity, &raw mut out.len) };
            if copied.is_err() {
                stream.put_back(VideoEvent::Frame { frame, arrived });
            }
            copied
        }
        Some(VideoEvent::KeyframeRequested) => {
            out.kind = SipralVideoNews::KeyframeRequested as u32;
            Ok(())
        }
        Some(VideoEvent::BitRate(rate)) => {
            out.kind = SipralVideoNews::BitRate as u32;
            out.bit_rate = rate;
            Ok(())
        }
        _ => Ok(()),
    }
}

entry! {
    /// The decoder cannot go on without a keyframe: ask the far end for one.
    /// `sipral_video_poll_transmit` has the packet that does, or says that the
    /// stack does it.
    ///
    /// # Safety
    ///
    /// Safe to call with any handle value.
    fn sipral_video_request_keyframe(video: SipralHandle, now_ms: u64) {
        with_video_to_send(video, |stream, entry| {
            stream.request_keyframe(instant_at(entry.origin, now_ms)?);
            Ok(())
        })
    }
}

#[cfg(test)]
pub(crate) mod tests;
