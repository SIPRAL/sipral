# SPDX-License-Identifier: AGPL-3.0-only OR LicenseRef-Sipral-Commercial
# Copyright (c) 2026 Sipral

"""``Video``: one call's encoded pictures, both ways.

The camera, the codec and the screen are the application's: encoded H.264 or
VP8 frames go in through :meth:`Video.send_frame` and come out of
:attr:`Video.frames`. This module opens the two sockets a video has, carries
its datagrams on a thread of its own, and keeps the sockets until a video that
is over has said goodbye from them.
"""

from __future__ import annotations

import asyncio
import enum
import errno
import select
import selectors
import socket as socket_module
import threading
import time
from dataclasses import dataclass
from typing import TYPE_CHECKING, Callable, NamedTuple

from ._sipral_cffi import ffi, lib
from .enums import Direction, MediaFault, VideoChange, VideoCodec
from .errors import SipralError, check
from .errors import call as _call

if TYPE_CHECKING:
    from .events import Event
    from .stack import Stack

__all__ = [
    "Picture",
    "Video",
    "VideoInfo",
    "VideoNotice",
    "VideoOptions",
    "VideoSent",
    "VideoStatistics",
]

_PACKET_BYTES = lib.SIPRAL_MEDIA_PACKET_BYTES
_ADDRESS_BYTES = lib.SIPRAL_ADDRESS_BYTES
_FIRST_FRAME_BYTES = 64 * 1024

#: The longest a video's thread waits with nothing due: a datagram, a frame or
#: the end wakes it sooner.
_IDLE_SECONDS = 0.2

#: How long a socket with no room is waited for: one datagram lost freezes the
#: picture until the next keyframe.
_ROOM_SECONDS = 0.02

#: Frames kept for an application that does not take them, about five seconds.
_FRAMES_KEPT = 150


@dataclass(frozen=True)
class VideoOptions:
    """What a call's video may be; every default is the stack's own.

    ``codecs`` is the preference order (``"H264,VP8"``).
    ``h264_profile_level_id`` is a number such as ``0x42e01f``.
    ``h264_input`` (:class:`sipral.enums.H264Input`) is how the encoder writes
    a frame: Annex B, or units with their length in front. ``direction``
    (:class:`sipral.enums.Direction`) is which way pictures may flow:
    ``RECV_ONLY`` has this end's camera off. ``host`` and ``port`` place the
    video's socket: beside the call's audio, at a free port, by default.
    """

    codecs: str | None = None
    h264_profile_level_id: int = 0
    h264_input: int = 0
    direction: int = 0
    host: str | None = None
    port: int = 0

    def _config(self, address: str) -> tuple[object, list[object]]:
        """The `sipral_video_config_t`, and what it points into."""
        config = ffi.new("sipral_video_config_t *")
        config.size = ffi.sizeof("sipral_video_config_t")
        said = address.encode("utf-8")
        kept: list[object] = [ffi.new("char[]", said)]
        config.address, config.address_len = kept[0], len(said)
        if self.codecs is not None:
            codecs = self.codecs.encode("utf-8")
            kept.append(ffi.new("char[]", codecs))
            config.codecs, config.codecs_len = kept[-1], len(codecs)
        config.h264_profile_level_id = self.h264_profile_level_id
        config.h264_input = int(self.h264_input)
        config.direction = int(self.direction)
        return config, kept


class VideoNotice(NamedTuple):
    """What became of a call's video; ``fault`` says why for ``FAILED``."""

    change: VideoChange
    fault: MediaFault


class VideoInfo(NamedTuple):
    """`sipral_video_info_t`: what a video runs with now."""

    codec: VideoCodec
    direction: Direction
    #: Whether frames are taken for sending.
    sending: bool
    encrypted: bool
    h264_profile_level_id: int
    #: The highest H.264 level to encode at, as a `level_idc`.
    h264_send_level: int
    #: The far end's VP8 limits, zero for none said.
    vp8_max_frame_rate: int
    vp8_max_macroblocks: int
    round_trip_us: int | None


class VideoStatistics(NamedTuple):
    """`sipral_video_stats_t`: what a video counted since it started."""

    packets_sent: int
    bytes_sent: int
    frames_sent: int
    keyframes_sent: int
    keyframes_requested: int
    packets_received: int
    packets_lost: int
    frames_received: int
    frames_dropped: int
    keyframes_needed: int
    jitter_us: int
    #: ``None`` until the far end reported.
    far_lost: int | None


class Picture(NamedTuple):
    """One encoded frame of the far end's, whole."""

    #: H.264 as an Annex B stream, or a VP8 frame.
    data: bytes
    codec: VideoCodec
    keyframe: bool
    #: Whether something was lost since the frame before it.
    after_loss: bool
    #: Its RTP timestamp, on the 90 kHz clock.
    timestamp: int
    #: When its last packet came, on :meth:`sipral.stack.Stack.now_ms`'s clock.
    arrived_ms: int
    #: When to show it for the picture to match the sound, on the same clock.
    show_at_ms: int


class VideoSent(enum.Enum):
    """What became of a frame given to :meth:`Video.send_frame`."""

    #: On its way, paced.
    QUEUED = "queued"
    #: Dropped: more waits already than leaves at the encoder's bit rate.
    #: What depends on it is of no use, so a keyframe is wanted next.
    TOO_FAST = "too fast"
    #: Dropped: the call is held, its direction does not send, it has no keys
    #: or no path yet, or the video is over.
    NOT_SENDING = "not sending"


class VideoSockets:
    """A video's socket and, on the port after it, the one RTCP uses unless
    the ends agree to share a port."""

    def __init__(self, rtp: socket_module.socket, rtcp: socket_module.socket) -> None:
        self.rtp = rtp
        self.rtcp = rtcp
        host, self.port = rtp.getsockname()[:2]
        #: The first's ``host:port``, the name the stack knows it by.
        self.address = f"{host}:{self.port}"
        self._self = ("127.0.0.1" if host == "0.0.0.0" else host, self.port)
        #: The video that reads them, once there is one.
        self.running: Video | None = None

    def hold(self, port: int) -> bool:
        return port in (self.port, self.port + 1)

    def send(self, port: int, payload: bytes, destination: str) -> None:
        """Send from the one at ``port``; best effort, like any datagram."""
        sock = self.rtp if port == self.port else self.rtcp
        host, _, to = destination.rpartition(":")
        try:
            try:
                sock.sendto(payload, (host, int(to)))
            except OSError as full:
                if full.errno not in (errno.EAGAIN, errno.EWOULDBLOCK, errno.ENOBUFS):
                    raise
                select.select([], [sock], [], _ROOM_SECONDS)
                sock.sendto(payload, (host, int(to)))
        except (OSError, ValueError):
            pass

    def wake(self) -> None:
        """End the reader's wait, with an empty datagram to the first."""
        try:
            self.rtp.sendto(b"", self._self)
        except OSError:
            pass

    def close(self) -> None:
        self.rtp.close()
        self.rtcp.close()


class Video:
    """A call's running video. Not built directly: it is ``call.video`` from
    `SIPRAL_VIDEO_CHANGE_STARTED` until the video ends; one that starts again
    is another object.

    What arrives lands on the stack's asyncio loop when one was given.
    """

    def __init__(self, stack: "Stack", call_handle: int, sockets: VideoSockets) -> None:
        self.stack = stack
        #: The far end's frames. Past ``150`` nobody took, they are dropped up
        #: to the next keyframe, which is asked for once there is room.
        self.frames: asyncio.Queue[Picture] = asyncio.Queue()
        #: Set when the far end needs a keyframe: clear it, and have the
        #: encoder's next frame be one. Set when frames can go too: once the
        #: video starts and has the keys and the path its call asks for, when a
        #: lost path is found again, and after ``VideoSent.TOO_FAST``.
        self.keyframe_wanted = asyncio.Event()
        #: What the encoder is to aim for, in bits a second: said once
        #: :meth:`adapt_bit_rate` was called, then whenever it moves.
        self.bit_rates: asyncio.Queue[int] = asyncio.Queue()

        out = ffi.new("sipral_handle_t *")
        _call(lambda: lib.sipral_call_video(stack.handle, call_handle, out), "sipral_call_video")
        self.handle = int(out[0])
        self._sockets = sockets
        self._move_lock = threading.Lock()
        # the sockets a network change brought, and what to do once the thread
        # let the others go
        self._moved: tuple[VideoSockets, list[Callable[[], None]]] | None = None
        # the loop's own: whether frames are dropped until a keyframe
        self._behind = False
        self._missed = False
        self._counted: VideoStatistics | None = None
        self._closed = False
        self._capacity = _FIRST_FRAME_BYTES
        self._room = ffi.new("uint8_t[]", self._capacity)
        self._frame = ffi.new("sipral_video_frame_t *")
        self._packet = ffi.new("sipral_video_packet_t *")
        self._packet_data = ffi.new("uint8_t[]", _PACKET_BYTES)
        self._destination = ffi.new("char[]", _ADDRESS_BYTES)
        self._thread = threading.Thread(target=self._run, name="sipral-video", daemon=True)
        self._thread.start()

    @property
    def local_address(self) -> str:
        """The video socket's ``host:port``."""
        return self._sockets.address

    def info(self) -> VideoInfo:
        """`sipral_video_info`, read fresh."""
        out = ffi.new("sipral_video_info_t *")
        out.size = ffi.sizeof("sipral_video_info_t")
        check(lib.sipral_video_info(self.handle, out), "sipral_video_info")
        return VideoInfo(
            VideoCodec(out.codec),
            Direction(out.direction),
            bool(out.sending),
            bool(out.encrypted),
            int(out.h264_profile_level_id),
            int(out.h264_send_level),
            int(out.vp8_max_frame_rate),
            int(out.vp8_max_macroblocks),
            int(out.round_trip_us) if out.has_round_trip else None,
        )

    def statistics(self) -> VideoStatistics:
        """`sipral_video_statistics`; once the video is over, what it had
        counted by then."""
        if self._counted is not None:
            return self._counted
        out = ffi.new("sipral_video_stats_t *")
        out.size = ffi.sizeof("sipral_video_stats_t")
        check(lib.sipral_video_statistics(self.handle, out), "sipral_video_statistics")
        counted = {name: int(getattr(out, name)) for name in VideoStatistics._fields}
        if not out.has_far_lost:
            counted["far_lost"] = None
        return VideoStatistics(**counted)

    def parameter_sets(self) -> bytes:
        """The H.264 parameter sets out of the far end's description, as
        Annex B; empty when it gave none."""
        needed = ffi.new("size_t *")
        room = ffi.new("uint8_t[]", 512)
        status = lib.sipral_video_parameter_sets(self.handle, room, len(room), needed)
        if status == lib.SIPRAL_STATUS_BUFFER_TOO_SMALL:
            room = ffi.new("uint8_t[]", int(needed[0]))
            status = lib.sipral_video_parameter_sets(self.handle, room, len(room), needed)
        check(status, "sipral_video_parameter_sets")
        return bytes(ffi.buffer(room, needed[0]))

    def send_frame(self, frame: bytes | memoryview, captured_ms: int | None = None) -> VideoSent:
        """One encoded frame, captured at ``captured_ms`` on
        :meth:`sipral.stack.Stack.now_ms`'s clock, or now. Any thread, one
        frame at a time.

        The first H.264 keyframe carries its parameter sets, and any keyframe
        they changed at: one without any before it is
        ``SIPRAL_STATUS_INVALID_ARGUMENT``.
        """
        status = lib.sipral_video_send_frame(
            self.handle,
            ffi.from_buffer(frame),
            len(frame),
            self.stack.now_ms() if captured_ms is None else captured_ms,
            ffi.NULL,
        )
        if status in (lib.SIPRAL_STATUS_WRONG_STATE, lib.SIPRAL_STATUS_STALE_HANDLE):
            return VideoSent.NOT_SENDING
        if status != lib.SIPRAL_STATUS_EXHAUSTED:
            check(status, "sipral_video_send_frame")
        self.wake()
        return VideoSent.QUEUED if status == lib.SIPRAL_STATUS_OK else VideoSent.TOO_FAST

    def adapt_bit_rate(self, most: int) -> None:
        """Have the far end's reports settle the encoder's bit rate, up to
        ``most`` bits a second: :attr:`bit_rates` says what to aim for,
        300 kbit/s to begin with."""
        check(
            lib.sipral_video_adapt_bit_rate(self.handle, most, self.stack.now_ms()),
            "sipral_video_adapt_bit_rate",
        )
        self.wake()

    def set_bit_rate(self, bits_per_second: int) -> None:
        """What an encoder that does not follow :meth:`adapt_bit_rate` is set
        to, so that its frames are paced to match."""
        check(
            lib.sipral_video_set_bit_rate(self.handle, bits_per_second, self.stack.now_ms()),
            "sipral_video_set_bit_rate",
        )

    def request_keyframe(self) -> None:
        """Ask the far end for a keyframe, after a decoder failed or was made
        anew."""
        check(
            lib.sipral_video_request_keyframe(self.handle, self.stack.now_ms()),
            "sipral_video_request_keyframe",
        )
        self.wake()

    def wake(self) -> None:
        """Have the thread look at once: something changed that no datagram of
        the video's says."""
        self._sockets.wake()

    def move_to(self, fresh: VideoSockets, left: Callable[[], None]) -> None:
        """Carry the video on ``fresh`` from now on, and run ``left`` once
        nothing here reads the sockets before."""
        with self._move_lock:
            before = self._moved[1] if self._moved is not None else []
            self._moved = (fresh, [*before, left])
        self.wake()
        if self._closed:
            self._let_go()

    def _let_go(self) -> None:
        with self._move_lock:
            moved, self._moved = self._moved, None
        if moved is None:
            return
        self._sockets = moved[0]
        self._sockets.running = self
        for left in moved[1]:
            left()

    def close(self) -> None:
        """Stop the thread and release the handle; the call does it when the
        video ends. The sockets stay the call's, which has a goodbye to send
        from them."""
        if self._closed:
            return
        self._closed = True
        self.wake()
        if threading.current_thread() is not self._thread:
            self._thread.join(timeout=5.0)
        try:
            self._counted = self.statistics()
        except SipralError:
            pass  # the stack is gone, and its numbers with it
        lib.sipral_video_release(self.handle)
        self._let_go()

    # -- the video's thread -------------------------------------------------

    def _run(self) -> None:
        self._sockets.running = self
        reading: VideoSockets | None = None
        selector = selectors.DefaultSelector()
        try:
            while not self._closed:
                self._let_go()
                if reading is not self._sockets:
                    reading = self._sockets
                    selector.close()
                    selector = selectors.DefaultSelector()
                    selector.register(reading.rtp, selectors.EVENT_READ)
                    selector.register(reading.rtcp, selectors.EVENT_READ)
                self._receive(reading.rtp)
                self._receive(reading.rtcp)
                if not self._news():
                    return
                wait = self._transmit(reading)
                if wait is None:
                    return
                if wait > 0 and self._moved is None:
                    selector.select(wait)
        except OSError:
            if not self._closed:
                raise
        finally:
            selector.close()

    def _receive(self, sock: socket_module.socket) -> None:
        while True:
            try:
                data, source = sock.recvfrom(2048)
            except OSError:
                return
            if not data:
                continue  # `wake`
            origin = f"{source[0]}:{source[1]}".encode("ascii")
            # refused or over: one datagram's worth, and `_transmit` finds out
            lib.sipral_video_receive(
                self.handle, data, len(data), origin, len(origin), self.stack.now_ms(), ffi.NULL
            )

    def _news(self) -> bool:
        """Hand over what arrived; false once the video is over."""
        frame = self._frame
        while True:
            frame.size = ffi.sizeof("sipral_video_frame_t")
            frame.data = self._room
            frame.capacity = self._capacity
            status = lib.sipral_video_next(self.handle, frame)
            if status == lib.SIPRAL_STATUS_BUFFER_TOO_SMALL:
                self._capacity = int(frame.len) * 3 // 2
                self._room = ffi.new("uint8_t[]", self._capacity)
                continue
            if status != lib.SIPRAL_STATUS_OK:
                return False
            if frame.kind == lib.SIPRAL_VIDEO_NEWS_NONE:
                break
            if frame.kind == lib.SIPRAL_VIDEO_NEWS_FRAME:
                picture = Picture(
                    bytes(ffi.buffer(self._room, frame.len)),
                    VideoCodec(frame.codec),
                    bool(frame.keyframe),
                    bool(frame.after_loss),
                    int(frame.timestamp),
                    int(frame.arrived_ms),
                    int(frame.show_at_ms),
                )
                self.stack.hand_over(self._take, picture)
            elif frame.kind == lib.SIPRAL_VIDEO_NEWS_KEYFRAME_REQUESTED:
                self.stack.hand_over(self.keyframe_wanted.set)
            elif frame.kind == lib.SIPRAL_VIDEO_NEWS_BIT_RATE:
                self.stack.hand_over(self.bit_rates.put_nowait, int(frame.bit_rate))
        if self._missed and self.frames.qsize() < _FRAMES_KEPT:
            self._missed = False
            lib.sipral_video_request_keyframe(self.handle, self.stack.now_ms())
        return True

    def _take(self, picture: Picture) -> None:
        full = self.frames.qsize() >= _FRAMES_KEPT
        self._behind = full or (self._behind and not picture.keyframe)
        if self._behind:
            self._missed = True
        else:
            self.frames.put_nowait(picture)

    def _transmit(self, sockets: VideoSockets) -> float | None:
        """Send what is due; how long until more may be, zero with news to read
        first, ``None`` once the video is over. ``poll_stack`` asks for nothing
        more: the stack's thread polls within 50 ms as it is."""
        packet = self._packet
        while True:
            _sized(packet, self._packet_data, _PACKET_BYTES, self._destination)
            status = lib.sipral_video_poll_transmit(self.handle, self.stack.now_ms(), packet)
            if status != lib.SIPRAL_STATUS_OK:
                return None
            if packet.len == 0:
                if packet.has_news:
                    return 0.0
                if packet.has_deadline:
                    return min(int(packet.next_poll_in_ms) / 1000.0, _IDLE_SECONDS)
                return _IDLE_SECONDS
            # the stack knows of a move before this thread does
            port = int(packet.from_port)
            own = sockets if sockets.hold(port) else self.stack.videos.at(port)
            if own is not None:
                self.stack.videos.send(own, packet)


def _sized(packet, data, capacity: int, destination) -> None:
    packet.size = ffi.sizeof("sipral_video_packet_t")
    packet.data = data
    packet.capacity = capacity
    packet.destination = destination
    packet.destination_capacity = _ADDRESS_BYTES


class StackVideos:
    """The videos' sockets of one stack, and its poll thread's part in them."""

    def __init__(self, stack: "Stack") -> None:
        self._stack = stack
        self._lock = threading.Lock()
        #: Every pair still open, by the first one's address.
        self.places: dict[str, VideoSockets] = {}
        # those of videos that are over, until their goodbyes are out; the
        # second list is the poll thread's own
        self._leaving: list[VideoSockets] = []
        self._over: list[VideoSockets] = []
        self._packet = ffi.new("sipral_video_packet_t *")
        self._data = ffi.new("uint8_t[]", _PACKET_BYTES)
        self._destination = ffi.new("char[]", _ADDRESS_BYTES)

    def open(self, host: str, port: int = 0) -> VideoSockets:
        """A pair of sockets, RTCP on the odd port after the even one
        (RFC 3550 section 11)."""
        failure: OSError | None = None
        for _ in range(1 if port else 64):
            rtp = self._stack.open_media_socket(host, port)
            at = rtp.getsockname()[1]
            if not port and at % 2:
                self._stack._close_socket(rtp)
                continue
            rtcp = socket_module.socket(socket_module.AF_INET, socket_module.SOCK_DGRAM)
            try:
                rtcp.bind((host, at + 1))
            except OSError as taken:
                failure = taken
                rtcp.close()
                self._stack._close_socket(rtp)
                continue
            rtcp.setblocking(False)
            pair = VideoSockets(rtp, rtcp)
            with self._lock:
                self.places[pair.address] = pair
            return pair
        raise failure or OSError(errno.EADDRINUSE, "no free pair of ports for a call's video")

    def at(self, port: int) -> VideoSockets | None:
        """The pair one of which is at ``port``."""
        with self._lock:
            return next((pair for pair in self.places.values() if pair.hold(port)), None)

    def named(self, address: str) -> VideoSockets | None:
        with self._lock:
            return self.places.get(address)

    def send(self, sockets: VideoSockets, packet) -> None:
        """One packet from its socket, or on the TURN connection."""
        payload = bytes(ffi.buffer(packet.data, packet.len))
        if packet.protocol in (lib.SIPRAL_TRANSPORT_TCP, lib.SIPRAL_TRANSPORT_TLS):
            self._stack.write_turn(sockets.address, payload)
            return
        destination = ffi.string(packet.destination, packet.destination_len).decode("utf-8")
        sockets.send(int(packet.from_port), payload, destination)

    def _drop(self, sockets: VideoSockets) -> None:
        with self._lock:
            self.places.pop(sockets.address, None)
        sockets.rtcp.close()

    def give_back(self, sockets: VideoSockets) -> None:
        """Close sockets no call was described with, and their relay."""
        self._drop(sockets)
        self._stack._forget_media_socket(sockets.address)
        self._stack._close_media_socket(sockets.rtp, sockets.address)

    def leave(self, sockets: VideoSockets) -> None:
        """For sockets a video moved from, which nothing reads any more: what
        gives their relay back leaves from them."""
        self._drop(sockets)
        self._stack._leave_media_socket(sockets.rtp, sockets.address)
        self._stack._close_media_socket(sockets.rtp, sockets.address)

    def close(self, sockets: VideoSockets) -> None:
        """Close a finished video's sockets once what it still owes has left
        from them: its goodbye, and the request that gives its relay back."""
        with self._lock:
            self._leaving.append(sockets)

    # -- on the stack's poll thread -----------------------------------------

    def before_poll(self) -> None:
        with self._lock:
            self._over, self._leaving = self._leaving, []

    def after_poll(self) -> None:
        """What became of each call's video, the goodbyes of those that ended,
        and then their sockets."""
        stack = self._stack
        said = ffi.new("sipral_video_event_t *")
        while True:
            said.size = ffi.sizeof("sipral_video_event_t")
            status = lib.sipral_stack_poll_video_event(stack.handle, said)
            if status == lib.SIPRAL_STATUS_BUSY:
                time.sleep(0.001)
                continue
            if status != lib.SIPRAL_STATUS_OK or said.change == lib.SIPRAL_VIDEO_CHANGE_NONE:
                break
            call = stack.call_for(int(said.call))
            if call is not None:
                call.deliver_video(VideoChange(said.change), MediaFault(said.fault))
        self._drain_farewells()
        for sockets in self._over:
            self._drop(sockets)
            stack._close_media_socket(sockets.rtp, sockets.address)
        self._over = []
        for call in stack.calls():
            call.settle_video()

    def _drain_farewells(self) -> None:
        of = ffi.new("sipral_handle_t *")
        packet = self._packet
        while True:
            _sized(packet, self._data, _PACKET_BYTES, self._destination)
            status = lib.sipral_stack_poll_video_farewell(self._stack.handle, of, packet)
            if status == lib.SIPRAL_STATUS_BUSY:
                time.sleep(0.001)
                continue
            if status != lib.SIPRAL_STATUS_OK or packet.len == 0:
                return
            sockets = self.at(int(packet.from_port))
            if sockets is not None:
                self.send(sockets, packet)

    def close_all(self) -> None:
        with self._lock:
            left, self.places = list(self.places.values()), {}
        for sockets in left:
            sockets.close()


class CallVideo:
    """The video side of :class:`sipral.call.Call`."""

    stack: "Stack"
    handle: int
    ended: bool
    _media_address: str

    def _init_video(self, sockets: VideoSockets | None) -> None:
        #: The running video, set before ``STARTED`` is told and ``None`` once
        #: it ended.
        self.video: Video | None = None
        #: What becomes of this call's video, in order.
        self.video_changes: asyncio.Queue[VideoNotice] = asyncio.Queue()
        self._video_lock = threading.Lock()
        # the sockets video was given for this call, whether or not it runs: a
        # far end that refused it may still add it
        self._video_sockets = sockets
        # what `ring_media` described, which the answer keeps
        self._rung_video: VideoOptions | None = None
        # the poll thread's own: the sockets of a video that ended, until it is
        # known whether it started again on them
        self._video_over: VideoSockets | None = None
        self._video_closed = False

    @property
    def offers_video(self) -> bool:
        """Whether the far end's last description has video."""
        return self.stack.offers_video(self.handle)

    def add_video(self, options: VideoOptions | None = None) -> None:
        """Offer video in a running call that has none, or take what the far
        end added (``VideoChange.OFFERED``), with a re-INVITE;
        :attr:`video_changes` says what came of it.

        ``SIPRAL_STATUS_WRONG_STATE`` for a call that has video, or with
        another change still unanswered. With ``nat=Nat.STUN`` this blocks like
        :meth:`sipral.stack.Stack.place_call`.
        """
        options = options or VideoOptions()
        videos = self.stack.videos
        fresh = videos.open(options.host or self._media_address.rpartition(":")[0], options.port)
        before: VideoSockets | None = None
        try:
            self.stack._map_media_socket(fresh.rtp, fresh.address)
            config, kept = options._config(fresh.address)
            # in place first: the far end's answer may start the video before
            # this returns
            with self._video_lock:
                before, self._video_sockets = self._video_sockets, fresh
            self.stack._asking(
                lambda: lib.sipral_call_add_video(
                    self.stack.handle, self.handle, config, self.stack.now_ms()
                ),
                "sipral_call_add_video",
            )
            del kept
        except Exception:
            with self._video_lock:
                if self._video_sockets is fresh:
                    self._video_sockets = before
            videos.give_back(fresh)
            raise
        if before is not None:
            videos.close(before)

    def remove_video(self) -> None:
        """Take the video out and leave the audio; ``VideoChange.ENDED`` once
        the far end agrees. After ``REFUSED`` it takes back the offer, which
        stands until then, and nothing is said."""
        self.stack._asking(
            lambda: lib.sipral_call_remove_video(self.stack.handle, self.handle, self.stack.now_ms()),
            "sipral_call_remove_video",
        )
        # one that never started ends without a word
        unused = None
        with self._video_lock:
            if self.video is None:
                unused, self._video_sockets = self._video_sockets, None
        if unused is not None:
            self.stack.videos.close(unused)

    def direct_video(self, direction: int) -> None:
        """Which way pictures may flow (:class:`sipral.enums.Direction`):
        ``RECV_ONLY`` turns this end's camera off and keeps the far end's
        picture; ``VideoChange.CHANGED`` once the far end agrees."""
        self.stack._asking(
            lambda: lib.sipral_call_direct_video(
                self.stack.handle, self.handle, int(direction), self.stack.now_ms()
            ),
            "sipral_call_direct_video",
        )

    def _answer_video(self, options: VideoOptions | None) -> tuple[object, list[object]] | None:
        """The video an answer is given with: what the call rang with, or
        ``options``. ``None`` for a call answered without."""
        with self._video_lock:
            sockets = self._video_sockets
        options = self._rung_video or options
        if sockets is None or options is None:
            return None
        return options._config(sockets.address)

    # -- on the stack's poll thread -----------------------------------------

    def deliver_video(self, change: VideoChange, fault: MediaFault) -> None:
        """:attr:`video` is right before a reader sees the notice."""
        running = self.video
        if change == VideoChange.STARTED:
            self._end_video()
            self._start_video()
        elif change == VideoChange.FAILED and fault == MediaFault.ICE and running is not None:
            # the video stays, for `restart_ice` to find it another path
            running.wake()
        elif change in (VideoChange.FAILED, VideoChange.ENDED):
            self._end_video()
            with self._video_lock:
                self._video_over = self._video_sockets
        elif running is not None:
            running.wake()
        if change != VideoChange.KEYFRAME_REQUESTED:
            # that one is `Video.keyframe_wanted`'s, like one asked for by RTCP
            self.stack.hand_over(self.video_changes.put_nowait, VideoNotice(change, fault))

    def _start_video(self) -> None:
        self._video_over = None
        with self._video_lock:
            sockets = self._video_sockets
            if self._video_closed or sockets is None:
                return
            self.stack._release_stun_socket(sockets.address)
            try:
                self.video = Video(self.stack, self.handle, sockets)
            except SipralError as gone:
                # over already, and the end is on its way
                if gone.status not in (lib.SIPRAL_STATUS_WRONG_STATE, lib.SIPRAL_STATUS_STALE_HANDLE):
                    raise

    def _end_video(self) -> None:
        with self._video_lock:
            running, self.video = self.video, None
        if running is not None:
            running.close()

    def settle_video(self) -> None:
        """All that became of the video in this poll was told: the sockets of
        one that ended, and did not start again with it, are not needed."""
        over, self._video_over = self._video_over, None
        if over is None:
            return
        with self._video_lock:
            if self._video_sockets is not over:
                return  # others took their place
            self._video_sockets = None
        self.stack.videos.close(over)

    # -- a call moved to another network --------------------------------------

    def _tell_video_at(self, at: VideoSockets) -> bool:
        """`sipral_call_move_video`; false for a call with no video to move."""
        address = at.address.encode("utf-8")
        try:
            _call(
                lambda: lib.sipral_call_move_video(
                    self.stack.handle, self.handle, address, len(address), ffi.NULL, 0
                ),
                "sipral_call_move_video",
            )
        except SipralError as refused:
            if refused.status != lib.SIPRAL_STATUS_WRONG_STATE:
                raise
            return False
        return True

    def _move_video(self, old: VideoSockets, fresh: VideoSockets) -> None:
        """The video goes on from ``fresh``, unless it ended or was replaced
        on the way."""
        with self._video_lock:
            stays = self._video_sockets is not old
            running = self.video
            if not stays:
                self._video_sockets = fresh
        videos = self.stack.videos
        if stays:
            videos.give_back(fresh)
        elif running is None:
            videos.leave(old)
        else:
            self.stack._release_stun_socket(fresh.address)
            running.move_to(fresh, lambda: videos.leave(old))

    def _drop_video(self) -> None:
        """The call this was built for was never taken."""
        with self._video_lock:
            sockets, self._video_sockets = self._video_sockets, None
        if sockets is not None:
            self.stack.videos.give_back(sockets)

    def _close_video(self) -> None:
        with self._video_lock:
            self._video_closed = True
        self._end_video()
        with self._video_lock:
            sockets, self._video_sockets = self._video_sockets, None
        if sockets is not None:
            self.stack.videos.close(sockets)


def offers_video(stack: "Stack", call: "int | Event") -> bool:
    """`sipral_call_offers_video`, of a call or its incoming event."""
    out = ffi.new("uint32_t *")
    handle = call if isinstance(call, int) else call.call
    _call(lambda: lib.sipral_call_offers_video(stack.handle, handle, out), "sipral_call_offers_video")
    return out[0] != 0
