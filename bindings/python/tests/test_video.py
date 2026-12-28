# SPDX-License-Identifier: AGPL-3.0-only OR LicenseRef-Sipral-Commercial
# Copyright (c) 2026 Sipral

"""Video between two stacks, and against the harness's picture echo, with
frames that only look like H.264: what an encoder and a decoder would
exchange, without either.
"""

from __future__ import annotations

import asyncio
import os
import socket
import struct
import time
import unittest

from sipral import Picture, SipralError, Stack, Video, VideoOptions, VideoSent
from sipral.enums import (
    AudioMode,
    CallState,
    Direction,
    EventKind,
    Ice,
    MediaFault,
    Nat,
    Srtp,
    Status,
    VideoChange,
    VideoCodec,
)

from .test_nat import _ALLOCATE_REQUEST, _LIFETIME, _NONCE, _REFRESH_REQUEST, _FakeStunServer, _routable_address

PATIENCE = 20


def _unit(header: int, size: int, fill: int) -> bytes:
    return bytes([0, 0, 0, 1, header]) + bytes([fill | 0x80]) * size


def _keyframe(size: int = 3000, fill: int = 1) -> bytes:
    """One of 3000 bytes takes more than a packet: a source is believed after
    two in a row (RFC 3550 A.1)."""
    sets = bytes([0, 0, 0, 1, 0x67, 0x42, 0xE0, 0x1F, 0, 0, 0, 1, 0x68, 0xCE, 0x06, 0xE2])
    return sets + _unit(0x65, size, fill)


async def _until(done, what: str) -> None:
    end = time.monotonic() + PATIENCE
    while not done():
        if time.monotonic() > end:
            raise AssertionError(what)
        await asyncio.sleep(0.01)


async def _started(call) -> Video:
    await _until(lambda: call.video is not None, "the video never started")
    return call.video


async def _wanted(video: Video) -> None:
    await asyncio.wait_for(video.keyframe_wanted.wait(), PATIENCE)
    video.keyframe_wanted.clear()


class _Video(unittest.IsolatedAsyncioTestCase):
    def stack(self, **settings) -> Stack:
        settings.setdefault("bind_host", "127.0.0.1")
        stack = Stack(loop=asyncio.get_running_loop(), audio=AudioMode.APPLICATION, **settings)
        self.addAsyncCleanup(asyncio.to_thread, stack.close)
        return stack

    async def call(self, alice_video, bob_video, alice: Stack | None = None, bob: Stack | None = None):
        """A call up both ways, with video as each end asks for it."""
        self.alice = alice or self.stack()
        self.bob = bob or self.stack()
        account = self.alice.add_account("sip:alice@sipral.invalid", registrar_address=self.bob.bind_address)
        self.bob.add_account("sip:bob@sipral.invalid", registrar_address=self.alice.bind_address)
        placed = await asyncio.to_thread(
            self.alice.place_call, account, f"sip:bob@{self.bob.bind_address}", video=alice_video
        )
        incoming = await self.incoming()
        self.offered = self.bob.offers_video(incoming)
        taken = await asyncio.to_thread(self.bob.answer_call, incoming, video=bob_video)
        await _until(lambda: placed.media and taken.media, "the call never came up")
        return placed, taken

    async def incoming(self):
        while True:
            event = await asyncio.wait_for(self.bob.events.get(), PATIENCE)
            if event.kind == EventKind.INCOMING_CALL:
                return event

    async def session_changed(self, call) -> None:
        while (await asyncio.wait_for(call.events.get(), PATIENCE)).kind != EventKind.SESSION_CHANGED:
            pass

    async def said(self, call, change: VideoChange) -> None:
        while (await asyncio.wait_for(call.video_changes.get(), PATIENCE)).change != change:
            pass

    async def crosses(self, sender: Video, taker: Video, fill: int, size: int = 3000) -> Picture:
        """A keyframe arrives on the other side as it was sent."""
        frame = _keyframe(size, fill)
        self.assertEqual(sender.send_frame(frame), VideoSent.QUEUED)
        while True:
            picture = await asyncio.wait_for(taker.frames.get(), PATIENCE)
            if picture.data == frame:
                self.assertTrue(picture.keyframe)
                return picture


class PicturesCross(_Video):
    async def test_both_ways_and_keyframes_are_asked_for(self) -> None:
        placed, taken = await self.call(VideoOptions(codecs="H264"), VideoOptions())
        self.assertTrue(self.offered)
        alice, bob = await _started(placed), await _started(taken)
        for video in (alice, bob):
            info = video.info()
            self.assertEqual((info.codec, info.direction), (VideoCodec.H264, Direction.SEND_RECV))
            self.assertEqual((info.sending, info.encrypted, info.h264_send_level), (True, False, 31))
            self.assertEqual(video.parameter_sets(), b"")
            video.set_bit_rate(4_000_000)
            await _wanted(video)
        await self.crosses(bob, alice, 2)
        await self.crosses(alice, bob, 1)
        # larger than the buffer a frame is first read in
        await self.crosses(alice, bob, 3, 90_000)
        small = _unit(0x41, 2000, 4)
        alice.send_frame(small)
        last = await asyncio.wait_for(bob.frames.get(), PATIENCE)
        self.assertEqual((last.data, last.keyframe, last.after_loss), (small, False, False))
        self.assertEqual(last.codec, VideoCodec.H264)
        self.assertTrue(0 < last.arrived_ms <= self.bob.now_ms())
        self.assertTrue(last.arrived_ms <= last.show_at_ms <= last.arrived_ms + 3000)

        alice.keyframe_wanted.clear()
        bob.request_keyframe()
        await _wanted(alice)
        sent = alice.statistics()
        self.assertEqual((sent.frames_sent, sent.keyframes_sent), (3, 2))
        self.assertGreater(sent.bytes_sent, 92_000)
        self.assertEqual(bob.statistics().packets_lost, 0)

        placed.remove_video()
        await _until(lambda: placed.video is None, "the video never ended")
        with self.assertRaises(SipralError):
            alice.info()
        self.assertEqual(alice.send_frame(small), VideoSent.NOT_SENDING)
        self.assertEqual(alice.statistics().frames_sent, 3)

    async def test_frames_nobody_takes_stop_at_the_next_keyframe(self) -> None:
        placed, taken = await self.call(VideoOptions(), VideoOptions())
        alice, bob = await _started(placed), await _started(taken)
        alice.set_bit_rate(20_000_000)
        await self.crosses(alice, bob, 1)
        for _ in range(150):
            bob.frames.put_nowait(None)
        alice.keyframe_wanted.clear()
        alice.send_frame(_unit(0x41, 100, 2))
        await _until(lambda: bob.statistics().frames_received == 2, "the frame never came")
        await _until(lambda: bob._missed, "the frame dropped was not noted")
        while not bob.frames.empty():
            self.assertIsNone(bob.frames.get_nowait())
        await _wanted(alice)
        alice.send_frame(_unit(0x41, 100, 3))
        await _until(lambda: bob.statistics().frames_received == 3, "the frame never came")
        alice.send_frame(_keyframe(3000, 4))
        first = await asyncio.wait_for(bob.frames.get(), PATIENCE)
        self.assertEqual(first.data, _keyframe(3000, 4))


class VideoComesAndGoes(_Video):
    async def test_an_end_that_takes_none_refuses_it_and_the_offer_is_taken_back(self) -> None:
        placed, _ = await self.call(VideoOptions(), None)
        self.assertTrue(self.offered)
        await self.said(placed, VideoChange.REFUSED)
        self.assertIsNone(placed.video)
        self.assertEqual(len(self.alice.videos.places), 1)
        placed.remove_video()
        await _until(lambda: not self.alice.videos.places, "the socket of the offer stayed open")

    async def test_it_joins_a_call_and_leaves_it_twice(self) -> None:
        placed, taken = await self.call(None, None)
        self.assertFalse(self.offered)
        for fill in (1, 2):
            placed.add_video()
            await self.said(taken, VideoChange.OFFERED)
            self.assertTrue(taken.offers_video)
            # the first offer is refused until this end offers its own back
            await _until(lambda: self._adds(taken), "the video offered was never taken")
            alice, bob = await _started(placed), await _started(taken)
            await self.crosses(alice, bob, fill)

            placed.direct_video(Direction.RECV_ONLY)
            await _until(lambda: not alice.info().sending, "the camera stayed on")
            self.assertEqual(alice.send_frame(_keyframe(10)), VideoSent.NOT_SENDING)
            await _until(lambda: taken.video.info().direction == Direction.SEND_ONLY, "the far end was not told")
            placed.direct_video(Direction.SEND_RECV)
            await _until(lambda: alice.info().sending, "the camera never came back")
            await self.crosses(alice, bob, fill + 10)

            placed.remove_video()
            await self.said(placed, VideoChange.ENDED)
            await self.said(taken, VideoChange.ENDED)
            self.assertIsNone(placed.video)
            await _until(
                lambda: not self.alice.videos.places and not self.bob.videos.places, "a socket stayed open"
            )
            self.assertEqual(placed.state, CallState.CONFIRMED)

    @staticmethod
    def _adds(call) -> bool:
        try:
            call.add_video()
        except SipralError as busy:
            if busy.status != Status.WRONG_STATE:
                raise
            return False
        return True

    async def test_it_follows_its_call_to_other_sockets(self) -> None:
        placed, taken = await self.call(VideoOptions(), VideoOptions())
        alice, bob = await _started(placed), await _started(taken)
        await self.crosses(alice, bob, 1)
        left = alice.local_address
        await asyncio.to_thread(placed.readdress, "127.0.0.1")
        await self.session_changed(placed)
        await _until(
            lambda: alice.local_address != left and len(self.alice.videos.places) == 1, "the video stayed behind"
        )
        self.assertIs(placed.video, alice)
        await self.crosses(alice, bob, 2)
        await self.crosses(bob, alice, 3)

    async def test_a_lost_path_keeps_it_and_one_started_anew_keeps_its_socket(self) -> None:
        placed, taken = await self.call(VideoOptions(), VideoOptions())
        alice, bob = await _started(placed), await _started(taken)
        placed.deliver_video(VideoChange.FAILED, MediaFault.ICE)
        placed.settle_video()
        self.assertIs(placed.video, alice)

        for change in (VideoChange.ENDED, VideoChange.STARTED):
            placed.deliver_video(change, MediaFault.NONE)
        placed.settle_video()
        again = await _started(placed)
        self.assertIsNot(again, alice)
        self.assertEqual(again.local_address, alice.local_address)
        await self.crosses(again, bob, 1)

    async def test_a_call_rung_with_video_keeps_it(self) -> None:
        self.alice, self.bob = self.stack(), self.stack()
        account = self.alice.add_account("sip:alice@sipral.invalid", registrar_address=self.bob.bind_address)
        self.bob.add_account("sip:bob@sipral.invalid", registrar_address=self.alice.bind_address)
        placed = self.alice.place_call(account, f"sip:bob@{self.bob.bind_address}", video=VideoOptions())
        taken = self.bob.ring_call(await self.incoming(), media=True, video=VideoOptions())
        alice, bob = await _started(placed), await _started(taken)
        await self.crosses(bob, alice, 1)
        self.assertNotEqual(taken.state, CallState.CONFIRMED)
        taken.answer()
        await _until(lambda: taken.state == CallState.CONFIRMED, "the answer never went")
        self.assertEqual(len(self.bob.videos.places), 1)
        await self.crosses(taken.video, alice, 2)


class TheEncoderIsTold(_Video):
    async def test_the_bit_rate_and_a_frame_too_many(self) -> None:
        placed, _ = await self.call(VideoOptions(), VideoOptions())
        alice = await _started(placed)
        await _wanted(alice)
        alice.adapt_bit_rate(900_000)
        self.assertEqual(await asyncio.wait_for(alice.bit_rates.get(), PATIENCE), 300_000)
        with self.assertRaises(SipralError) as bare:
            alice.send_frame(_unit(0x65, 100, 1))
        self.assertEqual(bare.exception.status, Status.INVALID_ARGUMENT)
        # more than two seconds of the rate: the frame is gone, and a keyframe
        # is wanted in its place
        alice.keyframe_wanted.clear()
        self.assertIn(VideoSent.TOO_FAST, [alice.send_frame(_keyframe(30_000)) for _ in range(40)])
        await _wanted(alice)


class VideoOverIce(_Video):
    """Under ICE the video has a path of its own to find, with DTLS-SRTP keys
    of its own, and its socket a relay of its own, given back when the call
    moves and when the video leaves. The INVITE is over what a datagram
    carries and no TCP is to be had: it goes as one once that is known."""

    async def test_it_has_its_own_path_keys_and_relay(self) -> None:
        host = _routable_address()
        self.assertIsNotNone(host, "no routable address on this machine to gather a host candidate from")
        fresh = "fedcba9876543210"
        server = _FakeStunServer(
            "203.0.113.9", 40007, credential=("alice-turn", "turn-secret-47"), host=host, next_nonce=fresh
        )
        self.addAsyncCleanup(asyncio.to_thread, server.close)
        secured = {"bind_host": host, "ice": Ice.REQUIRED, "srtp": Srtp.DTLS_REQUIRED}
        placed, taken = await self.call(
            VideoOptions(codecs="H264"),
            VideoOptions(),
            self.stack(
                **secured, nat=Nat.STUN, stun_server=server.address, turn_server=server.address,
                turn_username="alice-turn", turn_password="turn-secret-47", datagram_without_stream_bytes=8000,
            ),
            self.stack(**secured),
        )
        alice, bob = await _started(placed), await _started(taken)
        await _wanted(alice)
        await _wanted(bob)
        info = alice.info()
        self.assertEqual((info.sending, info.encrypted), (True, True))
        await self.crosses(alice, bob, 1)
        await self.crosses(bob, alice, 2)
        first = alice.local_address
        self.assertTrue(server.asked_from(_ALLOCATE_REQUEST, first))

        await asyncio.to_thread(placed.restart_ice)
        await self.session_changed(placed)
        self.assertEqual(alice.local_address, first)
        await _until(lambda: alice.info().sending, "the path was lost to the restart")
        await self.crosses(alice, bob, 3)

        def released(local: str) -> bool:
            return any(
                asked[_LIFETIME] == struct.pack("!I", 0) and asked[_NONCE] == fresh.encode("ascii")
                for asked in server.asked_from(_REFRESH_REQUEST, local)
            )

        await asyncio.to_thread(placed.readdress, host)
        await _until(
            lambda: alice.local_address != first and len(self.alice.videos.places) == 1, "the video stayed behind"
        )
        await _until(lambda: released(first), "the relay left behind was not given back")
        await _until(lambda: alice.info().sending and bob.info().sending, "no path from the new sockets")
        await self.crosses(alice, bob, 4)
        await self.crosses(bob, alice, 5)

        second = alice.local_address
        placed.remove_video()
        await _until(lambda: released(second), "the last relay was not given back")
        await _until(lambda: not self.alice.videos.places, "a socket stayed open")


class TheEcho(_Video):
    """The harness's echo (``sipral-interop --video-echo``), which packs every
    picture anew: what comes back is what was sent."""

    async def test_pictures_come_back_as_they_left(self) -> None:
        tool = os.environ.get("SIPRAL_VIDEO_ECHO")
        self.assertIsNotNone(
            tool, "SIPRAL_VIDEO_ECHO names the harness: cargo build -p sipral-interop --features video"
        )
        with socket.socket(socket.AF_INET, socket.SOCK_DGRAM) as spare:
            spare.bind(("127.0.0.1", 0))
            there = "{}:{}".format(*spare.getsockname())
        echo = await asyncio.create_subprocess_exec(
            tool, "--video-echo", there, stdout=asyncio.subprocess.PIPE, stderr=asyncio.subprocess.DEVNULL
        )
        try:
            ready = await asyncio.wait_for(echo.stdout.readline(), PATIENCE)
            self.assertTrue(ready.startswith(b"echoing pictures"), ready)
            stack = self.stack()
            account = stack.add_account("sip:caller@sipral.invalid", registrar_address=there)
            call = stack.place_call(account, f"sip:echo@{there}", video=VideoOptions())
            video = await _started(call)
            for fill in range(1, 11):
                sent = _keyframe(3000, fill)
                # like an encoder, which goes on: the echo drops what comes
                # before the ACK that brings its call up
                back = None
                for _ in range(2 * PATIENCE):
                    self.assertEqual(video.send_frame(sent), VideoSent.QUEUED)
                    try:
                        while back != sent:
                            back = (await asyncio.wait_for(video.frames.get(), 0.5)).data
                        break
                    except asyncio.TimeoutError:
                        continue
                self.assertEqual(back, sent, f"picture {fill}")
            await asyncio.to_thread(call.close)
        finally:
            echo.kill()
            await echo.wait()


if __name__ == "__main__":
    unittest.main()
