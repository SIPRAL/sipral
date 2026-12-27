# SPDX-License-Identifier: AGPL-3.0-only OR LicenseRef-Sipral-Commercial
# Copyright (c) 2026 Sipral

"""Two stacks on 127.0.0.1, talking directly, with no registrar between them.

Each account has no registrar and uses the other stack as its outbound
proxy: place, answer, exchange audio, send a DTMF digit, read statistics.
"""

from __future__ import annotations

import asyncio
import dataclasses
import time
import unittest
from unittest import mock

import sipral.media
from sipral import SipralError, Stack
from sipral._sipral_cffi import ffi, lib
from sipral.enums import AudioMode, CallState, EventKind, HeldAudio
from sipral.events import _statistics


class TwoStacksTalkDirectly(unittest.IsolatedAsyncioTestCase):
    async def asyncSetUp(self) -> None:
        loop = asyncio.get_running_loop()
        self.alice_stack = Stack(loop=loop, audio=AudioMode.APPLICATION)
        self.bob_stack = Stack(loop=loop, audio=AudioMode.APPLICATION)
        self.addAsyncCleanup(self._close_stacks)

    async def _close_stacks(self) -> None:
        self.alice_stack.close()
        self.bob_stack.close()

    async def _place_and_answer(self):
        """Alice calls Bob direct; Bob answers. Returns both `Call`s."""
        alice_account = self.alice_stack.add_account(
            "sip:alice@sipral.invalid",
            registrar_address=self.bob_stack.bind_address,
        )
        self.bob_stack.add_account(
            "sip:bob@sipral.invalid",
            registrar_address=self.alice_stack.bind_address,
        )

        alice_call = self.alice_stack.place_call(
            alice_account, f"sip:bob@{self.bob_stack.bind_address}"
        )

        bob_call = None
        while bob_call is None:
            event = await asyncio.wait_for(self.bob_stack.events.get(), timeout=5)
            if event.kind == EventKind.INCOMING_CALL:
                bob_call = self.bob_stack.answer_call(event)

        while alice_call.media is None:
            await asyncio.wait_for(alice_call.events.get(), timeout=5)
        while bob_call.media is None:
            await asyncio.wait_for(bob_call.events.get(), timeout=5)

        return alice_call, bob_call

    async def test_call_reaches_confirmed_with_media_both_ways(self) -> None:
        alice_call, bob_call = await self._place_and_answer()
        self.addAsyncCleanup(self._close_calls, alice_call, bob_call)

        self.assertEqual(alice_call.state, CallState.CONFIRMED)
        self.assertEqual(bob_call.state, CallState.CONFIRMED)
        self.assertTrue(alice_call.media.info()["sending"])
        self.assertTrue(bob_call.media.info()["receiving"])

    async def test_audio_crosses_as_bytes_in_both_directions(self) -> None:
        alice_call, bob_call = await self._place_and_answer()
        self.addAsyncCleanup(self._close_calls, alice_call, bob_call)

        frame_bytes = alice_call.media.frame_samples * 2
        tone = bytes([0x10, 0x00]) * (frame_bytes // 2) * 5  # five frames

        alice_call.media.send_audio(tone)
        heard = await asyncio.wait_for(bob_call.media.frames.get(), timeout=5)
        self.assertIsInstance(heard, bytes)
        self.assertEqual(len(heard), frame_bytes)

        bob_call.media.send_audio(tone)
        heard_back = await asyncio.wait_for(alice_call.media.frames.get(), timeout=5)
        self.assertEqual(len(heard_back), frame_bytes)

    async def test_dtmf_and_statistics(self) -> None:
        alice_call, bob_call = await self._place_and_answer()
        self.addAsyncCleanup(self._close_calls, alice_call, bob_call)

        bob_call.send_dtmf("5")
        digit = await asyncio.wait_for(alice_call.dtmf.get(), timeout=5)
        self.assertEqual(digit, "5")

        # A little audio first, so there is something in the counters.
        frame_bytes = alice_call.media.frame_samples * 2
        for _ in range(5):
            alice_call.media.send_audio(bytes(frame_bytes))
        await asyncio.sleep(0.3)

        stats = alice_call.media.statistics()
        self.assertGreater(stats["packets_sent"], 0)
        self.assertIn("score", stats)

        # The library's count read on either side brackets the copy.
        def raw() -> int:
            out = ffi.new("sipral_stream_stats_t *")
            out.size = ffi.sizeof("sipral_stream_stats_t")
            self.assertEqual(lib.sipral_media_statistics(alice_call.media.handle, 0, out), 0)
            return int(out.frames_underrun)

        before = raw()
        read = alice_call.media.statistics()["frames_underrun"]
        self.assertLessEqual(before, read)
        self.assertLessEqual(read, raw())

    async def test_the_end_of_call_record_is_kept_and_still_readable(self) -> None:
        """After the stream is gone, statistics come from the end-of-call
        record instead of ``WRONG_STATE``."""
        alice_call, bob_call = await self._place_and_answer()
        self.addAsyncCleanup(self._close_calls, alice_call, bob_call)
        media = alice_call.media
        frame_bytes = media.frame_samples * 2
        for _ in range(5):
            media.send_audio(bytes(frame_bytes))
        deadline = time.monotonic() + 5
        while media.statistics()["packets_sent"] < 5 and time.monotonic() < deadline:
            await asyncio.sleep(0.02)

        bob_call.hangup()
        record = None
        async with asyncio.timeout(5):
            while record is None:
                event = await self.alice_stack.events.get()
                if event.kind == EventKind.MEDIA_STATISTICS and event.call == alice_call.handle:
                    record = event.fields["statistics"]
        self.assertGreaterEqual(record["packets_sent"], 5)
        self.assertEqual(alice_call.final_statistics, record)
        out = ffi.new("sipral_stream_stats_t *")
        out.size = ffi.sizeof("sipral_stream_stats_t")
        self.assertEqual(
            lib.sipral_media_statistics(media.handle, 0, out), lib.SIPRAL_STATUS_WRONG_STATE
        )
        self.assertEqual(media.statistics()["packets_sent"], record["packets_sent"])

    async def test_frames_cross_at_the_rate_the_application_chose(self) -> None:
        """`Media.set_app_rate`: 24 kHz gives 480-sample frames, other rates
        are refused unchanged, 0 restores the codec's."""
        alice_call, bob_call = await self._place_and_answer()
        self.addAsyncCleanup(self._close_calls, alice_call, bob_call)
        codec_rate = bob_call.media.sample_rate
        for media in (alice_call.media, bob_call.media):
            media.set_app_rate(24_000)
            self.assertEqual(media.sample_rate, 24_000)
            self.assertEqual(media.frame_samples, 480)
            self.assertEqual(media.info()["sample_rate"], 24_000)

        with self.assertRaises(SipralError) as refused:
            bob_call.media.set_app_rate(44_100)
        self.assertEqual(refused.exception.status, lib.SIPRAL_STATUS_INVALID_ARGUMENT)
        self.assertEqual(bob_call.media.frame_samples, 480)

        alice_call.media.send_audio(bytes([0x10, 0x00]) * 480 * 5)
        heard = await asyncio.wait_for(bob_call.media.frames.get(), timeout=5)
        while len(heard) != 480 * 2:
            heard = await asyncio.wait_for(bob_call.media.frames.get(), timeout=5)
        self.assertEqual(len(heard), 480 * 2)

        bob_call.media.set_app_rate(0)
        self.assertEqual(bob_call.media.sample_rate, codec_rate)

    def test_an_under_run_count_crosses_into_the_events_record(self) -> None:
        """The end-of-call record copies `frames_underrun` correctly."""
        native = ffi.new("sipral_stream_stats_t *")
        native.size = ffi.sizeof("sipral_stream_stats_t")
        native.frames_underrun = 7
        native.silent_for_ms = 11
        record = _statistics(native)
        self.assertIsNotNone(record)
        self.assertEqual(record["frames_underrun"], 7)
        self.assertEqual(record["silent_for_ms"], 11)

    async def test_the_far_ends_report_crosses_in_both_records(self) -> None:
        """`far_end` comes out of its own members, in the end-of-call record
        and in what is read during a call, and is ``None`` until there is
        one."""
        alice_call, bob_call = await self._place_and_answer()
        self.addAsyncCleanup(self._close_calls, alice_call, bob_call)

        class Reported:
            """The library, with a report from the far end in every record."""

            reported = 0

            def __getattr__(self, name: str):
                return getattr(lib, name)

            def sipral_media_statistics(self, media, now_ms, out) -> int:
                status = lib.sipral_media_statistics(media, now_ms, out)
                fill(out, self.reported)
                return status

        def fill(out, reported: int) -> None:
            out.has_far_report = reported
            out.far_loss_rate_256 = 64
            out.far_packets_lost = 7
            out.far_jitter_us = 1500
            out.far_report_age_ms = 900

        expected = {"loss_rate": 0.25, "packets_lost": 7, "jitter_us": 1500, "age_ms": 900}
        native = ffi.new("sipral_stream_stats_t *")
        library = Reported()
        with mock.patch.object(sipral.media, "lib", library):
            for reported, far_end in ((0, None), (1, expected)):
                fill(native, reported)
                self.assertEqual(_statistics(native)["far_end"], far_end)
                library.reported = reported
                self.assertEqual(alice_call.media.statistics()["far_end"], far_end)

    async def _close_calls(self, *calls) -> None:
        for call in calls:
            call.close()


class WhatAHeldPartyHears(unittest.IsolatedAsyncioTestCase):
    """A held party hears silence by default, even in application mode, and
    the application's frames with ``held_audio=HeldAudio.APPLICATION``."""

    async def _loudest_heard_on_hold(self, held_audio: int) -> int:
        loop = asyncio.get_running_loop()
        alice = Stack(loop=loop, audio=AudioMode.APPLICATION, held_audio=held_audio)
        bob = Stack(loop=loop, audio=AudioMode.APPLICATION, held_audio=held_audio)
        try:
            account = alice.add_account("sip:alice@sipral.invalid", registrar_address=bob.bind_address)
            bob.add_account("sip:bob@sipral.invalid", registrar_address=alice.bind_address)
            alice_call = alice.place_call(account, f"sip:bob@{bob.bind_address}")
            bob_call = None
            while bob_call is None:
                event = await asyncio.wait_for(bob.events.get(), timeout=5)
                if event.kind == EventKind.INCOMING_CALL:
                    bob_call = bob.answer_call(event)
            while alice_call.media is None:
                await asyncio.wait_for(alice_call.events.get(), timeout=5)
            while bob_call.media is None:
                await asyncio.wait_for(bob_call.events.get(), timeout=5)

            alice_call.hold()
            held = False
            while not held:
                event = await asyncio.wait_for(alice_call.events.get(), timeout=5)
                held = bool(event.fields.get("held_here"))

            samples = alice_call.media.frame_samples * 40
            alice_call.media.send_audio(int(8_000).to_bytes(2, "little", signed=True) * samples)
            loudest = 0
            deadline = loop.time() + 1.5
            while loop.time() < deadline:
                try:
                    frame = await asyncio.wait_for(bob_call.media.frames.get(), timeout=0.2)
                except asyncio.TimeoutError:
                    continue
                for at in range(0, len(frame), 2):
                    loudest = max(loudest, abs(int.from_bytes(frame[at : at + 2], "little", signed=True)))
            alice_call.close()
            bob_call.close()
            return loudest
        finally:
            alice.close()
            bob.close()

    async def test_the_held_party_hears_silence_unless_the_stack_says_the_application(self) -> None:
        by_default = await self._loudest_heard_on_hold(HeldAudio.DEFAULT)
        self.assertLess(by_default, 100, "the held party heard the application on a stack told nothing")
        application = await self._loudest_heard_on_hold(HeldAudio.APPLICATION)
        self.assertGreater(application, 1_000, "the held party did not hear what the application sent")


class TheRealmsAPasswordAnswers(unittest.IsolatedAsyncioTestCase):
    async def test_the_realms_reach_the_stack_one_per_line(self) -> None:
        loop = asyncio.get_running_loop()
        stack = Stack(loop=loop, audio=AudioMode.APPLICATION)
        self.addCleanup(stack.close)
        stack.add_account(
            "sip:alice@sipral.invalid",
            registrar_address="127.0.0.1:5060",
            auth_user="alice",
            auth_password="open sesame",
            realms=["registrar.example", "sbc, inc."],
        )
        # The stack refuses a control byte inside a realm.
        with self.assertRaises(SipralError) as raised:
            stack.add_account(
                "sip:bob@sipral.invalid",
                registrar_address="127.0.0.1:5060",
                realms=["registrar.example", "sbc\texample"],
            )
        self.assertEqual(raised.exception.status, lib.SIPRAL_STATUS_INVALID_ARGUMENT)


class ACeilingOnCalls(unittest.IsolatedAsyncioTestCase):
    async def test_a_call_placed_past_max_dialogs_is_refused(self) -> None:
        loop = asyncio.get_running_loop()
        alice = Stack(loop=loop, audio=AudioMode.APPLICATION, max_dialogs=1)
        bob = Stack(loop=loop, audio=AudioMode.APPLICATION)
        self.addCleanup(bob.close)
        self.addCleanup(alice.close)

        settings = ffi.new("sipral_stack_settings_t *")
        settings.size = ffi.sizeof("sipral_stack_settings_t")
        self.assertEqual(lib.sipral_stack_settings(alice.handle, settings), 0)
        self.assertEqual(settings.max_dialogs, 1)
        self.assertEqual(settings.max_server_transactions, 256)

        account = alice.add_account(
            "sip:alice@sipral.invalid", registrar_address=bob.bind_address
        )
        first = alice.place_call(account, f"sip:bob@{bob.bind_address}")
        self.addCleanup(first.close)
        with self.assertRaises(SipralError) as raised:
            alice.place_call(account, f"sip:bob@{bob.bind_address}")
        self.assertEqual(raised.exception.status, lib.SIPRAL_STATUS_LIMIT_REACHED)


class ACallsOwnCodecs(unittest.IsolatedAsyncioTestCase):
    """Per-call `codecs` override the stack's: the stack order alone gives
    PCMU, the call's gives PCMA."""

    async def _codec_of_a_call(self, alice_codecs, bob_codecs, place, answer):
        loop = asyncio.get_running_loop()
        alice = Stack(loop=loop, audio=AudioMode.APPLICATION, codecs=alice_codecs)
        bob = Stack(loop=loop, audio=AudioMode.APPLICATION, codecs=bob_codecs)
        self.addCleanup(bob.close)
        self.addCleanup(alice.close)
        account = alice.add_account("sip:alice@sipral.invalid", registrar_address=bob.bind_address)
        bob.add_account("sip:bob@sipral.invalid", registrar_address=alice.bind_address)

        alice_call = alice.place_call(account, f"sip:bob@{bob.bind_address}", codecs=place)
        self.addCleanup(alice_call.close)
        bob_call = None
        while bob_call is None:
            event = await asyncio.wait_for(bob.events.get(), timeout=10)
            if event.kind == EventKind.INCOMING_CALL:
                bob_call = bob.answer_call(event, codecs=answer)
        self.addCleanup(bob_call.close)
        while alice_call.media is None:
            await asyncio.wait_for(alice_call.events.get(), timeout=10)
        while bob_call.media is None:
            await asyncio.wait_for(bob_call.events.get(), timeout=10)
        return alice_call.media.info()["codec"], bob_call.media.info()["codec"]

    async def test_a_call_placed_with_pcma_first_negotiates_pcma(self) -> None:
        codecs = await self._codec_of_a_call("PCMU", None, "PCMA,PCMU", None)
        self.assertEqual(codecs, (lib.SIPRAL_CODEC_PCMA, lib.SIPRAL_CODEC_PCMA))

    async def test_a_call_answered_with_pcma_negotiates_it_when_offered_both(self) -> None:
        codecs = await self._codec_of_a_call("PCMA,PCMU", "PCMU", None, "PCMA,PCMU")
        self.assertEqual(codecs, (lib.SIPRAL_CODEC_PCMA, lib.SIPRAL_CODEC_PCMA))


class AMediaStartLateForItsCall(unittest.IsolatedAsyncioTestCase):
    """A MEDIA_STARTED delivered after its call ended (the CALL_ENDED read in
    the same poll, the stack closed as soon as the call was answered) finds
    the media let go already: the call keeps none and the poll thread gets no
    exception."""

    async def test_a_call_already_ended_starts_no_media_and_throws_nothing(self) -> None:
        loop = asyncio.get_running_loop()
        alice = Stack(loop=loop, audio=AudioMode.APPLICATION)
        bob = Stack(loop=loop, audio=AudioMode.APPLICATION)
        self.addCleanup(bob.close)
        self.addCleanup(alice.close)
        account = alice.add_account("sip:alice@sipral.invalid", registrar_address=bob.bind_address)
        bob.add_account("sip:bob@sipral.invalid", registrar_address=alice.bind_address)

        call = alice.place_call(account, f"sip:bob@{bob.bind_address}")
        self.addCleanup(call.close)
        while True:
            event = await asyncio.wait_for(bob.events.get(), timeout=10)
            if event.kind == EventKind.INCOMING_CALL:
                bob.reject_call(event)
                break
        ended = None
        while ended is None:
            event = await asyncio.wait_for(call.events.get(), timeout=10)
            if event.kind == EventKind.CALL_ENDED:
                ended = event

        call.deliver(dataclasses.replace(ended, kind=lib.SIPRAL_EVENT_KIND_MEDIA_STARTED))
        self.assertIsNone(call.media)


if __name__ == "__main__":
    unittest.main()
