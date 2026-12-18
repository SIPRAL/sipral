# SPDX-License-Identifier: AGPL-3.0-only OR LicenseRef-Sipral-Commercial
# Copyright (c) 2026 Sipral

"""How a conversation goes, over the stand-in for OpenAI Realtime: the
caller's keys told to the agent, each turn's wait measured where the caller
is, the end of a turn heard, a barge-in with no speech behind it ignored,
and a call's verdicts."""

from __future__ import annotations

import asyncio
import json
import unittest

from sipral.enums import DtmfVia
from sipral_agents import (
    AgentEventKind,
    BargeInGuard,
    DeepgramAgent,
    ElevenLabsAgent,
    GeminiLive,
    OpenAIRealtime,
    VapiAgent,
)
from sipral_agents.quality import Conversation, diagnose, level

from .harness import PATIENCE, AgentCallTest, tone
from .test_deepgram import AGENT
from .test_openai_realtime import FakeRealtime


class TheConversation(AgentCallTest):
    def setUp(self) -> None:
        self.service = FakeRealtime()

    def provider(self, url: str) -> OpenAIRealtime:
        return OpenAIRealtime(model="gpt-realtime", api_key="test-key", url=url)

    def options(self) -> dict:
        return {"dtmf_gap": 0.5}

    async def test_the_keys_the_caller_presses_are_told_to_the_agent(self) -> None:
        call, agent = await self.dial()
        call.send_dtmf("12#", via=int(DtmfVia.RTP))
        pressed = await self.event(agent, AgentEventKind.DTMF)
        self.assertEqual(pressed.data["digits"], "12#")
        said = await self.service.next(
            lambda b: b.get("type") == "conversation.item.create" and b["item"]["type"] == "message"
        )
        self.assertEqual(
            said["item"]["content"][0]["text"],
            "The caller pressed these keys on the phone's keypad: 12#",
        )
        self.assertEqual(said["item"]["role"], "user")
        await self.service.next(lambda b: b.get("type") == "response.create")

        # no terminator: the pause sends them
        call.send_dtmf("45", via=int(DtmfVia.RTP))
        pressed = await self.event(agent, AgentEventKind.DTMF)
        self.assertEqual(pressed.data["digits"], "45")

    async def test_a_call_whose_run_is_cancelled_still_says_how_it_ended(self) -> None:
        _call, agent = await self.dial()
        # as a stop past its drain does: every call's task is cancelled
        self.serving.cancel()
        await asyncio.gather(self.serving, return_exceptions=True)
        diagnosed = await self.event(agent, AgentEventKind.DIAGNOSIS)
        self.assertIn("verdicts", diagnosed.data)
        ended = await self.event(agent, AgentEventKind.ENDED)
        self.assertEqual(ended.data["reason"], "closed")

    async def test_keys_pressed_with_no_session_up_are_counted_in_the_error_never_written(self) -> None:
        _call, agent = await self.dial()
        # as during a reconnect's wait: no session to tell
        agent._ws = None
        agent._digits = "4921#"
        agent._send_digits()
        failed = await self.event(agent, AgentEventKind.ERROR)
        self.assertNotIn("4921", failed.data["message"])
        self.assertIn("5 keys", failed.data["message"])

    async def test_a_turn_is_timed_from_the_callers_last_word_and_heard_to_its_end(self) -> None:
        call, agent = await self.dial()
        self.service.echo = False
        call.media.send_audio(tone(call.media.sample_rate, 0.6))
        # the caller's words reach the agent, then it thinks
        await asyncio.sleep(1.2)
        await self.service.send_agent_audio(tone(24000, 0.5))
        waited = await self.event(agent, AgentEventKind.TURN_LATENCY)
        self.assertGreater(waited.data["ms"], 300)
        self.assertLess(waited.data["ms"], 5000)
        done = await self.event(agent, AgentEventKind.PLAYBACK_DONE)
        self.assertEqual(done.data["item"], "item_1")
        self.assertGreaterEqual(done.data["ms"], 480)
        self.assertLessEqual(done.data["ms"], 500)

        # the agent speaking again with no word from the caller is no wait
        await self.service.send_agent_audio(tone(24000, 0.3))
        await self.event(agent, AgentEventKind.PLAYBACK_DONE)
        self.assertEqual(agent.conversation.turn_ms, [waited.data["ms"]])

        call.hangup()
        diagnosis = await self.event(agent, AgentEventKind.DIAGNOSIS)
        self.assertEqual(diagnosis.data["turns"]["count"], 1)
        self.assertEqual(diagnosis.data["turns"]["median_ms"], waited.data["ms"])
        await self.event(agent, AgentEventKind.ENDED)


class AGuardedBargeIn(AgentCallTest):
    setUp = TheConversation.setUp
    provider = TheConversation.provider

    def options(self) -> dict:
        return {"barge_in_guard": BargeInGuard(min_speech_ms=200, window_ms=600)}

    async def test_a_noise_does_not_cut_the_agent_and_speech_does(self) -> None:
        call, agent = await self.dial()
        # guarded, the service is told not to cut its own answer short
        session = self.service.log[0]["session"]
        self.assertFalse(session["audio"]["input"]["turn_detection"]["interrupt_response"])
        self.service.echo = False
        self.drain(call)
        await self.service.current.send(json.dumps({"type": "response.created"}))
        await self.service.send_agent_audio(tone(24000, 4.0))
        await self.hear(call, loud=5)
        # the service hears a noise; the caller says nothing
        await self.service.speech_started()
        ignored = await self.event(agent, AgentEventKind.BARGE_IN_IGNORED)
        self.assertEqual(ignored.data["window_ms"], 600)
        cut = ("conversation.item.truncate", "response.cancel")
        self.assertFalse(any(b.get("type") in cut for b in self.service.log))
        self.drain(call)
        await self.hear(call, loud=10)

        # now the caller does speak over the agent
        call.media.send_audio(tone(call.media.sample_rate, 1.0))
        await asyncio.sleep(0.1)
        await self.service.speech_started()
        await self.event(agent, AgentEventKind.INTERRUPTED)
        # the agent's side cancels the answer, then cuts it to what was heard
        cancel = await self.service.next(lambda b: b.get("type") in cut, PATIENCE)
        self.assertEqual(cancel["type"], "response.cancel")
        await self.service.next(lambda b: b.get("type") == "conversation.item.truncate", PATIENCE)
        self.assertEqual(agent.conversation.barge_ins_ignored, 1)


class AGuardAskingHalfASecond(AgentCallTest):
    setUp = TheConversation.setUp
    provider = TheConversation.provider

    def options(self) -> dict:
        return {"barge_in_guard": BargeInGuard(min_speech_ms=500, window_ms=1500)}

    async def test_words_with_pauses_between_them_cut_the_agent(self) -> None:
        call, agent = await self.dial()
        self.service.echo = False
        self.drain(call)
        await self.service.send_agent_audio(tone(24000, 6.0))
        await self.hear(call, loud=5)
        # three words of 300 ms, 100 ms apart: never half a second unbroken
        rate = call.media.sample_rate
        pause = bytes(int(rate * 0.1) * 2)
        word = tone(rate, 0.3)
        call.media.send_audio(word + pause + word + pause + word)
        await asyncio.sleep(0.1)
        await self.service.speech_started()
        await self.event(agent, AgentEventKind.INTERRUPTED)
        self.assertEqual(agent.conversation.barge_ins_ignored, 0)


class EachServiceTakesText(unittest.TestCase):
    def test_the_keys_go_as_each_service_takes_text(self) -> None:
        said = "The caller pressed these keys on the phone's keypad: 7"
        cases = [
            (
                GeminiLive(model="m", api_key="k"),
                {"clientContent": {"turns": [{"role": "user", "parts": [{"text": said}]}], "turnComplete": True}},
            ),
            (DeepgramAgent(api_key="k", agent=AGENT), {"type": "InjectUserMessage", "content": said}),
            (ElevenLabsAgent(agent_id="a"), {"type": "user_message", "text": said}),
            (
                VapiAgent(api_key="k", assistant_id="a"),
                {"type": "add-message", "message": {"role": "user", "content": said}, "triggerResponseEnabled": True},
            ),
        ]
        for provider, expected in cases:
            with self.subTest(provider=provider.name):
                self.assertEqual([json.loads(m) for m in provider.user_text(said)], [expected])

    def test_openai_asks_for_an_answer_once_the_running_one_is_done(self) -> None:
        provider = OpenAIRealtime(model="m", api_key="k")
        provider.parse(json.dumps({"type": "response.created"}))
        sent = [json.loads(m)["type"] for m in provider.user_text("7")]
        self.assertEqual(sent, ["conversation.item.create"])
        after = provider.parse(json.dumps({"type": "response.done"}))
        self.assertEqual(json.loads(after[-1].message), {"type": "response.create"})

    def test_openai_is_cancelled_by_the_agent_only_when_guarded(self) -> None:
        for guarded in (False, True):
            with self.subTest(guarded=guarded):
                provider = OpenAIRealtime(model="m", api_key="k")
                if guarded:
                    provider.guard()
                detection = provider.session_update()["session"]["audio"]["input"]["turn_detection"]
                self.assertEqual(detection["interrupt_response"], not guarded)
                provider.parse(json.dumps({"type": "response.created"}))
                sent = [json.loads(m)["type"] for m in provider.barge_in("item_1", 800)]
                cancel = ["response.cancel"] if guarded else []
                self.assertEqual(sent, cancel + ["conversation.item.truncate"])
                # an answer already done is only cut to what was heard
                provider.parse(json.dumps({"type": "response.done"}))
                sent = [json.loads(m)["type"] for m in provider.barge_in("item_1", 800)]
                self.assertEqual(sent, ["conversation.item.truncate"])
                # the service's own answer to a sound the guard let pass, refused
                # while the agent's runs, is no error of the call's
                busy = {"type": "error", "error": {"code": "conversation_already_has_active_response"}}
                self.assertEqual(len(provider.parse(json.dumps(busy))), 0 if guarded else 1)


class TheVerdicts(unittest.TestCase):
    def test_level_tells_speech_from_silence(self) -> None:
        self.assertEqual(level(b""), 0.0)
        self.assertEqual(level(bytes(320)), 0.0)
        self.assertGreater(level(tone(8000, 0.02)), 1000)

    def test_a_call_with_nothing_wrong_has_no_verdict(self) -> None:
        talk = Conversation(caller_speech_frames=200, agent_frames=300, turn_ms=[600, 700, 800])
        self.assertEqual(diagnose(talk, 60), [])

    def test_what_went_wrong_is_said(self) -> None:
        talk = Conversation(
            caller_speech_frames=0,
            agent_frames=300,
            turn_ms=[2000, 2500, 3000],
            reconnects=3,
            barge_ins_ignored=4,
            tool_calls=2,
            tool_errors=2,
            media={"loss_rate": 0.08, "jitter_us": 12_000},
        )
        codes = [verdict["code"] for verdict in diagnose(talk, 60)]
        self.assertEqual(
            codes,
            [
                "caller_not_heard",
                "slow_turns",
                "unstable_service",
                "false_barge_ins",
                "failing_functions",
                "poor_network",
            ],
        )
        failed = Conversation(end_reason="gave_up")
        self.assertEqual([v["code"] for v in diagnose(failed, 30)], ["service_failed"])
        silent = Conversation(caller_speech_frames=100, end_reason="call_ended")
        self.assertEqual([v["code"] for v in diagnose(silent, 30)], ["agent_silent"])


if __name__ == "__main__":
    unittest.main()
