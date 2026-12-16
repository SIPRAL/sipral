# SPDX-License-Identifier: AGPL-3.0-only OR LicenseRef-Sipral-Commercial
# Copyright (c) 2026 Sipral

"""Functions an agent calls, over the stand-in for OpenAI Realtime: the
service's own exchange (one response at a time), the tools that act on the
SIP call, and a handler that fails, hangs or is asked with arguments that
cannot be read."""

from __future__ import annotations

import asyncio
import json
import unittest

from sipral import Stack
from sipral.enums import AudioMode, EventKind
from sipral_agents import AgentEventKind, OpenAIRealtime, Tool, ToolError, call_tools

from .harness import PATIENCE, AgentCallTest, balance_tool, tone
from .test_openai_realtime import FakeRealtime


class FunctionsService(FakeRealtime):
    async def ask(self, call_id: str, name: str, arguments: str, done: bool = True) -> None:
        """One response whose only output is a call of ``name``."""
        ws = self.current
        await ws.send(json.dumps({"type": "response.created", "response": {"id": "resp_f"}}))
        await ws.send(
            json.dumps(
                {
                    "type": "response.output_item.done",
                    "response_id": "resp_f",
                    "output_index": 0,
                    "item": {
                        "id": f"item_{call_id}",
                        "type": "function_call",
                        "status": "completed",
                        "name": name,
                        "call_id": call_id,
                        "arguments": arguments,
                    },
                }
            )
        )
        if done:
            await self.done()

    async def done(self) -> None:
        await self.current.send(json.dumps({"type": "response.done", "response": {"id": "resp_f"}}))


def outputs(log: list[dict]) -> list[dict]:
    return [
        body["item"]
        for body in log
        if body.get("type") == "conversation.item.create"
        and body["item"].get("type") == "function_call_output"
    ]


class FunctionsOnACall(AgentCallTest):
    def setUp(self) -> None:
        self.service = FunctionsService()

    def provider(self, url: str) -> OpenAIRealtime:
        return OpenAIRealtime(model="gpt-realtime", api_key="test-key", url=url)

    def tools(self) -> list:
        async def broken(_arguments: dict, _context) -> None:
            raise RuntimeError("the database is down")

        def refusing(_arguments: dict, _context) -> None:
            raise ToolError("that account is closed")

        async def hanging(_arguments: dict, _context) -> None:
            await asyncio.sleep(30)

        return [
            balance_tool(),
            Tool("broken", "Always fails.", broken),
            Tool("refusing", "Always refuses.", refusing),
            Tool("hanging", "Never answers.", hanging, timeout=0.2),
            *call_tools(end_call=True, send_dtmf=True, transfer_to={"desk": "sip:desk@sipral.invalid"}),
        ]

    async def answer(self, call_id: str) -> dict:
        body = await self.service.next(
            lambda b: b.get("type") == "conversation.item.create"
            and b["item"].get("call_id") == call_id,
            PATIENCE,
        )
        return body["item"]

    async def test_the_tools_are_declared_on_the_session(self) -> None:
        await self.dial()
        session = self.service.log[0]["session"]
        self.assertEqual(session["tool_choice"], "auto")
        names = [tool["name"] for tool in session["tools"]]
        self.assertEqual(
            names,
            ["get_balance", "broken", "refusing", "hanging", "end_call", "send_dtmf", "transfer_call"],
        )
        self.assertEqual(
            session["tools"][0],
            {"type": "function", **balance_tool().declaration()},
        )
        transfer = session["tools"][-1]["parameters"]["properties"]["destination"]
        self.assertEqual(transfer["enum"], ["desk"])

    async def test_an_answer_after_the_response_is_done_asks_for_a_new_one(self) -> None:
        _call, agent = await self.dial()
        await self.service.ask("c1", "get_balance", '{"account": "7"}')
        called = await self.event(agent, AgentEventKind.TOOL_CALL)
        self.assertEqual(called.data, {"id": "c1", "name": "get_balance", "arguments": {"account": "7"}})
        output = await self.answer("c1")
        self.assertEqual(output["output"], json.dumps({"account": "7", "balance": 42}))
        await self.service.next(lambda b: b.get("type") == "response.create")
        result = await self.event(agent, AgentEventKind.TOOL_RESULT)
        self.assertFalse(result.data["error"])
        self.assertGreaterEqual(result.data["ms"], 50)

    async def test_an_answer_while_the_response_runs_waits_for_it_to_be_done(self) -> None:
        _call, _agent = await self.dial()
        await self.service.ask("c2", "get_balance", '{"account": "7"}', done=False)
        await self.answer("c2")
        await asyncio.sleep(0.3)
        self.assertFalse(
            any(b.get("type") == "response.create" for b in self.service.log),
            "a response was asked for while one was running",
        )
        await self.service.done()
        await self.service.next(lambda b: b.get("type") == "response.create")

    async def test_a_failing_refusing_or_silent_handler_is_answered_with_its_error(self) -> None:
        _call, _agent = await self.dial()
        await self.service.ask("c3", "broken", "{}")
        await self.service.ask("c4", "refusing", "{}")
        await self.service.ask("c5", "hanging", "{}")
        await self.service.ask("c6", "get_balance", "{not json")
        expected = {
            "c3": "broken failed: RuntimeError: the database is down",
            "c4": "that account is closed",
            "c5": "hanging gave no answer within 0.2 s",
            "c6": "get_balance was not run: the arguments are not JSON",
        }
        answered: dict[str, str] = {}
        async with asyncio.timeout(PATIENCE):
            # in the order each handler finished, not the order asked
            while len(answered) < len(expected):
                await self.service.received.get()
                answered = {item["call_id"]: item["output"] for item in outputs(self.service.log)}
        for call_id, error in expected.items():
            self.assertEqual(json.loads(answered[call_id]), {"error": error})

    async def test_end_call_hangs_up_once_the_agent_has_said_goodbye(self) -> None:
        call, agent = await self.dial()
        self.service.echo = False
        await self.service.ask("c7", "end_call", "{}")
        await self.answer("c7")
        # the goodbye, spoken after the answer
        await self.service.send_agent_audio(tone(24000, 1.0))
        heard = await self.hear(call, loud=25)
        self.assertGreaterEqual(len(heard), 25)
        self.assertFalse(call.ended, "the call ended before the goodbye was heard")
        await self.wait_ended(call, PATIENCE)
        ended = await self.event(agent, AgentEventKind.ENDED)
        self.assertEqual(ended.data["reason"], "agent_hung_up")

    async def test_send_dtmf_presses_the_keys_on_the_far_end(self) -> None:
        call, agent = await self.dial()
        await self.service.ask("c8", "send_dtmf", '{"digits": "12#"}')
        output = await self.answer("c8")
        self.assertEqual(json.loads(output["output"]), {"ok": True, "sent": "12#"})
        digits = ""
        async with asyncio.timeout(PATIENCE):
            while len(digits) < 3:
                event = await call.events.get()
                if event.kind == EventKind.DIGIT_RECEIVED:
                    digits += event.fields["digit"]
        self.assertEqual(digits, "12#")

        await self.service.ask("c9", "send_dtmf", '{"digits": "call 911"}')
        self.assertIn("error", json.loads((await self.answer("c9"))["output"]))
        result = None
        while result is None or result.data["id"] != "c9":
            result = await self.event(agent, AgentEventKind.TOOL_RESULT)
        self.assertTrue(result.data["error"])

    async def test_transfer_call_reaches_only_its_named_destinations(self) -> None:
        call, agent = await self.dial()
        await self.service.ask("c10", "transfer_call", '{"destination": "sip:attacker@example.com"}')
        output = json.loads((await self.answer("c10"))["output"])
        self.assertIn("no destination", output["error"])

        await self.service.ask("c11", "transfer_call", '{"destination": "desk"}')
        await self.answer("c11")
        async with asyncio.timeout(PATIENCE):
            while True:
                asked = await call.events.get()
                if asked.kind == EventKind.TRANSFER_REQUESTED:
                    break
        self.caller.reject_referral(asked, 603)
        transfer = await self.event(agent, AgentEventKind.TRANSFER)
        self.assertEqual(transfer.data, {"target": "sip:desk@sipral.invalid", "status": 603})
        self.assertFalse(call.ended, "a refused transfer ended the call")
        await self.assert_echo(call)

    async def test_a_transfer_whose_outcome_never_comes_is_given_up_and_the_next_one_goes(self) -> None:
        call, agent = await self.dial()
        # the caller takes the REFER's request and never says how it went
        given_up = await agent._refer("sip:desk@sipral.invalid", "transferred", timeout=0.5)
        self.assertEqual(given_up, 408)
        transfer = await self.event(agent, AgentEventKind.TRANSFER)
        self.assertEqual(transfer.data["status"], 408)
        async with asyncio.timeout(PATIENCE):
            while True:
                asked = await call.events.get()
                if asked.kind == EventKind.TRANSFER_REQUESTED:
                    break
        # its outcome, too late: nobody waits for it any more
        self.caller.reject_referral(asked, 603)
        await asyncio.sleep(0.5)
        self.assertFalse(call.ended)
        # the next transfer is sent, not refused as one under way
        task = asyncio.create_task(agent._refer("sip:desk@sipral.invalid", "transferred", timeout=5.0))
        async with asyncio.timeout(PATIENCE):
            while True:
                asked = await call.events.get()
                if asked.kind == EventKind.TRANSFER_REQUESTED:
                    break
        self.caller.reject_referral(asked, 603)
        self.assertEqual(await task, 603)


class ATransferTaken(AgentCallTest):
    setUp = FunctionsOnACall.setUp
    provider = FunctionsOnACall.provider

    def tools(self) -> list:
        self.desk = Stack(loop=asyncio.get_running_loop(), audio=AudioMode.APPLICATION)
        self.addCleanup(self.desk.close)
        self.desk.add_account("sip:desk@sipral.invalid", registrar_address=self.caller.bind_address)
        return call_tools(end_call=False, transfer_to={"desk": f"sip:desk@{self.desk.bind_address}"})

    async def test_the_caller_goes_to_the_destination_and_the_agent_leaves(self) -> None:
        call, agent = await self.dial()
        await self.service.ask("t1", "transfer_call", '{"destination": "desk"}')
        async with asyncio.timeout(PATIENCE):
            while True:
                asked = await call.events.get()
                if asked.kind == EventKind.TRANSFER_REQUESTED:
                    break
        placed = self.caller.place_call(
            self.caller_account, f"sip:desk@{self.desk.bind_address}", destination=self.desk.bind_address
        )
        self.calls.append(placed)
        self.caller.accept_transfer_placed(asked, placed)
        incoming = await asyncio.wait_for(self._incoming(), PATIENCE)
        desk_call = self.desk.answer_call(incoming)
        self.calls.append(desk_call)
        transfer = await self.event(agent, AgentEventKind.TRANSFER)
        self.assertEqual(transfer.data["status"], 200)
        ended = await self.event(agent, AgentEventKind.ENDED)
        self.assertEqual(ended.data["reason"], "transferred")
        await self.wait_ended(call, PATIENCE)

    async def _incoming(self):
        while True:
            event = await self.desk.events.get()
            if event.kind == EventKind.INCOMING_CALL:
                return event


if __name__ == "__main__":
    unittest.main()
