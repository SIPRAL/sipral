# SPDX-License-Identifier: AGPL-3.0-only OR LicenseRef-Sipral-Commercial
# Copyright (c) 2026 Sipral

"""Running agents for real: limits on a call, a person taking over when the
agent fails, the call record and its webhook, the metrics page, and a
bridge's HTTP port -- health, calls, a supervisor listening in and taking
over -- and its clean stop."""

from __future__ import annotations

import asyncio
import json
import os
import shutil
import socketserver
import tempfile
import threading
import time
import unittest
import urllib.error
import urllib.request
from http.server import BaseHTTPRequestHandler

from sipral import Stack
from sipral.enums import AudioMode, EventKind
from sipral_agents import (
    AgentEvent,
    AgentEventKind,
    BargeInGuard,
    CallRecord,
    DeepgramAgent,
    Limits,
    Metrics,
    OpenAIRealtime,
    Webhook,
)
from sipral_agents.records import sign
from sipral_agents.runner import Bridge, ConfigError, load_config, parse_config

from .harness import PATIENCE, AgentCallTest, balance_tool, echoed, rms, LOUD
from .test_deepgram import AGENT, FakeDeepgram
from .test_openai_realtime import FakeRealtime
from .test_runner import write
from .test_tools import FunctionsService


class Quiet:
    """A bridge with nothing to say, behind a control port."""

    def health(self):
        return True, {"status": "ok"}

    def metrics_text(self) -> str:
        return ""

    def call_list(self):
        return []

    def act(self, call, action, body):
        return 404, {}


class ControlPortTest(unittest.IsolatedAsyncioTestCase):
    async def test_headers_past_the_bound_are_refused_before_the_token_is_read(self) -> None:
        from sipral_agents.control import ControlServer

        server = ControlServer(Quiet(), "127.0.0.1", 0, token="secret")
        await server.start()
        try:
            reader, writer = await asyncio.open_connection("127.0.0.1", server.port)
            writer.write(b"GET /metrics HTTP/1.1\r\n")
            for n in range(200):
                writer.write(f"X-{n}: {'a' * 1000}\r\n".encode())
            writer.write(b"\r\n")
            await writer.drain()
            async with asyncio.timeout(PATIENCE):
                answer = await reader.read()
            writer.close()
            self.assertTrue(answer.startswith(b"HTTP/1.1 431 "), answer[:60])
        finally:
            await server.close()

    async def test_a_body_past_the_bound_is_refused_and_its_sender_reads_the_answer(self) -> None:
        from sipral_agents.control import ControlServer

        server = ControlServer(Quiet(), "127.0.0.1", 0, token="secret")
        await server.start()
        try:
            reader, writer = await asyncio.open_connection("127.0.0.1", server.port)
            body = b"a" * 300_000
            writer.write(f"POST /calls/1/hangup HTTP/1.1\r\nContent-Length: {len(body)}\r\n\r\n".encode())
            writer.write(body)
            await writer.drain()
            async with asyncio.timeout(PATIENCE):
                answer = await reader.read()
            writer.close()
            self.assertTrue(answer.startswith(b"HTTP/1.1 413 "), answer[:60])
        finally:
            await server.close()


class SlowWebhook(unittest.IsolatedAsyncioTestCase):
    async def test_a_record_on_its_way_holds_no_place_of_the_call_it_came_from(self) -> None:
        receiver = Receiver(delay=3.0)
        self.addCleanup(receiver.close)
        raw = {
            "accounts": [{"aor": "sip:a@x", "registrar_address": "127.0.0.1:5060", "agent": "a"}],
            "agents": {"a": {"service": "openai-realtime", "model": "m", "api_key_env": "K"}},
            "webhook": {"url": receiver.url},
        }
        bridge = Bridge(parse_config(raw, {"K": "k"}))
        record = CallRecord(call="1", agent="a", service="openai-realtime")
        # the call's own end is over at once; the record goes on by itself
        await asyncio.wait_for(bridge._over(record, bridge.settings.agents["a"]), 1.0)
        self.assertEqual(len(bridge._deliveries), 1)
        async with asyncio.timeout(PATIENCE):
            while bridge._deliveries:
                await asyncio.sleep(0.05)
        self.assertEqual(len(receiver.bodies), 1)


class Receiver:
    """A local HTTP server that takes POSTs: the first ``failures`` are
    answered 500, each after ``delay`` seconds."""

    def __init__(self, failures: int = 0, delay: float = 0.0) -> None:
        self.bodies: list[tuple[dict[str, str], bytes]] = []
        self.failures = failures
        receiver = self

        class Handler(BaseHTTPRequestHandler):
            def do_POST(self) -> None:
                if delay:
                    time.sleep(delay)
                body = self.rfile.read(int(self.headers["Content-Length"]))
                receiver.bodies.append((dict(self.headers), body))
                status = 500 if len(receiver.bodies) <= receiver.failures else 204
                self.send_response(status)
                self.send_header("Content-Length", "0")
                self.end_headers()

            def log_message(self, *_args) -> None:
                pass

        self.server = socketserver.ThreadingTCPServer(("127.0.0.1", 0), Handler)
        self.server.daemon_threads = True
        threading.Thread(target=self.server.serve_forever, daemon=True).start()
        self.url = f"http://127.0.0.1:{self.server.server_address[1]}/calls"

    def close(self) -> None:
        self.server.shutdown()
        self.server.server_close()


class TheParts(unittest.IsolatedAsyncioTestCase):
    def test_metrics_render_in_the_prometheus_format(self) -> None:
        m = Metrics()
        m.describe("calls_total", "counter", "Calls.")
        m.describe("latency_seconds", "histogram", "Latency.", buckets=(0.5, 1.0))
        m.add("calls_total", agent='a"b')
        m.add("calls_total", 2, agent='a"b')
        m.observe("latency_seconds", 0.7, agent="a")
        m.observe("latency_seconds", 3, agent="a")
        self.assertEqual(
            m.render(),
            "# HELP calls_total Calls.\n"
            "# TYPE calls_total counter\n"
            'calls_total{agent="a\\"b"} 3\n'
            "# HELP latency_seconds Latency.\n"
            "# TYPE latency_seconds histogram\n"
            'latency_seconds_bucket{agent="a",le="0.5"} 0\n'
            'latency_seconds_bucket{agent="a",le="1"} 1\n'
            'latency_seconds_bucket{agent="a",le="+Inf"} 2\n'
            'latency_seconds_count{agent="a"} 2\n'
            'latency_seconds_sum{agent="a"} 3.7\n',
        )

    def test_a_record_is_built_from_the_events(self) -> None:
        record = CallRecord(call="1f", agent="sales", service="openai-realtime", caller="sip:a@x")
        for kind, data in [
            (AgentEventKind.CONNECTED, {"resumed": False}),
            (AgentEventKind.TRANSCRIPT, {"role": "user", "text": "hi"}),
            (AgentEventKind.TOOL_RESULT, {"id": "c", "name": "get_balance", "output": "secret", "error": False, "ms": 12}),
            (AgentEventKind.INTERRUPTED, {"heard_ms": 300}),
            (AgentEventKind.RECONNECTING, {"attempt": 1, "delay": 0.5}),
            (AgentEventKind.ERROR, {"message": "boom"}),
            (AgentEventKind.ENDED, {"reason": "agent_hung_up"}),
        ]:
            record.observe(AgentEvent(kind, data))
        record.finish("no_media")
        data = json.loads(record.json())
        self.assertEqual(data["end_reason"], "agent_hung_up")
        self.assertEqual([line["text"] for line in data["transcript"]], ["hi"])
        self.assertEqual(data["tools"][0]["name"], "get_balance")
        self.assertNotIn("secret", record.json().decode(), "a function's answer went into the record")
        self.assertEqual((data["interruptions"], data["reconnects"], data["error_count"]), (1, 1, 1))
        self.assertIsNotNone(data["connected_at"])
        bare = CallRecord(call="2", agent="a", service="s", transcript=False)
        bare.observe(AgentEvent(AgentEventKind.TRANSCRIPT, {"role": "user", "text": "hi"}))
        self.assertNotIn("transcript", bare.data)

    async def test_a_webhook_is_signed_and_tried_again_after_a_5xx(self) -> None:
        receiver = Receiver(failures=1)
        self.addCleanup(receiver.close)
        record = CallRecord(call="1f", agent="sales", service="openai-realtime")
        record.finish("call_ended")
        hook = Webhook(receiver.url, secret="s3cret", attempts=2)
        self.assertTrue(await hook.send(record))
        self.assertEqual(len(receiver.bodies), 2)
        headers, body = receiver.bodies[-1]
        self.assertEqual(json.loads(body)["call"], "1f")
        self.assertEqual(
            headers["X-Sipral-Signature"], sign("s3cret", headers["X-Sipral-Timestamp"], body)
        )

    async def test_a_webhook_that_refuses_is_not_asked_again(self) -> None:
        hook = Webhook("http://127.0.0.1:9/never", attempts=1, timeout=2)
        record = CallRecord(call="1", agent="a", service="s")
        self.assertFalse(await hook.send(record))


class LimitsOnACall(AgentCallTest):
    def setUp(self) -> None:
        self.service = FunctionsService()

    def provider(self, url: str) -> OpenAIRealtime:
        return OpenAIRealtime(model="gpt-realtime", api_key="test-key", url=url)

    def tools(self) -> list:
        return [balance_tool()]

    def limits(self) -> Limits:
        return Limits(max_seconds=4, max_tool_calls=1)

    async def test_a_call_past_its_limits(self) -> None:
        call, agent = await self.dial()
        await self.service.ask("l1", "get_balance", '{"account": "7"}')
        await self.service.ask("l2", "get_balance", '{"account": "7"}')
        second = await self.service.next(
            lambda b: b.get("type") == "conversation.item.create" and b["item"]["call_id"] == "l2"
        )
        self.assertEqual(
            json.loads(second["item"]["output"]),
            {"error": "get_balance was not run: this call may make 1 function calls, and made them"},
        )
        limit = await self.event(agent, AgentEventKind.LIMIT)
        self.assertEqual(limit.data, {"limit": "max_tool_calls", "value": 1})
        limit = await self.event(agent, AgentEventKind.LIMIT)
        self.assertEqual(limit.data["limit"], "max_seconds")
        ended = await self.event(agent, AgentEventKind.ENDED)
        self.assertEqual(ended.data["reason"], "time_limit")
        await self.wait_ended(call)


class APersonTakesOverWhenTheAgentFails(AgentCallTest):
    def setUp(self) -> None:
        self.service = FakeDeepgram(refuse=True)

    def provider(self, url: str) -> DeepgramAgent:
        return DeepgramAgent(api_key="test-key", agent=AGENT, url=url)

    def fallback(self) -> str:
        self.desk = Stack(loop=asyncio.get_running_loop(), audio=AudioMode.APPLICATION)
        self.addCleanup(self.desk.close)
        self.desk.add_account("sip:desk@sipral.invalid", registrar_address=self.caller.bind_address)
        return f"sip:desk@{self.desk.bind_address}"

    async def test_a_refused_session_sends_the_caller_to_the_fallback(self) -> None:
        call = self.caller.place_call(self.caller_account, f"sip:agent@{self.agent.bind_address}")
        self.calls.append(call)
        agent = await asyncio.wait_for(self.agent_calls.get(), PATIENCE)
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
        async with asyncio.timeout(PATIENCE):
            while True:
                incoming = await self.desk.events.get()
                if incoming.kind == EventKind.INCOMING_CALL:
                    break
        self.calls.append(self.desk.answer_call(incoming))
        handing = await self.event(agent, AgentEventKind.HANDING_OVER)
        self.assertEqual(handing.data["why"], "refused")
        ended = await self.event(agent, AgentEventKind.ENDED)
        self.assertEqual(ended.data["reason"], "handed_over")


async def http(method: str, url: str, body: dict | None = None, token: str | None = None):
    """The status and JSON (or text) of one request to the bridge's port."""

    def go():
        data = json.dumps(body).encode() if body is not None else None
        request = urllib.request.Request(url, data=data, method=method)
        if token:
            request.add_header("Authorization", f"Bearer {token}")
        try:
            with urllib.request.urlopen(request, timeout=10) as response:
                return response.status, response.read()
        except urllib.error.HTTPError as answered:
            with answered:
                return answered.code, answered.read()

    status, raw = await asyncio.to_thread(go)
    try:
        return status, json.loads(raw)
    except ValueError:
        return status, raw.decode()


class ABridgeInOperation(unittest.IsolatedAsyncioTestCase):
    async def asyncSetUp(self) -> None:
        loop = asyncio.get_running_loop()
        self.service = FakeRealtime()
        ws_url = await self.service.start()
        self.receiver = Receiver()
        self.caller = Stack(loop=loop, audio=AudioMode.APPLICATION)
        self.boss = Stack(loop=loop, audio=AudioMode.APPLICATION)
        self.boss.add_account("sip:boss@sipral.invalid", registrar_address=self.caller.bind_address)
        records = tempfile.NamedTemporaryFile(suffix=".jsonl", delete=False)
        records.close()
        self.records = records.name
        self.addCleanup(os.unlink, self.records)
        self.recordings = tempfile.mkdtemp()
        self.addCleanup(shutil.rmtree, self.recordings)
        path = write(
            f"""
[sip]
bind_host = "127.0.0.1"
max_calls = 1
drain_seconds = 1

[[accounts]]
aor = "sip:sales@sipral.invalid"
registrar_address = "{self.caller.bind_address}"
agent = "sales"

# the line supervisors are called from, at their own server
[[accounts]]
aor = "sip:monitor@sipral.invalid"
registrar_address = "{self.boss.bind_address}"
agent = "sales"

[agents.sales]
service = "openai-realtime"
model = "gpt-realtime"
api_key_env = "SIPRAL_TEST_OPENAI_KEY"
url = "{ws_url}"

[agents.sales.recording]
directory = "{self.recordings}"

[records]
file = "{self.records}"

[webhook]
url = "{self.receiver.url}"
secret_env = "SIPRAL_TEST_HOOK_SECRET"

[http]
port = 0
token_env = "SIPRAL_TEST_HTTP_TOKEN"

[supervisors]
from = "sip:monitor@sipral.invalid"
boss = "sip:boss@{self.boss.bind_address}"
"""
        )
        self.addCleanup(os.unlink, path)
        environ = {
            "SIPRAL_TEST_OPENAI_KEY": "test-key",
            "SIPRAL_TEST_HOOK_SECRET": "hook-secret",
            "SIPRAL_TEST_HTTP_TOKEN": "http-token",
        }
        self.bridge = Bridge(load_config(path, environ))
        self.stack = await self.bridge.start()
        self.base = f"http://127.0.0.1:{self.bridge.control.port}"
        self.serving = asyncio.create_task(self.bridge.serve())
        self.caller_account = self.caller.add_account(
            "sip:caller@sipral.invalid", registrar_address=self.stack.bind_address
        )
        self.calls = []
        self.addAsyncCleanup(self._close)

    async def _close(self) -> None:
        self.serving.cancel()
        await asyncio.gather(self.serving, return_exceptions=True)
        for call in self.calls:
            call.close()
        self.caller.close()
        self.boss.close()
        self.receiver.close()
        await self.service.stop()

    async def dial(self):
        call = self.caller.place_call(self.caller_account, f"sip:sales@{self.stack.bind_address}")
        self.calls.append(call)
        return call

    async def get(self, path: str):
        return await http("GET", self.base + path, token="http-token")

    async def post(self, path: str, body: dict, token: str | None = "http-token"):
        return await http("POST", self.base + path, body, token)

    async def test_health_calls_metrics_supervision_records_and_stop(self) -> None:
        await asyncio.sleep(0.05)
        status, health = await http("GET", self.base + "/healthz")
        self.assertEqual((status, health["status"]), (200, "ok"))
        status, _ = await http("GET", self.base + "/metrics")
        self.assertEqual(status, 401, "the metrics page answered with no token")

        call = await self.dial()
        async with asyncio.timeout(PATIENCE):
            while call.media is None:
                await asyncio.sleep(0.01)
        self.assertTrue(await echoed(call, again=True), "the agent never answered")
        status, listing = await self.get("/calls")
        self.assertEqual(status, 200)
        [up] = listing["calls"]
        self.assertEqual(up["agent"], "sales")
        status, text = await self.get("/metrics")
        self.assertIn('sipral_agents_calls_active{agent="sales"} 1', text)

        # one call at a time: the next is turned away
        busy = await self.dial()
        async with asyncio.timeout(PATIENCE):
            while not busy.ended:
                await asyncio.sleep(0.02)

        status, _ = await self.post(f"/calls/{up['call']}/listen", {"supervisor": "sip:me@evil"})
        self.assertEqual(status, 400)
        status, _ = await self.post(f"/calls/{up['call']}/listen", {"supervisor": "boss"}, token=None)
        self.assertEqual(status, 401)
        status, _ = await self.post(f"/calls/{up['call']}/listen", {"supervisor": "boss"})
        self.assertEqual(status, 202)
        async with asyncio.timeout(PATIENCE):
            while True:
                ringing = await self.boss.events.get()
                if ringing.kind == EventKind.INCOMING_CALL:
                    break
        listening = self.boss.answer_call(ringing)
        self.calls.append(listening)
        async with asyncio.timeout(PATIENCE):
            while listening.media is None:
                await asyncio.sleep(0.01)
        # the caller's tone, and the agent's echo of it, reach the supervisor
        self.assertTrue(await echoed(call, again=True))
        loud = 0
        async with asyncio.timeout(PATIENCE):
            while loud < 10:
                loud += rms(await listening.media.frames.get()) > LOUD

        status, _ = await self.post(f"/calls/{up['call']}/hand-over", {"supervisor": "boss"})
        self.assertEqual(status, 202)
        async with asyncio.timeout(PATIENCE):
            while True:
                asked = await call.events.get()
                if asked.kind == EventKind.TRANSFER_REQUESTED:
                    break
        self.caller.reject_referral(asked, 603)
        async with asyncio.timeout(PATIENCE):
            while 'sipral_agents_hand_overs_total{agent="sales",why="asked"} 1' not in (await self.get("/metrics"))[1]:
                await asyncio.sleep(0.05)

        call.hangup()
        async with asyncio.timeout(PATIENCE):
            while not self.receiver.bodies:
                await asyncio.sleep(0.05)
        headers, body = self.receiver.bodies[0]
        self.assertEqual(headers["X-Sipral-Signature"], sign("hook-secret", headers["X-Sipral-Timestamp"], body))
        sent = json.loads(body)
        self.assertEqual(sent["end_reason"], "call_ended")
        self.assertEqual(sent["transfer"], {"target": f"sip:boss@{self.boss.bind_address}", "status": 603})
        with open(self.records, encoding="utf-8") as handle:
            written = [json.loads(line) for line in handle]
        self.assertEqual([line["call"] for line in written], [up["call"]])
        recording = sent["recording"]
        self.assertEqual(os.path.dirname(recording), self.recordings)
        self.assertTrue(recording.endswith(f"-{up['call']}.wav"))
        # a WAV header and seconds of 8 kHz audio
        self.assertGreater(os.path.getsize(recording), 44 + 16000)
        status, text = await self.get("/metrics")
        self.assertIn('sipral_agents_calls_refused_total{why="max_calls"} 1', text)
        self.assertIn('sipral_agents_calls_ended_total{agent="sales",reason="call_ended"} 1', text)

        await self.bridge.stop()
        await asyncio.wait_for(self.serving, PATIENCE)
        with self.assertRaises(OSError):
            await http("GET", self.base + "/healthz")


class TheOperationsConfiguration(unittest.TestCase):
    ACCOUNT = {"aor": "sip:a@x", "registrar_address": "127.0.0.1:5060", "agent": "a"}

    def raw(self, **tables) -> dict:
        agent = {"service": "openai-realtime", "model": "m", "api_key_env": "K"}
        agent.update(tables.pop("agent", {}))
        return {"accounts": [self.ACCOUNT], "agents": {"a": agent}, **tables}

    def test_mistakes_are_named(self) -> None:
        cases = [
            (self.raw(http={"host": "0.0.0.0", "port": 9090}), "set token_env"),
            (self.raw(webhook={"url": "ftp://x"}), "http:// or https://"),
            (self.raw(webhook={"url": "https://x", "secret": "s"}), "secret_env"),
            (self.raw(supervisors={"boss": "http://x"}), "a sip:, sips: or tel: address"),
            (self.raw(supervisors={"from": "sip:nobody@x"}), "no account"),
            (self.raw(agent={"fallback": "mailto:x"}), "fallback"),
            (self.raw(agent={"max_seconds": -1}), "max_seconds"),
            (self.raw(agent={"recording": {"directory": "/no/such/dir"}}), "not a directory"),
            (self.raw(agent={"recording": {"directory": "/", "format": "mp3"}}), "wav"),
            (self.raw(records={"path": "x"}), r"\[records\] has unknown keys"),
            (self.raw(nonsense={}), "unknown tables"),
        ]
        for raw, message in cases:
            with self.subTest(message=message):
                with self.assertRaisesRegex(ConfigError, message):
                    parse_config(raw, {"K": "k"})

    def test_the_operations_tables_are_read(self) -> None:
        directory = tempfile.mkdtemp()
        self.addCleanup(os.rmdir, directory)
        settings = parse_config(
            self.raw(
                agent={
                    "max_seconds": 600,
                    "max_tool_calls": 20,
                    "fallback": "sip:100@pbx",
                    "recording": {"directory": directory, "format": "opus", "layout": "stereo"},
                    "barge_in_guard_ms": 250,
                    "dtmf_gap": 0,
                },
                http={"port": 9090},
                records={"file": "/tmp/r.jsonl", "transcript": False},
                supervisors={"from": "sip:a@x", "boss": "sip:300@pbx"},
            ),
            {"K": "k"},
        )
        agent = settings.agents["a"]
        self.assertEqual((agent.limits.max_seconds, agent.limits.max_tool_calls), (600, 20))
        self.assertEqual(agent.fallback, "sip:100@pbx")
        self.assertEqual(agent.recording.layout, "stereo")
        self.assertEqual((settings.http_host, settings.http_port), ("127.0.0.1", 9090))
        self.assertFalse(settings.records_transcript)
        self.assertEqual(settings.supervisors, {"boss": "sip:300@pbx"})
        self.assertEqual(settings.supervisors_from, "sip:a@x")
        options = agent.call_options()
        self.assertEqual(options["barge_in_guard"], BargeInGuard(250, 750))
        self.assertIsNone(options["dtmf_gap"])
        agent.provider()


if __name__ == "__main__":
    unittest.main()
