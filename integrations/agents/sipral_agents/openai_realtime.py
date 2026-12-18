# SPDX-License-Identifier: AGPL-3.0-only OR LicenseRef-Sipral-Commercial
# Copyright (c) 2026 Sipral

"""OpenAI Realtime over its WebSocket API.

Written from OpenAI's public Realtime documentation (the WebSocket guide and
the client and server event reference): PCM at 24 kHz both ways, base64 in
JSON events, the service's own voice activity detection deciding turns and
cancelling a response when the caller speaks over it -- or, on a call with a
:class:`~sipral_agents.BargeInGuard`, letting the response go on until the
guard has heard the caller speak and sends ``response.cancel``.
"""

from __future__ import annotations

import base64
import json
from urllib.parse import quote

from websockets.asyncio.client import ClientConnection

from .core import (
    Audio,
    Provider,
    ProviderError,
    Signal,
    Reply,
    SpeechStarted,
    ToolCall,
    Transcript,
    TurnComplete,
    tool_call,
)

__all__ = ["OpenAIRealtime"]

_AUDIO_DELTAS = ("response.output_audio.delta", "response.audio.delta")
_AGENT_TRANSCRIPTS = (
    "response.output_audio_transcript.done",
    "response.audio_transcript.done",
)


class OpenAIRealtime(Provider):
    """An OpenAI Realtime session: ``model`` (for example
    ``"gpt-realtime"``), ``api_key``, and optionally ``instructions``,
    ``voice`` and a ``url`` other than OpenAI's (a proxy, a test server).

    ``session`` is merged into the ``session.update`` sent on connecting,
    for any field this class does not set (transcription, ...). The
    declared tools go in ``session.tools``; a ``function_call`` item the
    model ends is a :class:`ToolCall`, answered with a
    ``function_call_output`` item and a ``response.create`` -- held until
    the response that asked is done, since the service runs one response
    at a time. A reconnection opens a new session: the service keeps no
    conversation across connections.
    """

    name = "openai-realtime"
    announces_speech = True
    sample_rate = 24000

    def __init__(
        self,
        *,
        model: str,
        api_key: str,
        instructions: str | None = None,
        voice: str | None = None,
        url: str = "wss://api.openai.com/v1/realtime",
        session: dict | None = None,
    ) -> None:
        self.model = model
        self.api_key = api_key
        self.instructions = instructions
        self.voice = voice
        self.base_url = url
        self.extra = session or {}
        self.guarded = False
        self._responding = False
        self._owed = False

    def url(self) -> str:
        return f"{self.base_url}?model={quote(self.model)}"

    def headers(self) -> dict[str, str]:
        return {"Authorization": f"Bearer {self.api_key}"}

    def session_update(self) -> dict:
        audio_format = {"type": "audio/pcm", "rate": self.sample_rate}
        output: dict = {"format": audio_format}
        if self.voice:
            output["voice"] = self.voice
        session: dict = {
            "type": "realtime",
            "output_modalities": ["audio"],
            "audio": {
                "input": {
                    "format": audio_format,
                    "turn_detection": {
                        "type": "server_vad",
                        "create_response": True,
                        # a guarded call cancels the response itself, once
                        # the guard has heard the caller really speak
                        "interrupt_response": not self.guarded,
                    },
                },
                "output": output,
            },
        }
        if self.instructions:
            session["instructions"] = self.instructions
        if self.tools:
            session["tools"] = [
                {"type": "function", **tool.declaration()} for tool in self.tools
            ]
            session["tool_choice"] = "auto"
        session.update(self.extra)
        return {"type": "session.update", "session": session}

    async def open(self, ws: ClientConnection, resuming: bool) -> bool:
        self._responding = self._owed = False
        await ws.send(json.dumps(self.session_update()))
        async for message in ws:
            event = json.loads(message)
            kind = event.get("type")
            if kind == "session.updated":
                return False
            if kind == "error":
                raise ConnectionError(_error_text(event))
        raise ConnectionError("the service closed the connection before the session was set up")

    def audio_message(self, pcm: bytes) -> str:
        return json.dumps(
            {"type": "input_audio_buffer.append", "audio": base64.b64encode(pcm).decode()}
        )

    def parse(self, message: str | bytes) -> list[Signal]:
        event = json.loads(message)
        kind = event.get("type")
        if kind in _AUDIO_DELTAS:
            return [Audio(base64.b64decode(event["delta"]), event.get("item_id"))]
        if kind == "input_audio_buffer.speech_started":
            return [SpeechStarted()]
        if kind == "response.created":
            self._responding = True
            return []
        if kind == "response.done":
            self._responding = False
            if self._owed:
                # answers came while the response that asked was running
                self._owed = False
                return [TurnComplete(), Reply(json.dumps({"type": "response.create"}))]
            return [TurnComplete()]
        if kind == "response.output_item.done":
            item = event.get("item") or {}
            if item.get("type") == "function_call":
                return [tool_call(item.get("call_id", ""), item.get("name", ""), item.get("arguments"))]
            return []
        if kind in _AGENT_TRANSCRIPTS:
            return [Transcript("agent", event.get("transcript", ""))]
        if kind == "conversation.item.input_audio_transcription.completed":
            return [Transcript("user", event.get("transcript", ""))]
        if kind == "error":
            code = (event.get("error") or {}).get("code")
            if self.guarded and code == "conversation_already_has_active_response":
                # a sound the guard let pass ended a turn of the caller's
                # while the agent's answer runs: the service's own try at a
                # new answer is refused, and the agent goes on, as meant
                return []
            return [ProviderError(_error_text(event))]
        return []

    def tool_result(self, call: ToolCall, output: str, error: bool) -> list[str]:
        messages = [
            json.dumps(
                {
                    "type": "conversation.item.create",
                    "item": {
                        "type": "function_call_output",
                        "call_id": call.id,
                        "output": json.dumps({"error": output}) if error else output,
                    },
                }
            )
        ]
        return messages + self._respond()

    def user_text(self, text: str) -> list[str]:
        item = {
            "type": "message",
            "role": "user",
            "content": [{"type": "input_text", "text": text}],
        }
        return [json.dumps({"type": "conversation.item.create", "item": item}), *self._respond()]

    def _respond(self) -> list[str]:
        """A ``response.create`` now, or once the response running is done."""
        if self._responding:
            self._owed = True
            return []
        # counted as running from now, so a second ask waits for it
        self._responding = True
        return [json.dumps({"type": "response.create"})]

    def guard(self) -> None:
        self.guarded = True

    def barge_in(self, item: str | None, heard_ms: int) -> list[str]:
        # unguarded, the service cancels the response itself
        # (interrupt_response); either way the conversation is cut to what
        # the caller actually heard
        messages = []
        if self.guarded and self._responding:
            messages.append(json.dumps({"type": "response.cancel"}))
        if item is None:
            return messages
        return messages + [
            json.dumps(
                {
                    "type": "conversation.item.truncate",
                    "item_id": item,
                    "content_index": 0,
                    "audio_end_ms": heard_ms,
                }
            )
        ]


def _error_text(event: dict) -> str:
    error = event.get("error") or {}
    code = error.get("code") or error.get("type") or "error"
    return f"{code}: {error.get('message', '')}"
