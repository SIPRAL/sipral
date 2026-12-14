# SPDX-License-Identifier: AGPL-3.0-only OR LicenseRef-Sipral-Commercial
# Copyright (c) 2026 Sipral

"""Functions a voice agent may call while it talks.

A :class:`Tool` is a name, a description the model reads, the JSON Schema
of its arguments and a handler. :class:`sipral_agents.AgentCall` declares
the tools to the service where the service takes them on the session
(OpenAI Realtime, Gemini Live, Deepgram), runs the handler when the service
asks, and sends back what it returned -- or, when it raised or took longer
than ``timeout``, the error as text, so the model can say so rather than
wait. ElevenLabs and Vapi read their tools from the agent's own
configuration: there a tool is declared as a client tool under the same
name, and only the handler lives here.

:func:`call_tools` builds the ones that act on the SIP call itself: ending
it once the agent has said goodbye, sending DTMF digits to whoever answered,
and transferring the caller to one of a fixed set of destinations.
"""

from __future__ import annotations

import inspect
import json
import re
from collections.abc import Awaitable, Callable, Mapping
from dataclasses import dataclass, field
from typing import TYPE_CHECKING, Any

if TYPE_CHECKING:
    from .core import AgentCall

__all__ = ["Tool", "ToolContext", "ToolError", "call_tools"]

_NAME = re.compile(r"[A-Za-z0-9_-]{1,64}")
_DIGITS = re.compile(r"[0-9*#A-Da-d]{1,32}")


class ToolError(Exception):
    """Raised by a handler to answer the model with an error it can read:
    the message is sent as it is, with no exception name in front."""


def _no_arguments() -> dict:
    return {"type": "object", "properties": {}}


@dataclass(frozen=True)
class Tool:
    """One function the agent may call.

    ``handler(arguments, context)`` takes the parsed arguments and a
    :class:`ToolContext`, and returns what the model is told: a string as
    it is, anything else as JSON. It may be a coroutine function; a plain
    one runs on the event loop, so it must return quickly. ``timeout``
    bounds how long the model waits for it.
    """

    name: str
    description: str
    handler: Callable[[dict, ToolContext], Any]
    parameters: dict = field(default_factory=_no_arguments)
    timeout: float = 20.0

    def __post_init__(self) -> None:
        if not _NAME.fullmatch(self.name):
            raise ValueError(
                f"tool name {self.name!r}: 1 to 64 letters, digits, '_' or '-'"
            )
        if self.parameters.get("type") != "object":
            raise ValueError(f"tool {self.name}: parameters must be a JSON Schema object")
        if self.timeout <= 0:
            raise ValueError(f"tool {self.name}: timeout must be positive")

    def declaration(self) -> dict:
        """The name, description and parameters, as every service takes them."""
        return {
            "name": self.name,
            "description": self.description,
            "parameters": self.parameters,
        }

    async def invoke(self, arguments: dict, context: ToolContext) -> Any:
        result = self.handler(arguments, context)
        if inspect.isawaitable(result):
            result = await result
        return result


class ToolContext:
    """What a handler can reach: the :class:`AgentCall` (``agent``), its SIP
    ``call``, the ``id`` the service gave this call of the function, and
    :meth:`after`, for what must wait until the model has its answer."""

    def __init__(self, agent: AgentCall, call_id: str, name: str) -> None:
        self.agent = agent
        self.call = agent.call
        self.id = call_id
        self.name = name
        self.followups: list[Callable[[], Awaitable[None] | None]] = []

    def after(self, action: Callable[[], Awaitable[None] | None]) -> None:
        """Run ``action`` once the answer has been sent to the service --
        hanging up or transferring, which the model should be told about
        before the call goes."""
        self.followups.append(action)


def output_text(result: Any) -> str:
    """What the model is told a handler returned."""
    if isinstance(result, str):
        return result
    return json.dumps(result, default=str)


def call_tools(
    *,
    end_call: bool = True,
    send_dtmf: bool = False,
    transfer_to: Mapping[str, str] | None = None,
) -> list[Tool]:
    """The tools that act on the call.

    - ``end_call`` lets the model hang up: the answer goes back at once,
      the model says its goodbye, and the call ends once it has gone quiet.
    - ``send_dtmf`` lets it press keys on the far end's menu (``0``-``9``,
      ``*``, ``#``, ``A``-``D``), sent as RFC 4733 events, or as tones
      where none were negotiated.
    - ``transfer_to`` maps a destination's name, the only thing the model
      sees, to its SIP address; the model picks a name, and once it has
      said so the call is REFERred there. Nothing else can be reached, so
      a caller cannot talk the agent into dialling anywhere.
    """
    tools: list[Tool] = []
    if end_call:
        tools.append(
            Tool(
                "end_call",
                "Hang up the phone call. Say goodbye first; the call ends once you stop speaking.",
                _end_call,
            )
        )
    if send_dtmf:
        tools.append(
            Tool(
                "send_dtmf",
                "Press keys on the phone keypad, for example to choose an option in a menu.",
                _send_dtmf,
                {
                    "type": "object",
                    "properties": {
                        "digits": {
                            "type": "string",
                            "description": "The keys to press, in order: 0-9, * and #.",
                        }
                    },
                    "required": ["digits"],
                },
            )
        )
    if transfer_to:
        destinations = dict(transfer_to)
        for name, uri in destinations.items():
            if not name or not isinstance(uri, str) or not uri.startswith(("sip:", "sips:", "tel:")):
                raise ValueError(f"transfer destination {name!r}: a sip:, sips: or tel: address")
        tools.append(
            Tool(
                "transfer_call",
                "Transfer the caller to someone else. Tell the caller first; "
                "the transfer starts once you stop speaking.",
                _transfer(destinations),
                {
                    "type": "object",
                    "properties": {
                        "destination": {
                            "type": "string",
                            "enum": sorted(destinations),
                            "description": "Who to transfer the caller to.",
                        }
                    },
                    "required": ["destination"],
                },
            )
        )
    return tools


def _end_call(_arguments: dict, context: ToolContext) -> dict:
    context.after(context.agent.hang_up_after_speaking)
    return {"ok": True, "status": "the call ends once you stop speaking"}


def _send_dtmf(arguments: dict, context: ToolContext) -> dict:
    digits = arguments.get("digits")
    if not isinstance(digits, str) or not _DIGITS.fullmatch(digits):
        raise ToolError("digits must be 1 to 32 of 0-9, *, # and A-D")
    context.call.send_dtmf(digits.upper())
    return {"ok": True, "sent": digits.upper()}


def _transfer(destinations: dict[str, str]) -> Callable[[dict, ToolContext], dict]:
    def transfer(arguments: dict, context: ToolContext) -> dict:
        name = arguments.get("destination")
        if name not in destinations:
            raise ToolError(f"no destination {name!r}; the destinations are {', '.join(sorted(destinations))}")
        uri = destinations[name]
        context.after(lambda: context.agent.transfer_after_speaking(uri))
        return {"ok": True, "status": f"the transfer to {name} starts once you stop speaking"}

    return transfer
