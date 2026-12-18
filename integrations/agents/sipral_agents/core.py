# SPDX-License-Identifier: AGPL-3.0-only OR LicenseRef-Sipral-Commercial
# Copyright (c) 2026 Sipral

"""What every connector shares: one Sipral call joined to one voice-agent
service over a WebSocket.

A service is described by a :class:`Provider`: where to connect, how to
open a session, how a frame of the caller's audio becomes a message and how
a message becomes :class:`Signal` values. Everything else lives here, once:

- **Rate.** The call's frames are switched to the provider's rate with
  ``Media.set_app_rate``, so the library's own resampler converts between
  the codec and the service both ways and no audio is resampled in Python.
- **Pacing and barge-in.** The service's audio is played a codec frame at a
  time in real time, with never more than ``send_ahead_ms`` queued in the
  call's media; when the service says the caller started speaking, or that
  it cut its own turn short, whatever is still queued is dropped at once
  and the provider is told how much of its turn was heard.
- **Events.** Each step is an :class:`AgentEvent` on ``AgentCall.events``.
- **Reconnection.** A connection that drops while the call is up is opened
  again with exponential backoff (:class:`Backoff`); one the service
  announces it will close is replaced at once, resuming the session where
  the provider can.
- **Ending.** The call ending closes the WebSocket with a normal closure;
  the service closing its side normally hangs up the call.
- **Functions.** The application's :class:`~sipral_agents.tools.Tool`
  values are declared to the provider; each call the service asks for runs
  as its own task while the conversation goes on, and its answer -- or its
  error, as text -- goes back through the provider.
"""

from __future__ import annotations

import abc
import asyncio
import enum
import json
import logging
import random
import time
from collections.abc import Callable, Iterable
from dataclasses import dataclass, field
from typing import Any

from websockets.asyncio.client import ClientConnection, connect
from websockets.exceptions import ConnectionClosed, ConnectionClosedOK, InvalidHandshake

from sipral import Call, SipralError
from sipral.enums import EventKind

from .quality import SPEECH_LEVEL, BargeInGuard, Conversation, diagnose, level
from .tools import Tool, ToolContext, ToolError, output_text

__all__ = [
    "AgentCall",
    "AgentEvent",
    "AgentEventKind",
    "Audio",
    "Backoff",
    "GoAway",
    "Interrupted",
    "Limits",
    "Provider",
    "ProviderError",
    "Reply",
    "SessionRefused",
    "Signal",
    "SpeechStarted",
    "Transcript",
    "ToolCall",
    "ToolCancelled",
    "TurnComplete",
    "tool_call",
]

_log = logging.getLogger("sipral_agents")


# -- what a provider reads off the wire -------------------------------------


@dataclass(frozen=True)
class Audio:
    """The agent's audio: 16-bit little-endian mono PCM at the provider's
    rate. ``item`` names the turn it belongs to, where the service does."""

    pcm: bytes
    item: str | None = None


@dataclass(frozen=True)
class SpeechStarted:
    """The service heard the caller start speaking: a barge-in."""


@dataclass(frozen=True)
class Interrupted:
    """The service cut its own turn short; what is queued is stale."""


@dataclass(frozen=True)
class TurnComplete:
    """The service finished a turn."""


@dataclass(frozen=True)
class Transcript:
    """Text of what was said: ``role`` is ``"user"`` or ``"agent"``."""

    role: str
    text: str


@dataclass(frozen=True)
class ProviderError:
    """The service reported an error. A ``fatal`` one ends the session."""

    message: str
    fatal: bool = False


@dataclass(frozen=True)
class GoAway:
    """The service will close this connection soon; open another now.
    ``time_left``, in seconds, when the service says how soon."""

    time_left: float | None = None


@dataclass(frozen=True)
class Reply:
    """A message the service expects back at once, such as an answer to its
    keep-alive ping."""

    message: str | bytes


@dataclass(frozen=True)
class ToolCall:
    """The service asks for a function: ``id`` is what the answer names,
    ``arguments`` what the model passed. ``problem`` says why the arguments
    could not be read, and the call is then answered with it, unrun."""

    id: str
    name: str
    arguments: dict = field(default_factory=dict)
    problem: str | None = None


@dataclass(frozen=True)
class ToolCancelled:
    """The service no longer wants the answers to these calls."""

    ids: tuple[str, ...]


Signal = (
    Audio
    | SpeechStarted
    | Interrupted
    | TurnComplete
    | Transcript
    | ProviderError
    | GoAway
    | Reply
    | ToolCall
    | ToolCancelled
)


def tool_call(call_id: str, name: str, arguments: Any) -> ToolCall:
    """A :class:`ToolCall` from arguments given as an object or as JSON text."""
    if arguments is None or arguments == "":
        return ToolCall(call_id, name)
    if isinstance(arguments, str):
        try:
            arguments = json.loads(arguments)
        except ValueError:
            return ToolCall(call_id, name, {}, "the arguments are not JSON")
    if not isinstance(arguments, dict):
        return ToolCall(call_id, name, {}, "the arguments are not a JSON object")
    return ToolCall(call_id, name, arguments)


class SessionRefused(Exception):
    """The service turned the session down for a reason another attempt
    would not change (a wrong agent, a format it will not use): raised from
    :meth:`Provider.open` or :meth:`Provider.prepare`, it ends the call
    with no retry."""


class Provider(abc.ABC):
    """One voice-agent service's WebSocket protocol.

    A subclass sets :attr:`name` and :attr:`sample_rate` -- the PCM rate
    the service takes and returns, which must be one of 8000, 16000, 24000
    or 48000, the rates a call's media converts to -- and implements
    :meth:`url`, :meth:`open`, :meth:`audio_message` and :meth:`parse`.
    """

    name = "provider"
    sample_rate = 24000
    #: Whether the service says when the caller starts to speak
    #: (:class:`SpeechStarted`), which a :class:`BargeInGuard` weighs. One
    #: that only says the agent was interrupted has already cut it off.
    announces_speech = False
    #: The functions the application offers, set by :meth:`declare`.
    tools: tuple[Tool, ...] = ()

    def declare(self, tools: Iterable[Tool]) -> None:
        """Called once, before the first connection, with the tools the
        :class:`AgentCall` runs; a provider whose service takes them on the
        session reads :attr:`tools` when it opens one."""
        self.tools = tuple(tools)

    def guard(self) -> None:
        """Called once, before the first connection, when a
        :class:`BargeInGuard` decides which barge-ins cut the agent off; a
        service that would cut it off itself on any sound is told not to,
        and is stopped by :meth:`barge_in` instead."""

    def tool_result(self, call: ToolCall, output: str, error: bool) -> list[str | bytes]:
        """Messages that answer ``call`` with ``output``, an error message
        when ``error``; none by default, for a service that never asks."""
        return []

    def user_text(self, text: str) -> list[str | bytes]:
        """Messages that tell the agent ``text`` as if the caller had said
        it, and ask it to answer -- the keys the caller pressed; none by
        default, for a service that takes no text."""
        return []

    async def prepare(self, resuming: bool) -> None:
        """Called before every connection, before :meth:`url`: where a
        service hands out its WebSocket address through another request
        first, that request goes here. Nothing by default."""

    @abc.abstractmethod
    def url(self) -> str:
        """The WebSocket address to connect to."""

    def headers(self) -> dict[str, str]:
        """HTTP headers for the opening handshake."""
        return {}

    @abc.abstractmethod
    async def open(self, ws: ClientConnection, resuming: bool) -> bool:
        """Configure a freshly opened connection and return once the service
        accepts the session. ``resuming`` is true for every connection after
        the first; the return value says whether the service kept the
        session's state across it."""

    @abc.abstractmethod
    def audio_message(self, pcm: bytes) -> str | bytes:
        """One frame of the caller's audio, as a message for the service."""

    @abc.abstractmethod
    def parse(self, message: str | bytes) -> list[Signal]:
        """What one message from the service means."""

    def barge_in(self, item: str | None, heard_ms: int) -> list[str | bytes]:
        """Messages to send when the caller cut the agent short, ``heard_ms``
        into the agent's turn ``item``; none by default."""
        return []

    def farewell(self) -> list[str | bytes]:
        """Messages to send before the WebSocket is closed because the call
        ended; none by default."""
        return []


# -- what an application sees ----------------------------------------------


class AgentEventKind(enum.Enum):
    CONNECTED = "connected"
    RECONNECTING = "reconnecting"
    USER_SPEECH_STARTED = "user_speech_started"
    INTERRUPTED = "interrupted"
    TURN_COMPLETE = "turn_complete"
    TRANSCRIPT = "transcript"
    TOOL_CALL = "tool_call"
    TOOL_RESULT = "tool_result"
    TRANSFER = "transfer"
    HANDING_OVER = "handing_over"
    LIMIT = "limit"
    DTMF = "dtmf"
    TURN_LATENCY = "turn_latency"
    PLAYBACK_DONE = "playback_done"
    BARGE_IN_IGNORED = "barge_in_ignored"
    DIAGNOSIS = "diagnosis"
    ERROR = "error"
    ENDED = "ended"


@dataclass(frozen=True)
class AgentEvent:
    """One step of an :class:`AgentCall`.

    ``CONNECTED`` carries ``resumed`` (whether the service kept the
    session); ``RECONNECTING`` the ``attempt`` and ``delay`` in seconds;
    ``INTERRUPTED`` the ``heard_ms`` of the turn that was cut; ``TRANSCRIPT``
    ``role`` and ``text``; ``TOOL_CALL`` ``id``, ``name`` and
    ``arguments``; ``TOOL_RESULT`` ``id``, ``name``, ``output``, ``error``
    (true when ``output`` is an error message) and ``ms``; ``TRANSFER`` the
    ``target`` and the REFER's final ``status`` (0: never sent);
    ``HANDING_OVER`` the ``target`` a person takes the call at and ``why``
    (``"asked"``, or the reason the agent failed); ``LIMIT`` the ``limit``
    of :class:`Limits` reached and its ``value``; ``DTMF`` the ``digits``
    the caller pressed, as told to the agent; ``TURN_LATENCY`` the ``ms``
    from the caller's last word to the agent's answer reaching the call;
    ``PLAYBACK_DONE`` the ``item`` and the ``ms`` of a turn the caller heard
    to its end; ``BARGE_IN_IGNORED`` a barge-in the guard did not confirm
    within ``window_ms``; ``DIAGNOSIS``, just before ``ENDED``, the
    ``turns`` (count, median, 95th percentile, longest) and the
    ``verdicts`` of :func:`sipral_agents.quality.diagnose`; ``ERROR``
    ``message``;
    ``ENDED`` ``reason``, one of ``"call_ended"``, ``"agent_closed"``,
    ``"agent_hung_up"``, ``"transferred"``, ``"handed_over"``,
    ``"time_limit"``, ``"gave_up"``, ``"refused"``, ``"agent_failed"``,
    ``"closed"``.
    """

    kind: AgentEventKind
    data: dict[str, Any] = field(default_factory=dict)


@dataclass
class Backoff:
    """How a dropped connection is retried: ``first`` seconds, doubling up
    to ``longest``, each with up to ``jitter`` of itself added at random;
    ``attempts`` tries in a row before the call is hung up (0: never)."""

    first: float = 0.5
    longest: float = 8.0
    jitter: float = 0.2
    attempts: int = 6

    def delay(self, attempt: int) -> float:
        base = min(self.first * (2 ** (attempt - 1)), self.longest)
        return base * (1 + random.uniform(0, self.jitter))


@dataclass
class Limits:
    """What one call may use: ``max_seconds`` before it is hung up (a
    ``LIMIT`` event, then ``ENDED`` with ``"time_limit"``), and
    ``max_tool_calls`` functions run, those after it answered unrun.
    ``None`` is no limit."""

    max_seconds: float | None = None
    max_tool_calls: int | None = None

    def __post_init__(self) -> None:
        if self.max_seconds is not None and self.max_seconds <= 0:
            raise ValueError("max_seconds must be positive")
        if self.max_tool_calls is not None and self.max_tool_calls < 0:
            raise ValueError("max_tool_calls must not be negative")


#: A pause in the agent's audio longer than this, in seconds, ends its turn.
_TURN_GAP = 0.25

#: A pause in the caller's speech up to this long, in seconds, is between
#: words, not the end of speaking: the gaps between words run 20-120 ms and
#: a comma's 220-340 ms, so speech counted only while it never dips stays
#: under half a second, and a guard asking more would never cut the agent.
_WORD_GAP = 0.25

#: The longest, in seconds, a connection the service is closing is kept for
#: the functions still running on it.
_GOAWAY_WAIT = 5.0

#: How a session ends when the agent, not the call, failed: with a
#: ``fallback``, the caller is handed to a person instead of hung up on.
_FAILED = ("gave_up", "refused", "agent_failed")


class _Ended(Exception):
    def __init__(self, reason: str) -> None:
        super().__init__(reason)
        self.reason = reason


class AgentCall:
    """One call whose media has started, joined to one :class:`Provider`.

    ``await run()`` until the call or the session ends; ``close()`` ends
    both from outside. The call must be in application audio mode. While it
    runs, this reads ``call.events`` and ``media.frames``; nothing else
    should. Closing the call object stays with whoever answered or placed
    it. ``tools`` are the functions the agent may call
    (:mod:`sipral_agents.tools`), ``limits`` what the call may use, and
    ``fallback`` the SIP address of a person the caller is REFERred to
    when the agent fails -- the service unreachable after every retry, the
    session refused, a fatal error -- rather than hung up on.
    """

    def __init__(
        self,
        call: Call,
        provider: Provider,
        *,
        backoff: Backoff | None = None,
        send_ahead_ms: int = 40,
        connect_timeout: float = 10.0,
        tools: Iterable[Tool] = (),
        limits: Limits | None = None,
        fallback: str | None = None,
        barge_in_guard: BargeInGuard | None = None,
        dtmf_gap: float | None = 1.5,
    ) -> None:
        media = call.media
        if media is None:
            raise ValueError("the call has no media yet")
        if media.pumped:
            raise ValueError(
                "the call's audio is the library's own (device mode): create the stack "
                "with audio=AudioMode.APPLICATION"
            )
        self.call = call
        self.provider = provider
        self.backoff = backoff or Backoff()
        self.connect_timeout = connect_timeout
        self.tools: dict[str, Tool] = {}
        for tool in tools:
            if tool.name in self.tools:
                raise ValueError(f"two tools named {tool.name}")
            self.tools[tool.name] = tool
        self.limits = limits or Limits()
        if fallback is not None and not fallback.startswith(("sip:", "sips:", "tel:")):
            raise ValueError("fallback is a sip:, sips: or tel: address")
        self.fallback = fallback
        if barge_in_guard is not None and not provider.announces_speech:
            raise ValueError(
                f"a barge-in guard needs a service that says when the caller starts to speak, "
                f"and {provider.name} says only that the agent was interrupted"
            )
        if barge_in_guard is not None:
            provider.guard()
        self.barge_in_guard = barge_in_guard
        if dtmf_gap is not None and dtmf_gap <= 0:
            raise ValueError("dtmf_gap is a positive number of seconds, or None")
        self.dtmf_gap = dtmf_gap
        #: What this call measured (:mod:`sipral_agents.quality`).
        self.conversation = Conversation()
        self.events: asyncio.Queue[AgentEvent] = asyncio.Queue()
        #: Called with every event as it is put on :attr:`events`, for
        #: whoever watches the call without reading the queue (a call record,
        #: metrics); an observer must not block.
        self.observers: list[Callable[[AgentEvent], None]] = []
        #: Called with ``("caller", pcm)`` for each frame of the caller's
        #: audio and ``("agent", pcm)`` for each frame of the agent's that
        #: goes to the call, both at the provider's rate -- what a
        #: supervisor listening in hears; a tap must not block.
        self.taps: list[Callable[[str, bytes], None]] = []
        self._tool_count = 0
        self._send_ahead = send_ahead_ms / 1000.0
        self._ws: ClientConnection | None = None
        self._closing = False
        self._end_reason: str | None = None
        self._transferring: str | None = None
        self._transfer_reason = "transferred"
        self._referred: asyncio.Future[int] | None = None
        # while a person takes the call over, the agent's audio goes nowhere
        self._muted = False
        # tool calls of the current connection, by id; work that outlives one
        self._running: dict[str, asyncio.Task] = {}
        self._chores: set[asyncio.Task] = set()
        self._stopped = asyncio.Event()
        self._call_ended = asyncio.Event()
        # playout
        self._queued = bytearray()
        self._queued_item: str | None = None
        self._more = asyncio.Event()
        self._due = 0.0
        self._item: str | None = None
        self._item_sent = 0
        self._silenced: set[str] = set()
        self._audio_at = 0.0
        # a turn of the agent's is playing; when the last one ended
        self._playing = False
        self._turn_ended_at = 0.0
        # the caller: the last frame of speech, and how long it has spoken
        self._caller_spoke_at = 0.0
        self._speaking_for = 0.0
        self._quiet_for = 0.0
        self._guarding: asyncio.Task | None = None
        # digits the caller pressed, until a pause sends them to the agent
        self._digits = ""
        self._digits_sent: asyncio.TimerHandle | None = None
    # -- public ------------------------------------------------------------

    async def run(self) -> str:
        """Join the call to the service until either ends; returns the
        reason also carried by the ``ENDED`` event."""
        media = self.call.media
        self.provider.declare(self.tools.values())
        media.set_app_rate(self.provider.sample_rate)
        while not media.frames.empty():
            media.frames.get_nowait()
        self._frame_bytes = media.frame_samples * 2
        self._frame_seconds = media.frame_samples / media.sample_rate
        self._ahead = max(self._send_ahead, self._frame_seconds)
        started = time.monotonic()
        watcher = asyncio.create_task(self._watch_call())
        playout = asyncio.create_task(self._playout())
        if self.limits.max_seconds:
            self._chore(self._time_limit)
        # a run cancelled from outside, as a stop past its drain does, still
        # ends the call and says how it went before the cancel goes on
        reason = "closed"
        cancelled = False
        try:
            reason = await self._sessions()
            if reason in _FAILED and self.fallback and not self._call_ended.is_set():
                # the caller goes to a person rather than to a dead line
                self._emit(AgentEventKind.HANDING_OVER, target=self.fallback, why=reason)
                status = await self._refer(self.fallback, "handed_over")
                if 200 <= status < 300:
                    reason = "handed_over"
        except asyncio.CancelledError:
            cancelled = True
        finally:
            tasks = [watcher, playout, *self._chores]
            for task in tasks:
                task.cancel()
            await asyncio.gather(*tasks, return_exceptions=True)
            self._stopped.set()
        if reason != "call_ended":
            self._hang_up()
        if self._digits_sent is not None:
            self._digits_sent.cancel()
        talk = self.conversation
        talk.end_reason = reason
        try:
            talk.media = media.statistics()
        except (RuntimeError, SipralError):
            talk.media = None
        self._emit(
            AgentEventKind.DIAGNOSIS,
            turns=talk.turns(),
            verdicts=diagnose(talk, time.monotonic() - started),
        )
        self._emit(AgentEventKind.ENDED, reason=reason)
        if cancelled:
            raise asyncio.CancelledError
        return reason

    async def close(self) -> None:
        """Close the WebSocket normally, hang up the call, and wait for
        :meth:`run` to return."""
        self._closing = True
        self._hang_up()
        self._call_ended.set()
        await self._stopped.wait()

    async def finish_speaking(self, quiet: float = 2.0, longest: float = 15.0) -> None:
        """Wait until the agent has finished what it is saying: nothing
        queued or playing, and no new audio from the service for ``quiet``
        seconds, counted from now at the earliest -- the time a model takes
        to start its next words -- or ``longest`` seconds in all."""
        started = time.monotonic()
        deadline = started + longest
        while not self._call_ended.is_set():
            now = time.monotonic()
            if now >= deadline:
                return
            last = max(started, self._audio_at, self._due)
            # less than a frame stays queued until more audio comes
            if len(self._queued) < self._frame_bytes and now - last >= quiet:
                return
            await asyncio.sleep(0.05)

    async def hang_up_after_speaking(self) -> None:
        """End the call once the agent has said its last words."""
        await self.finish_speaking()
        if not self._call_ended.is_set():
            self._end_reason = "agent_hung_up"
            self._hang_up()

    async def transfer_after_speaking(self, target: str) -> None:
        """REFER the caller to ``target`` once the agent has said so. How it
        went is a ``TRANSFER`` event: a transfer taken ends the call, a
        refused one leaves the caller with the agent."""
        await self.finish_speaking()
        if not self._call_ended.is_set():
            await self._refer(target, "transferred")

    async def hand_over(self, target: str) -> int:
        """A person takes the call now: the agent is silenced at once, and
        the caller REFERred to ``target`` (a supervisor, a queue). Returns
        the REFER's final status: a 2xx ends this call as
        ``"handed_over"``; anything else gives the caller back to the
        agent, and 0 means the REFER could not be sent."""
        if self._call_ended.is_set():
            return 0
        self._emit(AgentEventKind.HANDING_OVER, target=target, why="asked")
        self._muted = True
        self._silence()
        status = await self._refer(target, "handed_over")
        if not 200 <= status < 300:
            self._muted = False
        return status

    async def _refer(self, target: str, reason: str, timeout: float = 30.0) -> int:
        """REFER the caller to ``target`` and wait for how it went; a 2xx
        ends the call for ``reason``."""
        if self._referred is not None and not self._referred.done():
            self._emit(AgentEventKind.ERROR, message=f"transfer to {target}: one is under way")
            return 0
        self._referred = asyncio.get_running_loop().create_future()
        self._transferring, self._transfer_reason = target, reason
        try:
            self.call.transfer(target)
        except SipralError as refused:
            self._transferring = None
            self._emit(AgentEventKind.TRANSFER, target=target, status=0)
            self._emit(AgentEventKind.ERROR, message=f"transfer to {target}: {refused}")
            return 0
        try:
            return await asyncio.wait_for(asyncio.shield(self._referred), timeout)
        except TimeoutError:
            # given up: a transfer whose outcome never comes, as one whose
            # subscription ends on a provisional status, is not to block the
            # next one, or the fallback when the agent fails
            self._transferring = None
            if not self._referred.done():
                self._referred.set_result(408)
            self._emit(AgentEventKind.TRANSFER, target=target, status=408)
            return 408

    async def _time_limit(self) -> None:
        await asyncio.sleep(self.limits.max_seconds)
        if not self._call_ended.is_set():
            self._emit(AgentEventKind.LIMIT, limit="max_seconds", value=self.limits.max_seconds)
            self._end_reason = "time_limit"
            self._hang_up()

    def _why_ended(self) -> str:
        if self._closing:
            return "closed"
        return self._end_reason or "call_ended"

    # -- sessions ----------------------------------------------------------

    async def _sessions(self) -> str:
        attempt = 0
        resuming = False
        while True:
            if self._call_ended.is_set():
                return self._why_ended()
            try:
                ws = await asyncio.wait_for(self._connect(resuming), self.connect_timeout)
            except (OSError, InvalidHandshake, ConnectionClosed, TimeoutError) as failed:
                self._emit(AgentEventKind.ERROR, message=f"{self.provider.name}: {failed}")
                ws = None
            except _Ended as ended:
                return ended.reason
            except SessionRefused as refused:
                self._emit(AgentEventKind.ERROR, message=f"{self.provider.name}: {refused}")
                return "refused"
            if ws is not None:
                attempt = 0
                resuming = True
                try:
                    await self._session(ws)
                except _Ended as ended:
                    return ended.reason
                except _Replace:
                    continue
                except ConnectionClosed as dropped:
                    self._emit(AgentEventKind.ERROR, message=f"{self.provider.name}: {dropped}")
                finally:
                    # a cancelled run leaves here too, and the service still
                    # gets a normal closure
                    self._ws = None
                    await ws.close()
            attempt += 1
            if self.backoff.attempts and attempt > self.backoff.attempts:
                return "gave_up"
            delay = self.backoff.delay(attempt)
            self._emit(AgentEventKind.RECONNECTING, attempt=attempt, delay=delay)
            try:
                await asyncio.wait_for(self._call_ended.wait(), delay)
            except TimeoutError:
                pass

    async def _connect(self, resuming: bool) -> ClientConnection:
        await self.provider.prepare(resuming)
        ws = await connect(
            self.provider.url(),
            additional_headers=self.provider.headers(),
            max_size=None,
            open_timeout=self.connect_timeout,
        )
        try:
            opened = asyncio.create_task(self.provider.open(ws, resuming))
            ended = asyncio.create_task(self._call_ended.wait())
            done, _ = await asyncio.wait({opened, ended}, return_when=asyncio.FIRST_COMPLETED)
            if opened not in done:
                opened.cancel()
                await asyncio.gather(opened, return_exceptions=True)
                await ws.close()
                raise _Ended(self._why_ended())
            ended.cancel()
            resumed = opened.result()
        except BaseException:
            await ws.close()
            raise
        self._ws = ws
        # what the caller said while there was no connection is stale; what
        # it says from the moment the session counts as connected is not,
        # and the uplink may start well after that on a loaded machine
        frames = self.call.media.frames
        while not frames.empty():
            frames.get_nowait()
        self._emit(AgentEventKind.CONNECTED, resumed=bool(resumed))
        return ws

    async def _session(self, ws: ClientConnection) -> None:
        uplink = asyncio.create_task(self._uplink(ws))
        downlink = asyncio.create_task(self._downlink(ws))
        ended = asyncio.create_task(self._call_ended.wait())
        try:
            done, _ = await asyncio.wait(
                {uplink, downlink, ended}, return_when=asyncio.FIRST_COMPLETED
            )
            if ended in done:
                for message in self.provider.farewell():
                    try:
                        await ws.send(message)
                    except ConnectionClosed:
                        break
                await ws.close()
                raise _Ended(self._why_ended())
            for task in done:
                task.result()
        finally:
            # an answer has nowhere to go once its connection is gone
            tasks = [uplink, downlink, ended, *self._running.values()]
            if self._guarding is not None:
                tasks.append(self._guarding)
            for task in tasks:
                task.cancel()
            await asyncio.gather(*tasks, return_exceptions=True)
            self._running.clear()

    async def _uplink(self, ws: ClientConnection) -> None:
        frames = self.call.media.frames
        while True:
            pcm = await frames.get()
            if self.taps:
                self._tap("caller", pcm)
            if level(pcm) > SPEECH_LEVEL:
                self.conversation.caller_speech_frames += 1
                self._caller_spoke_at = time.monotonic()
                self._speaking_for += self._frame_seconds
                self._quiet_for = 0.0
            else:
                # the speech heard on either side of a word's gap adds up
                self._quiet_for += self._frame_seconds
                if self._quiet_for > _WORD_GAP:
                    self._speaking_for = 0.0
            try:
                await ws.send(self.provider.audio_message(pcm))
            except ConnectionClosed:
                # how the connection ended is the downlink's to read
                await asyncio.Event().wait()

    async def _downlink(self, ws: ClientConnection) -> None:
        try:
            async for message in ws:
                for signal in self.provider.parse(message):
                    await self._handle(ws, signal)
        except ConnectionClosedOK:
            pass
        else:
            if ws.close_code not in (None, 1000, 1001):
                raise ConnectionClosed(ws.close_rcvd, ws.close_sent)
        if self._call_ended.is_set():
            raise _Ended(self._why_ended())
        await self._drain()
        raise _Ended("agent_closed")

    async def _handle(self, ws: ClientConnection, signal: Signal) -> None:
        if isinstance(signal, Audio):
            if self._muted or (signal.item is not None and signal.item in self._silenced):
                return
            self._audio_at = time.monotonic()
            if signal.item != self._queued_item and signal.item is not None:
                self._queued_item = signal.item
            self._queued += signal.pcm
            self._more.set()
        elif isinstance(signal, SpeechStarted):
            self._emit(AgentEventKind.USER_SPEECH_STARTED)
            if self.barge_in_guard is not None and self._playing:
                if self._guarding is None or self._guarding.done():
                    self._guarding = asyncio.create_task(self._confirm_barge_in(ws))
                return
            await self._barge_in(ws)
        elif isinstance(signal, Interrupted):
            _, heard = self._silence()
            self._emit(AgentEventKind.INTERRUPTED, heard_ms=heard or 0)
        elif isinstance(signal, TurnComplete):
            self._emit(AgentEventKind.TURN_COMPLETE)
        elif isinstance(signal, Transcript):
            self._emit(AgentEventKind.TRANSCRIPT, role=signal.role, text=signal.text)
        elif isinstance(signal, ProviderError):
            self._emit(AgentEventKind.ERROR, message=signal.message)
            if signal.fatal:
                await ws.close()
                raise _Ended("agent_failed")
        elif isinstance(signal, Reply):
            await ws.send(signal.message)
        elif isinstance(signal, GoAway):
            # a function under way answers on this connection, which the
            # service keeps for the time it said: cut off, the caller's
            # request would get no answer at all
            running = list(self._running.values())
            if running:
                left = signal.time_left if signal.time_left is not None else _GOAWAY_WAIT
                await asyncio.wait(running, timeout=max(0.0, min(left, _GOAWAY_WAIT) - 0.5))
            await ws.close()
            raise _Replace()
        elif isinstance(signal, ToolCall):
            self._emit(
                AgentEventKind.TOOL_CALL,
                id=signal.id,
                name=signal.name,
                arguments=signal.arguments,
            )
            task = asyncio.create_task(self._run_tool(ws, signal))
            self._running[signal.id] = task
            task.add_done_callback(lambda _t, key=signal.id: self._running.pop(key, None))
        elif isinstance(signal, ToolCancelled):
            for key in signal.ids:
                task = self._running.pop(key, None)
                if task is not None:
                    task.cancel()

    async def _barge_in(self, ws: ClientConnection) -> None:
        item, heard = self._silence()
        if heard is not None:
            for message in self.provider.barge_in(item, heard):
                await ws.send(message)
            self._emit(AgentEventKind.INTERRUPTED, heard_ms=heard)

    async def _confirm_barge_in(self, ws: ClientConnection) -> None:
        """Cut the agent off only once the caller has really spoken."""
        guard = self.barge_in_guard
        deadline = time.monotonic() + guard.window_ms / 1000
        while time.monotonic() < deadline:
            if self._speaking_for * 1000 >= guard.min_speech_ms:
                await self._barge_in(ws)
                return
            await asyncio.sleep(self._frame_seconds)
        self.conversation.barge_ins_ignored += 1
        self._emit(AgentEventKind.BARGE_IN_IGNORED, window_ms=guard.window_ms)

    # -- tools -------------------------------------------------------------

    async def _run_tool(self, ws: ClientConnection, call: ToolCall) -> None:
        started = time.monotonic()
        context = ToolContext(self, call.id, call.name)
        tool = self.tools.get(call.name)
        error = True
        self._tool_count += 1
        most = self.limits.max_tool_calls
        if call.problem is not None:
            output = f"{call.name} was not run: {call.problem}"
        elif tool is None:
            output = f"there is no function named {call.name}"
        elif most is not None and self._tool_count > most:
            output = f"{call.name} was not run: this call may make {most} function calls, and made them"
            if self._tool_count == most + 1:
                self._emit(AgentEventKind.LIMIT, limit="max_tool_calls", value=most)
        else:
            try:
                result = await asyncio.wait_for(tool.invoke(call.arguments, context), tool.timeout)
            except TimeoutError:
                output = f"{call.name} gave no answer within {tool.timeout:g} s"
            except ToolError as refused:
                output = str(refused)
            except (asyncio.CancelledError, KeyboardInterrupt, SystemExit):
                raise
            except Exception as failed:
                output = f"{call.name} failed: {type(failed).__name__}: {failed}"
            else:
                output, error = output_text(result), False
        self._emit(
            AgentEventKind.TOOL_RESULT,
            id=call.id,
            name=call.name,
            output=output,
            error=error,
            ms=int((time.monotonic() - started) * 1000),
        )
        try:
            for message in self.provider.tool_result(call, output, error):
                await ws.send(message)
        except ConnectionClosed:
            return
        for action in context.followups:
            self._chore(action)

    def _chore(self, action) -> None:
        """Run ``action`` until done or until the call is over, whatever
        happens to the connection meanwhile."""

        async def run() -> None:
            result = action()
            if asyncio.iscoroutine(result):
                await result

        task = asyncio.create_task(run())
        self._chores.add(task)
        task.add_done_callback(self._chores.discard)

    # -- playout -----------------------------------------------------------

    def _silence(self) -> tuple[str | None, int | None]:
        """Drop what is queued; the turn that was playing and how much of it
        the caller heard, or ``None`` when nothing was playing."""
        playing = bool(self._queued) or self._due > time.monotonic()
        self._queued.clear()
        if self._playing:
            # cut short: no PLAYBACK_DONE, and the caller's next words start
            # a new wait for the agent
            self._playing = False
            self._turn_ended_at = time.monotonic()
        item = self._item if self._item is not None else self._queued_item
        if item is not None:
            self._silenced.add(item)
        if not playing:
            return item, None
        still_queued = max(0.0, self._due - time.monotonic())
        heard = self._item_sent / 2 / self.provider.sample_rate - still_queued
        return item, max(0, int(heard * 1000))

    async def _playout(self) -> None:
        media = self.call.media
        while True:
            if len(self._queued) < self._frame_bytes:
                self._more.clear()
                if not self._playing:
                    await self._more.wait()
                    continue
                # the turn is over once the caller has heard all of it and
                # nothing more came: a pause shorter than _TURN_GAP is the
                # service streaming slower than real time, not an end
                left = self._due + _TURN_GAP - time.monotonic()
                try:
                    await asyncio.wait_for(self._more.wait(), max(left, 0))
                except TimeoutError:
                    self._turn_over()
                continue
            delay = self._due + self._frame_seconds - self._ahead - time.monotonic()
            if delay > 0:
                await asyncio.sleep(delay)
                continue
            if not self._playing:
                self._turn_begins()
            if self._queued_item != self._item:
                self._item = self._queued_item
                self._item_sent = 0
            frame = bytes(self._queued[: self._frame_bytes])
            del self._queued[: self._frame_bytes]
            try:
                media.send_audio(frame)
            except (RuntimeError, SipralError):
                return
            if self.taps:
                self._tap("agent", frame)
            self.conversation.agent_frames += 1
            self._item_sent += len(frame)
            self._due = max(self._due, time.monotonic()) + self._frame_seconds

    def _turn_begins(self) -> None:
        """The agent's first frame of a turn goes to the call: the caller has
        waited since their last word, when they spoke after the agent's
        last turn."""
        now = time.monotonic()
        self._playing = True
        self._item_sent = 0
        if self._caller_spoke_at > self._turn_ended_at:
            waited = int((now - self._caller_spoke_at) * 1000)
            self.conversation.turn_ms.append(waited)
            self._emit(AgentEventKind.TURN_LATENCY, ms=waited)

    def _turn_over(self) -> None:
        """The caller has heard the whole turn."""
        played = int(self._item_sent / 2 / self.provider.sample_rate * 1000)
        self._playing = False
        self._turn_ended_at = self._due
        # less than a frame left of a turn: its last few milliseconds
        self._queued.clear()
        self._emit(AgentEventKind.PLAYBACK_DONE, item=self._item, ms=played)

    async def _drain(self) -> None:
        """Play the agent's last words before hanging up."""
        if self._queued and len(self._queued) < self._frame_bytes:
            self._queued += bytes(self._frame_bytes - len(self._queued))
            self._more.set()
        while self._queued and not self._call_ended.is_set():
            await asyncio.sleep(self._frame_seconds)
        delay = self._due - time.monotonic()
        if delay > 0 and not self._call_ended.is_set():
            await asyncio.sleep(delay)

    # -- the call ----------------------------------------------------------

    async def _watch_call(self) -> None:
        call = self.call
        if call.ended:
            self._call_ended.set()
            return
        while True:
            event = await call.events.get()
            if event.kind in (EventKind.DIGIT_RECEIVED, EventKind.IN_BAND_DIGIT):
                self._digit(event.fields.get("digit"))
            if event.kind == EventKind.TRANSFER_DONE and self._transferring is not None:
                target, self._transferring = self._transferring, None
                status = int(event.fields.get("status_code", 0))
                self._emit(AgentEventKind.TRANSFER, target=target, status=status)
                if 200 <= status < 300:
                    # the caller is with the target now, and the library
                    # hangs this leg up: read before the call counts as ended
                    self._end_reason = self._transfer_reason
                    self._hang_up()
                if self._referred is not None and not self._referred.done():
                    self._referred.set_result(status)
            if event.kind == EventKind.CALL_ENDED or call.ended:
                self._call_ended.set()
                return

    def _digit(self, digit: str | None) -> None:
        """A key the caller pressed: gathered until ``dtmf_gap`` seconds
        pass with no other, or ``#``, then told to the agent at once."""
        if self.dtmf_gap is None or not digit:
            return
        self._digits += digit
        if self._digits_sent is not None:
            self._digits_sent.cancel()
        if digit == "#":
            self._send_digits()
        else:
            self._digits_sent = asyncio.get_running_loop().call_later(
                self.dtmf_gap, self._send_digits
            )

    def _send_digits(self) -> None:
        digits, self._digits, self._digits_sent = self._digits, "", None
        if not digits:
            return
        self._emit(AgentEventKind.DTMF, digits=digits)
        ws = self._ws
        # how many keys, never which: an error goes into the call record and
        # its webhook, and the keys can be a PIN
        if ws is None:
            self._emit(
                AgentEventKind.ERROR,
                message=f"the caller pressed {len(digits)} keys with no session up",
            )
            return
        text = f"The caller pressed these keys on the phone's keypad: {digits}"

        async def send() -> None:
            try:
                for message in self.provider.user_text(text):
                    await ws.send(message)
            except ConnectionClosed:
                self._emit(
                    AgentEventKind.ERROR,
                    message=f"the caller pressed {len(digits)} keys as the session dropped",
                )

        self._chore(send)

    def _hang_up(self) -> None:
        if self.call.ended:
            return
        try:
            self.call.hangup()
        except SipralError:
            pass

    def _emit(self, kind: AgentEventKind, **data: Any) -> None:
        event = AgentEvent(kind, data)
        talk = self.conversation
        if kind == AgentEventKind.RECONNECTING:
            talk.reconnects += 1
        elif kind == AgentEventKind.INTERRUPTED:
            talk.interruptions += 1
        elif kind == AgentEventKind.TOOL_RESULT:
            talk.tool_calls += 1
            talk.tool_errors += bool(data["error"])
        elif kind == AgentEventKind.ERROR:
            talk.errors += 1
        self.events.put_nowait(event)
        for observer in self.observers:
            try:
                observer(event)
            except Exception:
                # someone watching the call is no reason to end it
                _log.exception("an observer of call %x failed", self.call.handle)

    def _tap(self, side: str, pcm: bytes) -> None:
        for tap in self.taps:
            try:
                tap(side, pcm)
            except Exception:
                _log.exception("a tap of call %x failed", self.call.handle)


class _Replace(Exception):
    """The service announced the end of this connection."""
