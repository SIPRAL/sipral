# SPDX-License-Identifier: AGPL-3.0-only OR LicenseRef-Sipral-Commercial
# Copyright (c) 2026 Sipral

"""A supervisor listening in on an agent's call.

:func:`listen_in` places a call to the supervisor and plays them both
sides of the agent's call, mixed: the caller and the agent, at the
provider's rate, taken from the :class:`~sipral_agents.AgentCall`'s taps,
so nothing is decoded twice and the caller hears nothing of it. The
supervisor's own audio goes nowhere. Hanging up either call ends the
listening; to step in, the supervisor takes the call over
(:meth:`sipral_agents.AgentCall.hand_over`).
"""

from __future__ import annotations

import asyncio
import logging

from sipral import Account, Call, SipralError, Stack
from sipral.enums import CallState

from .core import AgentCall
from .outbound import _end
from .serve import wait_for_media

__all__ = ["listen_in", "mix"]

_log = logging.getLogger("sipral_agents.supervise")

#: The most of the agent's audio held for mixing, in seconds: the caller's
#: frames drive the mix, and the agent's beyond this are stale.
_MOST_HELD = 1.0


def mix(one: bytes, other: bytes) -> bytes:
    """Two frames of 16-bit little-endian PCM summed, clipped; the shorter
    padded with silence."""
    if len(one) < len(other):
        one, other = other, one
    out = bytearray(one)
    for at in range(0, len(other) - 1, 2):
        total = int.from_bytes(one[at : at + 2], "little", signed=True) + int.from_bytes(
            other[at : at + 2], "little", signed=True
        )
        out[at : at + 2] = max(-32768, min(32767, total)).to_bytes(2, "little", signed=True)
    return bytes(out)


async def listen_in(
    stack: Stack,
    account: Account,
    agent: AgentCall,
    supervisor: str,
    *,
    media_host: str | None = None,
    answer_timeout: float = 60.0,
) -> str:
    """Call ``supervisor`` from ``account`` and let them hear ``agent``'s
    call until either ends; returns why it ended: ``"no_answer"``,
    ``"supervisor_left"``, ``"call_ended"``."""
    call = stack.place_call(account, supervisor, media_host=media_host)
    held = bytearray()
    rate = agent.provider.sample_rate
    most = int(_MOST_HELD * rate) * 2

    def tap(side: str, pcm: bytes) -> None:
        nonlocal held
        if call.ended or call.media is None:
            return
        if side == "agent":
            held += pcm
            if len(held) > most:
                del held[: len(held) - most]
            return
        theirs = bytes(held[: len(pcm)])
        del held[: len(pcm)]
        try:
            call.media.send_audio(mix(pcm, theirs))
        except (RuntimeError, SipralError):
            pass

    try:
        if not await wait_for_media(call, answer_timeout) or not await _answered(call, answer_timeout):
            return "no_answer"
        call.media.set_app_rate(rate)
        agent.taps.append(tap)
        _log.info("%s listens in on call %x", supervisor, agent.call.handle)
        frames = call.media.frames
        while not call.ended and not agent.call.ended:
            # what the supervisor says is heard by nobody: let it go, rather
            # than hold every frame of it until the call ends
            while not frames.empty():
                frames.get_nowait()
            await asyncio.sleep(0.1)
        return "supervisor_left" if call.ended else "call_ended"
    finally:
        if tap in agent.taps:
            agent.taps.remove(tap)
        await _end(call)


async def _answered(call: Call, timeout: float) -> bool:
    """Whether the supervisor answered, rather than the call only ringing
    with early media."""
    async def confirmed() -> None:
        while not call.ended and call.state != CallState.CONFIRMED:
            await asyncio.sleep(0.05)

    try:
        await asyncio.wait_for(confirmed(), timeout)
    except TimeoutError:
        return False
    return not call.ended
