# SPDX-License-Identifier: AGPL-3.0-only OR LicenseRef-Sipral-Commercial
# Copyright (c) 2026 Sipral

"""How a conversation went, measured where the caller is.

- **Speech.** The caller's frames are weighed by their level as they go to
  the service (:func:`level`): a frame above ``speech_level`` is speech.
- **Turn latency.** From the caller's last frame of speech to the agent's
  first frame of its answer going to the call: what the caller waits,
  whichever service answers and whatever it reports of itself.
- **A barge-in guard.** A service's voice activity detection takes a cough,
  a door or the line's noise for the caller speaking, and cuts the agent
  off. With :class:`BargeInGuard`, a barge-in the service announces stops
  the agent only once the caller has spoken for ``min_speech_ms`` within
  ``window_ms`` of it, across the pauses between words; otherwise the agent
  goes on. Only a service that says
  when the caller starts to speak can be guarded
  (:attr:`Provider.announces_speech`).
- **Verdicts.** At the end of a call, :func:`diagnose` says in words what
  went wrong, if anything: one-way audio, a silent agent, slow turns, a
  service that kept dropping, false barge-ins, failing functions, a poor
  network.
"""

from __future__ import annotations

import math
import statistics
from array import array
from dataclasses import dataclass, field
from typing import Any

__all__ = ["BargeInGuard", "Conversation", "diagnose", "level"]

#: A frame louder than this (RMS of 16-bit samples, about -36 dBFS) is the
#: caller speaking rather than the line's noise.
SPEECH_LEVEL = 500


def level(pcm: bytes) -> float:
    """The RMS of a frame of 16-bit little-endian PCM."""
    samples = array("h")
    samples.frombytes(pcm[: len(pcm) - len(pcm) % 2])
    if not samples:
        return 0.0
    return math.sqrt(sum(s * s for s in samples) / len(samples))


@dataclass
class BargeInGuard:
    """A barge-in counts once the caller has spoken ``min_speech_ms``, the
    pauses between words not breaking it, within ``window_ms`` of the
    service announcing it."""

    min_speech_ms: int = 200
    window_ms: int = 600

    def __post_init__(self) -> None:
        if self.min_speech_ms <= 0 or self.window_ms < self.min_speech_ms:
            raise ValueError("min_speech_ms is positive, and window_ms at least as long")


@dataclass
class Conversation:
    """What one call's :class:`~sipral_agents.AgentCall` measured."""

    caller_speech_frames: int = 0
    agent_frames: int = 0
    turn_ms: list[int] = field(default_factory=list)
    reconnects: int = 0
    interruptions: int = 0
    barge_ins_ignored: int = 0
    tool_calls: int = 0
    tool_errors: int = 0
    errors: int = 0
    end_reason: str | None = None
    media: dict[str, Any] | None = None

    def turns(self) -> dict[str, Any]:
        """The turns' latency: ``count``, ``median_ms``, ``p95_ms``,
        ``max_ms``."""
        if not self.turn_ms:
            return {"count": 0, "median_ms": None, "p95_ms": None, "max_ms": None}
        ordered = sorted(self.turn_ms)
        p95 = ordered[min(len(ordered) - 1, math.ceil(0.95 * len(ordered)) - 1)]
        return {
            "count": len(ordered),
            "median_ms": int(statistics.median(ordered)),
            "p95_ms": p95,
            "max_ms": ordered[-1],
        }


#: A median turn slower than this feels like a broken line on a phone.
SLOW_TURN_MS = 1500
#: Packets lost, or a jitter, past which the network is the problem.
POOR_LOSS = 0.03
POOR_JITTER_US = 40_000


def diagnose(talk: Conversation, seconds: float) -> list[dict[str, str]]:
    """What went wrong with a call that lasted ``seconds``, each a ``code``
    and its ``text``; empty when nothing did."""
    found: list[dict[str, str]] = []

    def say(code: str, text: str) -> None:
        found.append({"code": code, "text": text})

    listened = seconds >= 5 and talk.agent_frames > 0
    if listened and talk.caller_speech_frames == 0:
        say(
            "caller_not_heard",
            "the agent spoke and the caller was never heard: one-way audio (a NAT, a "
            "firewall, a muted phone) or a caller who stayed silent",
        )
    if seconds >= 5 and talk.agent_frames == 0 and talk.end_reason not in ("refused", "gave_up"):
        say("agent_silent", "the agent never spoke: check the agent's configuration and greeting")
    turns = talk.turns()
    if turns["count"] >= 2 and turns["median_ms"] > SLOW_TURN_MS:
        say(
            "slow_turns",
            f"the agent took {turns['median_ms']} ms to answer at the median, "
            f"{turns['p95_ms']} ms at the 95th percentile",
        )
    if talk.reconnects >= 2:
        say("unstable_service", f"the connection to the service dropped {talk.reconnects} times")
    if talk.end_reason in ("gave_up", "refused", "agent_failed"):
        say("service_failed", f"the agent's service failed: {talk.end_reason}")
    if talk.barge_ins_ignored >= 2:
        say(
            "false_barge_ins",
            f"the service took {talk.barge_ins_ignored} noises for the caller speaking: "
            "a noisy line, or the agent's own voice echoed back",
        )
    if talk.tool_calls and talk.tool_errors * 2 >= talk.tool_calls:
        say("failing_functions", f"{talk.tool_errors} of {talk.tool_calls} function calls failed")
    media = talk.media or {}
    loss = media.get("loss_rate") or 0.0
    jitter = media.get("jitter_us") or 0
    if loss >= POOR_LOSS or jitter >= POOR_JITTER_US:
        say(
            "poor_network",
            f"the caller's network lost {loss * 100:.1f}% of packets with {jitter // 1000} ms of "
            "jitter: the agent heard a broken voice",
        )
    return found
