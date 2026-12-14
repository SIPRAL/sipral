# SPDX-License-Identifier: AGPL-3.0-only OR LicenseRef-Sipral-Commercial
# Copyright (c) 2026 Sipral

"""What became of each call: a :class:`CallRecord` built from its
:class:`~sipral_agents.AgentCall`'s events, written as a line of JSON to a
file (:class:`RecordFile`) and sent to a webhook (:class:`Webhook`) once
the call is over.

A webhook request is signed when a secret is set: ``X-Sipral-Timestamp``
carries the Unix time it was sent, and ``X-Sipral-Signature`` is
``sha256=`` and the hex HMAC-SHA256, under the secret, of the timestamp, a
full stop and the body. The receiver recomputes it and refuses a timestamp
too old, so a request cannot be forged or replayed.
"""

from __future__ import annotations

import asyncio
import hashlib
import hmac
import json
import logging
import threading
import time
import urllib.error
import urllib.request
from datetime import UTC, datetime
from typing import Any

from .core import AgentEvent, AgentEventKind

__all__ = ["CallRecord", "RecordFile", "Webhook", "sign"]

_log = logging.getLogger("sipral_agents.records")

#: The most errors a record keeps; the rest are counted.
_MOST_ERRORS = 20


def _now() -> str:
    return datetime.now(UTC).isoformat(timespec="milliseconds")


class CallRecord:
    """One call's record. Hand :meth:`observe` to the call's
    ``AgentCall.observers``; :attr:`data` is the record, a JSON object:

    ``call``, ``direction`` (``"inbound"``, ``"outbound"``), ``account``,
    ``agent``, ``service``, ``from``, ``to``, ``sip_call_id``,
    ``started_at``, ``connected_at``, ``ended_at`` (UTC, ISO 8601),
    ``duration_s``, ``end_reason`` (the ``ENDED`` event's), ``transcript``
    (``role``, ``text``, ``at_s`` from the start; left out with
    ``transcript=False``), ``tools`` (``name``, ``error``, ``ms``, ``at_s``:
    no arguments and no answers, which can hold anything), ``interruptions``,
    ``reconnects``, ``errors`` (the first twenty messages) and
    ``error_count``, ``transfer`` (``target``, ``status``), ``limits``
    reached, ``recording`` (the file, when the call was recorded),
    ``dtmf_presses`` (how many keys, never which), ``barge_ins_ignored``,
    and the ``turns`` latency and ``verdicts`` of
    :func:`sipral_agents.quality.diagnose`.
    """

    def __init__(
        self,
        *,
        call: str,
        agent: str,
        service: str,
        direction: str = "inbound",
        account: str | None = None,
        caller: str | None = None,
        callee: str | None = None,
        sip_call_id: str | None = None,
        transcript: bool = True,
    ) -> None:
        self._started = time.monotonic()
        self._transcript = transcript
        self.data: dict[str, Any] = {
            "call": call,
            "direction": direction,
            "account": account,
            "agent": agent,
            "service": service,
            "from": caller,
            "to": callee,
            "sip_call_id": sip_call_id,
            "started_at": _now(),
            "connected_at": None,
            "ended_at": None,
            "duration_s": None,
            "end_reason": None,
            "tools": [],
            "interruptions": 0,
            "reconnects": 0,
            "errors": [],
            "error_count": 0,
            "transfer": None,
            "limits": [],
            "recording": None,
            "dtmf_presses": 0,
            "barge_ins_ignored": 0,
            "turns": None,
            "verdicts": [],
        }
        if transcript:
            self.data["transcript"] = []

    def _at(self) -> float:
        return round(time.monotonic() - self._started, 3)

    def observe(self, event: AgentEvent) -> None:
        data = self.data
        kind, fields = event.kind, event.data
        if kind == AgentEventKind.CONNECTED:
            if data["connected_at"] is None:
                data["connected_at"] = _now()
        elif kind == AgentEventKind.RECONNECTING:
            data["reconnects"] += 1
        elif kind == AgentEventKind.INTERRUPTED:
            data["interruptions"] += 1
        elif kind == AgentEventKind.TRANSCRIPT and self._transcript:
            data["transcript"].append(
                {"role": fields["role"], "text": fields["text"], "at_s": self._at()}
            )
        elif kind == AgentEventKind.TOOL_RESULT:
            data["tools"].append(
                {
                    "name": fields["name"],
                    "error": fields["error"],
                    "ms": fields["ms"],
                    "at_s": self._at(),
                }
            )
        elif kind == AgentEventKind.TRANSFER:
            data["transfer"] = {"target": fields["target"], "status": fields["status"]}
        elif kind == AgentEventKind.LIMIT:
            data["limits"].append(fields["limit"])
        elif kind == AgentEventKind.ERROR:
            data["error_count"] += 1
            if len(data["errors"]) < _MOST_ERRORS:
                data["errors"].append(fields["message"])
        elif kind == AgentEventKind.DTMF:
            # how many, never which: the keys can be a PIN
            data["dtmf_presses"] += len(fields["digits"])
        elif kind == AgentEventKind.BARGE_IN_IGNORED:
            data["barge_ins_ignored"] += 1
        elif kind == AgentEventKind.DIAGNOSIS:
            data["turns"] = fields["turns"]
            data["verdicts"] = fields["verdicts"]
        elif kind == AgentEventKind.ENDED:
            self.finish(fields["reason"])

    def finish(self, reason: str) -> None:
        """The call is over, for ``reason``; the first reason stays."""
        if self.data["ended_at"] is None:
            self.data["ended_at"] = _now()
            self.data["duration_s"] = self._at()
            self.data["end_reason"] = reason

    def json(self) -> bytes:
        return json.dumps(self.data, separators=(",", ":"), ensure_ascii=False).encode()


class RecordFile:
    """Each record appended to ``path`` as one line of JSON."""

    def __init__(self, path: str) -> None:
        self.path = path
        self._lock = threading.Lock()

    def _append(self, line: bytes) -> None:
        with self._lock, open(self.path, "ab") as handle:
            handle.write(line + b"\n")

    async def write(self, record: CallRecord) -> None:
        try:
            await asyncio.to_thread(self._append, record.json())
        except OSError as failed:
            _log.error("could not write the record of call %s to %s: %s", record.data["call"], self.path, failed)


def sign(secret: str, timestamp: str, body: bytes) -> str:
    """The ``X-Sipral-Signature`` of ``body`` sent at ``timestamp``."""
    digest = hmac.new(secret.encode(), timestamp.encode() + b"." + body, hashlib.sha256)
    return "sha256=" + digest.hexdigest()


class Webhook:
    """Each record POSTed to ``url`` as JSON, signed with ``secret`` when
    one is set. A network failure, a 429 or a 5xx is tried again,
    ``attempts`` times in all, one second apart and doubling; any other
    answer is final."""

    def __init__(
        self, url: str, *, secret: str | None = None, timeout: float = 10.0, attempts: int = 3
    ) -> None:
        if not url.startswith(("https://", "http://")):
            raise ValueError("a webhook's url is http:// or https://")
        if attempts < 1:
            raise ValueError("attempts is at least 1")
        self.url = url
        self.secret = secret
        self.timeout = timeout
        self.attempts = attempts

    def _post(self, body: bytes) -> int:
        headers = {"Content-Type": "application/json", "User-Agent": "sipral-agents"}
        if self.secret:
            stamp = str(int(time.time()))
            headers["X-Sipral-Timestamp"] = stamp
            headers["X-Sipral-Signature"] = sign(self.secret, stamp, body)
        request = urllib.request.Request(self.url, data=body, headers=headers, method="POST")
        try:
            with urllib.request.urlopen(request, timeout=self.timeout) as response:
                return response.status
        except urllib.error.HTTPError as answered:
            answered.close()
            return answered.code

    async def send(self, record: CallRecord) -> bool:
        """Whether the receiver took the record (a 2xx)."""
        body = record.json()
        delay = 1.0
        for attempt in range(1, self.attempts + 1):
            try:
                status = await asyncio.to_thread(self._post, body)
            except (OSError, ValueError) as failed:
                status, why = 0, str(failed)
            else:
                why = f"answered {status}"
            if 200 <= status < 300:
                return True
            final = status and status != 429 and status < 500
            if final or attempt == self.attempts:
                _log.warning(
                    "the webhook did not take the record of call %s: %s", record.data["call"], why
                )
                return False
            await asyncio.sleep(delay)
            delay *= 2
        return False
