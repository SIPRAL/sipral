# SPDX-License-Identifier: AGPL-3.0-only OR LicenseRef-Sipral-Commercial
# Copyright (c) 2026 Sipral

"""The bridge's HTTP port: health, metrics, and its calls.

========================================  ===================================
``GET /healthz``                          200 ``{"status": "ok", ...}`` while
                                          the bridge takes calls; 503 while
                                          it starts, drains or an account
                                          that registers is not registered
``GET /metrics``                          the Prometheus text format
``GET /calls``                            the calls up now
``POST /calls/ID/listen``                 ``{"supervisor": NAME}``: call the
                                          supervisor and let them listen in
``POST /calls/ID/hand-over``              ``{"supervisor": NAME}``: the
                                          supervisor takes the call
``POST /calls/ID/hangup``                 end the call
========================================  ===================================

A supervisor is named, never given as an address: the names and their SIP
addresses are the configuration's, so the port cannot be made to dial
anywhere else. With a token set, every request but ``/healthz`` must carry
``Authorization: Bearer TOKEN``. Written on ``asyncio`` streams, HTTP/1.1
with one request per connection: what a probe and a scraper need, and
nothing a public server would.
"""

from __future__ import annotations

import asyncio
import hmac
import json
import logging
from typing import Any, Protocol

__all__ = ["ControlServer", "Controlled"]

_log = logging.getLogger("sipral_agents.control")

_MOST_BODY = 64 * 1024
# far past what a monitoring agent or curl sends
_MOST_HEADERS = 100
_MOST_HEADER_BYTES = 16 * 1024
# a request refused before it was read whole: how long, and how much, its
# client may go on sending before the connection is closed
_UNREAD = (400, 413, 431)
_LINGER_S = 1.0
_LINGER_BYTES = 1024 * 1024
_REASONS = {
    200: "OK",
    202: "Accepted",
    400: "Bad Request",
    401: "Unauthorized",
    404: "Not Found",
    405: "Method Not Allowed",
    409: "Conflict",
    413: "Content Too Large",
    431: "Request Header Fields Too Large",
    503: "Service Unavailable",
}


class Controlled(Protocol):
    """What the port asks of the bridge."""

    def health(self) -> tuple[bool, dict[str, Any]]: ...

    def metrics_text(self) -> str: ...

    def call_list(self) -> list[dict[str, Any]]: ...

    def act(self, call: str, action: str, body: dict[str, Any]) -> tuple[int, dict[str, Any]]: ...


class ControlServer:
    """Serves :class:`Controlled` on ``host:port``; ``await start()``, then
    ``await close()``."""

    def __init__(self, owner: Controlled, host: str, port: int, *, token: str | None = None) -> None:
        self.owner = owner
        self.host = host
        self.port = port
        self.token = token
        self._server: asyncio.Server | None = None

    async def start(self) -> None:
        self._server = await asyncio.start_server(self._serve, self.host, self.port)
        self.port = self._server.sockets[0].getsockname()[1]
        _log.info("HTTP on %s:%d", self.host, self.port)

    async def close(self) -> None:
        if self._server is not None:
            self._server.close()
            await self._server.wait_closed()

    async def _serve(self, reader: asyncio.StreamReader, writer: asyncio.StreamWriter) -> None:
        try:
            status, body, kind = await asyncio.wait_for(self._answer(reader), 10.0)
        except (TimeoutError, asyncio.IncompleteReadError, ConnectionError, ValueError):
            status, body, kind = 400, b'{"error": "a request this port does not read"}', "application/json"
        head = (
            f"HTTP/1.1 {status} {_REASONS.get(status, '')}\r\n"
            f"Content-Type: {kind}\r\nContent-Length: {len(body)}\r\n"
            "Cache-Control: no-store\r\nConnection: close\r\n\r\n"
        )
        try:
            writer.write(head.encode() + body)
            await writer.drain()
            if status in _UNREAD:
                await self._let_finish(reader, writer)
        except ConnectionError:
            pass
        finally:
            writer.close()

    @staticmethod
    async def _let_finish(reader: asyncio.StreamReader, writer: asyncio.StreamWriter) -> None:
        """The answer is over, and what the client still sends is taken,
        within bounds, before the close: a connection closed on bytes nobody
        read is reset, and a client that was still writing loses the answer
        with it."""
        if writer.can_write_eof():
            writer.write_eof()

        async def rest() -> None:
            left = _LINGER_BYTES
            while left > 0:
                taken = await reader.read(min(left, 64 * 1024))
                if not taken:
                    return
                left -= len(taken)

        try:
            await asyncio.wait_for(rest(), _LINGER_S)
        except TimeoutError:
            pass

    async def _answer(self, reader: asyncio.StreamReader) -> tuple[int, bytes, str]:
        request = (await reader.readline()).decode("latin-1").split()
        if len(request) != 3:
            raise ValueError("no request line")
        method, target, _version = request
        headers: dict[str, str] = {}
        # read before the token is checked, so bounded: a client with no
        # token is not to fill the bridge's memory, and every call with it
        lines = 0
        held = 0
        while True:
            line = (await reader.readline()).decode("latin-1")
            if line in ("\r\n", "\n", ""):
                break
            lines += 1
            held += len(line)
            if lines > _MOST_HEADERS or held > _MOST_HEADER_BYTES:
                return _json(431, {"error": "the headers are too large"})
            name, _, value = line.partition(":")
            headers[name.strip().lower()] = value.strip()
        length = int(headers.get("content-length", "0"))
        if length > _MOST_BODY:
            return _json(413, {"error": "the body is too large"})
        raw = await reader.readexactly(length) if length else b""
        path = target.split("?", 1)[0]

        if path == "/healthz" and method == "GET":
            ready, detail = self.owner.health()
            return _json(200 if ready else 503, detail)
        if self.token is not None and not _bearer_is(headers.get("authorization", ""), self.token):
            return _json(401, {"error": "a bearer token is required"})
        if path == "/metrics" and method == "GET":
            return 200, self.owner.metrics_text().encode(), "text/plain; version=0.0.4; charset=utf-8"
        if path == "/calls" and method == "GET":
            return _json(200, {"calls": self.owner.call_list()})
        parts = path.strip("/").split("/")
        if len(parts) == 3 and parts[0] == "calls":
            if method != "POST":
                return _json(405, {"error": "POST"})
            try:
                body = json.loads(raw) if raw else {}
            except ValueError:
                return _json(400, {"error": "the body is not JSON"})
            if not isinstance(body, dict):
                return _json(400, {"error": "the body is not a JSON object"})
            return _json(*self.owner.act(parts[1], parts[2], body))
        return _json(404, {"error": f"nothing at {method} {path}"})


def _bearer_is(header: str, token: str) -> bool:
    scheme, _, given = header.partition(" ")
    return scheme.lower() == "bearer" and hmac.compare_digest(given.strip().encode(), token.encode())


def _json(status: int, body: dict[str, Any]) -> tuple[int, bytes, str]:
    return status, json.dumps(body).encode(), "application/json"
