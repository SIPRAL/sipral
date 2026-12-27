# SPDX-License-Identifier: AGPL-3.0-only OR LicenseRef-Sipral-Commercial
# Copyright (c) 2026 Sipral

"""``nat=Nat.STUN`` and ``stun_server`` on :class:`sipral.stack.Stack`.

Every server here is a fake run by the test, on loopback only.

`TwoStacksTalkThroughStun` answers Binding requests (RFC 5389 Section 15.2)
with a made-up public address and checks the stack maps its signalling
socket unprompted, then waits for its media socket's mapping and offers
that address in `c=`.

`TurnAllocateRequestLeaves` checks only that an Allocate leaves, against a
server that never answers; the 401 round (RFC 8656 Section 9) needs
`_FakeStunServer(credential=...)`, which
`TurnAllocationIsGivenBackWhenTheCallEnds` uses.
"""

from __future__ import annotations

import asyncio
import functools
import hashlib
import hmac as hmac_module
import socket as socket_module
import struct
import threading
import time
import unittest

from sipral import SipralError, Stack
from sipral._sipral_cffi import lib
from sipral.enums import (
    AudioMode,
    CallState,
    CandidateKind,
    EventKind,
    Ice,
    IceTrickle,
    Nat,
    NatRelay,
    PathKind,
    PathOutcome,
    StunServerState,
)

_MAGIC_COOKIE = 0x2112A442
_COOKIE = struct.pack("!I", _MAGIC_COOKIE)
_BINDING_REQUEST = 0x0001
_BINDING_SUCCESS = 0x0101
_XOR_MAPPED_ADDRESS = 0x0020
_XOR_RELAYED_ADDRESS = 0x0016
_ERROR_CODE = 0x0009
_REALM = 0x0014
_NONCE = 0x0015
_USERNAME = 0x0006
_MESSAGE_INTEGRITY = 0x0008
_LIFETIME = 0x000D
_ALLOCATE_REQUEST = 0x0003
_ALLOCATE_SUCCESS = 0x0103
_ALLOCATE_ERROR = 0x0113
_REFRESH_REQUEST = 0x0004
_REFRESH_SUCCESS = 0x0104
_REFRESH_ERROR = 0x0114


def _reachable(address: str, sources: tuple[str, ...]) -> bool:
    """Whether a datagram from each of ``sources``, and one from ``address``
    itself, arrive at ``address``: not so for a VPN's point-to-point address, which
    holds the default route while no local socket can reach it."""
    receiver = socket_module.socket(socket_module.AF_INET, socket_module.SOCK_DGRAM)
    senders = []
    try:
        receiver.bind((address, 0))
        receiver.settimeout(0.5)
        for source in (*sources, address):
            sender = socket_module.socket(socket_module.AF_INET, socket_module.SOCK_DGRAM)
            senders.append(sender)
            sender.bind((source, 0))
            sender.sendto(b"probe", receiver.getsockname())
            if receiver.recv(16) != b"probe":
                return False
        return True
    except OSError:
        return False
    finally:
        receiver.close()
        for sender in senders:
            sender.close()


@functools.cache
def _routable_address(*sources: str) -> str | None:
    """This host's default-route address, or ``None``; when a VPN tunnel holds
    the default route on an address local sockets cannot reach, another of
    this host's own addresses that they can. ``sources`` are the other
    addresses the test sends to it from: Windows routes nothing there from
    loopback. Asked once for each, since a machine without one waits it out.

    ICE excludes loopback host candidates (RFC 8445 Section 5.1.1.1). A UDP
    `connect` picks a source address without sending anything.
    """
    candidates = []
    probe = socket_module.socket(socket_module.AF_INET, socket_module.SOCK_DGRAM)
    try:
        probe.connect(("203.0.113.1", 80))  # RFC 5737 TEST-NET-3: never dialled
        candidates.append(probe.getsockname()[0])
    except OSError:
        pass
    finally:
        probe.close()
    try:
        for *_, (address, _port) in socket_module.getaddrinfo(
            socket_module.gethostname(), None, socket_module.AF_INET
        ):
            if address not in candidates:
                candidates.append(address)
    except OSError:
        pass
    candidates = [address for address in candidates if not address.startswith("127.")]
    # a security filter, or a machine under load, may drop the first probes
    deadline = time.monotonic() + 30
    while candidates:
        found = next((address for address in candidates if _reachable(address, sources)), None)
        if found is not None or time.monotonic() > deadline:
            return found
    return None


def _xor_address(transaction_id: bytes, host: str, port: int) -> bytes:
    """An IPv4 XOR address value (RFC 8489 Section 14.2, RFC 8656 Section
    14.5); mapped and relayed share the encoding."""
    ip_bytes = socket_module.inet_aton(host)
    xport = port ^ (_MAGIC_COOKIE >> 16)
    xaddr = bytes(a ^ b for a, b in zip(ip_bytes, _COOKIE))
    return struct.pack("!BBH", 0, 0x01, xport) + xaddr


def _xor_mapped_address(transaction_id: bytes, host: str, port: int) -> bytes:
    """One RFC 5389 Section 15.2 Binding Success Response, IPv4 only."""
    attr_value = _xor_address(transaction_id, host, port)
    body = struct.pack("!HH", _XOR_MAPPED_ADDRESS, len(attr_value)) + attr_value
    header = struct.pack("!HH", _BINDING_SUCCESS, len(body)) + _COOKIE + transaction_id
    return header + body


def _parse_attributes(data: bytes) -> dict[int, bytes]:
    attributes: dict[int, bytes] = {}
    offset = 20
    while offset + 4 <= len(data):
        attribute, length = struct.unpack("!HH", data[offset : offset + 4])
        if offset + 4 + length > len(data):
            break
        attributes[attribute] = data[offset + 4 : offset + 4 + length]
        offset += 4 + (length + 3) // 4 * 4
    return attributes


def _message(msg_type: int, transaction_id: bytes, attributes: list[tuple[int, bytes]]) -> bytes:
    body = b""
    for attribute, value in attributes:
        padding = b"\x00" * ((4 - len(value) % 4) % 4)
        body += struct.pack("!HH", attribute, len(value)) + value + padding
    return struct.pack("!HH", msg_type, len(body)) + _COOKIE + transaction_id + body


def _long_term_key(username: str, realm: str, password: str) -> bytes:
    """RFC 8489 Section 9.2.2: MD5 of `username:realm:password`."""
    return hashlib.md5(f"{username}:{realm}:{password}".encode("utf-8")).digest()


def _hmac(data: bytes, key: bytes) -> bytes:
    return hmac_module.new(key, data, hashlib.sha1).digest()


def _integrity_holds(message: bytes, key: bytes) -> bool:
    """RFC 8489 Section 14.5: the HMAC covers the message up to the
    attribute, with the header's length counting up to the attribute's
    end."""
    offset = 20
    while offset + 4 <= len(message):
        attribute, length = struct.unpack("!HH", message[offset : offset + 4])
        if attribute == _MESSAGE_INTEGRITY and length == 20 and offset + 24 <= len(message):
            counted = offset + 24 - 20
            covered = bytearray(message[:offset])
            covered[2:4] = struct.pack("!H", counted)
            return _hmac(bytes(covered), key) == message[offset + 4 : offset + 24]
        offset += 4 + (length + 3) // 4 * 4
    return False


def _signed(msg_type: int, transaction_id: bytes, attributes: list[tuple[int, bytes]], key: bytes) -> bytes:
    unsigned = bytearray(_message(msg_type, transaction_id, attributes))
    counted = len(unsigned) - 20 + 24
    unsigned[2:4] = struct.pack("!H", counted)
    return bytes(unsigned) + struct.pack("!HH", _MESSAGE_INTEGRITY, 20) + _hmac(bytes(unsigned), key)


class _FakeStunServer:
    """Answers every Binding request with the same made-up public address.

    Without ``credential`` other messages are recorded and ignored. With
    one it also acts as a TURN server: 401 for an unsigned Allocate (RFC
    8656 Section 7), a relay for a correctly signed one. Every request is
    recorded in :attr:`requests`.

    ``host`` must match a stack bound at a routable address: under the
    Windows strong host model, sending from there to ``127.0.0.1`` fails
    with WinError 10049.
    """

    REALM = "sipral.test"
    NONCE = "0123456789abcdef"
    RELAY_HOST = "198.51.100.9"

    def __init__(
        self,
        public_host: str,
        public_port: int,
        credential: tuple[str, str] | None = None,
        host: str = "127.0.0.1",
        next_nonce: str | None = None,
    ) -> None:
        self.public_host = public_host
        self.public_port = public_port
        self._credential = credential
        #: The nonce the end of a relay has to carry: one under the Allocate's
        #: gets a 438 that names it (RFC 8656 Section 8.3). ``None`` answers
        #: no Refresh.
        self._next_nonce = next_nonce
        #: Where each request came from, beside :attr:`requests`.
        self.sources: list[str] = []
        self._socket = socket_module.socket(socket_module.AF_INET, socket_module.SOCK_DGRAM)
        self._socket.bind((host, 0))
        self._socket.settimeout(0.05)
        self.address = f"{host}:{self._socket.getsockname()[1]}"
        self.other_requests: list[bytes] = []
        self.requests: list[tuple[int, dict[int, bytes]]] = []
        self.signed_allocate_verified: bool | None = None
        self._stop = threading.Event()
        self._thread = threading.Thread(target=self._run, daemon=True)
        self._thread.start()

    def _run(self) -> None:
        while not self._stop.is_set():
            try:
                data, from_address = self._socket.recvfrom(2048)
            except (socket_module.timeout, OSError):
                continue
            if len(data) < 20 or data[4:8] != _COOKIE:
                continue
            msg_type = struct.unpack("!H", data[0:2])[0]
            transaction_id = data[8:20]
            attributes = _parse_attributes(data)
            method = (msg_type & 0x000F) | ((msg_type & 0x00E0) >> 1) | ((msg_type & 0x3E00) >> 2)
            self.sources.append(f"{from_address[0]}:{from_address[1]}")
            self.requests.append((method, attributes))
            if msg_type == _BINDING_REQUEST:
                response = _xor_mapped_address(transaction_id, self.public_host, self.public_port)
                self._socket.sendto(response, from_address)
                continue
            if method == _ALLOCATE_REQUEST and self._credential is not None:
                answer = self._answer_allocate(data, transaction_id, attributes, from_address)
                if answer is not None:
                    self._socket.sendto(answer, from_address)
                continue
            self.other_requests.append(data)
            if method == _REFRESH_REQUEST and self._next_nonce is not None and self._credential is not None:
                answer = self._answer_refresh(transaction_id, attributes)
                self._socket.sendto(answer, from_address)

    def _answer_refresh(self, transaction_id: bytes, attributes: dict[int, bytes]) -> bytes:
        nonce = (self._next_nonce or "").encode("utf-8")
        if attributes.get(_NONCE) != nonce:
            return _message(
                _REFRESH_ERROR,
                transaction_id,
                [
                    (_ERROR_CODE, struct.pack("!HBB", 0, 4, 38) + b"Stale Nonce"),
                    (_REALM, self.REALM.encode("utf-8")),
                    (_NONCE, nonce),
                ],
            )
        username, password = self._credential or ("", "")
        return _signed(
            _REFRESH_SUCCESS,
            transaction_id,
            [(_LIFETIME, attributes[_LIFETIME])],
            _long_term_key(username, self.REALM, password),
        )

    def asked_from(self, method: int, source: str) -> list[dict[int, bytes]]:
        """The attributes of every ``method`` request ``source`` sent."""
        count = len(self.requests)
        return [
            attributes
            for (asked, attributes), came in zip(self.requests[:count], self.sources[:count])
            if asked == method and came == source
        ]

    def _answer_allocate(
        self, data: bytes, transaction_id: bytes, attributes: dict[int, bytes], from_address: tuple[str, int]
    ) -> bytes | None:
        if self._credential is None:
            return None
        username, password = self._credential
        given = attributes.get(_USERNAME)
        if given is None:
            return _message(
                _ALLOCATE_ERROR,
                transaction_id,
                [
                    (_ERROR_CODE, struct.pack("!HBB", 0, 4, 1) + b"Unauthorized"),
                    (_REALM, self.REALM.encode("utf-8")),
                    (_NONCE, self.NONCE.encode("utf-8")),
                ],
            )
        key = _long_term_key(username, self.REALM, password)
        verified = given.decode("utf-8", "replace") == username and _integrity_holds(data, key)
        self.signed_allocate_verified = verified
        if not verified:
            return _message(
                _ALLOCATE_ERROR, transaction_id, [(_ERROR_CODE, struct.pack("!HBB", 0, 4, 1) + b"Unauthorized")]
            )
        _, port = from_address
        relayed = _xor_address(transaction_id, self.RELAY_HOST, _moved(port, 20000))
        mapped = _xor_address(transaction_id, self.public_host, _moved(port, 10000))
        return _signed(
            _ALLOCATE_SUCCESS,
            transaction_id,
            [
                (_XOR_RELAYED_ADDRESS, relayed),
                (_XOR_MAPPED_ADDRESS, mapped),
                (_LIFETIME, struct.pack("!I", 600)),
            ],
            key,
        )

    def close(self) -> None:
        self._stop.set()
        self._thread.join(timeout=2.0)
        self._socket.close()


def _moved(port: int, distance: int) -> int:
    """A port far from ``port``, so the socket's own cannot pass for it."""
    return port - distance if port > 40000 else port + distance


class ASilentFirstServerHandsOver(unittest.IsolatedAsyncioTestCase):
    """``stun_fallbacks``: the next server answers for a silent first one,
    and after 5.5 s `SIPRAL_EVENT_KIND_STUN_SERVER` says it took over."""

    PUBLIC_HOST = "203.0.113.7"  # RFC 5737 TEST-NET-3: never a real route
    PUBLIC_PORT = 40010

    async def asyncSetUp(self) -> None:
        self.silent = socket_module.socket(socket_module.AF_INET, socket_module.SOCK_DGRAM)
        self.silent.bind(("127.0.0.1", 0))
        self.silent_address = f"127.0.0.1:{self.silent.getsockname()[1]}"
        self.server = _FakeStunServer(self.PUBLIC_HOST, self.PUBLIC_PORT)
        self.stack = Stack(
            loop=asyncio.get_running_loop(),
            audio=AudioMode.APPLICATION,
            nat=Nat.STUN,
            stun_server=self.silent_address,
            stun_fallbacks=[self.server.address],
        )

    async def asyncTearDown(self) -> None:
        self.stack.close()
        self.server.close()
        self.silent.close()

    async def test_the_next_server_is_asked_and_the_change_is_said(self) -> None:
        changed = None
        mapped = None
        while changed is None or mapped is None:
            event = await asyncio.wait_for(self.stack.events.get(), timeout=10)
            if event.kind == EventKind.STUN_SERVER:
                changed = event
            elif event.kind == EventKind.NAT_MAPPING:
                mapped = event
        self.assertEqual(changed.fields["state"], StunServerState.CHANGED)
        self.assertEqual(changed.fields["previous"], self.silent_address)
        self.assertEqual(changed.fields["server"], self.server.address)
        self.assertEqual(mapped.fields["mapped"], f"{self.PUBLIC_HOST}:{self.PUBLIC_PORT}")


class StunServersNamedOnARunningStack(unittest.IsolatedAsyncioTestCase):
    """:meth:`Stack.set_stun_servers` on a stack created without STUN."""

    PUBLIC_HOST = "203.0.113.7"  # RFC 5737 TEST-NET-3: never a real route
    PUBLIC_PORT = 40020

    async def asyncSetUp(self) -> None:
        self.server = _FakeStunServer(self.PUBLIC_HOST, self.PUBLIC_PORT)
        loop = asyncio.get_running_loop()
        self.alice = Stack(loop=loop, audio=AudioMode.APPLICATION)
        self.bob = Stack(loop=loop, audio=AudioMode.APPLICATION)

    async def asyncTearDown(self) -> None:
        self.alice.close()
        self.bob.close()
        self.server.close()

    async def test_a_list_named_later_maps_the_signalling_and_the_calls(self) -> None:
        self.alice.set_stun_servers([self.server.address])
        event = None
        while event is None or event.kind != EventKind.NAT_MAPPING:
            event = await asyncio.wait_for(self.alice.events.get(), timeout=5)
        self.assertTrue(event.fields["signalling"])
        self.assertEqual(event.fields["mapped"], f"{self.PUBLIC_HOST}:{self.PUBLIC_PORT}")

        account = self.alice.add_account("sip:alice@sipral.invalid", registrar_address=self.bob.bind_address)
        self.bob.add_account("sip:bob@sipral.invalid", registrar_address=self.alice.bind_address)
        call = self.alice.place_call(account, f"sip:bob@{self.bob.bind_address}")
        self.addAsyncCleanup(call.close)
        incoming = None
        while incoming is None or incoming.kind != EventKind.INCOMING_CALL:
            incoming = await asyncio.wait_for(self.bob.events.get(), timeout=10)
        self.assertIn(f"c=IN IP4 {self.PUBLIC_HOST}".encode("ascii"), incoming.message)

    async def test_an_empty_list_is_taken_and_a_name_is_refused(self) -> None:
        self.alice.set_stun_servers([self.server.address])
        self.alice.set_stun_servers([])
        with self.assertRaises(SipralError) as refused:
            self.alice.set_stun_servers(["not an address"])
        self.assertEqual(refused.exception.status, lib.SIPRAL_STATUS_INVALID_ARGUMENT)


class TwoStacksTalkThroughStun(unittest.IsolatedAsyncioTestCase):
    PUBLIC_HOST = "203.0.113.7"  # RFC 5737 TEST-NET-3: never a real route
    PUBLIC_PORT = 40000

    async def asyncSetUp(self) -> None:
        self.server = _FakeStunServer(self.PUBLIC_HOST, self.PUBLIC_PORT)
        self.addAsyncCleanup(self._close_server)
        loop = asyncio.get_running_loop()
        self.alice_stack = Stack(loop=loop, audio=AudioMode.APPLICATION, nat=Nat.STUN, stun_server=self.server.address)
        self.bob_stack = Stack(loop=loop, audio=AudioMode.APPLICATION)
        self.addAsyncCleanup(self._close_stacks)

    async def _close_server(self) -> None:
        self.server.close()

    async def _close_stacks(self) -> None:
        self.alice_stack.close()
        self.bob_stack.close()

    async def test_signalling_socket_learns_the_mapping_on_its_own(self) -> None:
        """The signalling socket is mapped with no call or account."""
        event = None
        while event is None or event.kind != EventKind.NAT_MAPPING:
            event = await asyncio.wait_for(self.alice_stack.events.get(), timeout=5)
        self.assertTrue(event.fields["signalling"])
        self.assertEqual(event.fields["mapped"], f"{self.PUBLIC_HOST}:{self.PUBLIC_PORT}")

    async def test_call_offers_the_mapped_media_address(self) -> None:
        """The offer already carries the mapped media address."""
        alice_account = self.alice_stack.add_account(
            "sip:alice@sipral.invalid",
            registrar_address=self.bob_stack.bind_address,
        )
        self.bob_stack.add_account(
            "sip:bob@sipral.invalid",
            registrar_address=self.alice_stack.bind_address,
        )

        alice_call = self.alice_stack.place_call(
            alice_account, f"sip:bob@{self.bob_stack.bind_address}"
        )
        self.addAsyncCleanup(alice_call.close)

        # The SDP fields are set only on SESSION_CHANGED; read the raw INVITE.
        event = None
        while event is None or event.kind != EventKind.INCOMING_CALL:
            event = await asyncio.wait_for(self.bob_stack.events.get(), timeout=5)
        self.assertIn(f"c=IN IP4 {self.PUBLIC_HOST}".encode("ascii"), event.message)
        self.assertIn(f"{self.PUBLIC_HOST}:{self.PUBLIC_PORT}".encode("ascii"), event.message)


class RegistrarFlowKeptOpenBehindTheNat(unittest.IsolatedAsyncioTestCase):
    """Behind a NAT the registrar gets a lone double CRLF per interval;
    none with the keep-alive off."""

    PUBLIC_HOST = "203.0.113.7"
    PUBLIC_PORT = 40000

    async def _pings(self, keepalive: bool) -> list[bytes]:
        server = _FakeStunServer(self.PUBLIC_HOST, self.PUBLIC_PORT)
        registrar = socket_module.socket(socket_module.AF_INET, socket_module.SOCK_DGRAM)
        registrar.bind(("127.0.0.1", 0))
        registrar.settimeout(0.1)
        loop = asyncio.get_running_loop()
        stack = Stack(
            loop=loop, audio=AudioMode.APPLICATION,
            nat=Nat.STUN,
            stun_server=server.address,
            registrar_keepalive=keepalive,
            registrar_keepalive_ms=1000 if keepalive else 0,
        )
        try:
            event = None
            while event is None or event.kind != EventKind.NAT_MAPPING:
                event = await asyncio.wait_for(stack.events.get(), timeout=5)
            account = stack.add_account(
                "sip:alice@sipral.invalid",
                registrar_address="127.0.0.1:%d" % registrar.getsockname()[1],
                registrar="sip:sipral.invalid",
            )
            account.register()
            pings: list[bytes] = []
            deadline = loop.time() + 4
            while loop.time() < deadline:
                try:
                    data = await loop.run_in_executor(None, registrar.recv, 2048)
                except (socket_module.timeout, OSError):
                    continue
                if data == b"\r\n\r\n":
                    pings.append(data)
            return pings
        finally:
            stack.close()
            registrar.close()
            server.close()

    async def test_the_registrar_hears_a_keepalive_every_interval(self) -> None:
        self.assertGreaterEqual(len(await self._pings(True)), 2)

    async def test_none_goes_with_it_off(self) -> None:
        self.assertEqual(await self._pings(False), [])


class TurnAllocateRequestLeaves(unittest.IsolatedAsyncioTestCase):
    """The Allocate leaves for the configured TURN server."""

    PUBLIC_HOST = "203.0.113.8"
    PUBLIC_PORT = 40001

    async def asyncSetUp(self) -> None:
        self.server = _FakeStunServer(self.PUBLIC_HOST, self.PUBLIC_PORT)
        self.addAsyncCleanup(self._close_server)
        loop = asyncio.get_running_loop()
        self.alice_stack = Stack(
            loop=loop, audio=AudioMode.APPLICATION,
            nat=Nat.STUN,
            stun_server=self.server.address,
            turn_server=self.server.address,
            turn_username="labuser",
            turn_password="labpass",
        )
        self.bob_stack = Stack(loop=loop, audio=AudioMode.APPLICATION)
        self.addAsyncCleanup(self._close_stacks)

    async def _close_server(self) -> None:
        self.server.close()

    async def _close_stacks(self) -> None:
        self.alice_stack.close()
        self.bob_stack.close()

    async def test_allocate_leaves_for_the_configured_server(self) -> None:
        # This server never answers the Allocate, so no call could be
        # placed; map a socket directly and expect the timeout.
        media_socket = socket_module.socket(socket_module.AF_INET, socket_module.SOCK_DGRAM)
        media_socket.bind(("127.0.0.1", 0))
        media_socket.setblocking(False)
        media_address = f"127.0.0.1:{media_socket.getsockname()[1]}"

        outcome: dict[str, BaseException] = {}

        def _map() -> None:
            try:
                self.alice_stack._map_media_socket(media_socket, media_address, timeout=2.0)
            except BaseException as exc:  # noqa: BLE001 -- carried back for assertion
                outcome["error"] = exc

        thread = threading.Thread(target=_map, daemon=True)
        thread.start()
        thread.join(timeout=5.0)
        self.assertFalse(thread.is_alive(), "_map_media_socket did not return")
        self.assertIsInstance(outcome.get("error"), TimeoutError)

        deadline = asyncio.get_running_loop().time() + 2
        while not self.server.other_requests and asyncio.get_running_loop().time() < deadline:
            await asyncio.sleep(0.05)
        self.assertTrue(self.server.other_requests, "no Allocate request reached the server")
        msg_type = struct.unpack("!H", self.server.other_requests[0][0:2])[0]
        self.assertEqual(msg_type, _ALLOCATE_REQUEST)
        media_socket.close()

    async def test_a_new_credential_is_taken_and_an_empty_one_refused(self) -> None:
        self.alice_stack.set_turn_credentials("1765086400:labuser", "next")
        with self.assertRaises(SipralError) as caught:
            self.alice_stack.set_turn_credentials("1765086400:labuser", "")
        self.assertEqual(caught.exception.status, lib.SIPRAL_STATUS_INVALID_ARGUMENT)
        with self.assertRaises(SipralError) as caught:
            self.bob_stack.set_turn_credentials("1765086400:labuser", "next")
        self.assertEqual(caught.exception.status, lib.SIPRAL_STATUS_WRONG_STATE)


class TurnAllocationIsGivenBackWhenTheCallEnds(unittest.IsolatedAsyncioTestCase):
    """The zero-lifetime Refresh goes to the TURN server the farewell
    names, not to the peer's media address. A peer without ICE (``bob``)
    is enough: the relay is unused and still given back.
    """

    PUBLIC_HOST = "203.0.113.9"
    PUBLIC_PORT = 40002

    async def asyncSetUp(self) -> None:
        host = _routable_address("127.0.0.1")
        if host is None:
            self.skipTest("no routable address on this machine for ICE to gather a host candidate from")
        self.host = host
        self.password = "turn-secret-42"
        self.server = _FakeStunServer(
            self.PUBLIC_HOST, self.PUBLIC_PORT, credential=("alice-turn", self.password),
            host=host,
        )
        self.addAsyncCleanup(self._close_server)
        loop = asyncio.get_running_loop()
        # One codec keeps the INVITE under RFC 3261 Section 18.1.1's 1300
        # bytes with three ICE candidates; there is no stream to fall back to.
        self.alice_stack = Stack(
            bind_host=host,
            loop=loop, audio=AudioMode.APPLICATION,
            nat=Nat.STUN,
            ice=Ice.OFFERED,
            codecs="PCMU",
            stun_server=self.server.address,
            turn_server=self.server.address,
            turn_username="alice-turn",
            turn_password=self.password,
        )
        self.bob_stack = Stack(bind_host=host, loop=loop, audio=AudioMode.APPLICATION, codecs="PCMU")
        self.addAsyncCleanup(self._close_stacks)

    async def _close_server(self) -> None:
        self.server.close()

    async def _close_stacks(self) -> None:
        self.alice_stack.close()
        self.bob_stack.close()

    async def test_refresh_reaches_the_turn_server_not_the_peer(self) -> None:
        alice_account = self.alice_stack.add_account(
            "sip:alice@sipral.invalid",
            registrar_address=self.bob_stack.bind_address,
        )
        self.bob_stack.add_account(
            "sip:bob@sipral.invalid",
            registrar_address=self.alice_stack.bind_address,
        )

        alice_call = self.alice_stack.place_call(
            alice_account, f"sip:bob@{self.bob_stack.bind_address}", media_host=self.host
        )

        relay = None
        while relay is None:
            event = await asyncio.wait_for(self.alice_stack.events.get(), timeout=8)
            if event.kind == EventKind.NAT_RELAY:
                relay = event
        self.assertEqual(
            relay.fields["outcome"], NatRelay.ALLOCATED, f"relay failed: {relay.fields}"
        )

        bob_call = None
        while bob_call is None:
            event = await asyncio.wait_for(self.bob_stack.events.get(), timeout=8)
            if event.kind == EventKind.INCOMING_CALL:
                bob_call = self.bob_stack.answer_call(event, media_host=self.host)
        self.addAsyncCleanup(bob_call.close)

        # Media must start for the relay to become the call's.
        while alice_call.media is None:
            await asyncio.wait_for(alice_call.events.get(), timeout=8)

        # `Stack.close` lets the poll thread drain the farewell before
        # forgetting the call.
        self.alice_stack.close()

        deadline = asyncio.get_running_loop().time() + 5
        refresh = None
        while refresh is None and asyncio.get_running_loop().time() < deadline:
            for method, attributes in self.server.requests:
                if method == _REFRESH_REQUEST:
                    refresh = (method, attributes)
                    break
            if refresh is None:
                await asyncio.sleep(0.05)
        self.assertIsNotNone(
            refresh,
            "the TURN server never saw the Refresh that gives the relay back -- "
            f"the farewell went somewhere other than {self.server.address}",
        )
        lifetime = refresh[1].get(_LIFETIME)
        self.assertEqual(lifetime, struct.pack("!I", 0), "the Refresh does not ask for a lifetime of zero")


class TurnAllocationIsGivenBackWhenTheCallIsClosedAtItsEnd(unittest.IsolatedAsyncioTestCase):
    """The relay is given back even when the call is closed the instant
    `SIPRAL_EVENT_KIND_CALL_ENDED` is delivered.

    The close runs on the poll thread inside the event's delivery, forcing
    the order that otherwise races. Both ends run full ICE so the relay is
    held until the end.
    """

    PUBLIC_HOST = "203.0.113.9"
    PUBLIC_PORT = 40004

    async def asyncSetUp(self) -> None:
        host = _routable_address("127.0.0.1")
        if host is None:
            self.skipTest("no routable address on this machine for ICE to gather a host candidate from")
        self.host = host
        self.password = "turn-secret-43"
        self.server = _FakeStunServer(
            self.PUBLIC_HOST, self.PUBLIC_PORT, credential=("alice-turn", self.password),
            host=host,
        )
        self.addAsyncCleanup(self._close_server)
        loop = asyncio.get_running_loop()
        self.alice_stack = Stack(
            bind_host=host,
            loop=loop, audio=AudioMode.APPLICATION,
            nat=Nat.STUN,
            ice=Ice.REQUIRED,
            codecs="PCMU",
            stun_server=self.server.address,
            turn_server=self.server.address,
            turn_username="alice-turn",
            turn_password=self.password,
        )
        self.bob_stack = Stack(bind_host=host, loop=loop, audio=AudioMode.APPLICATION, ice=Ice.REQUIRED, codecs="PCMU")
        self.addAsyncCleanup(self._close_stacks)

    async def _close_server(self) -> None:
        self.server.close()

    async def _close_stacks(self) -> None:
        self.alice_stack.close()
        self.bob_stack.close()

    def _refreshes(self) -> int:
        return sum(1 for method, _ in list(self.server.requests) if method == _REFRESH_REQUEST)

    async def test_refresh_leaves_before_the_end_is_heard(self) -> None:
        alice_account = self.alice_stack.add_account(
            "sip:alice@sipral.invalid",
            registrar_address=self.bob_stack.bind_address,
        )
        self.bob_stack.add_account(
            "sip:bob@sipral.invalid",
            registrar_address=self.alice_stack.bind_address,
        )
        alice_call = self.alice_stack.place_call(
            alice_account,
            f"sip:bob@{self.bob_stack.bind_address}",
            media_host=self.host,
            ice=Ice.REQUIRED,
        )
        self.addAsyncCleanup(alice_call.close)

        bob_call = None
        while bob_call is None:
            event = await asyncio.wait_for(self.bob_stack.events.get(), timeout=8)
            if event.kind == EventKind.INCOMING_CALL:
                bob_call = self.bob_stack.answer_call(event, media_host=self.host)
        self.addAsyncCleanup(bob_call.close)

        chosen = False
        while not chosen:
            event = await asyncio.wait_for(alice_call.events.get(), timeout=10)
            chosen = event.kind == EventKind.MEDIA_PATH_CHOSEN
        # The relay event is on the stack's queue, not the call's.
        relay = None
        while relay is None:
            event = await asyncio.wait_for(self.alice_stack.events.get(), timeout=8)
            if event.kind == EventKind.NAT_RELAY:
                relay = event
        self.assertEqual(
            relay.fields["outcome"], NatRelay.ALLOCATED, f"relay failed: {relay.fields}"
        )
        self.assertEqual(self._refreshes(), 0, "the relay went back while the call still held it")

        # Close inside the delivery of CALL_ENDED, on the poll thread.
        deliver = alice_call.deliver

        def close_at_the_end(event) -> None:
            deliver(event)
            if event.kind == EventKind.CALL_ENDED:
                alice_call.close()

        alice_call.deliver = close_at_the_end
        bob_call.hangup()

        deadline = asyncio.get_running_loop().time() + 5
        while self._refreshes() == 0 and asyncio.get_running_loop().time() < deadline:
            await asyncio.sleep(0.05)
        self.assertTrue(alice_call.ended, "alice never heard the call end")
        self.assertEqual(
            self._refreshes(),
            1,
            "the TURN server never saw the Refresh that gives the relay back: the call was "
            "closed before its farewell was sent",
        )


class ACallThatMovesGivesItsOldRelayBack(unittest.IsolatedAsyncioTestCase):
    """`Call.readdress` behind a TURN server: the new socket has a relay of
    its own, and the old one is given back although the server's nonce went
    stale since it was allocated.
    """

    NEXT_NONCE = "fedcba9876543210"

    async def asyncSetUp(self) -> None:
        host = _routable_address("127.0.0.1")
        if host is None:
            self.skipTest("no routable address on this machine for ICE to gather a host candidate from")
        self.host = host
        self.server = _FakeStunServer(
            "203.0.113.9", 40006, credential=("alice-turn", "turn-secret-44"), host=host, next_nonce=self.NEXT_NONCE
        )
        self.addAsyncCleanup(asyncio.to_thread, self.server.close)

    async def _moved(self, bob_ice: int) -> tuple[Call, str]:
        """A call placed and moved: it, and the socket it left."""
        loop = asyncio.get_running_loop()
        alice = Stack(
            bind_host=self.host, loop=loop, audio=AudioMode.APPLICATION, nat=Nat.STUN, ice=Ice.OFFERED, codecs="PCMU",
            stun_server=self.server.address, turn_server=self.server.address,
            turn_username="alice-turn", turn_password="turn-secret-44",
        )
        self.addAsyncCleanup(asyncio.to_thread, alice.close)
        bob = Stack(bind_host=self.host, loop=loop, audio=AudioMode.APPLICATION, codecs="PCMU", ice=bob_ice)
        self.addAsyncCleanup(asyncio.to_thread, bob.close)
        account = alice.add_account("sip:alice@sipral.invalid", registrar_address=bob.bind_address)
        bob.add_account("sip:bob@sipral.invalid", registrar_address=alice.bind_address)
        call = await asyncio.to_thread(
            alice.place_call, account, f"sip:bob@{bob.bind_address}", media_host=self.host
        )
        answered = None
        while answered is None:
            event = await asyncio.wait_for(bob.events.get(), timeout=8)
            if event.kind == EventKind.INCOMING_CALL:
                answered = bob.answer_call(event, media_host=self.host)
        self.addAsyncCleanup(asyncio.to_thread, answered.close)
        while call.media is None:
            await asyncio.wait_for(call.events.get(), timeout=8)
        if bob_ice != Ice.OFF:
            await self._path_chosen(call)
        left = call.media_address
        old = call.media_socket
        await asyncio.to_thread(call.readdress, self.host)
        self.assertNotEqual(call.media_address, left)
        await self._given_back(left)
        for _ in range(100):
            if old.fileno() == -1:
                break
            await asyncio.sleep(0.05)
        self.assertEqual(old.fileno(), -1, "the socket the call left stayed open")
        return call, left

    @staticmethod
    async def _path_chosen(call: Call) -> None:
        while (await asyncio.wait_for(call.events.get(), timeout=10)).kind != EventKind.MEDIA_PATH_CHOSEN:
            pass

    async def _given_back(self, local: str) -> None:
        nonce = self.NEXT_NONCE.encode("utf-8")
        for _ in range(200):
            refreshes = self.server.asked_from(_REFRESH_REQUEST, local)
            if refreshes and refreshes[-1][_NONCE] == nonce:
                break
            await asyncio.sleep(0.05)
        self.assertTrue(refreshes, f"the relay of {local} was not given back")
        self.assertEqual(refreshes[-1][_NONCE], nonce)
        self.assertEqual(refreshes[-1][_LIFETIME], struct.pack("!I", 0))

    async def test_under_ice_it_goes_on_with_the_new_sockets_relay(self) -> None:
        call, _ = await self._moved(Ice.OFFERED)
        self.addAsyncCleanup(asyncio.to_thread, call.close)
        await self._path_chosen(call)
        moved = call.media_address
        self.assertTrue(self.server.asked_from(_ALLOCATE_REQUEST, moved), "no relay was asked for the new socket")
        self.assertEqual(self.server.asked_from(_REFRESH_REQUEST, moved), [], "the relay in use was given back")

    async def test_without_ice_neither_socket_keeps_a_relay(self) -> None:
        call, _ = await self._moved(Ice.OFF)
        self.addAsyncCleanup(asyncio.to_thread, call.close)
        self.assertTrue(
            self.server.asked_from(_REFRESH_REQUEST, call.media_address), "the relay the call has no use for was kept"
        )


class TwoStacksTalkThroughIce(unittest.IsolatedAsyncioTestCase):
    """Full ICE with host candidates only, on the routable address (RFC
    8445 Section 5.1.1.1 excludes loopback); media flows both ways after
    `SIPRAL_EVENT_KIND_MEDIA_PATH_CHOSEN`.
    """

    async def asyncSetUp(self) -> None:
        host = _routable_address("127.0.0.1")
        if host is None:
            self.skipTest("no routable address on this machine to gather a host candidate from")
        self.host = host
        loop = asyncio.get_running_loop()
        self.alice_stack = Stack(bind_host=host, loop=loop, audio=AudioMode.APPLICATION, ice=Ice.REQUIRED)
        self.bob_stack = Stack(bind_host=host, loop=loop, audio=AudioMode.APPLICATION, ice=Ice.REQUIRED)
        self.addAsyncCleanup(self._close_stacks)

    async def _close_stacks(self) -> None:
        self.alice_stack.close()
        self.bob_stack.close()

    async def test_call_reaches_confirmed_with_media_both_ways(self) -> None:
        alice_call, bob_call = await self._connect()
        self.assertEqual(alice_call.state, CallState.CONFIRMED)
        self.assertEqual(bob_call.state, CallState.CONFIRMED)
        self.assertTrue(alice_call.media.info()["sending"])
        self.assertTrue(bob_call.media.info()["receiving"])

    async def test_the_call_says_which_paths_it_tried_and_restarts_its_ice(self) -> None:
        """One selected pair is reported, and `restart_ice()` chooses a path
        again."""
        alice_call, _ = await self._connect()
        paths = alice_call.media.path_candidates()
        chosen = [
            path
            for path in paths
            if path["kind"] == PathKind.PAIR and path["outcome"] == PathOutcome.SELECTED
        ]
        self.assertEqual(len(chosen), 1, paths)
        self.assertEqual(chosen[0]["local_kind"], CandidateKind.HOST, paths)
        self.assertGreater(chosen[0]["priority"], 0)
        self.assertTrue(chosen[0]["remote"], paths)

        alice_call.restart_ice()
        event = None
        while event is None or event.kind != EventKind.MEDIA_PATH_CHOSEN:
            event = await asyncio.wait_for(alice_call.events.get(), timeout=10)

    async def _connect(self):
        alice_account = self.alice_stack.add_account(
            "sip:alice@sipral.invalid",
            registrar_address=self.bob_stack.bind_address,
        )
        self.bob_stack.add_account(
            "sip:bob@sipral.invalid",
            registrar_address=self.alice_stack.bind_address,
        )

        alice_call = self.alice_stack.place_call(
            alice_account,
            f"sip:bob@{self.bob_stack.bind_address}",
            media_host=self.host,
            ice=Ice.REQUIRED,
        )
        self.addAsyncCleanup(alice_call.close)

        bob_call = None
        while bob_call is None:
            event = await asyncio.wait_for(self.bob_stack.events.get(), timeout=8)
            if event.kind == EventKind.INCOMING_CALL:
                bob_call = self.bob_stack.answer_call(event, media_host=self.host)
        self.addAsyncCleanup(bob_call.close)

        while alice_call.media is None:
            await asyncio.wait_for(alice_call.events.get(), timeout=8)
        while bob_call.media is None:
            await asyncio.wait_for(bob_call.events.get(), timeout=8)

        # MEDIA_PATH_CHOSEN on each side proves ICE actually ran.
        for call in (alice_call, bob_call):
            event = None
            while event is None or event.kind != EventKind.MEDIA_PATH_CHOSEN:
                event = await asyncio.wait_for(call.events.get(), timeout=8)
        return alice_call, bob_call


class TwoStacksTrickleIce(unittest.IsolatedAsyncioTestCase):
    """`ice_trickle` on the stack and on a call (RFC 8838, RFC 8840): a call
    placed under ``IceTrickle.FULL`` requires `trickle-ice`, which the far
    stack takes because its own setting is not off, and ICE chooses a path
    on both. A value that names no stance is refused before anything is sent.
    """

    async def asyncSetUp(self) -> None:
        host = _routable_address("127.0.0.1")
        if host is None:
            self.skipTest("no routable address on this machine to gather a host candidate from")
        self.host = host
        loop = asyncio.get_running_loop()
        self.alice_stack = Stack(bind_host=host, loop=loop, audio=AudioMode.APPLICATION, ice=Ice.REQUIRED)
        self.bob_stack = Stack(
            bind_host=host,
            loop=loop,
            audio=AudioMode.APPLICATION,
            ice=Ice.REQUIRED,
            ice_trickle=IceTrickle.HALF,
        )
        self.addAsyncCleanup(self._close_stacks)

    async def _close_stacks(self) -> None:
        self.alice_stack.close()
        self.bob_stack.close()

    async def test_a_call_that_trickles_in_full_chooses_a_path(self) -> None:
        alice_account = self.alice_stack.add_account(
            "sip:alice@sipral.invalid",
            registrar_address=self.bob_stack.bind_address,
        )
        self.bob_stack.add_account(
            "sip:bob@sipral.invalid",
            registrar_address=self.alice_stack.bind_address,
        )
        alice_call = self.alice_stack.place_call(
            alice_account,
            f"sip:bob@{self.bob_stack.bind_address}",
            media_host=self.host,
            ice_trickle=IceTrickle.FULL,
        )
        self.addAsyncCleanup(alice_call.close)

        bob_call = None
        while bob_call is None:
            event = await asyncio.wait_for(self.bob_stack.events.get(), timeout=8)
            if event.kind == EventKind.INCOMING_CALL:
                bob_call = self.bob_stack.answer_call(event, media_host=self.host)
        self.addAsyncCleanup(bob_call.close)

        for call in (alice_call, bob_call):
            event = None
            while event is None or event.kind != EventKind.MEDIA_PATH_CHOSEN:
                event = await asyncio.wait_for(call.events.get(), timeout=8)
        self.assertEqual(alice_call.state, CallState.CONFIRMED)

    async def test_a_trickle_nobody_named_is_refused(self) -> None:
        alice_account = self.alice_stack.add_account(
            "sip:alice@sipral.invalid",
            registrar_address=self.bob_stack.bind_address,
        )
        with self.assertRaises(SipralError):
            self.alice_stack.place_call(
                alice_account,
                f"sip:bob@{self.bob_stack.bind_address}",
                media_host=self.host,
                ice_trickle=99,
            )
