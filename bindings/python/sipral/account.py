# SPDX-License-Identifier: AGPL-3.0-only OR LicenseRef-Sipral-Commercial
# Copyright (c) 2026 Sipral

"""``Account``: one address of record on a :class:`sipral.stack.Stack`."""

from __future__ import annotations

import time
from typing import TYPE_CHECKING, NamedTuple, Optional, Sequence

from ._sipral_cffi import ffi, lib
from .call import header_array
from .enums import Activity, RegistrationState
from .errors import SipralError
from .errors import call as _call
from .subscription import Subscription

if TYPE_CHECKING:
    from .stack import Stack

__all__ = ["Account", "PinnedCertificate"]


class PinnedCertificate(NamedTuple):
    """A pinned certificate's validity dates (Unix seconds, zero if
    unreadable). Accepted either way; an expired one is worth a warning."""

    not_before: int
    not_after: int
    expired: bool
    not_yet_valid: bool


def _optional(text: str | None) -> bytes | None:
    return text.encode("utf-8") if text else None


def _default_contact(aor: str, bind_address: str, parameters: str = "") -> str:
    """The AOR's user part (RFC 3261 §19.1.1) at the address this stack
    listens on, plus ``parameters`` such as ``;transport=tls``.

    The AOR itself is no default: its host names an identity, not a socket,
    and every dialog would come back as `SIPRAL_EVENT_KIND_RESOLVE_NEEDED`.
    """
    scheme, _, rest = aor.partition(":")
    user, sep, _host = rest.partition("@")
    if not sep:
        return f"{scheme}:{bind_address}{parameters}"
    return f"{scheme}:{user}@{bind_address}{parameters}"


def _contact_parameters(stack: "Stack", stream_protocol: int) -> str:
    """The account's own transport parameter, else the stack's."""
    named = {
        lib.SIPRAL_TRANSPORT_TCP: "tcp",
        lib.SIPRAL_TRANSPORT_TLS: "tls",
        lib.SIPRAL_TRANSPORT_WS: "ws",
        lib.SIPRAL_TRANSPORT_WSS: "wss",
    }.get(stream_protocol)
    return f";transport={named}" if named else stack.contact_parameters


class Account:
    """An account handle and its operations.

    Built through :meth:`sipral.stack.Stack.add_account`: a handle means
    something only on the stack that minted it.
    """

    def __init__(
        self,
        stack: "Stack",
        handle: int,
        aor: str,
        *,
        registrar_address: str = "",
        contact_given: bool = False,
        server_uri: str | None = None,
        advertised: str | None = None,
        stream_protocol: int = 0,
        tls_pin: str | None = None,
    ) -> None:
        self.stack = stack
        #: ``Transport.TCP``/``TLS``/``WS``/``WSS`` for the account's own
        #: connection, ``0`` for the stack's transport.
        self.stream_protocol = stream_protocol
        #: Certificate pin for its own TLS connection.
        self.tls_pin = tls_pin
        #: The :class:`sipral.signalling.TlsClientCertificate` its own TLS
        #: connection presents, or ``None`` for the stack's.
        self.tls_client_certificate = None
        self.handle = handle
        self.aor = aor
        #: Where requests go (``host:port``); with ``server_uri``, the last
        #: located address, empty until then.
        self.registrar_address = registrar_address
        #: The server URI located per RFC 3263, or ``None``.
        self.server_uri = server_uri
        #: The ``host:port`` its `Contact` names, when the stack chose it.
        self.advertised = advertised
        #: Added with its own `Contact`; :meth:`sipral.stack.Stack.move_to`
        #: leaves it to the application.
        self.contact_given = contact_given
        #: Registration wanted; re-registered after a TCP/TLS reconnect.
        self.wants_registration = False

    @property
    def contact_parameters(self) -> str:
        """The transport parameter for its derived `Contact` (RFC 3261
        Section 19.1.1)."""
        return _contact_parameters(self.stack, self.stream_protocol)

    @classmethod
    def add(
        cls,
        stack: "Stack",
        aor: str,
        *,
        registrar_address: str | None,
        registrar: str | None,
        contact: str | None,
        server_uri: str | None = None,
        server_naptr: bool = False,
        keepalive_ms: int = 0,
        tls_pin: str | None = None,
        tls_client_tag: str | None = None,
        stream_protocol: int = 0,
        websocket_host: str | None = None,
        websocket_resource: str | None = None,
        advertised: str | None = None,
        display_name: str | None,
        auth_user: str | None,
        auth_password: str | None,
        expires_seconds: int,
        session_timer: int = 0,
        session_interval_seconds: int = 0,
        privacy: int = 0,
        trusted_peers: Sequence[str] | str | None = None,
        srtp: int = 0,
        srtp_suites: Sequence[str] | str | None = None,
        stir_verification: int = 0,
        stir_key: bytes | None = None,
        stir_certificate_url: str | None = None,
        stir_orig: str | None = None,
        stir_origid: str | None = None,
        stir_attestation: int = 0,
        recording_in_clear: bool = False,
        realms: Sequence[str] | None = None,
        webrtc: bool = False,
        unsolicited_mwi: bool = False,
        subscription_retry_max_seconds: int = 0,
        instance_id: str | None = None,
        headers=None,
        registration_retry_max_seconds: int = 0,
    ) -> "Account":
        aor_bytes = aor.encode("utf-8")
        registrar_address_bytes = (registrar_address or "").encode("utf-8")
        registrar_bytes = _optional(registrar)
        contact_bytes = (
            contact
            or _default_contact(
                aor, advertised or stack.bind_address, _contact_parameters(stack, stream_protocol)
            )
        ).encode("utf-8")
        display_name_bytes = _optional(display_name)
        auth_user_bytes = _optional(auth_user)
        auth_password_bytes = _optional(auth_password)

        # The library copies these during `sipral_account_add`.
        aor_buf = ffi.new("char[]", aor_bytes)
        registrar_address_buf = ffi.new("char[]", registrar_address_bytes)
        registrar_buf = ffi.new("char[]", registrar_bytes) if registrar_bytes else None
        contact_buf = ffi.new("char[]", contact_bytes)
        display_name_buf = (
            ffi.new("char[]", display_name_bytes) if display_name_bytes else None
        )
        auth_user_buf = ffi.new("char[]", auth_user_bytes) if auth_user_bytes else None
        auth_password_buf = (
            ffi.new("char[]", auth_password_bytes) if auth_password_bytes else None
        )

        config = ffi.new("sipral_account_config_t *")
        config.size = ffi.sizeof("sipral_account_config_t")
        config.aor = aor_buf
        config.aor_len = len(aor_bytes)
        if registrar_buf is not None:
            config.registrar = registrar_buf
            config.registrar_len = len(registrar_bytes)
        if registrar_address_bytes:
            config.registrar_address = registrar_address_buf
            config.registrar_address_len = len(registrar_address_bytes)
        server_uri_bytes = _optional(server_uri)
        server_uri_buf = ffi.new("char[]", server_uri_bytes) if server_uri_bytes else None
        if server_uri_buf is not None:
            config.server_uri = server_uri_buf
            config.server_uri_len = len(server_uri_bytes)
        if server_naptr:
            config.server_naptr = lib.SIPRAL_TOGGLE_ON
        config.keepalive_ms = keepalive_ms
        config.stream_protocol = int(stream_protocol)
        pin_bytes = _optional(tls_pin)
        pin_buf = ffi.new("char[]", pin_bytes) if pin_bytes else None
        if pin_buf is not None:
            config.tls_pin_sha256 = pin_buf
            config.tls_pin_sha256_len = len(pin_bytes)
        # a connection presents one certificate, so the stack keeps accounts
        # whose certificates differ on connections apart
        tag_bytes = _optional(tls_client_tag)
        tag_buf = ffi.new("char[]", tag_bytes) if tag_bytes else None
        if tag_buf is not None:
            config.tls_client_tag = tag_buf
            config.tls_client_tag_len = len(tag_bytes)
        config.contact = contact_buf
        config.contact_len = len(contact_bytes)
        if display_name_buf is not None:
            config.display_name = display_name_buf
            config.display_name_len = len(display_name_bytes)
        if auth_user_buf is not None:
            config.auth_user = auth_user_buf
            config.auth_user_len = len(auth_user_bytes)
        if auth_password_buf is not None:
            config.auth_password = auth_password_buf
            config.auth_password_len = len(auth_password_bytes)
        config.expires_seconds = expires_seconds
        config.session_timer = session_timer
        config.session_interval_seconds = session_interval_seconds
        config.privacy = int(privacy)
        peers = trusted_peers if isinstance(trusted_peers, str) else ", ".join(trusted_peers or ())
        peers_bytes = peers.encode("utf-8")
        peers_buf = ffi.new("char[]", peers_bytes) if peers_bytes else None
        if peers_buf is not None:
            config.trusted_peers = peers_buf
            config.trusted_peers_len = len(peers_bytes)
        config.srtp = int(srtp)
        suites = srtp_suites if isinstance(srtp_suites, str) else ",".join(srtp_suites or ())
        suites_buf = ffi.new("char[]", suites.encode("utf-8")) if suites else None
        if suites_buf is not None:
            config.srtp_suites = suites_buf
            config.srtp_suites_len = len(suites.encode("utf-8"))
        config.stir_verification = int(stir_verification)
        key_buf = ffi.new("uint8_t[]", stir_key) if stir_key else None
        if key_buf is not None:
            config.stir_key = key_buf
            config.stir_key_len = len(stir_key)
        url_bytes = _optional(stir_certificate_url)
        url_buf = ffi.new("char[]", url_bytes) if url_bytes else None
        if url_buf is not None:
            config.stir_certificate_url = url_buf
            config.stir_certificate_url_len = len(url_bytes)
        orig_bytes = _optional(stir_orig)
        orig_buf = ffi.new("char[]", orig_bytes) if orig_bytes else None
        if orig_buf is not None:
            config.stir_orig = orig_buf
            config.stir_orig_len = len(orig_bytes)
        origid_bytes = _optional(stir_origid)
        origid_buf = ffi.new("char[]", origid_bytes) if origid_bytes else None
        if origid_buf is not None:
            config.stir_origid = origid_buf
            config.stir_origid_len = len(origid_bytes)
        config.stir_attestation = int(stir_attestation)
        config.recording_in_clear = 1 if recording_in_clear else 0
        config.webrtc = 1 if webrtc else 0
        config.unsolicited_mwi = lib.SIPRAL_TOGGLE_ON if unsolicited_mwi else 0
        config.subscription_retry_max_seconds = subscription_retry_max_seconds
        config.registration_retry_max_seconds = registration_retry_max_seconds
        realms_bytes = "\n".join(realms or ()).encode("utf-8")
        realms_buf = ffi.new("char[]", realms_bytes) if realms_bytes else None
        if realms_buf is not None:
            config.realms = realms_buf
            config.realms_len = len(realms_bytes)
        websocket_host_bytes = _optional(websocket_host)
        websocket_host_buf = ffi.new("char[]", websocket_host_bytes) if websocket_host_bytes is not None else None
        if websocket_host_buf is not None:
            config.websocket_host = websocket_host_buf
            config.websocket_host_len = len(websocket_host_bytes)
        websocket_resource_bytes = _optional(websocket_resource)
        websocket_resource_buf = (
            ffi.new("char[]", websocket_resource_bytes) if websocket_resource_bytes is not None else None
        )
        if websocket_resource_buf is not None:
            config.websocket_resource = websocket_resource_buf
            config.websocket_resource_len = len(websocket_resource_bytes)
        instance_bytes = _optional(instance_id)
        instance_buf = ffi.new("char[]", instance_bytes) if instance_bytes else None
        if instance_buf is not None:
            config.instance_id = instance_buf
            config.instance_id_len = len(instance_bytes)
        headers_kept = None
        if headers:
            headers_array, headers_kept = header_array(headers)
            config.headers = headers_array
            config.headers_len = len(headers_kept) // 2

        out_account = ffi.new("sipral_handle_t *")
        _call(
            lambda: lib.sipral_account_add(stack.handle, config, out_account),
            "sipral_account_add",
        )
        return cls(
            stack,
            int(out_account[0]),
            aor,
            registrar_address=registrar_address or "",
            contact_given=bool(contact),
            server_uri=server_uri,
            advertised=advertised,
            stream_protocol=int(stream_protocol),
            tls_pin=tls_pin,
        )

    def check_certificate(self, certificate: bytes, unix_seconds: int | None = None) -> PinnedCertificate | None:
        """Judge a server's leaf ``certificate`` (DER) against ``tls_pin``.

        A :class:`PinnedCertificate` when it matches: accept it whoever
        signed it, even expired. ``None`` when nothing is pinned and the
        platform decides. Raises ``SIPRAL_STATUS_CERTIFICATE_REFUSED`` when
        another certificate is pinned."""
        out = ffi.new("sipral_pinned_certificate_t *")
        out.size = ffi.sizeof("sipral_pinned_certificate_t")
        now = int(time.time()) if unix_seconds is None else unix_seconds
        _call(
            lambda: lib.sipral_account_check_certificate(
                self.stack.handle, self.handle, certificate, len(certificate), now, out
            ),
            "sipral_account_check_certificate",
        )
        if not out.pinned:
            return None
        return PinnedCertificate(
            not_before=int(out.not_before),
            not_after=int(out.not_after),
            expired=bool(out.expired),
            not_yet_valid=bool(out.not_yet_valid),
        )

    def rebind(self, *, remote: str | None = None, contact: str | None = None) -> None:
        """After a network change: send to ``remote`` (default: the current
        server) and be reached at ``contact`` (default: derived from the
        stack's address). The next REGISTER uses both."""
        remote_bytes = (remote or self.registrar_address).encode("utf-8")
        contact_bytes = (
            contact
            or _default_contact(self.aor, self.stack.bind_address, self.contact_parameters)
        ).encode("utf-8")
        _call(
            lambda: lib.sipral_account_rebind(
                self.stack.handle,
                self.handle,
                lib.SIPRAL_TRANSPORT_MAIN,
                remote_bytes,
                len(remote_bytes),
                contact_bytes,
                len(contact_bytes),
                self.stack.now_ms(),
            ),
            "sipral_account_rebind",
        )

    def register(self) -> None:
        """Register. An account without a registrar refuses.

        With the TCP/TLS connection down, the request is kept and sent on
        reconnect instead of raising ``SIPRAL_STATUS_TRANSPORT_DOWN``."""
        self.wants_registration = True
        try:
            _call(
                lambda: lib.sipral_account_register(
                    self.stack.handle, self.handle, self.stack.now_ms()
                ),
                "sipral_account_register",
            )
        except SipralError as refused:
            if refused.status != lib.SIPRAL_STATUS_TRANSPORT_DOWN:
                raise

    def set_access_token(self, token: Optional[str]) -> None:
        """Set the OAuth 2.0 access token (RFC 8898); ``None`` clears it.

        Answers `SIPRAL_EVENT_KIND_TOKEN_REQUIRED`, which names the
        ``authz_server`` and ``scope``; check the server is trusted first.
        Later ``Bearer`` challenges use it; a failed registration restarts
        with `register`. A token that is not an RFC 6750 ``b64token`` raises
        ``SIPRAL_STATUS_INVALID_ARGUMENT`` and changes nothing."""
        raw = (token or "").encode("utf-8")
        _call(
            lambda: lib.sipral_account_set_access_token(
                self.stack.handle, self.handle, raw, len(raw)
            ),
            "sipral_account_set_access_token",
        )

    def unregister(self) -> None:
        """Send a REGISTER with Expires: 0.

        The state reads unregistered at once; the registrar's answer is the
        following registration event. Wait for it before closing the stack,
        or a challenge to the un-REGISTER goes unanswered.
        """
        self.wants_registration = False
        _call(
            lambda: lib.sipral_account_unregister(
                self.stack.handle, self.handle, self.stack.now_ms()
            ),
            "sipral_account_unregister",
        )

    @property
    def registration_state(self) -> RegistrationState:
        """The current registration state."""
        out_state = ffi.new("uint32_t *")
        _call(
            lambda: lib.sipral_account_registration_state(
                self.stack.handle, self.handle, out_state
            ),
            "sipral_account_registration_state",
        )
        return RegistrationState(out_state[0])

    def subscribe(
        self,
        target: str,
        package: str,
        *,
        accept: str | None = None,
        expires_seconds: int = 0,
        destination: str | None = None,
    ) -> Subscription:
        """Subscribe to ``target`` (SIP URI) for event ``package``
        (``presence``, ``conference``, ``dialog``...), optionally via
        ``destination``. ``accept`` overrides the body type;
        ``expires_seconds`` 0 means an hour. Returns at once; notifications
        arrive on the stack's events."""
        keep = []

        def text(value: str) -> tuple[object, int]:
            encoded = value.encode("utf-8")
            keep.append(ffi.new("char[]", encoded))
            return keep[-1], len(encoded)

        config = ffi.new("sipral_subscribe_config_t *")
        config.size = ffi.sizeof("sipral_subscribe_config_t")
        config.target, config.target_len = text(target)
        config.package, config.package_len = text(package)
        if accept is not None:
            config.accept, config.accept_len = text(accept)
        config.expires_seconds = expires_seconds
        if destination is not None:
            config.destination, config.destination_len = text(destination)
        out = ffi.new("sipral_handle_t *")
        _call(
            lambda: lib.sipral_account_subscribe(
                self.stack.handle, self.handle, config, out, self.stack.now_ms()
            ),
            "sipral_account_subscribe",
        )
        return Subscription(self.stack, int(out[0]), package)

    def watch_presence(
        self, target: str, *, expires_seconds: int = 0, destination: str | None = None
    ) -> Subscription:
        """Watch presence (RFC 3856); each document arrives as
        `SIPRAL_EVENT_KIND_PRESENCE_CHANGED`."""
        return self.subscribe(
            target, "presence", expires_seconds=expires_seconds, destination=destination
        )

    def publish_presence(
        self, basic: int, activity: int = Activity.NONE, note: str | None = None
    ) -> None:
        """Publish presence (RFC 3903): ``basic`` (required), an RPID
        ``activity`` (``NONE`` publishes no person; ``OTHER`` is refused) and
        a one-line ``note``. Later calls modify the same publication, kept
        refreshed until :meth:`unpublish_presence`. The outcome is a
        ``PresenceKind.PUBLICATION`` event."""
        presence = ffi.new("sipral_presence_t *")
        presence.size = ffi.sizeof("sipral_presence_t")
        presence.basic = int(basic)
        presence.activity = int(activity)
        note_buf = None
        if note is not None:
            encoded = note.encode("utf-8")
            note_buf = ffi.new("char[]", encoded)
            presence.note = note_buf
            presence.note_len = len(encoded)
        _call(
            lambda: lib.sipral_account_publish_presence(
                self.stack.handle, self.handle, presence, self.stack.now_ms()
            ),
            "sipral_account_publish_presence",
        )

    def unpublish_presence(self) -> None:
        """Remove the published presence (RFC 3903 Section 4.5);
        `SIPRAL_STATUS_WRONG_STATE` when nothing was published."""
        _call(
            lambda: lib.sipral_account_unpublish_presence(
                self.stack.handle, self.handle, self.stack.now_ms()
            ),
            "sipral_account_unpublish_presence",
        )

    def remove(self) -> None:
        """Remove the account; every call it placed ends."""
        _call(
            lambda: lib.sipral_account_remove(self.stack.handle, self.handle),
            "sipral_account_remove",
        )
        self.stack.forget_account(self)
