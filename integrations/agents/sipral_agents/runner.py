# SPDX-License-Identifier: AGPL-3.0-only OR LicenseRef-Sipral-Commercial
# Copyright (c) 2026 Sipral

"""The ready-to-run bridge: a TOML file names the SIP accounts to take
calls on and, for each, the agent that answers them -- one of the WebSocket
services or another SIP address -- and :class:`Bridge` serves them all from
one stack. ``python -m sipral_agents bridge.toml`` runs it, and
``--dial TARGET --from AOR`` places one call from an account to its agent
instead, deciding who answered as the account's ``[accounts.machine]``
table says (:class:`sipral_agents.outbound.MachinePolicy`).

The file holds no secret: an API key or a password is named by the
environment variable that holds it (``api_key_env``,
``auth_password_env``), and a literal one is refused.
"""

from __future__ import annotations

import asyncio
import ipaddress
import logging
import os
import time
import tomllib
from collections.abc import Callable
from dataclasses import dataclass, field
from typing import Any

from sipral import Account, Call, InviteLimit, Stack, TlsTrust
from sipral.enums import (
    AudioMode,
    EventKind,
    RecordingFormat,
    RecordingLayout,
    RegistrationState,
    Transport,
)
from sipral.errors import SipralError

from .control import ControlServer
from .core import AgentCall, AgentEvent, AgentEventKind, Backoff, Limits, Provider
from .metrics import Metrics
from .quality import BargeInGuard
from .records import CallRecord, RecordFile, Webhook
from .supervise import listen_in
from .deepgram import DeepgramAgent
from .elevenlabs import ElevenLabsAgent
from .gemini_live import GeminiLive
from .openai_realtime import OpenAIRealtime
from .outbound import DETECTOR_KEYS, MachinePolicy, dial
from .serve import _run_call
from .sip_bridge import BridgeConfig, BridgedCall, agent_server, agent_target, domain_of
from .tools import Tool, call_tools
from .vapi import VapiAgent

__all__ = ["AccountSettings", "AgentSettings", "Bridge", "ConfigError", "Settings", "load_config"]

_log = logging.getLogger("sipral_agents.runner")

#: The services a configuration's ``service`` names, besides ``"sip"``.
SERVICES: dict[str, type[Provider]] = {
    "openai-realtime": OpenAIRealtime,
    "gemini-live": GeminiLive,
    "elevenlabs": ElevenLabsAgent,
    "vapi": VapiAgent,
    "deepgram": DeepgramAgent,
}

#: The call's own tools an agent's ``tools`` list may name; ``transfer_call``
#: comes with a ``transfer_to`` table instead.
CALL_TOOLS = ("end_call", "send_dtmf")

# what may never be written in the file itself
_SECRETS = ("api_key", "password", "auth_password", "secret", "token")

_SIP_AGENT_KEYS = {
    "uri",
    "address",
    "auth_user",
    "auth_password",
    "transfer",
    "outcomes",
    "outcome_uris",
    "max_seconds",
    "copy_headers",
}


class ConfigError(ValueError):
    """The configuration file, or the environment it names, is not usable."""


@dataclass
class Recording:
    """An agent's ``[agents.NAME.recording]`` table: each call recorded to a
    file of its own in ``directory``, named by when it started and its
    identifier; ``format`` ``"wav"`` or ``"opus"`` (Ogg), ``layout``
    ``"mixed"`` (both sides in one channel) or ``"stereo"`` (this end left,
    the caller right)."""

    directory: str
    format: str = "wav"
    layout: str = "mixed"

    def __post_init__(self) -> None:
        if self.format not in ("wav", "opus"):
            raise ValueError('recording format is "wav" or "opus"')
        if self.layout not in ("mixed", "stereo"):
            raise ValueError('recording layout is "mixed" or "stereo"')
        if not os.path.isdir(self.directory):
            raise ValueError(f"recording directory {self.directory} is not a directory")

    def start(self, call: Call, name: str) -> str:
        """Record ``call`` to a new file; returns its path."""
        stamp = time.strftime("%Y%m%dT%H%M%SZ", time.gmtime())
        suffix = "wav" if self.format == "wav" else "ogg"
        path = os.path.join(self.directory, f"{stamp}-{name}.{suffix}")
        call.media.record(
            path,
            format=RecordingFormat.WAV if self.format == "wav" else RecordingFormat.OGG_OPUS,
            layout=RecordingLayout.MIXED if self.layout == "mixed" else RecordingLayout.STEREO,
        )
        return path


@dataclass
class AgentSettings:
    """One ``[agents.NAME]`` table: ``service`` and its settings, with every
    ``*_env`` key already read from the environment."""

    name: str
    service: str
    options: dict[str, Any]
    #: ``tools``: which of the call's own tools the agent gets.
    tools: list[str] = field(default_factory=list)
    #: ``transfer_to``: the destinations ``transfer_call`` may reach.
    transfer_to: dict[str, str] = field(default_factory=dict)
    #: ``max_seconds`` and ``max_tool_calls``.
    limits: Limits = field(default_factory=Limits)
    #: ``fallback``: the person a caller goes to when the agent fails.
    fallback: str | None = None
    #: ``[agents.NAME.recording]``.
    recording: Recording | None = None
    #: ``barge_in_guard_ms``: how long the caller must speak to cut the
    #: agent off (0: as soon as the service says so).
    barge_in_guard_ms: int = 0
    #: ``dtmf_gap``: the pause, in seconds, that sends the keys pressed to
    #: the agent (0: keys are not sent).
    dtmf_gap: float = 1.5

    def provider(self) -> Provider:
        return SERVICES[self.service](**self.options)

    def call_options(self) -> dict[str, Any]:
        """What each call's :class:`AgentCall` takes from this table."""
        guard = self.barge_in_guard_ms
        return {
            "tools": self.call_tools(),
            "limits": self.limits,
            "fallback": self.fallback,
            "barge_in_guard": BargeInGuard(guard, max(600, 3 * guard)) if guard else None,
            "dtmf_gap": self.dtmf_gap or None,
        }

    def call_tools(self) -> list[Tool]:
        return call_tools(
            end_call="end_call" in self.tools,
            send_dtmf="send_dtmf" in self.tools,
            transfer_to=self.transfer_to or None,
        )


@dataclass
class AccountSettings:
    """One ``[[accounts]]`` entry: a SIP account and the agent its calls go to."""

    aor: str
    agent: str
    registrar_address: str
    registrar: str | None = None
    auth_user: str | None = None
    auth_password: str | None = None
    display_name: str | None = None
    #: What a call this account places does when a machine answers.
    machine: MachinePolicy = field(default_factory=MachinePolicy)


@dataclass
class Settings:
    """A whole configuration file."""

    accounts: list[AccountSettings]
    agents: dict[str, AgentSettings]
    bind_host: str | None = None
    bind_port: int = 0
    media_host: str | None = None
    user_agent: str | None = None
    codecs: str | None = None
    invite_limit: str | None = None
    tls_ca: str | None = None
    backoff: Backoff = field(default_factory=Backoff)
    #: ``[sip] max_calls``: calls at once, those past it answered 503.
    max_calls: int | None = None
    #: ``[sip] drain_seconds``: how long a stop lets calls finish.
    drain_seconds: float = 30.0
    #: ``[records]``: the file each call's record is appended to, and
    #: whether records carry the transcript.
    records_file: str | None = None
    records_transcript: bool = True
    #: ``[webhook]``: where each call's record is POSTed.
    webhook: Webhook | None = None
    #: ``[http]``: the port of :mod:`sipral_agents.control`.
    http_host: str = "127.0.0.1"
    http_port: int | None = None
    http_token: str | None = None
    #: ``[supervisors]``: name = SIP address, and the account their calls
    #: are placed from (``[supervisors] from``, else the call's own).
    supervisors: dict[str, str] = field(default_factory=dict)
    supervisors_from: str | None = None


def load_config(path: str, environ: dict[str, str] | None = None) -> Settings:
    """Read and check a configuration file; :class:`ConfigError` names the
    first thing wrong with it, the environment variables it needs among
    them."""
    try:
        with open(path, "rb") as handle:
            raw = tomllib.load(handle)
    except OSError as error:
        raise ConfigError(f"{path}: {error.strerror}") from None
    except tomllib.TOMLDecodeError as error:
        raise ConfigError(f"{path}: {error}") from None
    return parse_config(raw, os.environ if environ is None else environ)


def parse_config(raw: dict, environ: dict[str, str]) -> Settings:
    sip = _table(raw, "sip", "the [sip] table")
    agents = {
        name: _agent(name, table, environ)
        for name, table in _table(raw, "agents", "the [agents] table").items()
    }
    entries = raw.get("accounts")
    if not isinstance(entries, list) or not entries:
        raise ConfigError("no [[accounts]]: name at least one account to take calls on")
    accounts = [_account(i, entry, agents, environ) for i, entry in enumerate(entries)]
    seen: set[str] = set()
    for account in accounts:
        if account.aor in seen:
            raise ConfigError(f"the account {account.aor} is listed twice")
        seen.add(account.aor)
    limit = sip.get("invite_limit")
    if limit not in (None, "default", "voice-agent"):
        raise ConfigError('[sip] invite_limit is "default" or "voice-agent"')
    unknown = set(sip) - {
        "bind_host", "bind_port", "media_host", "user_agent", "codecs", "invite_limit", "tls_ca",
        "backoff", "max_calls", "drain_seconds",
    }
    if unknown:
        raise ConfigError(f"[sip] has unknown keys: {', '.join(sorted(unknown))}")
    backoff = Backoff()
    for key, value in _table(sip, "backoff", "[sip.backoff]").items():
        if key not in ("first", "longest", "jitter", "attempts"):
            raise ConfigError(f"[sip.backoff] has an unknown key: {key}")
        setattr(backoff, key, value)
    max_calls = sip.get("max_calls")
    if max_calls is not None and (not isinstance(max_calls, int) or max_calls < 1):
        raise ConfigError("[sip] max_calls is a whole number, 1 or more")
    drain = sip.get("drain_seconds", 30)
    if not isinstance(drain, (int, float)) or drain < 0:
        raise ConfigError("[sip] drain_seconds is a number of seconds, 0 or more")
    unknown = set(raw) - {"sip", "accounts", "agents", "records", "webhook", "http", "supervisors"}
    if unknown:
        raise ConfigError(f"unknown tables: {', '.join(sorted(unknown))}")
    records = _keys(raw, "records", {"file", "transcript"})
    # a secret written in the file is let through here to be refused by name
    webhook_keys = {"url", "secret", "secret_env", "timeout", "attempts"}
    webhook = _webhook(_secrets_from("[webhook]", _keys(raw, "webhook", webhook_keys), environ))
    http_keys = {"host", "port", "token", "token_env"}
    http = _secrets_from("[http]", _keys(raw, "http", http_keys), environ)
    http_host = http.get("host", "127.0.0.1")
    if "port" in http and not http.get("token") and not _loopback(http_host):
        raise ConfigError(
            f"[http] host {http_host} is reached from other machines: set token_env, "
            "or keep it on 127.0.0.1"
        )
    supervisors = dict(_table(raw, "supervisors", "the [supervisors] table"))
    supervisors_from = supervisors.pop("from", None)
    for name, uri in supervisors.items():
        if not isinstance(uri, str) or not uri.startswith(("sip:", "sips:", "tel:")):
            raise ConfigError(f"[supervisors] {name}: a sip:, sips: or tel: address")
    if supervisors_from is not None and supervisors_from not in seen:
        raise ConfigError(f"[supervisors] from: no account {supervisors_from}")
    settings = Settings(
        accounts=accounts,
        agents=agents,
        bind_host=sip.get("bind_host"),
        bind_port=int(sip.get("bind_port", 0)),
        media_host=sip.get("media_host"),
        user_agent=sip.get("user_agent"),
        codecs=sip.get("codecs"),
        invite_limit=limit,
        tls_ca=sip.get("tls_ca"),
        backoff=backoff,
        max_calls=max_calls,
        drain_seconds=float(drain),
        records_file=records.get("file"),
        records_transcript=bool(records.get("transcript", True)),
        webhook=webhook,
        http_host=http_host,
        http_port=int(http["port"]) if "port" in http else None,
        http_token=http.get("token"),
        supervisors=supervisors,
        supervisors_from=supervisors_from,
    )
    _tls_server_name(settings)
    return settings


def _table(raw: dict, key: str, what: str) -> dict:
    value = raw.get(key, {})
    if not isinstance(value, dict):
        raise ConfigError(f"{what} must be a table")
    return value


def _keys(raw: dict, key: str, known: set[str]) -> dict:
    table = _table(raw, key, f"[{key}]")
    unknown = set(table) - known
    if unknown:
        raise ConfigError(f"[{key}] has unknown keys: {', '.join(sorted(unknown))}")
    return table


def _webhook(table: dict) -> Webhook | None:
    if not table:
        return None
    if "url" not in table:
        raise ConfigError("[webhook] url is required")
    try:
        return Webhook(
            table["url"],
            secret=table.get("secret"),
            timeout=float(table.get("timeout", 10)),
            attempts=int(table.get("attempts", 3)),
        )
    except ValueError as error:
        raise ConfigError(f"[webhook]: {error}") from None


def _loopback(host: str) -> bool:
    try:
        return ipaddress.ip_address(host).is_loopback
    except ValueError:
        return host == "localhost"


def _secrets_from(where: str, table: dict, environ: dict[str, str]) -> dict[str, Any]:
    """The table with every ``X_env`` key replaced by ``X`` read from the
    environment, refusing a secret written in the file."""
    options: dict[str, Any] = {}
    for key, value in table.items():
        if key.endswith("_env"):
            if not isinstance(value, str) or not value:
                raise ConfigError(f"{where}: {key} names an environment variable")
            if value not in environ:
                raise ConfigError(f"{where}: the environment variable {value} ({key}) is not set")
            options[key[: -len("_env")]] = environ[value]
        elif any(key == s or key.endswith("_" + s) for s in _SECRETS):
            raise ConfigError(
                f"{where}: {key} is a secret and does not go in the file; "
                f"set {key}_env to the environment variable that holds it"
            )
        else:
            options[key] = value
    return options


def _agent(name: str, table: Any, environ: dict[str, str]) -> AgentSettings:
    where = f"[agents.{name}]"
    if not isinstance(table, dict):
        raise ConfigError(f"{where} must be a table")
    options = _secrets_from(where, table, environ)
    service = options.pop("service", None)
    if service == "sip":
        if not options.get("uri"):
            raise ConfigError(f"{where}: a SIP agent needs uri, its SIP address")
        unknown = set(options) - _SIP_AGENT_KEYS
        if unknown:
            raise ConfigError(f"{where} has unknown keys: {', '.join(sorted(unknown))}")
        if options.get("transfer", "refer") not in ("refer", "bridge"):
            raise ConfigError(f'{where}: transfer is "refer" or "bridge"')
        if options.get("outcomes", "header") not in ("header", "refer"):
            raise ConfigError(f'{where}: outcomes is "header" or "refer"')
        return AgentSettings(name, service, options)
    if service not in SERVICES:
        known = ", ".join(['"sip"', *(f'"{s}"' for s in SERVICES)])
        raise ConfigError(f"{where}: service is one of {known}")
    tools = options.pop("tools", [])
    transfer_to = options.pop("transfer_to", {})
    if not isinstance(tools, list) or not set(tools) <= set(CALL_TOOLS):
        raise ConfigError(f"{where}: tools is a list of {', '.join(CALL_TOOLS)}")
    if not isinstance(transfer_to, dict):
        raise ConfigError(f"{where}: transfer_to is a table of names and SIP addresses")
    recording = options.pop("recording", None)
    if recording is not None and not isinstance(recording, dict):
        raise ConfigError(f"{where}: recording is a table")
    try:
        agent = AgentSettings(
            name,
            service,
            options,
            list(tools),
            dict(transfer_to),
            Limits(options.pop("max_seconds", None), options.pop("max_tool_calls", None)),
            options.pop("fallback", None),
            Recording(**recording) if recording is not None else None,
            int(options.pop("barge_in_guard_ms", 0)),
            float(options.pop("dtmf_gap", 1.5)),
        )
        if agent.barge_in_guard_ms < 0 or agent.dtmf_gap < 0:
            raise ValueError("barge_in_guard_ms and dtmf_gap are 0 or more")
        if agent.fallback is not None and not str(agent.fallback).startswith(("sip:", "sips:", "tel:")):
            raise ValueError("fallback is a sip:, sips: or tel: address")
        made = agent.provider()
        if agent.barge_in_guard_ms and not made.announces_speech:
            raise ValueError(
                "barge_in_guard_ms needs a service that says when the caller starts to speak: "
                "openai-realtime, deepgram or local"
            )
        agent.call_tools()
    except (TypeError, ValueError) as error:
        raise ConfigError(f"{where} ({service}): {error}") from None
    return agent


def _account(
    index: int, entry: Any, agents: dict[str, AgentSettings], environ: dict[str, str]
) -> AccountSettings:
    where = f"[[accounts]] #{index + 1}"
    if not isinstance(entry, dict):
        raise ConfigError(f"{where} must be a table")
    options = _secrets_from(where, entry, environ)
    for key in ("aor", "agent", "registrar_address"):
        if not options.get(key):
            raise ConfigError(f"{where}: {key} is required")
    if options["agent"] not in agents:
        raise ConfigError(f"{where}: no [agents.{options['agent']}] for {options['aor']}")
    options["machine"] = _machine(where, options.get("machine", {}))
    try:
        return AccountSettings(**options)
    except TypeError:
        known = set(AccountSettings.__dataclass_fields__)
        raise ConfigError(
            f"{where} has unknown keys: {', '.join(sorted(set(options) - known))}"
        ) from None


def _machine(where: str, table: Any) -> MachinePolicy:
    """An account's ``[accounts.machine]`` table: ``on_machine``,
    ``on_unknown``, ``beep_wait_s`` and any of the detector's limits."""
    if not isinstance(table, dict):
        raise ConfigError(f"{where}: machine must be a table")
    unknown = set(table) - {"on_machine", "on_unknown", "beep_wait_s", *DETECTOR_KEYS}
    if unknown:
        raise ConfigError(f"{where} machine has unknown keys: {', '.join(sorted(unknown))}")
    try:
        return MachinePolicy(
            on_machine=table.get("on_machine", "hangup"),
            on_unknown=table.get("on_unknown", "agent"),
            beep_wait_s=float(table.get("beep_wait_s", 20.0)),
            detector={key: table[key] for key in DETECTOR_KEYS if key in table},
        )
    except (TypeError, ValueError) as error:
        raise ConfigError(f"{where} machine: {error}") from None


def _tls_server_name(settings: Settings) -> str | None:
    """The one name the stack checks TLS certificates against: a stack has
    one, so every SIP agent reached over TLS must share it."""
    names = set()
    for agent in settings.agents.values():
        if agent.service == "sip":
            _, over, host = agent_target(agent.options["uri"], agent.options.get("address"))
            if over == Transport.TLS:
                names.add(host)
    if len(names) > 1:
        raise ConfigError(
            "SIP agents over TLS on different hosts need one bridge each: "
            + ", ".join(sorted(names))
        )
    return next(iter(names), None)


def _agent_route(agent: AgentSettings) -> tuple[str, int, str]:
    try:
        return agent_server(agent.options["uri"], agent.options.get("address"))
    except (OSError, ValueError) as error:
        raise ConfigError(f"[agents.{agent.name}]: cannot reach {agent.options['uri']}: {error}") from None


class Bridge:
    """Every account of a :class:`Settings` on one stack, each call to an
    account handed to that account's agent.

    ``await start()`` creates the stack and the accounts and registers those
    with a registrar, and opens the HTTP port when ``[http]`` names one;
    ``await serve()`` answers calls until cancelled or :meth:`stop`, and
    closes the stack after. ``on_event`` sees every stack event first.

    Each call to a WebSocket agent gets a :class:`CallRecord`, written to
    ``[records] file`` and sent to ``[webhook]`` once it is over, and is
    counted in :attr:`metrics`; ``[sip] max_calls`` caps the calls at once.
    """

    def __init__(
        self, settings: Settings, *, on_event: Callable[[Any], object] | None = None
    ) -> None:
        self.settings = settings
        self.on_event = on_event
        self.stack: Stack | None = None
        #: account handle -> (its settings, what answers its calls)
        self.routes: dict[int, tuple[AccountSettings, Callable[[Call, Any], Any]]] = {}
        #: account handle -> the account itself, to place calls from
        self.lines: dict[int, Account] = {}
        #: the calls up now, by the identifier the HTTP port names them by
        self.active: dict[str, _Active] = {}
        self.metrics = _metrics()
        self.control: ControlServer | None = None
        self._calls: set[asyncio.Task] = set()
        self._chores: set[asyncio.Task] = set()
        # call records on their way to the webhook
        self._deliveries: set[asyncio.Task] = set()
        self._registered: dict[int, bool] = {}
        self._serving = False
        self._draining = False
        self._stopped = asyncio.Event()
        self._records = RecordFile(settings.records_file) if settings.records_file else None

    async def start(self) -> Stack:
        s = self.settings
        tls_name = _tls_server_name(s)
        self.stack = stack = Stack(
            loop=asyncio.get_running_loop(),
            audio=AudioMode.APPLICATION,
            bind_host=s.bind_host,
            bind_port=s.bind_port,
            user_agent=s.user_agent,
            codecs=s.codecs,
            tls_server_name=tls_name,
            tls_trust=TlsTrust.only_authority(s.tls_ca) if s.tls_ca else None,
            invite_limit=InviteLimit.VOICE_AGENT if s.invite_limit == "voice-agent" else None,
        )
        for account in s.accounts:
            line = stack.add_account(
                account.aor,
                registrar=account.registrar,
                registrar_address=account.registrar_address,
                auth_user=account.auth_user,
                auth_password=account.auth_password,
                display_name=account.display_name,
            )
            agent = s.agents[account.agent]
            if agent.service == "sip":
                handler = self._sip_handler(account, line, agent)
            else:
                handler = self._service_handler(account, agent)
            self.routes[line.handle] = (account, handler)
            self.lines[line.handle] = line
            if account.registrar:
                self._registered[line.handle] = False
                self.metrics.set("sipral_agents_account_registered", 0, account=account.aor)
                line.register()
            _log.info("%s answers with %s (%s)", account.aor, agent.name, agent.service)
        _log.info("listening on %s", stack.bind_address)
        if s.http_port is not None:
            self.control = ControlServer(self, s.http_host, s.http_port, token=s.http_token)
            await self.control.start()
        return stack

    def _service_handler(self, account: AccountSettings, agent: AgentSettings):
        backoff = self.settings.backoff

        async def handle(call: Call, event) -> None:
            fields = event.fields
            record = self._record(
                call, account, agent, "inbound", fields.get("from_uri"), fields.get("to_uri"),
                fields.get("call_id"),
            )
            try:
                await _run_call(
                    call,
                    lambda _call: agent.provider(),
                    backoff,
                    10.0,
                    lambda joined: self._joined(joined, record, account, agent),
                    **agent.call_options(),
                )
            finally:
                await self._over(record, agent)

        return handle

    # -- each call's record, metrics and controls ---------------------------

    def _record(
        self,
        call: Call,
        account: AccountSettings,
        agent: AgentSettings,
        direction: str,
        caller: str | None,
        callee: str | None,
        sip_call_id: str | None,
    ) -> CallRecord:
        self.metrics.add("sipral_agents_calls_started_total", agent=agent.name, direction=direction)
        self.metrics.add("sipral_agents_calls_active", agent=agent.name)
        return CallRecord(
            call=f"{call.handle:x}",
            agent=agent.name,
            service=agent.service,
            direction=direction,
            account=account.aor,
            caller=caller,
            callee=callee,
            sip_call_id=sip_call_id,
            transcript=self.settings.records_transcript,
        )

    def _joined(
        self, joined: AgentCall, record: CallRecord, account: AccountSettings, agent: AgentSettings
    ) -> None:
        """The call's media started and its agent session is about to run."""
        joined.observers.append(record.observe)
        joined.observers.append(lambda event: self._count(agent.name, event))
        self.active[record.data["call"]] = _Active(joined, account, agent, record)
        if agent.recording is not None:
            try:
                record.data["recording"] = agent.recording.start(joined.call, record.data["call"])
            except (SipralError, OSError) as failed:
                _log.error("could not record call %s: %s", record.data["call"], failed)

    async def _over(self, record: CallRecord, agent: AgentSettings) -> None:
        self.active.pop(record.data["call"], None)
        self.metrics.add("sipral_agents_calls_active", -1, agent=agent.name)
        # a call whose media never started has no ENDED event
        record.finish("no_media")
        if self._records is not None:
            await self._records.write(record)
        if self.settings.webhook is not None:
            # on its own: a receiver that is down keeps retrying for half a
            # minute, and the call, over, is not to hold a place under
            # max_calls or the stop's drain for it
            task = asyncio.create_task(self._deliver(record))
            self._deliveries.add(task)
            task.add_done_callback(self._deliveries.discard)

    async def _deliver(self, record: CallRecord) -> None:
        taken = await self.settings.webhook.send(record)
        self.metrics.add(
            "sipral_agents_webhook_deliveries_total", result="taken" if taken else "failed"
        )

    def _count(self, agent: str, event: AgentEvent) -> None:
        kind, data, m = event.kind, event.data, self.metrics
        if kind == AgentEventKind.ENDED:
            m.add("sipral_agents_calls_ended_total", agent=agent, reason=data["reason"])
        elif kind == AgentEventKind.TOOL_RESULT:
            result = "error" if data["error"] else "ok"
            m.add("sipral_agents_tool_calls_total", agent=agent, tool=data["name"], result=result)
            m.observe("sipral_agents_tool_seconds", data["ms"] / 1000, agent=agent)
        elif kind == AgentEventKind.RECONNECTING:
            m.add("sipral_agents_reconnects_total", agent=agent)
        elif kind == AgentEventKind.INTERRUPTED:
            m.add("sipral_agents_interruptions_total", agent=agent)
        elif kind == AgentEventKind.LIMIT:
            m.add("sipral_agents_limits_total", agent=agent, limit=data["limit"])
        elif kind == AgentEventKind.HANDING_OVER:
            m.add("sipral_agents_hand_overs_total", agent=agent, why=data["why"])
        elif kind == AgentEventKind.ERROR:
            m.add("sipral_agents_errors_total", agent=agent)
        elif kind == AgentEventKind.TURN_LATENCY:
            m.observe("sipral_agents_turn_seconds", data["ms"] / 1000, agent=agent)
        elif kind == AgentEventKind.BARGE_IN_IGNORED:
            m.add("sipral_agents_barge_ins_ignored_total", agent=agent)
        elif kind == AgentEventKind.DIAGNOSIS:
            for verdict in data["verdicts"]:
                m.add("sipral_agents_verdicts_total", agent=agent, code=verdict["code"])

    def health(self) -> tuple[bool, dict[str, Any]]:
        """Whether the bridge takes calls, and why not."""
        accounts = {
            self.routes[handle][0].aor: registered
            for handle, registered in self._registered.items()
        }
        if self._draining:
            status = "draining"
        elif not self._serving:
            status = "starting"
        elif not all(accounts.values()):
            status = "unregistered"
        else:
            status = "ok"
        detail = {"status": status, "calls": len(self.active), "accounts": accounts}
        return status == "ok", detail

    def metrics_text(self) -> str:
        return self.metrics.render()

    def call_list(self) -> list[dict[str, Any]]:
        return [
            {
                "call": key,
                "account": active.account.aor,
                "agent": active.agent.name,
                "from": active.record.data["from"],
                "to": active.record.data["to"],
                "started_at": active.record.data["started_at"],
            }
            for key, active in self.active.items()
        ]

    def act(self, call: str, action: str, body: dict[str, Any]) -> tuple[int, dict[str, Any]]:
        """What the HTTP port asks of call ``call``: ``listen``,
        ``hand-over`` (both with a ``supervisor`` named in
        ``[supervisors]``) or ``hangup``."""
        active = self.active.get(call)
        if active is None:
            return 404, {"error": f"no call {call}"}
        if action == "hangup":
            self._chore(active.agent_call.close())
            return 202, {"call": call, "action": action}
        if action not in ("listen", "hand-over"):
            return 404, {"error": f"no action {action}"}
        name = body.get("supervisor")
        uri = self.settings.supervisors.get(name) if isinstance(name, str) else None
        if uri is None:
            known = ", ".join(sorted(self.settings.supervisors)) or "none"
            return 400, {"error": f"supervisor is one of the configuration's: {known}"}
        if action == "hand-over":
            self._chore(active.agent_call.hand_over(uri))
        else:
            line = self._line_for(self.settings.supervisors_from) or self._line_for(active.account.aor)
            self._chore(
                listen_in(self.stack, line, active.agent_call, uri, media_host=self.settings.media_host)
            )
        return 202, {"call": call, "action": action, "supervisor": name}

    def _line_for(self, aor: str | None) -> Account | None:
        for handle, (account, _handler) in self.routes.items():
            if account.aor == aor:
                return self.lines[handle]
        return None

    def _chore(self, work) -> None:
        task = asyncio.create_task(work)
        self._chores.add(task)
        task.add_done_callback(self._chore_done)

    def _chore_done(self, task: asyncio.Task) -> None:
        self._chores.discard(task)
        if not task.cancelled() and task.exception() is not None:
            _log.error("asked over HTTP, and failed", exc_info=task.exception())

    def _sip_handler(self, account: AccountSettings, line: Account, agent: AgentSettings):
        o = agent.options
        address, over, _host = _agent_route(agent)
        agent_account = self.stack.add_account(
            account.aor,
            registrar_address=address,
            stream_protocol=over,
            auth_user=o.get("auth_user"),
            auth_password=o.get("auth_password"),
        )
        cfg = BridgeConfig(
            pbx_domain=domain_of(account.registrar or account.aor),
            agent_uri=o["uri"],
            agent_account=agent_account,
            line=line,
            transfer=o.get("transfer", "refer"),
            outcomes=o.get("outcomes", "header"),
            outcome_uris=dict(o.get("outcome_uris", {})),
            max_seconds=float(o["max_seconds"]) if o.get("max_seconds") else None,
            copy=list(o.get("copy_headers", ["X-*"])),
        )
        stack = self.stack

        def handle(call: Call, event) -> Any:
            return BridgedCall(stack, cfg, call, event.message).run()

        return handle

    async def dial(self, aor: str, target: str) -> str:
        """Place one call from the account ``aor`` to ``target`` and join it
        to that account's agent once its ``machine`` policy says so; returns
        what :func:`sipral_agents.outbound.dial` says became of it. Only an
        agent that is a WebSocket service places calls."""
        if self.stack is None:
            await self.start()
        found = [
            (handle, account)
            for handle, (account, _handler) in self.routes.items()
            if account.aor == aor
        ]
        if not found:
            raise ConfigError(f"no account {aor} to call from")
        handle, account = found[0]
        agent = self.settings.agents[account.agent]
        if agent.service == "sip":
            raise ConfigError(f"{aor} hands its calls to a SIP agent, which places its own")
        records: list[CallRecord] = []

        def joined(agent_call: AgentCall) -> None:
            record = self._record(agent_call.call, account, agent, "outbound", aor, target, None)
            records.append(record)
            self._joined(agent_call, record, account, agent)

        try:
            return await dial(
                self.stack,
                self.lines[handle],
                target,
                lambda _call: agent.provider(),
                policy=account.machine,
                media_host=self.settings.media_host,
                backoff=self.settings.backoff,
                on_agent_call=joined,
                **agent.call_options(),
            )
        finally:
            # a call nobody answered, or a machine hung up on, has no record
            for record in records:
                await self._over(record, agent)

    async def stop(self) -> None:
        """Stop cleanly: new calls are answered 503 and ``/healthz`` says
        ``draining``, the calls up are given ``[sip] drain_seconds`` to end,
        those left are hung up, every registered account is unregistered,
        and :meth:`serve` returns."""
        if self._draining:
            return
        self._draining = True
        _log.info("stopping: %d call(s) up, %g s to end", len(self._calls), self.settings.drain_seconds)
        if self._calls:
            await asyncio.wait(list(self._calls), timeout=self.settings.drain_seconds)
        self._stopped.set()

    async def serve(self) -> None:
        try:
            if self.stack is None:
                await self.start()
            stack = self.stack
            self._serving = True
            stopped = asyncio.create_task(self._stopped.wait())
            while True:
                got = asyncio.create_task(stack.events.get())
                done, _ = await asyncio.wait({got, stopped}, return_when=asyncio.FIRST_COMPLETED)
                if got not in done:
                    got.cancel()
                    break
                event = got.result()
                if self.on_event is not None:
                    self.on_event(event)
                if event.kind == EventKind.REGISTRATION_CHANGED:
                    self._registration(event)
                if event.kind != EventKind.INCOMING_CALL:
                    continue
                route = self.routes.get(event.account)
                if route is None:
                    _log.warning("a call to an account with no agent: refused")
                    self.metrics.add("sipral_agents_calls_refused_total", why="no_agent")
                    stack.reject_call(event, 404)
                    continue
                if self._draining or (
                    self.settings.max_calls is not None and len(self._calls) >= self.settings.max_calls
                ):
                    why = "draining" if self._draining else "max_calls"
                    _log.warning("a call to %s refused: %s", route[0].aor, why)
                    self.metrics.add("sipral_agents_calls_refused_total", why=why)
                    stack.reject_call(event, 503)
                    continue
                account, handler = route
                try:
                    call = stack.answer_call(event, media_host=self.settings.media_host)
                except SipralError as refused:
                    _log.warning("could not answer a call to %s: %s", account.aor, refused)
                    continue
                _log.info("call %x to %s", call.handle, account.aor)
                task = asyncio.create_task(handler(call, event))
                self._calls.add(task)
                task.add_done_callback(self._calls.discard)
        finally:
            self._serving = False
            running = [*self._calls, *self._chores]
            for task in running:
                task.cancel()
            await asyncio.gather(*running, return_exceptions=True)
            # the records still on their way get the drain's time to arrive
            if self._deliveries:
                await asyncio.wait(list(self._deliveries), timeout=self.settings.drain_seconds)
                for task in self._deliveries:
                    task.cancel()
            if self.stack is not None:
                await self._unregister()
                self.stack.close()
            if self.control is not None:
                await self.control.close()

    def _registration(self, event) -> None:
        state = event.fields.get("state")
        _log.info("registration %s", state)
        if event.account not in self._registered:
            return
        registered = state in (RegistrationState.REGISTERED, RegistrationState.REFRESHING)
        self._registered[event.account] = registered
        aor = self.routes[event.account][0].aor
        self.metrics.set("sipral_agents_account_registered", int(registered), account=aor)

    async def _unregister(self, patience: float = 3.0) -> None:
        """Unregister every account that registers, and wait a little for
        the registrar's answers -- a challenge to an un-REGISTER is answered
        only while the stack is open."""
        stack = self.stack
        pending = set()
        for handle, registered in self._registered.items():
            if registered:
                try:
                    self.lines[handle].unregister()
                    pending.add(handle)
                except SipralError:
                    pass
        deadline = asyncio.get_running_loop().time() + patience
        while pending and (left := deadline - asyncio.get_running_loop().time()) > 0:
            try:
                event = await asyncio.wait_for(stack.events.get(), left)
            except TimeoutError:
                break
            if event.kind == EventKind.REGISTRATION_CHANGED and event.fields.get("state") in (
                RegistrationState.UNREGISTERED, RegistrationState.FAILED, RegistrationState.IDLE
            ):
                pending.discard(event.account)


@dataclass
class _Active:
    agent_call: AgentCall
    account: AccountSettings
    agent: AgentSettings
    record: CallRecord


def _metrics() -> Metrics:
    m = Metrics()
    m.describe("sipral_agents_calls_started_total", "counter", "Calls joined to an agent, by agent and direction.")
    m.describe("sipral_agents_calls_active", "gauge", "Calls up now, by agent.")
    m.describe("sipral_agents_calls_ended_total", "counter", "Agent sessions ended, by agent and reason.")
    m.describe("sipral_agents_calls_refused_total", "counter", "Calls answered with an error, by why.")
    m.describe("sipral_agents_tool_calls_total", "counter", "Functions the agents called, by agent, tool and result.")
    m.describe("sipral_agents_tool_seconds", "histogram", "How long a function took to answer.")
    m.describe("sipral_agents_reconnects_total", "counter", "Connections to a service opened again.")
    m.describe("sipral_agents_interruptions_total", "counter", "Agent turns the caller cut short.")
    m.describe("sipral_agents_limits_total", "counter", "Calls that reached a limit, by limit.")
    m.describe("sipral_agents_hand_overs_total", "counter", "Calls handed to a person, by why.")
    m.describe("sipral_agents_errors_total", "counter", "Errors from a service or a call, by agent.")
    m.describe("sipral_agents_turn_seconds", "histogram", "From the caller's last word to the agent's answer reaching the call.")
    m.describe("sipral_agents_barge_ins_ignored_total", "counter", "Barge-ins the guard found no speech behind.")
    m.describe("sipral_agents_verdicts_total", "counter", "Calls diagnosed with a problem, by its code.")
    m.describe("sipral_agents_webhook_deliveries_total", "counter", "Call records sent to the webhook, by result.")
    m.describe("sipral_agents_account_registered", "gauge", "Whether each account that registers is registered.")
    return m
