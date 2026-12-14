# SPDX-License-Identifier: AGPL-3.0-only OR LicenseRef-Sipral-Commercial
# Copyright (c) 2026 Sipral

"""``python -m sipral_agents [--check] CONFIG.toml``: serve the accounts a
configuration file names, each call to its account's agent."""

from __future__ import annotations

import argparse
import asyncio
import contextlib
import logging
import signal
import sys

from .runner import Bridge, ConfigError, load_config


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(
        prog="sipral-agents",
        description="Answer SIP calls and hand each to the voice agent configured for its account.",
    )
    parser.add_argument("config", help="the TOML configuration file")
    parser.add_argument(
        "--check",
        action="store_true",
        help="read the file and the environment it names, print the routes, and exit",
    )
    parser.add_argument(
        "--dial",
        metavar="TARGET",
        help="place one call to TARGET from the account --from names, then exit",
    )
    parser.add_argument(
        "--from",
        dest="caller",
        metavar="AOR",
        help="the account --dial places its call from",
    )
    parser.add_argument("--quiet", action="store_true", help="log warnings and errors only")
    args = parser.parse_args(argv)
    if (args.dial is None) != (args.caller is None):
        parser.error("--dial and --from go together")
    logging.basicConfig(
        level=logging.WARNING if args.quiet else logging.INFO,
        format="%(asctime)s %(message)s",
    )
    try:
        settings = load_config(args.config)
    except ConfigError as error:
        print(f"sipral-agents: {error}", file=sys.stderr)
        return 2
    if args.check:
        for account in settings.accounts:
            agent = settings.agents[account.agent]
            target = agent.options["uri"] if agent.service == "sip" else agent.service
            print(f"{account.aor} -> {agent.name} ({target})")
        return 0
    if args.dial is not None:
        try:
            outcome = asyncio.run(_dial_once(settings, args.caller, args.dial))
        except ConfigError as error:
            print(f"sipral-agents: {error}", file=sys.stderr)
            return 2
        print(outcome)
        return 0
    try:
        with contextlib.suppress(KeyboardInterrupt):
            asyncio.run(_serve(settings))
    except ConfigError as error:
        print(f"sipral-agents: {error}", file=sys.stderr)
        return 2
    return 0


async def _serve(settings) -> None:
    """Serve until SIGTERM or SIGINT, then stop cleanly: the calls up get
    ``drain_seconds`` to end, and a second signal stops at once."""
    bridge = Bridge(settings)
    serving = asyncio.create_task(bridge.serve())
    loop = asyncio.get_running_loop()
    signals = 0

    def stop() -> None:
        nonlocal signals
        signals += 1
        if signals == 1:
            asyncio.ensure_future(bridge.stop())
        else:
            serving.cancel()

    for number in (signal.SIGTERM, signal.SIGINT):
        with contextlib.suppress(NotImplementedError):
            # Windows' loop takes no signal handlers; Ctrl-C still ends it
            loop.add_signal_handler(number, stop)
    with contextlib.suppress(asyncio.CancelledError):
        await serving


async def _dial_once(settings, caller: str, target: str) -> str:
    bridge = Bridge(settings)
    try:
        return await bridge.dial(caller, target)
    finally:
        if bridge.stack is not None:
            bridge.stack.close()


if __name__ == "__main__":
    sys.exit(main())
