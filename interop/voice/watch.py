#!/usr/bin/env python3
# SPDX-License-Identifier: AGPL-3.0-only OR LicenseRef-Sipral-Commercial
# Copyright (c) 2026 Sipral
"""When a client played what it recorded.

Every client the voice lab measures writes what it hears to a file while the
call is up, and a file says what was played but not when. This watches the
file grow: each time the kernel reports a write (inotify), it notes the
instant and the file's length, so every sample in the file can be given the
instant it was written by, on CLOCK_MONOTONIC, the clock the link's own log
(interop/voice/shaper.py) is kept on. The two together are how long a word
took from the network to the ear.

    watch.py FOLDER NAME LOG

It waits for FOLDER/NAME to appear, follows it until told to stop (SIGTERM),
and then writes one line per write to LOG: nanoseconds, bytes. Standard
library only; inotify is asked for through the C library, which has no
wrapper in it.
"""

import ctypes
import os
import select
import signal
import struct
import sys
import time

IN_MODIFY = 0x002
IN_CREATE = 0x100
IN_MOVED_TO = 0x080
EVENT = struct.Struct("iIII")


def main(folder, name, log):
    libc = ctypes.CDLL(None, use_errno=True)
    notifier = libc.inotify_init1(os.O_NONBLOCK)
    if notifier < 0:
        raise OSError(ctypes.get_errno(), "inotify_init1")
    watching = libc.inotify_add_watch(
        notifier, os.fsencode(folder), IN_MODIFY | IN_CREATE | IN_MOVED_TO)
    if watching < 0:
        raise OSError(ctypes.get_errno(), f"inotify_add_watch {folder}")
    path = os.path.join(folder, name)
    wanted = os.fsencode(name)
    stopping = []
    signal.signal(signal.SIGTERM, lambda *_: stopping.append(True))
    signal.signal(signal.SIGINT, lambda *_: stopping.append(True))
    rows = []
    last = -1
    print("watching", flush=True)
    while not stopping:
        try:
            readable, _, _ = select.select([notifier], [], [], 0.2)
        except InterruptedError:
            continue
        if not readable:
            continue
        now = time.monotonic_ns()
        try:
            data = os.read(notifier, 65536)
        except BlockingIOError:
            continue
        ours = False
        at = 0
        while at + EVENT.size <= len(data):
            _, _, _, length = EVENT.unpack_from(data, at)
            entry = data[at + EVENT.size:at + EVENT.size + length].rstrip(b"\0")
            ours = ours or entry == wanted
            at += EVENT.size + length
        if not ours:
            continue
        try:
            size = os.stat(path).st_size
        except FileNotFoundError:
            continue
        # a header rewritten in place is a write that adds nothing
        if size != last:
            rows.append((now, size))
            last = size
    with open(log, "w", encoding="ascii") as out:
        for now, size in rows:
            out.write(f"{now} {size}\n")
    return 0


if __name__ == "__main__":
    if len(sys.argv) != 4:
        print(__doc__, file=sys.stderr)
        sys.exit(2)
    sys.exit(main(*sys.argv[1:]))
