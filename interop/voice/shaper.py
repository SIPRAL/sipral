#!/usr/bin/env python3
# SPDX-License-Identifier: AGPL-3.0-only OR LicenseRef-Sipral-Commercial
# Copyright (c) 2026 Sipral
"""The voice lab's link: a bad network that is the same network for everybody.

`tc netem` draws a packet's fate when the packet arrives, so two calls over
one profile lose different packets, and its `seed` does not change that: the
draws are spent on every packet that crosses the interface, an ARP reply or
an RTCP report included, so the same seed gives the same pattern a few
packets further on, on other words of the same sentence. A comparison of two
clients over such a link compares their luck first.

Here the fate of every audio packet is written down before the call: packet
number N of a stream is lost, or held for so many milliseconds, whoever is
receiving it. The list is drawn from a description of the link and a seed
(`draw`), with nothing but `random.Random.random`, whose sequence Python
keeps from one version to the next, so a seed names one list for good.

The packets come from the kernel: an `nftables` rule in the network namespace
the client runs in sends each UDP datagram to and from the far end to a queue
(nfnetlink_queue), and this process answers each with a verdict, at once or
when its delay is over. Nothing about the call changes -- no address in the
SDP, no relay -- so any client can be put behind it. The protocol is spoken
from the standard library alone, over a netlink socket.

    shaper.py run  --spec "delay 40ms 15ms loss gemodel 4% 40% 60% 2%" \
                   --seed 7 --queue-in 10 --queue-out 11 --log FILE
    shaper.py list --spec "..." --seed 7 [--direction in] [--count 500]

What a description may hold, the first three as `tc netem` writes them:

    delay MEAN JITTER [distribution normal]
    loss P%   |   loss gemodel P% R% 1-H% 1-K%
    reorder P% [CORRELATION%]
    outage AT LENGTH         nothing passes from AT for LENGTH
    hold AT LENGTH           everything from AT is held for LENGTH and then
                             delivered at once: one hiccup, and what a
                             receiver does with its delay after it
    stall EVERY MIN MAX      about once in EVERY the link holds everything
                             for between MIN and MAX and then delivers it at
                             once: a Wi-Fi station that waited for the air
    burst EVERY MIN MAX      about once in EVERY, everything for between MIN
                             and MAX is lost
    every LENGTH: A | B      the link is one of the descriptions A, B, ...
                             for LENGTH, then another, in an order the seed
                             draws: a call carried from one network to the
                             next

A packet's place in the list is its sequence number counted from the first
packet of its stream, taken as one packet every twenty milliseconds for the
events that are written in time. What is not RTP -- RTCP, STUN, DTLS -- is
never lost and waits the mean delay.

A stream of video has no such place: a picture is as many packets as it
takes, and one that went missing goes again under its own number. With
`--video PT[,PT...]` the packets of those payload types are walked over the
link one by one as they come (`Walk`), at the time they come: the same
outages, stalls and bursts as the audio beside them, and losses and delays of
their own, so the audio's list is the same with a picture beside it or
without. A seed then names the odds of a picture and not each packet of it.

`run` writes one line per packet to its log when it ends: direction, kind,
SSRC, sequence number, timestamp, place, arrival, the instant it was let go
(-1 for a packet lost) and how late past that the verdict left, a checksum of
the payload. Instants are CLOCK_MONOTONIC nanoseconds, the clock every
container on the host shares. With `--payloads FILE` it also keeps what each
RTP packet carried -- direction, place, the payload in hexadecimal -- for
the checks that need the sound that was on the wire.
"""

import argparse
import gc
import heapq
import json
import math
import os
import random
import select
import signal
import socket
import statistics
import struct
import sys
import time
import zlib

PACKET_MS = 20.0

NETLINK_NETFILTER = 12
SOL_NETLINK = 270
NETLINK_NO_ENOBUFS = 5
SO_RCVBUFFORCE = 33
NFNL_SUBSYS_QUEUE = 3
NFQNL_MSG_PACKET, NFQNL_MSG_VERDICT, NFQNL_MSG_CONFIG = 0, 1, 2
NFQA_PACKET_HDR, NFQA_VERDICT_HDR, NFQA_PAYLOAD = 1, 2, 10
NFQA_CFG_CMD, NFQA_CFG_PARAMS, NFQA_CFG_QUEUE_MAXLEN = 1, 2, 3
NFQNL_CFG_CMD_BIND, NFQNL_CFG_CMD_UNBIND = 1, 2
NFQNL_COPY_PACKET = 2
NF_DROP, NF_ACCEPT = 0, 1
NLM_F_REQUEST, NLM_F_ACK = 1, 4
NLMSG_ERROR = 2


class SpecError(ValueError):
    """A link description that cannot be read."""


def _milliseconds(word):
    for suffix, scale in (("ms", 1.0), ("us", 0.001), ("s", 1000.0)):
        if word.endswith(suffix):
            return float(word[: -len(suffix)]) * scale
    return float(word)


def _share(word):
    if not word.endswith("%"):
        raise SpecError(f"{word!r}: a percentage ends in %")
    return float(word[:-1]) / 100.0


def parse(text):
    """A link description as a dictionary of what it asks for."""
    if text.split()[:1] == ["every"]:
        return _parse_turns(text)
    words = text.split()
    spec = {
        "delay": 0.0, "jitter": 0.0, "normal": False, "loss": None,
        "reorder": None, "outages": [], "holds": [], "stalls": None, "bursts": None,
        "turns": None,
    }
    at = 0

    def take(count):
        nonlocal at
        if at + count > len(words):
            raise SpecError(f"{text!r} ends in the middle of {words[at - 1]!r}")
        taken = words[at:at + count]
        at += count
        return taken

    def follows(convert):
        """The next word, if there is one and it reads as `convert` wants."""
        nonlocal at
        if at < len(words):
            try:
                value = convert(words[at])
            except ValueError:
                return None
            at += 1
            return value
        return None

    try:
        while at < len(words):
            (word,) = take(1)
            if word == "delay":
                spec["delay"] = _milliseconds(take(1)[0])
                jitter = follows(_milliseconds)
                spec["jitter"] = jitter or 0.0
                if words[at:at + 2] == ["distribution", "normal"]:
                    spec["normal"] = True
                    at += 2
                elif words[at:at + 1] == ["distribution"]:
                    raise SpecError("the only distribution drawn here is normal")
            elif word == "loss":
                if words[at:at + 1] == ["gemodel"]:
                    at += 1
                    enter, leave, bad, good = (_share(each) for each in take(4))
                    spec["loss"] = ("gemodel", enter, leave, bad, good)
                else:
                    spec["loss"] = ("independent", _share(take(1)[0]))
            elif word == "reorder":
                share = _share(take(1)[0])
                spec["reorder"] = (share, follows(_share) or 0.0)
            elif word in ("outage", "hold"):
                start, length = (_milliseconds(each) for each in take(2))
                spec["outages" if word == "outage" else "holds"].append((start, length))
            elif word in ("stall", "burst"):
                every, least, most = (_milliseconds(each) for each in take(3))
                if every <= 0 or least > most:
                    raise SpecError(f"{word} wants EVERY above zero and MIN no more than MAX")
                spec["stalls" if word == "stall" else "bursts"] = (every, least, most)
            else:
                raise SpecError(f"{word!r} is not something a link description holds")
    except ValueError as error:
        if isinstance(error, SpecError):
            raise
        raise SpecError(f"{text!r}: {error}") from error
    return spec


def _parse_turns(text):
    """`every LENGTH: A | B | ...`: the links a call is carried through."""
    head, colon, rest = text.partition(":")
    words = head.split()
    if not colon or len(words) != 2:
        raise SpecError(f"{text!r}: every LENGTH: A | B | ...")
    try:
        length = _milliseconds(words[1])
    except ValueError as error:
        raise SpecError(f"{text!r}: {error}") from error
    if length < PACKET_MS:
        raise SpecError(f"{text!r}: a link lasts a packet at least")
    links = [parse(each) for each in rest.split("|")]
    if any(link["turns"] is not None for link in links):
        raise SpecError(f"{text!r}: the links of a call that changes link do not change link themselves")
    spec = parse("")
    # what is not audio waits what the links make an audio packet wait between them
    spec["delay"] = statistics.fmean(link["delay"] for link in links)
    spec["turns"] = (length, links)
    return spec


def _draw_turns(spec, seed, direction, count):
    """The fates of a call carried from link to link. Which link comes next
    is the call's, so both directions change together; never the same one
    twice in a row when there is another to go to."""
    length, links = spec["turns"]
    each = max(1, round(length / PACKET_MS))
    order = random.Random(f"{seed}/turns")
    fates = []
    turn = 0
    last = None
    while len(fates) < count:
        others = [index for index in range(len(links)) if index != last] or [0]
        last = others[int(order.random() * len(others))]
        fates.extend(draw(links[last], f"{seed}/turn{turn}", direction, each))
        turn += 1
    return fates[:count]


def turns(spec, seed, count):
    """Which link each stretch of the first `count` packets crosses: the
    places of [`parse`]'s list, one per stretch."""
    if spec["turns"] is None:
        return []
    length, links = spec["turns"]
    each = max(1, round(length / PACKET_MS))
    order = random.Random(f"{seed}/turns")
    places = []
    last = None
    for _ in range(0, count, each):
        others = [index for index in range(len(links)) if index != last] or [0]
        last = others[int(order.random() * len(others))]
        places.append(last)
    return places


def _events(rng, shape, span_ms):
    """Windows `(start, length)` over `span_ms`, their starts a Poisson
    process and their lengths uniform, for a stall or a burst."""
    if shape is None:
        return []
    every, least, most = shape
    windows = []
    at = 0.0
    while True:
        # the wait to the next event of a Poisson process, by inversion
        at += -every * math.log1p(-rng.random())
        if at >= span_ms:
            return windows
        length = least + (most - least) * rng.random()
        windows.append((at, length))
        at += length


class Walk:
    """A stream on its way over the link: the fate of each packet in turn, at
    the milliseconds into the call it is handed.

    Outages, stalls and bursts belong to the link, so every stream of a call
    meets the same ones; the loss and the delay of each packet are drawn
    apart for each direction and for each `stream`.
    """

    def __init__(self, spec, seed, direction, span_ms, stream=""):
        link = random.Random(f"{seed}/link")
        self.spec = spec
        self.stalls = _events(link, spec["stalls"], span_ms) + spec["holds"]
        bursts = _events(link, spec["bursts"], span_ms)
        self.silences = sorted(spec["outages"] + bursts)
        self.rng = random.Random(f"{seed}/{direction}{stream}")
        self.normal = statistics.NormalDist()
        self.in_bad = False
        self.jumped = False

    def step(self, when):
        """`(lost, delay_ms)` of the next packet, sent at `when`."""
        spec, rng = self.spec, self.rng
        lost = False
        loss = spec["loss"]
        if loss is not None and loss[0] == "independent":
            lost = rng.random() < loss[1]
        elif loss is not None:
            _, enter, leave, bad, good = loss
            lost = rng.random() < (bad if self.in_bad else good)
            moved = rng.random()
            self.in_bad = (moved >= leave) if self.in_bad else (moved < enter)

        delay = spec["delay"]
        if spec["jitter"] > 0.0:
            uniform = rng.random()
            if spec["normal"]:
                # the open interval the inverse wants
                delay += spec["jitter"] * self.normal.inv_cdf(min(max(uniform, 1e-12), 1 - 1e-12))
            else:
                delay += spec["jitter"] * (2.0 * uniform - 1.0)
        if spec["reorder"] is not None:
            share, correlation = spec["reorder"]
            # a packet does what the one before it did as often as the
            # correlation says, and is drawn afresh otherwise: the share
            # stays the share, and the packets that jump the queue come in
            # clumps
            again = rng.random() < correlation
            fresh = rng.random() < share
            self.jumped = self.jumped if again else fresh
            if self.jumped:
                delay = 0.0
        delay = max(delay, 0.0)

        for start, length in self.stalls:
            if start <= when < start + length:
                delay += start + length - when
        for start, length in self.silences:
            if start <= when < start + length:
                lost = True
        return lost, delay


def draw(spec, seed, direction, count):
    """The fate of the first `count` packets of a stream of audio: a list of
    `(lost, delay_ms)`."""
    if spec["turns"] is not None:
        return _draw_turns(spec, seed, direction, count)
    walk = Walk(spec, seed, direction, count * PACKET_MS)
    return [walk.step(place * PACKET_MS) for place in range(count)]


def _attribute(kind, data):
    length = 4 + len(data)
    return struct.pack("=HH", length, kind) + data + b"\0" * (-length % 4)


def _message(kind, queue, attributes, sequence=0, ack=False):
    body = struct.pack("=BB", socket.AF_UNSPEC, 0) + struct.pack("!H", queue) + attributes
    flags = NLM_F_REQUEST | (NLM_F_ACK if ack else 0)
    return struct.pack("=IHHII", 16 + len(body), (NFNL_SUBSYS_QUEUE << 8) | kind,
                       flags, sequence, 0) + body


def _messages(data):
    """Every netlink message in one read: `(type, queue, attributes)`."""
    at = 0
    while at + 16 <= len(data):
        length, kind, _flags, _sequence, _port = struct.unpack_from("=IHHII", data, at)
        if length < 16 or at + length > len(data):
            return
        body = data[at + 16:at + length]
        at += (length + 3) & ~3
        if kind == NLMSG_ERROR:
            yield kind, struct.unpack_from("=i", body)[0], {}
            continue
        if len(body) < 4:
            continue
        queue = struct.unpack_from("!H", body, 2)[0]
        attributes = {}
        place = 4
        while place + 4 <= len(body):
            size, name = struct.unpack_from("=HH", body, place)
            if size < 4:
                break
            attributes[name & 0x3FFF] = body[place + 4:place + size]
            place += (size + 3) & ~3
        yield kind, queue, attributes


class Queues:
    """The netlink socket two queues are answered on."""

    def __init__(self, numbers, copy_bytes=2048, hold=4096):
        self.socket = socket.socket(socket.AF_NETLINK, socket.SOCK_RAW, NETLINK_NETFILTER)
        self.socket.bind((0, 0))
        try:
            self.socket.setsockopt(socket.SOL_SOCKET, SO_RCVBUFFORCE, 8 << 20)
        except OSError:
            self.socket.setsockopt(socket.SOL_SOCKET, socket.SO_RCVBUF, 8 << 20)
        # a full buffer costs packets either way; without this it also costs
        # an error on every read after
        self.socket.setsockopt(SOL_NETLINK, NETLINK_NO_ENOBUFS, 1)
        self.numbers = list(numbers)
        sequence = 0
        for number in self.numbers:
            for attributes in (
                _attribute(NFQA_CFG_CMD, struct.pack("!BxH", NFQNL_CFG_CMD_BIND, 0)),
                _attribute(NFQA_CFG_PARAMS, struct.pack("!IB", copy_bytes, NFQNL_COPY_PACKET)),
                _attribute(NFQA_CFG_QUEUE_MAXLEN, struct.pack("!I", hold)),
            ):
                sequence += 1
                self.socket.send(_message(NFQNL_MSG_CONFIG, number, attributes, sequence, True))
                self._acknowledged(number)

    def _acknowledged(self, number):
        while True:
            for kind, value, _ in _messages(self.socket.recv(65536)):
                if kind != NLMSG_ERROR:
                    continue
                if value != 0:
                    raise OSError(-value, f"the kernel refused queue {number}")
                return

    def read(self):
        return _messages(self.socket.recv(1 << 20))

    def verdict(self, queue, packet, accept):
        header = struct.pack("!II", NF_ACCEPT if accept else NF_DROP, packet)
        self.socket.send(_message(NFQNL_MSG_VERDICT, queue, _attribute(NFQA_VERDICT_HDR, header)))

    def close(self):
        for number in self.numbers:
            command = struct.pack("!BxH", NFQNL_CFG_CMD_UNBIND, 0)
            try:
                self.socket.send(_message(NFQNL_MSG_CONFIG, number,
                                          _attribute(NFQA_CFG_CMD, command)))
            except OSError:
                pass
        self.socket.close()


def udp_payload(packet):
    """The payload of an IPv4 UDP datagram, or `None` for anything else."""
    if len(packet) < 28 or packet[0] >> 4 != 4 or packet[9] != 17:
        return None
    header = (packet[0] & 15) * 4
    # a later fragment has no UDP header to read
    if struct.unpack_from("!H", packet, 6)[0] & 0x1FFF:
        return None
    return packet[header + 8:]


def classify(payload, video=frozenset()):
    """`("rtp", ssrc, sequence, timestamp)` for an RTP packet, `"video"` in
    place of `"rtp"` for one of those payload types, and the kind
    alone for what shares its port (RFC 7983's first octet, RFC 5761's
    payload types)."""
    if len(payload) >= 12 and payload[0] >> 6 == 2:
        if 72 <= (payload[1] & 0x7F) <= 76:
            return ("rtcp",)
        sequence, timestamp, ssrc = struct.unpack_from("!HII", payload, 2)
        kind = "video" if payload[1] & 0x7F in video else "rtp"
        return (kind, ssrc, sequence, timestamp)
    if payload and payload[0] < 4:
        return ("stun",)
    if payload and 20 <= payload[0] < 64:
        return ("dtls",)
    return ("other",)


class Link:
    """The fates of one call, both directions, and what was done with every
    packet."""

    def __init__(self, spec, seed, count, video=()):
        if video and spec["turns"] is not None:
            raise SpecError("a picture is not carried from link to link")
        self.spec = spec
        self.video = frozenset(video)
        self.walks = {name: Walk(spec, seed, name, count * PACKET_MS, "/video")
                      for name in ("in", "out")} if video else {}
        self.started = {}
        self.fates = {name: draw(spec, seed, name, count) for name in ("in", "out")}
        self.first = {}
        self.rows = []
        self.late_ns = 0
        self.first_in_line = False
        self.counts = {name: {"rtp": 0, "lost": 0, "other": 0} for name in ("in", "out")}
        if video:
            for counts in self.counts.values():
                counts.update({"video": 0, "video_lost": 0})

    def fate(self, direction, payload, arrived=0):
        """`(lost, delay_ns, row)` for one datagram that came at `arrived`."""
        kind = classify(payload, self.video)
        counts = self.counts[direction]
        if kind[0] in ("rtp", "video"):
            self.started.setdefault(direction, arrived)
        if kind[0] == "video":
            lost, delay = self.walks[direction].step((arrived - self.started[direction]) / 1e6)
            row = [direction, *kind, counts["video"]]
            counts["video"] += 1
            counts["video_lost"] += lost
            return lost, int(delay * 1e6), row
        if kind[0] != "rtp":
            counts["other"] += 1
            return False, int(self.spec["delay"] * 1e6), [direction, kind[0], 0, 0, 0, -1]
        _, ssrc, sequence, timestamp = kind
        first = self.first.setdefault((direction, ssrc), sequence)
        place = (sequence - first) & 0xFFFF
        fates = self.fates[direction]
        # a packet from before the first one seen, or from past the end of
        # the list, crosses a link that does nothing
        lost, delay = fates[place] if place < len(fates) else (False, 0.0)
        counts["rtp"] += 1
        counts["lost"] += lost
        return lost, int(delay * 1e6), [direction, "rtp", ssrc, sequence, timestamp, place]


def run(arguments):
    spec = parse(arguments.spec)
    link = Link(spec, arguments.seed, arguments.count, arguments.video)
    queues = Queues([arguments.queue_in, arguments.queue_out])
    directions = {arguments.queue_in: "in", arguments.queue_out: "out"}
    stopping = []
    signal.signal(signal.SIGTERM, lambda *_: stopping.append(True))
    signal.signal(signal.SIGINT, lambda *_: stopping.append(True))
    held = []
    kept = []
    order = 0
    # A verdict is due at an instant, and two things kept a few in ten
    # thousand some milliseconds past it: the collector, which has nothing to
    # find here, and a processor given to somebody else first. The second is
    # asked for only where the container may ask (CAP_SYS_NICE).
    gc.disable()
    try:
        os.sched_setscheduler(0, os.SCHED_FIFO, os.sched_param(1))
        link.first_in_line = True
    except (OSError, AttributeError):
        link.first_in_line = False
    print("shaping", flush=True)
    while not stopping:
        wait = 0.2
        if held:
            wait = min(wait, max(0.0, (held[0][0] - time.monotonic_ns()) / 1e9))
        try:
            readable, _, _ = select.select([queues.socket], [], [], wait)
        except InterruptedError:
            continue
        if readable:
            arrived = time.monotonic_ns()
            for kind, queue, attributes in queues.read():
                if kind != (NFNL_SUBSYS_QUEUE << 8) | NFQNL_MSG_PACKET:
                    continue
                header = attributes.get(NFQA_PACKET_HDR)
                if header is None or queue not in directions:
                    continue
                packet = struct.unpack_from("!I", header)[0]
                payload = udp_payload(attributes.get(NFQA_PAYLOAD, b""))
                if payload is None:
                    queues.verdict(queue, packet, True)
                    continue
                lost, delay, row = link.fate(directions[queue], payload, arrived)
                row += [arrived, -1, 0, len(payload), zlib.crc32(payload[12:])]
                link.rows.append(row)
                if arguments.payloads and row[1] == "rtp":
                    kept.append((row[0], row[5], payload[12:]))
                if lost:
                    queues.verdict(queue, packet, False)
                elif delay == 0:
                    queues.verdict(queue, packet, True)
                    row[7] = arrived
                else:
                    order += 1
                    row[7] = arrived + delay
                    heapq.heappush(held, (arrived + delay, order, queue, packet, row))
        now = time.monotonic_ns()
        while held and held[0][0] <= now:
            due, _, queue, packet, row = heapq.heappop(held)
            queues.verdict(queue, packet, True)
            now = time.monotonic_ns()
            row[8] = now - due
            link.late_ns = max(link.late_ns, now - due)
    for _, _, queue, packet, _ in held:
        queues.verdict(queue, packet, True)
    queues.close()
    with open(arguments.log, "w", encoding="ascii") as log:
        log.write("# " + json.dumps({
            "spec": arguments.spec, "seed": arguments.seed,
            "latest_verdict_ms": link.late_ns / 1e6, "counts": link.counts,
            "first_in_line": link.first_in_line,
        }) + "\n")
        for row in link.rows:
            log.write(" ".join(str(each) for each in row) + "\n")
    if arguments.payloads:
        with open(arguments.payloads, "w", encoding="ascii") as out:
            for direction, place, payload in kept:
                out.write(f"{direction} {place} {payload.hex()}\n")
    return 0


def listing(arguments):
    spec = parse(arguments.spec)
    fates = draw(spec, arguments.seed, arguments.direction, arguments.count)
    for place, (lost, delay) in enumerate(fates):
        print(place, "lost" if lost else f"{delay:.3f}")
    return 0


def main(argv):
    parser = argparse.ArgumentParser(description=__doc__.split("\n", 1)[0])
    commands = parser.add_subparsers(dest="command", required=True)
    for name in ("run", "list"):
        command = commands.add_parser(name)
        command.add_argument("--spec", required=True)
        command.add_argument("--seed", type=int, required=True)
        command.add_argument("--count", type=int, default=3000,
                             help="how many packets of a stream the list covers")
    commands.choices["run"].add_argument("--queue-in", type=int, required=True)
    commands.choices["run"].add_argument("--queue-out", type=int, required=True)
    commands.choices["run"].add_argument("--log", required=True)
    commands.choices["run"].add_argument(
        "--video", type=lambda text: [int(each) for each in text.split(",")], default=[],
        metavar="PT[,PT...]", help="the payload types that are pictures")
    commands.choices["run"].add_argument(
        "--payloads", help="also keep what every RTP packet carried, in this file")
    commands.choices["list"].add_argument("--direction", choices=("in", "out"), default="in")
    arguments = parser.parse_args(argv)
    try:
        return run(arguments) if arguments.command == "run" else listing(arguments)
    except SpecError as error:
        print(error, file=sys.stderr)
        return 2


if __name__ == "__main__":
    sys.exit(main(sys.argv[1:]))
