#!/usr/bin/env python3
# SPDX-License-Identifier: AGPL-3.0-only OR LicenseRef-Sipral-Commercial
# Copyright (c) 2026 Sipral
"""What a call recorded by interop/voice/lab.py is worth: a score for how it
sounds, and the time a word took from the network to the ear.

    score.py score WORK [--jobs N] [--again]
    score.py table WORK [--against CLIENT]

**The score** is ViSQOL's (v3.3.3, speech mode, its MOS-LQO): the recording
against what the far end played. For a G.711 call that is what a receiver
that lost nothing would have played, the far end's own mu-law file decoded,
and both it and the recording are taken down to 8 kHz and up again the same
way, so what is scored is the receiving and not a codec's bandwidth or one
client's resampler; `mos_wide` beside it is the same recording against the
sample as it was before any codec. ViSQOL wants both at 16 kHz and lined up,
so the recording is cut where the sample starts in it. What ViSQOL gives a
sample against itself is not one number for every sample, so that ceiling is
measured too (`ceilings.json`).

**The delay** ViSQOL does not see, and a client can buy a better score with
it: a buffer deep enough hides every late packet. It is measured from two
logs. The link (shaper.py) notes the instant each packet reached it, and a
packet holds twenty milliseconds of the sample at a known place; the watcher
(watch.py) notes the instant each write to the recording was made. Where in
the recording each third of a second of the sample is found, by correlation,
gives the two instants to subtract: from a word reaching the bad link to the
client handing it to the earpiece, the link's own delay included.

**The instant a sample was handed over** is read from the writes, and a
client writes a frame at a time or through a buffer of some kilobytes. A
write is made when a frame is handed over, and holds at most that frame's
end: the instant of a write less the length written by then is never later
than the recording's clock and at most one frame earlier. One write of whole
frames says exactly where the clock is, a frame after that difference; a
buffer's writes cut frames at changing places, and over a second or so the
differences fill the frame, which brackets the clock from both sides.
`clock_ms` is half of what the bracket leaves open.

With `--payloads` kept by the link, a client that sends back what it hears
is also timed on the wire alone, from a packet in to the packet out that
carries the same sound (`echo_ms`): a check of the above that reads no file.

Needs numpy and scipy, and for `score` ViSQOL's binary and model at /visqol;
interop/voice/lab.py runs it in an image that has them.
"""

import argparse
import json
import math
import multiprocessing
import os
import pathlib
import struct
import subprocess
import sys
import zlib

import numpy as np
from scipy import signal

RATE = 16000
FRAME_S = 0.020
WINDOW = int(0.320 * RATE)
HOP = int(0.160 * RATE)
# how far from where the whole recording lines up a window is looked for
EARLY = int(0.300 * RATE)
LATE = int(1.500 * RATE)
FOUND = 0.5
QUIET_DB = -45.0
# the writes either side of a sample that say where the clock was for it
CLOCK_SPAN_S = 1.6
MODEL = "/visqol/model/lattice_tcditugenmeetpackhref_ls2_nl60_lr12_bs2048_learn.005_ep2400_train1_7_raw.tflite"


def read_wav(path):
    """`(rate, samples, data_offset, width)` of a sixteen-bit WAV file, one
    whose header was never finished included: the first channel's samples,
    and the octets one instant takes in the file."""
    data = pathlib.Path(path).read_bytes()
    if data[:4] != b"RIFF" or data[8:12] != b"WAVE":
        raise ValueError(f"{path}: not a WAV file")
    at = 12
    rate = channels = None
    while at + 8 <= len(data):
        name = data[at:at + 4]
        length = struct.unpack_from("<I", data, at + 4)[0]
        body = at + 8
        if name == b"fmt ":
            kind, channels, rate = struct.unpack_from("<HHI", data, body)
            bits = struct.unpack_from("<H", data, body + 14)[0]
            if kind not in (1, 0xFFFE) or bits != 16:
                raise ValueError(f"{path}: not sixteen-bit PCM")
        elif name == b"data":
            # a length of zero, or one past the end, is a file being written
            end = body + length if 0 < length <= len(data) - body else len(data)
            samples = np.frombuffer(data[body:end - (end - body) % 2], dtype="<i2")
            if channels and channels > 1:
                samples = samples.reshape(-1, channels)[:, 0]
            return rate, samples.astype(np.float64), body, 2 * (channels or 1)
        at = body + length + (length & 1)
    raise ValueError(f"{path}: no samples")


def write_wav(path, samples):
    clipped = np.clip(np.round(samples), -32768, 32767).astype("<i2").tobytes()
    header = b"RIFF" + struct.pack("<I", 36 + len(clipped)) + b"WAVEfmt " + struct.pack(
        "<IHHIIHH", 16, 1, 1, RATE, RATE * 2, 2, 16) + b"data" + struct.pack("<I", len(clipped))
    pathlib.Path(path).write_bytes(header + clipped)


def resample(samples, rate, wanted):
    if rate == wanted or len(samples) == 0:
        return samples
    common = math.gcd(rate, wanted)
    return signal.resample_poly(samples, wanted // common, rate // common)


def mu_law(octets):
    """G.711 mu-law octets as linear samples (Recommendation G.711, table 2:
    the octet inverted is a sign, a three-bit segment and a four-bit step)."""
    code = ~np.frombuffer(octets, dtype=np.uint8) & 0xFF
    segment = (code >> 4) & 7
    step = code & 0x0F
    size = (((step.astype(np.int32) << 3) + 0x84) << segment) - 0x84
    return np.where(code & 0x80, -size, size).astype(np.float64)


def through_narrowband(samples, rate):
    """What is left of a recording in the band a G.711 call has, at 16 kHz."""
    return resample(resample(samples, rate, 8000), 8000, RATE)


def whole_lag(reference, heard):
    """Where in `heard` the reference starts, taking the recording whole."""
    if len(heard) == 0:
        return 0
    across = signal.correlate(heard, reference, mode="full", method="fft")
    return int(np.argmax(across)) - (len(reference) - 1)


def window_lags(reference, heard, lag):
    """For each window of the reference loud enough to be speech: where it
    is in the recording, and how alike the two are there (1 is the same)."""
    floor = 32768.0 * 10 ** (QUIET_DB / 20.0)
    found = []
    for start in range(0, len(reference) - WINDOW + 1, HOP):
        piece = reference[start:start + WINDOW]
        power = float(np.sqrt(np.mean(piece * piece)))
        if power < floor:
            continue
        first = max(start + lag - EARLY, 0)
        stretch = heard[first:max(start + lag + LATE + WINDOW, 0)]
        if len(stretch) < WINDOW:
            found.append((start, None, 0.0))
            continue
        across = signal.correlate(stretch, piece, mode="valid", method="fft")
        # the energy of the recording under each place the window is laid
        squares = np.concatenate(([0.0], np.cumsum(stretch * stretch)))
        under = np.sqrt(np.maximum(squares[WINDOW:] - squares[:-WINDOW], 1e-9))
        alike = across / (under * power * math.sqrt(WINDOW))
        best = int(np.argmax(alike))
        found.append((start, first + best, float(alike[best])))
    return found


class Earpiece:
    """The instant each sample of a recording was handed over, from the
    instants its file was written to (see the module's notes), or from the
    instants the client itself marked."""

    def __init__(self, lengths, behind, frame_s):
        self.lengths = np.array(lengths)
        self.behind = np.array(behind)
        self.frame_s = frame_s

    @classmethod
    def from_writes(cls, rows, rate, data_offset, width=2, frame_s=FRAME_S):
        """From `(instant_ns, size)` of each write to the recording."""
        written = []
        for when, size in rows:
            length = (size - data_offset) / (rate * width)
            if written and length < written[-1][1]:
                written = []  # the file was started over
            if length > 0:
                written.append((when / 1e9, length, size))
        steps = [after[2] - before[2] for before, after in zip(written, written[1:])]
        # a writer that keeps a buffer empties what is left of it when it
        # closes the file: that write is the closing, not a frame
        if len(steps) >= 3 and steps[-1] != sorted(steps[:-1])[len(steps[:-1]) // 2]:
            written.pop()
        return cls([each[1] for each in written], [each[0] - each[1] for each in written],
                   frame_s)

    @classmethod
    def from_marks(cls, rows, rate):
        """From `(instant_ns, sample)`: the sound from that sample of the
        recording on was asked for at that instant. A client that says so
        itself (interop/voice/chrome/) is never earlier than that, and late
        by what its thread was kept waiting."""
        return cls([sample / rate for _, sample in rows],
                   [when / 1e9 - sample / rate for when, sample in rows], 0.0)

    @classmethod
    def of_run(cls, folder, rate, data_offset, width):
        def rows(name):
            return [tuple(int(word) for word in line.split())
                    for line in (folder / name).read_text().splitlines()]
        if (folder / "ear.log").exists():
            return cls.from_marks(rows("ear.log"), rate)
        return cls.from_writes(rows("watch.log"), rate, data_offset, width)

    def clock(self, place_s):
        """`(zero, open)`: the instant the recording's first sample was, or
        would have been, handed over as the writes around `place_s` tell it,
        and how far either side of that it may be; `None` past the last."""
        if len(self.lengths) == 0 or place_s > self.lengths[-1]:
            return None
        near = np.abs(self.lengths - place_s) <= CLOCK_SPAN_S
        if not near.any():
            near[int(np.searchsorted(self.lengths, place_s))] = True
        behind = self.behind[near]
        # never later than the clock, and a frame after the earliest it is
        highest = float(behind.min()) + self.frame_s
        lowest = float(behind.max())
        if float(np.median(behind)) - float(behind.min()) < 0.0015 or lowest > highest:
            # whole frames, written as they are handed over (a late write or
            # two aside): the frame ends where the file does
            return highest, 0.0
        return (lowest + highest) / 2, (highest - lowest) / 2

    def at(self, place_s):
        clock = self.clock(place_s)
        return None if clock is None else place_s + clock[0]


def read_link(path):
    """The far end's packets as the link saw them: `{place: arrival_s}`,
    the share of them it lost, the client's own (`[(place, sent_s)]`), and
    the link's summary."""
    arrivals = {}
    lost = total = 0
    sent = {}
    summary = {}
    fates = []
    sums = {}
    for line in pathlib.Path(path).read_text().splitlines():
        if line.startswith("#"):
            summary = json.loads(line[1:])
            continue
        words = line.split()
        direction, kind, _ssrc, _sequence, _stamp, place, arrived, due = words[:8]
        if kind != "rtp":
            continue
        if direction == "in":
            arrivals.setdefault(int(place), int(arrived) / 1e9)
            sums.setdefault(int(place), int(words[10]))
            total += 1
            lost += due == "-1"
            fates.append(f"{place}{'-' if due == '-1' else '+'}")
        else:
            sent.setdefault(int(place), int(arrived) / 1e9)
    # which packets were lost, as one number two calls can be compared by
    summary["lost_list"] = zlib.crc32(" ".join(sorted(fates)).encode())
    summary["sums"] = sums
    return arrivals, (100.0 * lost / total if total else None), sent, summary


def first_frame(octets, sums):
    """Which packet carried the first frame of a G.711 file, from the
    checksums the link kept of what each carried: the place that most of the
    frames found on the wire agree on, or `None` when none is found there
    (a call that was encrypted, or another codec's)."""
    frames = {}
    for index in range(0, len(octets) - 159, 160):
        frames.setdefault(zlib.crc32(octets[index:index + 160]), []).append(index // 160)
    # a frame of silence is like every other one of silence: only a frame
    # the file holds once says where it is
    once = {total: where[0] for total, where in frames.items() if len(where) == 1}
    ahead = {}
    for place, total in sums.items():
        if total in once:
            ahead[place - once[total]] = ahead.get(place - once[total], 0) + 1
    if not ahead or max(ahead.values()) < 20:
        return None
    return max(ahead, key=ahead.get)


def visqol(reference, heard, folder, tag):
    ref_path = folder / f"{tag}-ref.wav"
    deg_path = folder / f"{tag}-deg.wav"
    write_wav(ref_path, reference)
    write_wav(deg_path, heard)
    done = subprocess.run(
        ["/visqol/visqol", "--reference_file", str(ref_path), "--degraded_file", str(deg_path),
         "--use_speech_mode", "--similarity_to_quality_model", MODEL],
        capture_output=True, text=True, cwd="/visqol", check=False)
    ref_path.unlink()
    deg_path.unlink()
    for line in done.stdout.splitlines():
        if line.startswith("MOS-LQO:"):
            return float(line.split()[-1])
    return None


def references(work, sample, codec):
    """`(played, wide)`: what a perfect receiver of this call plays, and the
    sample before any codec, both at 16 kHz."""
    stem = work / "speech" / f"s{sample:02d}"
    wide = read_wav(f"{stem}.wb.wav")[1]
    if codec != "g711":
        return wide, wide
    return resample(mu_law(pathlib.Path(f"{stem}.ulaw").read_bytes()), 8000, RATE), wide


def cut_at(heard, lag, length):
    cut = heard[max(lag, 0):max(lag, 0) + length]
    cut = np.concatenate((np.zeros(max(-lag, 0)), cut))[:length]
    return np.concatenate((cut, np.zeros(length - len(cut))))


def spread(result, name, values):
    result[f"{name}_ms"] = float(np.median(values))
    result[f"{name}_p10_ms"] = float(np.percentile(values, 10))
    result[f"{name}_p90_ms"] = float(np.percentile(values, 90))


def echo_delays(folder, played, arrivals, sent):
    """From a packet reaching the client to the packet it sends back with
    the same sound in it, for a G.711 call whose payloads the link kept."""
    frames = {}
    for line in (folder / "payloads.log").read_text().splitlines():
        direction, place, payload = line.split()
        if direction == "out":
            frames.setdefault(int(place), mu_law(bytes.fromhex(payload)))
    if not frames:
        return []
    back = np.zeros((max(frames) + 1) * 160)
    for place, samples in frames.items():
        back[place * 160:place * 160 + len(samples[:160])] = samples[:160]
    back = resample(back, 8000, RATE)
    per_packet = int(FRAME_S * RATE)
    delays = []
    for start, where, alike in window_lags(played, back, whole_lag(played, back)):
        said, carried = start // per_packet, (where or 0) // per_packet
        if where is None or alike < FOUND or said not in arrivals or carried not in sent:
            continue
        left = sent[carried] + (where - carried * per_packet) / RATE
        reached = arrivals[said] + (start - said * per_packet) / RATE
        delays.append((left - reached) * 1e3)
    return delays


def score_run(job):
    folder, work, again = job
    out = folder / "score.json"
    if out.exists() and not again:
        return json.loads(out.read_text())
    note = json.loads((folder / "run.json").read_text())
    result = {key: note[key] for key in ("client", "codec", "link", "seed", "sample")}
    result["pressure"] = max(
        (side.get(what) or 0.0) for side in (note["before"], note["after"])
        for what in ("cpu", "io", "memory"))
    result["again"] = bool(note.get("again"))
    try:
        if "failed" in note:
            raise ValueError(note["failed"])
        rate, heard_native, data_offset, width = read_wav(folder / "heard.wav")
        played, wide = references(work, note["sample"], note["codec"])
        if note["codec"] == "g711":
            heard = through_narrowband(heard_native, rate)
        else:
            heard = resample(heard_native, rate, RATE)
        lag = whole_lag(played, heard)
        cut = cut_at(heard, lag, len(played))
        scratch = work / "scratch"
        scratch.mkdir(exist_ok=True)
        tag = f"{os.getpid()}"
        result["mos"] = visqol(played, cut, scratch, tag)
        if note["codec"] == "g711":
            result["mos_wide"] = visqol(wide, cut, scratch, tag)
        result["heard_s"] = len(heard) / RATE
        result["lag_ms"] = lag * 1e3 / RATE

        arrivals, loss, sent, summary = read_link(folder / "shaper.log")
        result["loss_pct"] = loss
        result["link_late_ms"] = summary.get("latest_verdict_ms")
        result["lost_list"] = summary["lost_list"]
        result["packets"] = len(arrivals)
        # the packet a sample came in is the one of its place in the file,
        # counted from the packet that carried the file's first frame: the
        # first, as extensions.conf sees to, and checked where it can be
        first = None
        if note["codec"] == "g711":
            octets = (work / "speech" / f"s{note['sample']:02d}.ulaw").read_bytes()
            first = first_frame(octets, summary["sums"])
        result["first_frame_at"] = first
        if first:
            arrivals = {place - first: when for place, when in arrivals.items()}
        if len(sent) > 2:
            gaps = np.diff(np.array([sent[place] for place in sorted(sent)])) * 1e3
            result["send_gap_sd_ms"] = float(np.std(gaps))
            result["send_gap_max_ms"] = float(np.max(gaps))
        earpiece = Earpiece.of_run(folder, rate, data_offset, width)
        per_packet = int(FRAME_S * RATE)
        windows = window_lags(played, heard, lag)
        delays, places, clocks, opens, track = [], [], [], [], []
        for start, where, alike in windows:
            if where is None or alike < FOUND or start // per_packet not in arrivals:
                continue
            clock = earpiece.clock(where / RATE)
            if clock is None:
                continue
            reached = arrivals[start // per_packet] + (start % per_packet) / RATE
            delays.append((where / RATE + clock[0] - reached) * 1e3)
            track.append((round(start / RATE, 2), round(delays[-1], 1)))
            places.append((where - start) * 1e3 / RATE)
            clocks.append(clock[0] * 1e3)
            opens.append(clock[1] * 1e3)
        result["windows"] = len(windows)
        result["found"] = len(delays)
        if delays:
            spread(result, "delay", delays)
            result["delay_first_ms"] = float(delays[0])
            result["delay_last_ms"] = float(delays[-1])
            # the delay along the sample, `[seconds into it, milliseconds]`:
            # what a single figure hides of a delay that rose and came down
            result["delay_track"] = track
            # how far the client moved the sound in its recording: what its
            # buffer grew and shrank by, a stray match or two left out
            result["moved_ms"] = float(np.percentile(places, 95) - np.percentile(places, 5))
            result["clock_ms"] = float(np.median(opens))
            result["clock_moved_ms"] = float(max(clocks) - min(clocks))
        if (folder / "chrome.json").exists():
            # what the browser says of itself: the mean time a sample spent
            # in its jitter buffer, and the share of samples it made up
            said = json.loads((folder / "chrome.json").read_text())["stats"]
            if said.get("jitterBufferEmittedCount"):
                result["buffer_ms"] = 1e3 * said["jitterBufferDelay"] / said["jitterBufferEmittedCount"]
            if said.get("totalSamplesReceived"):
                result["concealed_pct"] = 100.0 * said["concealedSamples"] / said["totalSamplesReceived"]
        if (folder / "payloads.log").exists() and note["codec"] == "g711":
            echoed = echo_delays(folder, played, arrivals, sent)
            if echoed:
                spread(result, "echo", echoed)
    except (ValueError, OSError, KeyError) as error:
        result["failed"] = str(error)
    out.write_text(json.dumps(result))
    return result


def ceiling(job):
    work, sample, codec = job
    played, _ = references(work, sample, codec)
    scratch = work / "scratch"
    scratch.mkdir(exist_ok=True)
    return visqol(played, played, scratch, f"{os.getpid()}")


def runs(work):
    return sorted(path.parent for path in (work / "runs").glob("*/*/*/*/run.json"))


def score(arguments):
    work = pathlib.Path(arguments.work)
    jobs = [(folder, work, arguments.again) for folder in runs(work)]
    with multiprocessing.Pool(arguments.jobs) as pool:
        results = pool.map(score_run, jobs, chunksize=1)
        wanted = sorted({(each["sample"], "g711" if each["codec"] == "g711" else "wide")
                         for each in results})
        known = work / "ceilings.json"
        ceilings = json.loads(known.read_text()) if known.exists() else {}
        missing = [(work, sample, codec) for sample, codec in wanted
                   if f"{codec}/{sample}" not in ceilings]
        for (_, sample, codec), most in zip(missing, pool.map(ceiling, missing)):
            ceilings[f"{codec}/{sample}"] = most
        known.write_text(json.dumps(ceilings, sort_keys=True))
    failed = [each for each in results if "failed" in each]
    print(f"{len(results) - len(failed)} recordings scored, {len(failed)} could not be")
    for each in failed[:20]:
        print(f"  {each['client']} {each['codec']} {each['link']} {each['seed']}: {each['failed']}")
    return 0


def mean_and_interval(values):
    """The mean, and the half-width of its 95 % confidence interval."""
    values = np.array(values, dtype=float)
    if len(values) < 2:
        return (float(values[0]) if len(values) else float("nan")), float("nan")
    return float(values.mean()), float(1.96 * values.std(ddof=1) / math.sqrt(len(values)))


# Calls of the same seed made further apart than this were not made side by
# side: the host was not doing the same thing under both.
BESIDE_S = 600.0


def apart_s(calls, base):
    """Half of the seeds two clients share were called at least this many
    seconds apart; None when no call of theirs says when it was made.
    `lab.py run` makes every client's call on a seed before the next seed,
    so clients named in one `run` are minutes apart at most, and clients run
    one after the other are hours."""
    gaps = [abs(calls[seed]["made_ns"] - base[seed]["made_ns"]) / 1e9
            for seed in set(calls) & set(base)
            if calls[seed].get("made_ns") is not None and base[seed].get("made_ns") is not None]
    return float(np.median(gaps)) if gaps else None


def table(arguments):
    work = pathlib.Path(arguments.work)
    scored = {}
    apart = []
    for folder in runs(work):
        path = folder / "score.json"
        if not path.exists():
            continue
        each = json.loads(path.read_text())
        if "failed" in each or each.get("mos") is None:
            continue
        each["made_ns"] = json.loads((folder / "run.json").read_text()).get("originated_ns")
        scored.setdefault((each["codec"], each["link"]), {}).setdefault(
            each["client"], {})[each["seed"]] = each
    known = work / "ceilings.json"
    ceilings = json.loads(known.read_text()) if known.exists() else {}
    print(f"{'codec':5} {'link':10} {'client':14} {'calls':>5} {'MOS':>13} {'of':>5} {'delay ms':>9} "
          f"{'p90':>6} {'found':>6} {'vs ' + arguments.against + ': MOS':>19} {'delay ms':>14}")
    for (codec, link), clients in sorted(scored.items()):
        base = clients.get(arguments.against, {})
        for client, calls in sorted(clients.items()):
            mos, mos_interval = mean_and_interval([each["mos"] for each in calls.values()])
            most = [ceilings.get(f"{'g711' if codec == 'g711' else 'wide'}/{each['sample']}")
                    for each in calls.values()]
            most = np.mean([each for each in most if each is not None] or [float("nan")])
            delays = [each["delay_ms"] for each in calls.values() if "delay_ms" in each]
            late = [each["delay_p90_ms"] for each in calls.values() if "delay_p90_ms" in each]
            found = np.mean([each.get("found", 0) / max(each.get("windows", 1), 1)
                             for each in calls.values()])
            line = (f"{codec:5} {link:10} {client:14} {len(calls):5d} {mos:6.2f} ±{mos_interval:5.2f} "
                    f"{most:5.2f} {np.mean(delays) if delays else float('nan'):9.0f} "
                    f"{np.mean(late) if late else float('nan'):6.0f} {100 * found:5.0f}%")
            shared = sorted(set(calls) & set(base))
            if client != arguments.against and shared:
                gap, gap_interval = mean_and_interval(
                    [calls[seed]["mos"] - base[seed]["mos"] for seed in shared])
                both = [seed for seed in shared
                        if "delay_ms" in calls[seed] and "delay_ms" in base[seed]]
                slower, slower_interval = mean_and_interval(
                    [calls[seed]["delay_ms"] - base[seed]["delay_ms"] for seed in both])
                line += f" {gap:+10.2f} ±{gap_interval:5.2f} {slower:+8.0f} ±{slower_interval:4.0f}"
                gone = apart_s(calls, base)
                if gone is not None and gone > BESIDE_S:
                    line += " *"
                    apart.append(f"{codec} {link} {client}: {gone / 60:.0f} min")
            print(line)
    if apart:
        print(f"\n* not called beside {arguments.against}: what the host was doing at the time is "
              f"in the difference. Name the clients to compare in one `run`.\n  " + "\n  ".join(apart))
    return 0


def main(argv):
    parser = argparse.ArgumentParser(description=__doc__.split("\n", 1)[0])
    commands = parser.add_subparsers(dest="command", required=True)
    scoring = commands.add_parser("score")
    scoring.add_argument("work")
    scoring.add_argument("--jobs", type=int, default=4)
    scoring.add_argument("--again", action="store_true")
    scoring.set_defaults(function=score)
    tabling = commands.add_parser("table")
    tabling.add_argument("work")
    tabling.add_argument("--against", default="sipral")
    tabling.set_defaults(function=table)
    arguments = parser.parse_args(argv)
    return arguments.function(arguments)


if __name__ == "__main__":
    sys.exit(main(sys.argv[1:]))
