#!/usr/bin/env python3
# SPDX-License-Identifier: AGPL-3.0-only OR LicenseRef-Sipral-Commercial
# Copyright (c) 2026 Sipral
"""The voice lab: what a call sounds like over a bad link, client by client.

`scripts/lab.sh compare` rates a call by a formula over its loss and delay,
and gives each client a link of its own luck. This lab records what each
client plays and scores the recording, on a link that is the same for all of
them packet by packet (interop/voice/shaper.py):

  - Asterisk places a call to the client, plays one sample of speech into it
    and hangs up (interop/voice/asterisk/);
  - every packet of that speech meets the fate the link's list gives its
    place in the stream, drawn from the link's description and a seed before
    the call;
  - the client writes what it plays to a file, by the option it documents
    for that, and the file's growth is timed (interop/voice/watch.py);
  - interop/voice/score.py lines the recording up with the sample, has
    ViSQOL (v3.3.3, speech mode) score it, and reads the delay from the
    network to the ear off the two logs.

The clients are Sipral's headless agent (crates/sipral/examples/
headless-agent.rs, `--hear`), pjsua (Alpine's package, `--rec-file`),
baresip (Fedora's, the `aufile` player) and linphonec (Debian's, `record`),
each in an image built from its distribution's package and nothing else, as
in interop/compare/compare.sh; no source of any of them is fetched or read.
Chrome is the fifth, WebRTC's own receiver: a phone in a page
(interop/voice/chrome/) that keeps what the browser renders of the call.

A cell is one Asterisk, one network and one pod the client runs in; cells
share nothing, so runs in several at once are the same runs.

Clients are compared within one `run`: it calls every client on a seed
before the next seed, so what the host was doing at the time is shared by
them. Two clients run one after the other differ by that as well, by more
than most differences worth looking for; `table` marks them.

    lab.py speech                       fetch and cut the samples
    lab.py images                       build the clients' images
    lab.py run --clients sipral,pjsua --codecs g711,opus \\
               --links clean,lossy --seeds 1-100 --cells 10
    lab.py score                        score what `run` recorded
    lab.py table                        the scores, client by client
    lab.py selftest                     the scorer against recordings it wrote
    lab.py down                         remove cells a stopped run left

Everything is kept under SIPRAL_VOICE_WORK (/dev/shm/sipral-voice unless
set): recordings and logs are written to memory, since a client that waits
for a disk to take its log is a client measured late. SIPRAL_VOICE_AGENT
names the headless agent (a Linux build), SIPRAL_VOICE_VISQOL the folder
that holds ViSQOL's `visqol` binary and its `model/`, and
SIPRAL_VOICE_HARNESS the interop harness built with `--features video`, for
the two clients that are one program with a picture beside the sound and
without: `--clients harness-sound,harness-film`.

The speech is from Mini LibriSpeech (dev-clean-2, www.openslr.org/31),
which is CC BY 4.0: "LibriSpeech: an ASR corpus based on public domain audio
books", Panayotov, Chen, Povey and Khudanpur, ICASSP 2015. It is fetched
here, checked against the digest below and never committed.
"""

import argparse
import concurrent.futures
import hashlib
import json
import os
import pathlib
import queue
import re
import subprocess
import sys
import tarfile
import threading
import time
import urllib.request
import wave

ROOT = pathlib.Path(__file__).resolve().parents[2]
HERE = pathlib.Path(__file__).resolve().parent
WORK = pathlib.Path(os.environ.get("SIPRAL_VOICE_WORK", "/dev/shm/sipral-voice"))
PREFIX = os.environ.get("SIPRAL_VOICE_PREFIX", "sipral-voice")
PASSWORD = "labpass"

SPEECH_URL = "https://www.openslr.org/resources/31/dev-clean-2.tar.gz"
SPEECH_SHA256 = "176ec501490eced2d6c1f89f4f0ddc7dfe799e649e5322f8ba49fe3ff50c8012"
# One utterance of eight to ten and a half seconds from each of eight
# readers, a woman and a man in turn (their median pitch runs from 120 to
# 246 Hz), and one more for what the client under test says back.
SAMPLES = [
    "1462-170142-0001", "1272-135031-0010", "1988-147956-0004", "2428-83699-0005",
    "3536-23268-0002", "6241-61943-0008", "8842-304647-0000", "174-168635-0007",
]
MICROPHONE = "251-118436-0009"

IMAGES = {
    "pod": "FROM debian:trixie-slim\nRUN apt-get update && apt-get install -y --no-install-recommends "
           "iproute2 python3 nftables sox && rm -rf /var/lib/apt/lists/*\n",
    "pjsua": "FROM alpine:3.24\nRUN apk add --no-cache pjsua\n",
    "baresip": "FROM fedora:44\nRUN dnf -y -q install baresip baresip-opus baresip-g722 && dnf clean all\n",
    "linphone": "FROM debian:trixie-slim\nRUN apt-get update && apt-get install -y --no-install-recommends "
                "linphone-cli && rm -rf /var/lib/apt/lists/*\n",
    "film": "FROM debian:trixie-slim\nRUN apt-get update && apt-get install -y --no-install-recommends "
            "ffmpeg && rm -rf /var/lib/apt/lists/*\n",
    "score": "FROM python:3.13-slim\nRUN pip install --no-cache-dir numpy scipy\n",
}

# The links a run may name. The first three are the profiles every other
# step of the lab uses, read from their own files; the rest are shapes `tc
# netem` has no words for.
NETEM_PROFILES = ("lossy", "mobile", "satellite")
LINKS = {
    "clean": "",
    # nothing but loss, a packet at a time, for the curve of score over loss
    **{f"loss{share}": f"delay 20ms 5ms loss {share}%" for share in (1, 2, 3, 5, 10, 20, 30)},
    # nothing but jitter, for the curve of score and delay over jitter
    **{f"jitter{spread}": f"delay {2 * spread + 20}ms {spread}ms distribution normal"
       for spread in (5, 10, 20, 40, 80)},
    # a station that waits for the air: a little jitter, and now and then
    # everything held for a tenth to a third of a second and delivered at once
    "wifi": "delay 5ms 3ms stall 2500ms 120ms 350ms",
    # whole words gone: three to ten packets in a row, every few seconds
    "bursts": "delay 20ms 5ms burst 2500ms 60ms 200ms",
    # the link gone for three seconds in the middle of the sample, as
    # interop/impairment/blackout.sh takes it away for eight
    "blackout": "delay 20ms 5ms outage 4s 3s",
    # one hiccup and a clean link after it: how long a receiver keeps the
    # delay it took for it. Wants samples longer than one utterance
    # (`speech --join`), since the answer is counted in tens of seconds
    "hiccup": "delay 20ms 5ms hold 8s 300ms",
    # a radio that leaves its channel to look for others: everything held for
    # a moment every few seconds, far enough apart for a receiver to have
    # given the last one back
    "scan": "delay 20ms 5ms stall 6s 150ms 300ms",
}
# A call carried from one of these links to another every quarter of a
# minute, in an order its seed draws: a telephone taken from a desk to a lift
# to the street. Wants samples of minutes (`speech --join`).
CHANGING = ("clean", "lossy", "mobile", "wifi", "bursts", "loss10")

CODECS = {"g711": 8000, "g722": 16000, "opus": 48000}
OFFERED = {"g711": "PCMU,PCMA", "g722": "G722", "opus": "opus"}
BROWSER_IMAGE = "sipral-lab-browser"
QUIET_PATIENCE_S = 1800.0
PRESSURE_MOST = 10.0
LATE_MOST_MS = 5.0
FILM_PAYLOAD = 99

# The clients, and the variants of each a run may name: the program is the
# part before the dash. What a variant adds to its program's configuration
# is here for those configured by a file. A name may end in `@` and a word
# (`sipral@again`): the same client, its calls kept apart, for running the
# same calls twice. For the agent the word may also name another build of
# it, a file `headless-agent@word` beside the agent: that one is then run,
# which is how a change to the stack is measured on the calls the stack
# before it was.
CLIENTS = {
    # WebRTC's own receiver: Chrome for Testing, a phone in a page
    # (interop/voice/chrome/), in the image of `scripts/lab.sh browser`
    "chrome": "",
    "sipral": "",
    # sends back what it hears, so the wire alone times it (score.py)
    "sipral-echo": "",
    "pjsua": "",
    "pjsua-loop": "",
    "baresip": "",
    "linphone": "",
    # a call that looks for its path first (`-ice`), and one that shakes
    # hands for its keys on that path as well (`-dtls`): what each adds to
    # the time between a call placed and its first packet of sound. Chrome
    # is not listed twice: it does both on every call. pjsua has no `-dtls`:
    # Alpine's package refuses the offer ("Invalid SDP media transport for
    # SRTP")
    "sipral-ice": "",
    "sipral-dtls": "",
    "pjsua-ice": "",
    "baresip-ice": "module ice.so",
    "baresip-dtls": "module ice.so;module srtp.so;module dtls_srtp.so",
    # the same call placed by the client instead of taken: the far end then
    # answers the offer, and the client is the server of the handshake
    "sipral-ice-placed": "",
    "sipral-dtls-placed": "",
    # the interop harness (interop/harness/src/video/voice.rs), called on a
    # line with video: it turns the video down, or takes it and sends a film
    # at 1.5 Mbit/s for as long as the call lasts. The link gives the sound
    # the same fates either way. Asterisk sends no picture back: the one it
    # recorded of a call, it played at a third of its pace
    "harness-sound": "",
    "harness-film": "",
}

# What the account of a client configured by a file is given beside its
# configuration, for the variants that need it.
ACCOUNTS = {
    "baresip-ice": ";medianat=ice",
    "baresip-dtls": ";medianat=ice;mediaenc=dtls_srtp",
}


def variant(client):
    return client.partition("@")[0]


def places(client):
    return variant(client).endswith("-placed")


def line(client, codec):
    """The line of interop/voice/asterisk/pjsip.conf a client registers as."""
    if program(client) == "chrome":
        return f"voice-web-{codec}"
    if program(client) == "harness":
        return f"voice-video-{codec}"
    way = variant(client).removesuffix("-placed").partition("-")[2]
    if way not in ("ice", "dtls"):
        return f"voice-{codec}"
    # Fedora's baresip sends nothing on a line that offers RTCP on the port
    # of the audio alone, so its line gives RTCP a port of its own
    return f"voice-{way}{2 if program(client) == 'baresip' else ''}-{codec}"


def program(client):
    return variant(client).partition("-")[0]


def sh(*words, check=True, timeout=120, stdin=None):
    done = subprocess.run(words, capture_output=True, text=True, timeout=timeout,
                          input=stdin, check=False)
    if check and done.returncode != 0:
        raise RuntimeError(f"{' '.join(words)}: {done.stderr.strip() or done.stdout.strip()}")
    return done.stdout


def image(name):
    return f"{PREFIX}-{name}:local"


def asterisk_image():
    """The image interop/compose.yaml pins, so the lab has one Asterisk."""
    text = (ROOT / "interop" / "compose.yaml").read_text(encoding="utf-8")
    return re.search(r"image:\s*(andrius/asterisk:\S+)", text).group(1)


def link_spec(name):
    if name == "changing":
        return "every 15s: " + " | ".join(link_spec(each) for each in CHANGING)
    if name in LINKS:
        return LINKS[name]
    if name in NETEM_PROFILES:
        profile = ROOT / "interop" / "impairment" / f"{name}.sh"
        return sh("bash", "-c", f'. "{profile}"; printf %s "$NETEM"')
    raise SystemExit(f"no such link: {name} (clean, {', '.join(NETEM_PROFILES)}, "
                     f"{', '.join(sorted(set(LINKS) - {'clean'}))}, changing)")


def build_images(_arguments):
    for name, recipe in IMAGES.items():
        sh("docker", "build", "-q", "-t", image(name), "-", stdin=recipe, timeout=1800)
        print(f"built {image(name)}")
    # Chrome's is the image `scripts/lab.sh browser` builds, as it builds it
    sh("docker", "build", "-q", "-t", BROWSER_IMAGE, str(ROOT / "interop" / "browser"),
       timeout=3600)
    print(f"built {BROWSER_IMAGE}")


def speech_folder():
    return WORK / "speech"


def prepare_speech(arguments):
    """Fetch Mini LibriSpeech, check it, and cut each sample into the files
    the far end plays and the scorer compares against. With `--join N` a
    sample is N utterances one after the other, its own and the N - 1 that
    follow it in the list: a call long enough to watch a delay come down."""
    source = WORK / "speech-src"
    source.mkdir(parents=True, exist_ok=True)
    archive = source / "dev-clean-2.tar.gz"
    if not archive.exists():
        print(f"fetching {SPEECH_URL}")
        urllib.request.urlretrieve(SPEECH_URL, archive)
    digest = hashlib.sha256(archive.read_bytes()).hexdigest()
    if digest != SPEECH_SHA256:
        raise SystemExit(f"{archive} is not the corpus this lab was written against: {digest}")
    join = max(1, min(getattr(arguments, "join", 1), len(SAMPLES)))
    wanted = {f"{name}.flac": index for index, name in enumerate(SAMPLES)}
    wanted[f"{MICROPHONE}.flac"] = "mic"
    with tarfile.open(archive) as tar:
        for member in tar:
            base = os.path.basename(member.name)
            if base in wanted:
                (source / base).write_bytes(tar.extractfile(member).read())
    out = speech_folder()
    out.mkdir(parents=True, exist_ok=True)
    script = ["set -e"]
    for name, index in wanted.items():
        if index == "mic":
            # what the client says while it listens: the same words at each
            # codec's rate, since not every client converts
            for rate in sorted(set(CODECS.values())):
                script.append(f"sox /src/{name} -r {rate} -c 1 -b 16 /out/mic{rate}.wav norm -6")
            continue
        stem = f"/out/s{index:02d}"
        # a second of quiet either side: what a client does with the first
        # packets of a call is not what is scored, and the last word has to
        # be played before the call is hung up
        said = " ".join(f"/src/{SAMPLES[(index + more) % len(SAMPLES)]}.flac" for more in range(join))
        script.append(f"sox {said} -r 16000 -c 1 -b 16 {stem}.wb.wav norm -6 pad 1 1")
        script.append(f"sox {stem}.wb.wav -t raw -e signed -b 16 {stem}.sln16")
        script.append(f"sox {stem}.wb.wav -r 8000 -t raw -e mu-law -b 8 {stem}.ulaw")
        # what a receiver that lost nothing plays of the G.711 call
        script.append(f"sox -t raw -r 8000 -e mu-law -b 8 -c 1 {stem}.ulaw "
                      f"-r 16000 -e signed -b 16 {stem}.nb.wav")
    sh("docker", "run", "--rm", "-v", f"{source}:/src:ro", "-v", f"{out}:/out",
       image("pod"), "sh", "-c", "\n".join(script), timeout=600)
    for path in sorted(out.glob("s??.wb.wav")):
        with wave.open(str(path)) as audio:
            print(f"{path.name}: {audio.getnframes() / audio.getframerate():.2f} s")


def harness():
    return pathlib.Path(os.environ.get(
        "SIPRAL_VOICE_HARNESS", str(ROOT / "target" / "release" / "sipral-interop")))


def film_folder():
    return speech_folder() / "film"


def prepare_film():
    """The picture `harness-film` sends: slices that fit a packet, the only
    way of H.264 a client may send that was offered it with no parameters."""
    folder = film_folder()
    if (folder / "film.h264").exists():
        return
    folder.mkdir(parents=True, exist_ok=True)
    sh("docker", "run", "--rm", "-v", f"{folder}:/film", image("film"),
       "ffmpeg", "-hide_banner", "-loglevel", "error", "-y",
       "-f", "lavfi", "-i", "testsrc2=size=640x360:rate=25", "-frames:v", "250",
       "-pix_fmt", "yuv420p", "-c:v", "libx264", "-profile:v", "baseline", "-level", "3.1",
       "-preset", "veryfast", "-tune", "zerolatency", "-b:v", "1500k", "-maxrate", "1500k",
       "-bufsize", "750k", "-g", "50",
       "-x264-params", "aud=1:repeat-headers=1:slice-max-size=1100",
       "-f", "h264", "/film/film.h264")


def pressure():
    """What the host was doing: the load, and the share of the last ten
    seconds some task waited for a processor, for the disk and for memory."""
    seen = {"load1": float(pathlib.Path("/proc/loadavg").read_text().split()[0]),
            "cores": os.cpu_count()}
    for what in ("cpu", "io", "memory"):
        try:
            line = pathlib.Path(f"/proc/pressure/{what}").read_text().splitlines()[0]
            seen[what] = float(re.search(r"avg10=([0-9.]+)", line).group(1))
        except (OSError, AttributeError):
            seen[what] = None
    return seen


def sample_seconds(index):
    with wave.open(str(speech_folder() / f"s{index:02d}.wb.wav")) as audio:
        return audio.getnframes() / audio.getframerate()


def quiet():
    """Wait for a host that is not kept busy by somebody else: the machine
    is shared, and a neighbour's build is minutes of every processor taken.
    Returns the seconds waited; after QUIET_PATIENCE_S the call is made
    anyway, and `disturbed` says what it was made in."""
    started = time.monotonic()
    while time.monotonic() - started < QUIET_PATIENCE_S:
        if (pressure().get("cpu") or 0.0) <= PRESSURE_MOST:
            break
        time.sleep(5.0)
    return round(time.monotonic() - started, 1)


def link_lateness(log):
    """The latest the link was with a verdict, from the first line of its log."""
    try:
        with open(log, encoding="ascii") as lines:
            return json.loads(lines.readline()[1:]).get("latest_verdict_ms")
    except (OSError, ValueError):
        return None


def disturbed(note):
    """Whether the host, not the client, shaped this call: some task waited
    for a processor, the disk or memory for more than a tenth of the ten
    seconds before a reading, or the link let a packet go more than five
    milliseconds late."""
    readings = [note[side].get(what) or 0.0
                for side in ("before", "after") for what in ("cpu", "io", "memory")]
    return max(readings) > PRESSURE_MOST or (note.get("link_late_ms") or 0.0) > LATE_MOST_MS


class Cell:
    """One Asterisk, one network, and the pod a client runs in."""

    def __init__(self, index, agent):
        self.index = index
        self.name = f"{PREFIX}-{index}"
        self.folder = WORK / "cells" / str(index)
        self.agent = agent
        self.asterisk_ip = ""

    def docker(self, *words, **options):
        return sh("docker", *words, **options)

    def up(self):
        self.down()
        self.folder.mkdir(parents=True, exist_ok=True)
        configuration = HERE / "asterisk"
        self.docker("network", "create", self.name)
        mounts = []
        for name in ("pjsip.conf", "extensions.conf", "codecs.conf", "http.conf"):
            mounts += ["-v", f"{configuration / name}:/etc/asterisk/{name}:ro"]
        # a name of its own, and not the one Docker gives (the container's
        # id): Asterisk puts its host name in the Contact of what it sends
        # over a WebSocket, and JsSIP drops, with no answer, a request whose
        # Contact names a host that begins with a digit
        self.docker("run", "-d", "--name", f"{self.name}-asterisk", "--network", self.name,
                    "--network-alias", "asterisk", "--hostname", "asterisk", *mounts,
                    "-v", f"{speech_folder()}:/voice:ro", asterisk_image())
        self.docker("run", "-d", "--name", f"{self.name}-pod", "--network", self.name,
                    "--cap-add", "NET_ADMIN", "--cap-add", "NET_RAW",
                    # the link asks to be scheduled ahead of the rest
                    "--cap-add", "SYS_NICE",
                    "-v", f"{HERE}:/lab:ro", "-v", f"{self.folder}:/out",
                    image("pod"), "sleep", "2147483647")
        self.asterisk_ip = self.address(f"{self.name}-asterisk")
        # every datagram to and from the far end but its SIP goes to the
        # link; with nobody on the queue (between runs) it passes
        rules = (
            "add table inet voice\n"
            "add chain inet voice in { type filter hook input priority 0; }\n"
            "add chain inet voice out { type filter hook output priority 0; }\n"
            f"add rule inet voice in ip saddr {self.asterisk_ip} udp sport != 5060 "
            "queue flags bypass to 10\n"
            f"add rule inet voice out ip daddr {self.asterisk_ip} udp dport != 5060 "
            "queue flags bypass to 11\n"
        )
        self.docker("exec", "-i", f"{self.name}-pod", "nft", "-f", "-", stdin=rules)
        for _ in range(60):
            if "transport-udp" in self.asterisk("pjsip show transports", check=False):
                return
            time.sleep(0.5)
        raise RuntimeError(f"{self.name}: Asterisk did not come up")

    def down(self):
        for part in ("client", "pod", "asterisk"):
            self.docker("rm", "-f", f"{self.name}-{part}", check=False)
        self.docker("network", "rm", self.name, check=False)

    def address(self, container):
        return self.docker(
            "inspect", "-f", "{{range .NetworkSettings.Networks}}{{.IPAddress}}{{end}}",
            container).strip()

    def asterisk(self, command, check=True):
        return self.docker("exec", f"{self.name}-asterisk", "asterisk", "-rx", command,
                           check=check)

    def pod(self, script, detached=False):
        flags = ["-d"] if detached else []
        return self.docker("exec", *flags, f"{self.name}-pod", "sh", "-c", script, check=False)

    def client(self, script):
        return self.docker("exec", f"{self.name}-client", "sh", "-c", script, check=False)

    def background(self, name, command):
        """Start `command` in the pod with its PID noted, and wait for the
        word it prints once it is ready."""
        self.pod(f"echo $$ >/out/{name}.pid; exec {command} >/out/{name}.out 2>&1",
                 detached=True)
        said = self.folder / f"{name}.out"
        for _ in range(100):
            if said.exists() and said.read_text().strip():
                return
            time.sleep(0.05)
        raise RuntimeError(f"{self.name}: {name} did not start: "
                           f"{said.read_text() if said.exists() else 'no output'}")

    def stop(self, name):
        self.pod(f"kill -TERM $(cat /out/{name}.pid)")

    def start_client(self, client, codec, extension):
        """Start a client, or one of its variants (`pjsua-loop`): the part
        before the dash says which program, the whole name how it is run."""
        user = line(client, codec)
        rate = CODECS[codec]
        word = client.partition("@")[2]
        # one codec offered: with ICE and DTLS beside the whole catalogue the
        # INVITE is past what a datagram may carry (RFC 3261 18.1.1)
        call = (f"--codecs {OFFERED[codec]} --call sip:{extension}@asterisk "
                if places(client) else "")
        client, which = variant(client).removesuffix("-placed"), program(client)
        head = ["run", "-d", "--name", f"{self.name}-client",
                "--network", f"container:{self.name}-pod",
                "-v", f"{speech_folder()}:/voice:ro", "-v", f"{self.folder}:/out"]
        # the browser's image has a /lab of its own, with what it runs
        head += (["-v", f"{HERE / 'chrome'}:/lab/voice:ro"] if which == "chrome"
                 else ["-v", f"{HERE}:/lab:ro"])
        if which == "sipral":
            agent = pathlib.Path(self.agent)
            other = agent.with_name(f"{agent.name}@{word}")
            if word and other.exists():
                agent = other
            # without --say the agent sends back what it hears
            say = "" if client == "sipral-echo" else f"--say /voice/mic{rate}.wav "
            # a path is looked for, and keys are taken from a handshake,
            # only by an agent told to
            if client in ("sipral-ice", "sipral-dtls"):
                say = f"--ice {say}"
            if client == "sipral-dtls":
                say = f"--dtls {say}"
            self.docker(
                *head, "-v", f"{agent.parent}:/sipral:ro", "debian:trixie-slim", "sh", "-c",
                "mkfifo /tmp/in; sleep 2147483647 >/tmp/in & "
                f"exec /sipral/{agent.name} --register {user}@asterisk "
                f"--registrar {self.asterisk_ip}:5060 --pass {PASSWORD} "
                f"{call}{say}--hear /out/heard.wav </tmp/in")
        elif which == "harness":
            build = harness()
            other = build.with_name(f"{build.name}@{word}")
            if word and other.exists():
                build = other
            self.docker(
                *head, "-v", f"{build}:/harness:ro", "-e", "SIPRAL_VIDEO_DIR=/voice/film",
                "-e", f"SIPRAL_CODEC={codec}",
                "debian:trixie-slim", "/harness", "--video-voice", user,
                f"{self.asterisk_ip}:5060", "/out/heard.wav", client.partition("-")[2])
        elif which == "pjsua":
            say = ("--auto-loop " if client == "pjsua-loop"
                   else "--play-file=/voice/mic16000.wav --auto-play ")
            if client == "pjsua-ice":
                say = f"--use-ice {say}"
            self.docker(
                *head, image("pjsua"), "sh", "-c",
                "mkfifo /tmp/in; sleep 2147483647 >/tmp/in & "
                "exec pjsua --null-audio --auto-answer=200 --no-tcp --no-color "
                "--log-level=3 --app-log-level=3 --registrar=sip:asterisk "
                f"--id=sip:{user}@asterisk '--realm=*' --username={user} "
                f"--password={PASSWORD} {say}"
                "--rec-file=/out/heard.wav --auto-rec </tmp/in")
        elif which == "chrome":
            # the page's script is bundled with JsSIP as the container starts,
            # by the esbuild the image has
            self.docker(
                *head, "--shm-size", "256m",
                "-e", f"VOICE_USER={user}", "-e", f"VOICE_PASS={PASSWORD}",
                "-e", f"VOICE_REGISTRAR={self.asterisk_ip}",
                "-e", "VOICE_SAY=/voice/mic48000.wav",
                "--entrypoint", "sh", BROWSER_IMAGE, "-c",
                "cd /lab && node_modules/.bin/esbuild voice/page.js --bundle --format=iife "
                "--platform=browser --outfile=/tmp/page.bundle.js --log-level=error "
                "&& exec node voice/run.mjs")
        else:
            self.docker(
                *head, "-e", f"VOICE_USER={user}", "-e", f"VOICE_PASS={PASSWORD}",
                "-e", f"VOICE_REGISTRAR={self.asterisk_ip}",
                "-e", f"VOICE_CONFIG={CLIENTS[client]}",
                "-e", f"VOICE_ACCOUNT={ACCOUNTS.get(client, '')}",
                image(which), "sh", f"/lab/{which}.sh")

    def bound(self, user):
        """Whether the registrar holds a binding for the line. Asked of
        Asterisk and not read off the client's log: a client whose output
        is not a terminal keeps what it says in a buffer."""
        return f"{user}/sip:" in self.asterisk("pjsip show contacts", check=False)

    def registered(self, user):
        for _ in range(150):
            if self.bound(user):
                return True
            time.sleep(0.2)
        return False

    def unbound(self, user):
        """The last client's binding is gone, as it is once it has quit."""
        for _ in range(25):
            if not self.bound(user):
                return True
            time.sleep(0.2)
        return False

    def after_registering(self, client):
        if program(client) == "linphone":
            # no sound card in the container: linphonec's own file mode, the
            # sample as its microphone and a file as its earpiece
            for line in ("soundcard use files", "play /voice/mic8000.wav",
                         "record /out/heard.wav"):
                self.client(f"printf '{line}\\n' >/tmp/in")
                time.sleep(0.3)

    def quit_client(self, client):
        client = program(client)
        alone = client in ("chrome", "harness")
        if alone:
            pass  # it ends by itself once its call is over and written down
        elif client == "baresip":
            self.docker("exec", f"{self.name}-client", "bash", "-c",
                        "printf '/quit\\n' >/dev/udp/127.0.0.1/5555", check=False)
        else:
            word = {"sipral": "quit", "pjsua": "q", "linphone": "quit"}[client]
            self.client(f"printf '{word}\\n' >/tmp/in")
        for _ in range(80 if alone else 40):
            running = self.docker("inspect", "-f", "{{.State.Running}}",
                                  f"{self.name}-client", check=False).strip()
            if running != "true":
                break
            time.sleep(0.1)

    def ring(self, user, extension, codec):
        """Have Asterisk call the client. `channel originate` offers sound
        and nothing else; with a `codec` the call is one of its call files
        instead, which may name the picture's format too."""
        if codec is None:
            self.asterisk(f"channel originate PJSIP/{user} extension {extension}@voice")
            return
        sound = {"g711": "ulaw", "g722": "g722"}[codec]
        wanted = (f"Channel: PJSIP/{user}\nContext: voice\nExtension: {extension}\n"
                  f"Priority: 1\nCodecs: {sound},h264\n")
        # moved there whole: Asterisk reads a file as soon as it sees one
        self.docker("exec", "-i", f"{self.name}-asterisk", "sh", "-c",
                    "cat >/tmp/ring.call && mv /tmp/ring.call /var/spool/asterisk/outgoing/",
                    stdin=wanted)

    def channels(self):
        found = re.search(r"(\d+) active channel", self.asterisk("core show channels count"))
        return int(found.group(1)) if found else -1

    def run(self, job, keep):
        """One call. What it left is moved to `keep`."""
        client, codec, link, seed = job["client"], job["codec"], job["link"], job["seed"]
        sample = seed % len(SAMPLES)
        filmed = program(client) == "harness"
        extension = f"97{sample:02d}"
        for stale in self.folder.iterdir():
            stale.unlink()
        self.docker("rm", "-f", f"{self.name}-client", check=False)
        user = line(client, codec)
        if not self.unbound(user):
            raise RuntimeError(f"{self.name}: a binding of {user} outlived its client")
        waited = quiet()
        before = pressure()
        spec = link_spec(link)
        payloads = " --payloads /out/payloads.log" if job.get("payloads") else ""
        # what Asterisk numbers H.264 in the offer of its call
        payloads += f" --video {FILM_PAYLOAD}" if filmed else ""
        # a fate for every packet of the sample, and for a minute at least
        count = max(3000, int(sample_seconds(sample) * 50) + 500)
        self.background("shaper", f"python3 /lab/shaper.py run --spec '{spec}' --seed {seed} "
                                  f"--count {count} "
                                  f"--queue-in 10 --queue-out 11 --log /out/shaper.log{payloads}")
        self.background("watch", "python3 /lab/watch.py /out heard.wav /out/watch.log")
        note = {"client": client, "codec": codec, "link": link, "seed": seed,
                "sample": sample, "spec": spec, "cell": self.index, "before": before,
                "again": bool(job.get("again")), "waited_s": waited}
        try:
            self.start_client(client, codec, extension)
            if not self.registered(user):
                note["failed"] = "never registered"
            else:
                self.after_registering(client)
                if not places(client):
                    time.sleep(0.5)
                    note["originated_ns"] = time.monotonic_ns()
                    self.ring(user, extension, codec if filmed else None)
                time.sleep(1.0)
                if self.channels() == 0:
                    note["failed"] = "the call was not taken"
                else:
                    time.sleep(sample_seconds(sample) + 0.5)
                    for _ in range(40):
                        if self.channels() == 0:
                            break
                        time.sleep(0.5)
                    else:
                        note["failed"] = "the call did not end"
                        self.asterisk("channel request hangup all", check=False)
                    time.sleep(0.3)
            self.quit_client(client)
        finally:
            logs = subprocess.run(["docker", "logs", f"{self.name}-client"],
                                  capture_output=True, text=True, check=False)
            (self.folder / "client.log").write_text(logs.stdout + logs.stderr)
            self.docker("rm", "-f", f"{self.name}-client", check=False)
            self.stop("watch")
            self.stop("shaper")
            for _ in range(40):
                if (self.folder / "shaper.log").exists() and (self.folder / "watch.log").exists():
                    break
                time.sleep(0.05)
        note["after"] = pressure()
        note["link_late_ms"] = link_lateness(self.folder / "shaper.log")
        (self.folder / "run.json").write_text(json.dumps(note))
        keep.mkdir(parents=True, exist_ok=True)
        for old in keep.iterdir():
            old.unlink()
        for left in self.folder.iterdir():
            if left.suffix != ".pid":
                left.rename(keep / left.name)
        return note


def seeds(text):
    chosen = []
    for part in text.split(","):
        first, _, last = part.partition("-")
        chosen += range(int(first), int(last or first) + 1)
    return chosen


def run_folder(job):
    return WORK / "runs" / job["client"] / job["codec"] / job["link"] / f"{job['seed']:04d}"


def kept(job, remake):
    """Whether this call was made already; with `remake`, made on a host
    that left it alone."""
    try:
        note = json.loads((run_folder(job) / "run.json").read_text())
    except (OSError, ValueError):
        return False
    return not (remake and "failed" not in note and disturbed(note))


def run(arguments):
    agent = os.environ.get("SIPRAL_VOICE_AGENT",
                           str(ROOT / "target" / "release" / "examples" / "headless-agent"))
    clients = arguments.clients.split(",")
    for each in clients:
        if variant(each) not in CLIENTS:
            raise SystemExit(f"no such client: {each} ({', '.join(sorted(CLIENTS))})")
    if any(program(each) == "sipral" for each in clients) and not os.access(agent, os.X_OK):
        raise SystemExit(f"no headless agent at {agent}; set SIPRAL_VOICE_AGENT")
    filmed = any(program(each) == "harness" for each in clients)
    if filmed and not os.access(harness(), os.X_OK):
        raise SystemExit(f"no interop harness at {harness()}; set SIPRAL_VOICE_HARNESS")
    if filmed and "opus" in arguments.codecs.split(","):
        raise SystemExit("the interop harness has no Opus: --codecs g711,g722")
    if not (speech_folder() / "s00.wb.wav").exists():
        raise SystemExit("no speech samples: run `lab.py speech` first")
    if filmed:
        prepare_film()
    # the queue the link reads from; loading it needs the host's root
    sh("modprobe", "-a", "nfnetlink_queue", "nft_queue", check=False)
    jobs = queue.Queue()
    count = 0
    # one seed after another, every client on it before the next: what the
    # host was doing at the time is then shared by the clients it is compared
    # between
    for seed in seeds(arguments.seeds):
        for link in arguments.links.split(","):
            link_spec(link)
            for codec in arguments.codecs.split(","):
                for client in clients:
                    job = {"client": client, "codec": codec, "link": link, "seed": seed,
                           "payloads": arguments.payloads}
                    if arguments.again or not kept(job, arguments.remake):
                        jobs.put(job)
                        count += 1
    print(f"{count} calls over {arguments.cells} cells", flush=True)
    done = []
    lock = threading.Lock()

    def work(index):
        cell = Cell(index, agent)
        cell.up()
        try:
            # the first call of a cell finds nothing warm, and is not kept
            first = {"client": clients[0], "codec": "g711", "link": "clean", "seed": 0}
            cell.run(first, WORK / "cells" / f"{index}-first")
            while True:
                try:
                    job = jobs.get_nowait()
                except queue.Empty:
                    return
                try:
                    note = cell.run(job, run_folder(job))
                except (RuntimeError, subprocess.TimeoutExpired) as error:
                    note = dict(job, failed=str(error))
                    cell.up()
                if "failed" not in note and disturbed(note) and not job.get("again"):
                    # once more, later: the host was busy, not the client
                    jobs.put(dict(job, again=True))
                    continue
                with lock:
                    done.append(note)
                    if "failed" in note or len(done) % 20 == 0:
                        print(f"{len(done)}/{count} {job['client']} {job['codec']} "
                              f"{job['link']} {job['seed']} {note.get('failed', 'ok')}",
                              flush=True)
        finally:
            cell.down()

    with concurrent.futures.ThreadPoolExecutor(arguments.cells) as pool:
        for future in [pool.submit(work, index) for index in range(arguments.cells)]:
            future.result()
    failed = [note for note in done if "failed" in note]
    print(f"{len(done) - len(failed)} calls recorded, {len(failed)} failed")
    return 1 if failed else 0


def down(_arguments):
    listed = sh("docker", "ps", "-a", "--format", "{{.Names}}").split()
    for name in listed:
        if re.fullmatch(re.escape(PREFIX) + r"-\d+-(client|pod|asterisk)", name):
            sh("docker", "rm", "-f", name, check=False)
    for name in sh("docker", "network", "ls", "--format", "{{.Name}}").split():
        if re.fullmatch(re.escape(PREFIX) + r"-\d+", name):
            sh("docker", "network", "rm", name, check=False)


def score(arguments):
    visqol = os.environ.get("SIPRAL_VOICE_VISQOL", "")
    if not (pathlib.Path(visqol) / "visqol").exists():
        raise SystemExit("set SIPRAL_VOICE_VISQOL to the folder holding ViSQOL's visqol and model/")
    done = subprocess.run(
        ["docker", "run", "--rm", "-v", f"{WORK}:/work", "-v", f"{HERE}:/lab:ro",
         "-v", f"{visqol}:/visqol:ro", image("score"),
         "python3", "/lab/score.py", "score", "/work", "--jobs", str(arguments.jobs),
         *(["--again"] if arguments.again else [])],
        check=False)
    return done.returncode


def table(arguments):
    done = subprocess.run(
        ["docker", "run", "--rm", "-v", f"{WORK}:/work", "-v", f"{HERE}:/lab:ro",
         image("score"), "python3", "/lab/score.py", "table", "/work",
         "--against", arguments.against],
        check=False)
    return done.returncode


def selftest(_arguments):
    """The scorer's own tests, in the image that has what it needs."""
    done = subprocess.run(
        ["docker", "run", "--rm", "-v", f"{HERE}:/lab:ro", "-w", "/lab",
         "-e", "PYTHONDONTWRITEBYTECODE=1", image("score"),
         "python3", "-m", "unittest", "score_test"], check=False)
    return done.returncode


def main(argv):
    parser = argparse.ArgumentParser(description=__doc__.split("\n", 1)[0])
    commands = parser.add_subparsers(dest="command", required=True)
    speaking = commands.add_parser("speech")
    speaking.add_argument("--join", type=int, default=1,
                          help="utterances to a sample, one after the other")
    speaking.set_defaults(function=prepare_speech)
    commands.add_parser("selftest").set_defaults(function=selftest)
    commands.add_parser("images").set_defaults(function=build_images)
    commands.add_parser("down").set_defaults(function=down)
    running = commands.add_parser("run")
    running.add_argument("--clients", default="sipral,pjsua,baresip,linphone")
    running.add_argument("--codecs", default="g711,opus")
    running.add_argument("--links", default="clean,lossy,mobile,satellite")
    running.add_argument("--seeds", default="1-10")
    running.add_argument("--cells", type=int, default=1)
    running.add_argument("--again", action="store_true",
                         help="run calls that were already recorded once more")
    running.add_argument("--remake", action="store_true",
                         help="make again the calls the host disturbed")
    running.add_argument("--payloads", action="store_true",
                         help="keep what every RTP packet carried, for the checks on the wire")
    running.set_defaults(function=run)
    scoring = commands.add_parser("score")
    scoring.add_argument("--jobs", type=int, default=max(1, (os.cpu_count() or 2) - 2))
    scoring.add_argument("--again", action="store_true")
    scoring.set_defaults(function=score)
    tabling = commands.add_parser("table")
    tabling.add_argument("--against", default="sipral")
    tabling.set_defaults(function=table)
    arguments = parser.parse_args(argv)
    return arguments.function(arguments) or 0


if __name__ == "__main__":
    sys.exit(main(sys.argv[1:]))
