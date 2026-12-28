#!/usr/bin/env python3
# SPDX-License-Identifier: AGPL-3.0-only OR LicenseRef-Sipral-Commercial
# Copyright (c) 2026 Sipral
"""Sipral Phone on an Android emulator in a call with video, with nobody at the screen.

  interop/video/android.py AVD APK HARNESS

It calls the harness's echo on this machine, sends its test picture through the platform's
encoder, turns the camera off and on, loses its Wi-Fi in the middle, so that the call goes on over
the emulator's cellular network, and shows what comes back. What both ends wrote is read
afterwards. AVD: an emulator (`emulator -list-avds`), started here with no window and no sound, on
a copy of its disk that is thrown away. APK: a debug build of apps/phone/android. HARNESS:
sipral-interop built with its `video` feature. Exits 0 when all held.
"""

import os
import pathlib
import re
import socket
import subprocess
import sys
import tempfile
import time
import xml.etree.ElementTree as ElementTree

SDK = pathlib.Path(os.environ.get("ANDROID_HOME", pathlib.Path.home() / "Library/Android/sdk"))
PACKAGE = "org.sipral.phone"
ECHO_PORT = 5072
EMULATOR_PORT = 5594
SERIAL = f"emulator-{EMULATOR_PORT}"


def own_address() -> str:
    """This machine's address, which an emulator reaches through its own router."""
    with socket.socket(socket.AF_INET, socket.SOCK_DGRAM) as probe:
        probe.connect(("192.0.2.1", 9))  # chooses a route, sends nothing
        return probe.getsockname()[0]


def adb(*args: str, text: str | None = None, check: bool = True) -> str:
    done = subprocess.run(
        [SDK / "platform-tools/adb", "-s", SERIAL, *args],
        input=text, capture_output=True, text=True, timeout=120, check=False,
    )
    if check and done.returncode != 0:
        raise SystemExit(f"adb {args[0]}: {done.stderr.strip() or done.stdout.strip()}")
    return done.stdout


def until(what: str, seconds: float, done) -> None:
    deadline = time.monotonic() + seconds
    while not done():
        if time.monotonic() > deadline:
            raise TimeoutError(what)
        time.sleep(0.5)


def said() -> list[str]:
    """The application's own lines so far."""
    return [
        line.split("SipralPhone", 1)[-1]
        for line in adb("logcat", "-d", "-v", "time", "-s", "SipralPhone:V").splitlines()
        if "SipralPhone" in line
    ]


def on_screen() -> dict[str, tuple[int, int]]:
    """Where each named thing on the screen is."""
    adb("shell", "uiautomator dump /sdcard/window.xml >/dev/null 2>&1", check=False)
    shown = adb("shell", "cat /sdcard/window.xml", check=False)
    if not shown.startswith("<?xml"):
        return {}
    places: dict[str, tuple[int, int]] = {}
    for node in ElementTree.fromstring(shown).iter("node"):
        left, top, right, bottom = map(int, re.findall(r"\d+", node.get("bounds", "[0,0][0,0]")))
        for name in (node.get("text"), node.get("content-desc")):
            if name:
                places.setdefault(name, ((left + right) // 2, (top + bottom) // 2))
    return places


def hit(place: tuple[int, int]) -> None:
    adb("shell", f"input tap {place[0]} {place[1]}")


def press(name: str) -> tuple[int, int]:
    """Press what is called `name`, once it is on the screen."""
    found: list[tuple[int, int]] = []

    def there() -> bool:
        place = on_screen().get(name)
        if place:
            found.append(place)
        return bool(place)

    until(f"{name!r} on the screen: {list(on_screen())[:12]}", 20, there)
    hit(found[0])
    return found[0]


def prepare(apk: str, here: str) -> None:
    adb("install", "-r", "-g", apk)
    adb("shell", f"dumpsys deviceidle whitelist +{PACKAGE}")
    files = {
        "account-import": f"server={here}:{ECHO_PORT}\nusername=caller\npassword=none\ntransport=udp\nencryption=off\n",
        "video-test": "place=video\nanswer=video\nsource=synthetic\n",
    }
    for name, held in files.items():
        into = f"mkdir -p files; cat > files/{name}.properties"
        adb("shell", f"run-as {PACKAGE} sh -c '{into}'", text=held)


def call(echo_log: pathlib.Path) -> None:
    adb("shell", "am", "start", "-W", "-n", f"{PACKAGE}/.MainActivity")
    until("registered", 30, lambda: any("registration registered" in line for line in said()))
    for _ in range(6):  # what the first run asks, already granted or not needed here
        places = on_screen()
        if "Keypad" in places:
            break
        for name in ("Not now", "Done", "Skip"):
            if name in places:
                hit(places[name])
                time.sleep(1)
                break
    press("Keypad")
    press("1")
    press("Call")
    until("pictures from the echo", 30, lambda: "pictures back" in echo_log.read_text())
    time.sleep(5)
    camera = press("Camera off")
    time.sleep(4)
    hit(camera)
    time.sleep(4)
    adb("shell", "svc wifi disable")
    time.sleep(10)
    press("End call")
    until("the call's end", 20, lambda: " ended " in echo_log.read_text())
    time.sleep(2)


def judge(lines: list[str], echoed: str) -> bool:
    held = True

    def holds(what: str, yes: bool) -> None:
        nonlocal held
        held &= yes
        print(f"  {'ok  ' if yes else 'FAIL'}  {what}")

    came = [int(n) for n in re.findall(r": (\d+) pictures back", echoed)]
    since_moved = echoed.rsplit("VideoChanged", 1)[-1]
    after = sum(int(n) for n in re.findall(r": (\d+) pictures back", since_moved))
    totals = [line for line in lines if "video: sent " in line]
    print(f"        {totals[-1].strip(' :') if totals else 'no totals written'}")
    decoded = max((int(n) for line in totals for n in re.findall(r"decoded (\d+)", line)), default=0)
    holds("the call came up with video", "VideoStarted" in echoed)
    # an emulator encodes in software, a few pictures a second: enough of them to be a film, and no
    # word on how many a phone makes
    holds(f"pictures reached the echo: {sum(came)}", sum(came) >= 100)
    holds(f"and came back and were decoded: {decoded}", decoded >= sum(came) * 8 // 10 > 0)
    holds("the camera turned off, and the far end was told", "direction: SendOnly" in echoed)
    holds("and on again", echoed.count("direction: SendRecv") >= 2)
    holds(f"without Wi-Fi the pictures went on: {after} came to the echo", after >= 30)
    holds("the call ended as asked", " ended " in echoed)
    return held


def main() -> int:
    if len(sys.argv) != 4:
        print(__doc__)
        return 2
    avd, apk, harness = sys.argv[1:]
    here = own_address()
    with tempfile.TemporaryDirectory() as folder:
        echo_log = pathlib.Path(folder) / "echo"
        with open(echo_log, "w", encoding="utf-8") as out, open(pathlib.Path(folder) / "emulator", "w", encoding="utf-8") as noise:
            echo = subprocess.Popen([harness, "--video-echo", f"{here}:{ECHO_PORT}"], stdout=out, stderr=subprocess.STDOUT)
            emulator = subprocess.Popen(
                [SDK / "emulator/emulator", "-avd", avd, "-port", str(EMULATOR_PORT), "-no-window", "-no-audio",
                 "-no-boot-anim", "-no-snapshot", "-read-only"],
                stdout=noise, stderr=subprocess.STDOUT,
            )
            try:
                until("the emulator's start", 240, lambda: adb("shell", "getprop sys.boot_completed", check=False).strip() == "1")
                prepare(apk, here)
                failure = None
                try:
                    call(echo_log)
                except (TimeoutError, SystemExit) as why:
                    failure = why
                lines, echoed = said(), echo_log.read_text()
                held = judge(lines, echoed) and failure is None
                if not held:
                    print(f"  FAIL  {failure}" if failure else "")
                    print("\n".join(f"  app   {line}" for line in lines))
                    print("\n".join(f"  echo  {line}" for line in echoed.splitlines()))
                return 0 if held else 1
            finally:
                echo.terminate()
                adb("emu", "kill", check=False)
                try:
                    emulator.wait(30)
                except subprocess.TimeoutExpired:
                    emulator.kill()


if __name__ == "__main__":
    sys.exit(main())
