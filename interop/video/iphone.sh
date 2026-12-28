#!/usr/bin/env bash
# SPDX-License-Identifier: AGPL-3.0-only OR LicenseRef-Sipral-Commercial
# Copyright (c) 2026 Sipral
#
# Sipral Phone on the iOS simulator in a call with video, with nobody at the
# screen: it calls the harness's echo on this machine, sends its drawn picture
# through the platform's encoder, turns the camera off and on, is told of
# another network, and shows what comes back. What both ends wrote is read
# afterwards.
#
#   interop/video/iphone.sh UDID APP HARNESS
#
# UDID: a simulator (xcrun simctl list devices available), booted here and
# shut down again if it was not running. APP: SipralPhone.app for the
# simulator, a debug build (scripts/package/ios-app.sh --app phone). HARNESS:
# sipral-interop built with its `video` feature. Exits 0 when all held.
set -uo pipefail

[ $# -eq 3 ] || { sed -n '6,17s/^# \{0,1\}//p' "$0"; exit 2; }
DEVICE="$1" APP="$2" HARNESS="$3"
ID=org.sipral.phone
PORT="${SIPRAL_VIDEO_ECHO_PORT:-5071}"
SECONDS_LONG=20
OUT="$(mktemp -d)"
BOOTED=0
FAILED=0

finish() {
    if [ -n "${ECHO_PID:-}" ]; then
        kill "$ECHO_PID"
        wait "$ECHO_PID"
    fi 2>/dev/null
    xcrun simctl terminate "$DEVICE" "$ID" >/dev/null 2>&1
    [ "$BOOTED" -eq 0 ] || xcrun simctl shutdown "$DEVICE" >/dev/null 2>&1
    rm -rf "$OUT"
}
trap finish EXIT

if ! xcrun simctl list devices booted | grep -q "$DEVICE"; then
    xcrun simctl boot "$DEVICE" || exit 2
    BOOTED=1
fi
xcrun simctl bootstatus "$DEVICE" >/dev/null || exit 2
xcrun simctl install "$DEVICE" "$APP" || exit 2
xcrun simctl privacy "$DEVICE" grant microphone "$ID"
LOG="$(xcrun simctl get_app_container "$DEVICE" "$ID" data)/Library/Application Support/Logs/sipral-phone.log"
rm -f "$LOG"

"$HARNESS" --video-echo "127.0.0.1:$PORT" >"$OUT/echo" 2>&1 &
ECHO_PID=$!
for _ in $(seq 50); do grep -q '^echoing' "$OUT/echo" && break; sleep 0.1; done
grep -q '^echoing' "$OUT/echo" || { cat "$OUT/echo"; exit 2; }

export SIMCTL_CHILD_SIPRAL_PHONE_SERVER=127.0.0.1 SIMCTL_CHILD_SIPRAL_PHONE_PORT="$PORT"
export SIMCTL_CHILD_SIPRAL_PHONE_TRANSPORT=udp SIMCTL_CHILD_SIPRAL_PHONE_USER=caller
export SIMCTL_CHILD_SIPRAL_PHONE_REGISTER=0 SIMCTL_CHILD_SIPRAL_PHONE_PATH_MTU=4000
export SIMCTL_CHILD_SIPRAL_PHONE_CALL=echo SIMCTL_CHILD_SIPRAL_PHONE_CALL_SECONDS=$SECONDS_LONG
export SIMCTL_CHILD_SIPRAL_PHONE_VIDEO=1 SIMCTL_CHILD_SIPRAL_PHONE_EVIDENCE=1
export SIMCTL_CHILD_SIPRAL_PHONE_CAMERA_OFF_AFTER=6 SIMCTL_CHILD_SIPRAL_PHONE_CAMERA_ON_AFTER=9
export SIMCTL_CHILD_SIPRAL_PHONE_NETWORK_AFTER=13
xcrun simctl launch --terminate-running-process "$DEVICE" "$ID" >/dev/null || exit 2
for _ in $(seq $((SECONDS_LONG + 25))); do
    grep -q ' call ended ' "$LOG" 2>/dev/null && break
    sleep 1
done
sleep 1
# The process's own lines, without the date.
APP_SAID="$(grep ' app ' "$LOG" 2>/dev/null | cut -dT -f2-)"

said() { printf '%s\n' "$APP_SAID" | grep -qE "$1"; }
# The number that follows "$1" in the summary the application writes at the end.
counted() {
    printf '%s\n' "$APP_SAID" | sed -n "s/.* video over: .*$1 \([0-9][0-9]*\).*/\1/p" | tail -1
}
holds() { # what, command...
    local what="$1"
    shift
    if "$@"; then printf '  ok    %s\n' "$what"; else
        printf '  FAIL  %s\n' "$what"
        FAILED=1
    fi
}
at_least() { [ "${1:-0}" -ge "$2" ] 2>/dev/null; }

SENT="$(counted sent)" SHOWN="$(counted shown)" BAD="$(counted failed)"
# Pictures the echo sent back in the last whole seconds, after the other network.
AFTER="$(awk '/VideoChanged/ { n = 0; m++ } / pictures back/ && m >= 3 { n += $2 } END { print n + 0 }' "$OUT/echo")"
holds "the call came up with video both ways" said 'app video h264, sendRecv'
holds "pictures went out: ${SENT:-none}" at_least "$SENT" 250
holds "and came back and were shown: ${SHOWN:-none}" at_least "$SHOWN" $((${SENT:-0} * 9 / 10))
holds "every picture was decoded" [ "${BAD:-1}" -eq 0 ]
holds "the camera turned off, and the far end was told" said 'video h264, recvOnly'
holds "and on again" said 'app camera turned on'
holds "on another network the pictures went on: $AFTER came to the echo" at_least "$AFTER" 60
holds "the call ended as asked" said 'call ended \(localHangup'
if [ "$FAILED" -ne 0 ]; then
    printf '%s\n' "$APP_SAID" | sed 's/^/  app   /'
    sed 's/^/  echo  /' "$OUT/echo"
fi
exit "$FAILED"
