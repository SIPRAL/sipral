#!/usr/bin/env bash
# SPDX-License-Identifier: AGPL-3.0-only OR LicenseRef-Sipral-Commercial
# Copyright (c) 2026 Sipral

# A call with video between this stack and another client, one each way, for
# `scripts/lab.sh video`:
#
#   partners.sh <harness> <network> baresip|linphone|chrome ...
#
# Each client is its distribution's package, run and never read, in an image
# built from that package alone (chrome's is `scripts/lab.sh browser`'s own),
# with a synthetic picture for a camera. The harness holds the calls to what
# interop/harness/src/video/partner.rs says: its pictures counted, a keyframe
# asked of it, and one it has to ask for. This adds what only the client can
# show: the picture it says is on its screen, and the one it says it sends,
# each found again in what the other end sent by FFmpeg's SSIM, at least
# SIPRAL_VIDEO_ALIKE (0.85).
#
# pjsua is not here: Alpine's package, the lab's, is built without video.

set -u
HARNESS="$1"
NETWORK="$2"
shift 2
HERE=$(cd "$(dirname "$0")" && pwd)
ROOT=$(cd "$HERE/../.." && pwd)
PREFIX="${COMPOSE_PROJECT_NAME:-sipral-interop}-video-$$"
ALIKE="${SIPRAL_VIDEO_ALIKE:-0.85}"
WORK=$(mktemp -d "${SIPRAL_VIDEO_WORK:-${TMPDIR:-/tmp}}/sipral-video.XXXXXX")
STATUS=0

said() { printf '  %-5s %s\n' "$1" "$2"; [ "$1" != FAIL ] || STATUS=1; }
gone() { docker rm -f "$PREFIX-harness" "$PREFIX-client" >/dev/null 2>&1; }
trap 'gone; docker run --rm -v "$WORK:/w" sipral-video-tools:local sh -c "rm -rf /w/*" 2>/dev/null; rmdir "$WORK"' EXIT

image() {
    docker build -q -t "sipral-video-$1:local" - >/dev/null || { said FAIL "$1: no image"; return 1; }
}
tools() { docker run --rm -v "$WORK:/films" -w /films sipral-video-tools:local "$@"; }
ffmpeg_() { tools ffmpeg -hide_banner -loglevel error -nostdin -y "$@"; }

# The harness, in a container of its own beside the client's; its output is
# read as it comes, since it says when to dial and when to look.
harness() {
    docker rm -f "$PREFIX-harness" >/dev/null 2>&1
    docker run -d --name "$PREFIX-harness" --network "$NETWORK" \
        -v "$WORK:/films" -v "$HARNESS:/harness:ro" -e SIPRAL_VIDEO_DIR=/films \
        ${SIPRAL_HARNESS_SEED:+-e SIPRAL_HARNESS_SEED} \
        sipral-video-tools:local /harness --video-partner "$@" >/dev/null
}
# The rest of a line of the harness's that starts with $1, once there are $2.
told() {
    local tries=0 line
    while [ "$tries" -lt 600 ]; do
        line=$(docker logs "$PREFIX-harness" 2>&1 | sed -n "s/^  $1: //p" | sed -n "${2:-1}p")
        [ -z "$line" ] || { printf '%s\n' "$line"; return 0; }
        [ "$(docker inspect -f '{{.State.Running}}' "$PREFIX-harness" 2>/dev/null)" = true ] || return 1
        tries=$((tries + 1))
        sleep 0.2
    done
    return 1
}
finished() {
    local status
    status=$(timeout 120 docker wait "$PREFIX-harness") || status=1
    docker logs "$PREFIX-harness" 2>&1 | grep -v '^  look:\|^  dial:'
    [ "$status" = 0 ] || STATUS=1
    return "$status"
}
address() {
    docker inspect -f "{{(index .NetworkSettings.Networks \"$NETWORK\").IPAddress}}" "$1"
}

# How like the picture $1 the most like it of the film $2 is, by SSIM.
likeness() {
    tools sh -c 'ffmpeg -hide_banner -loglevel error -nostdin -loop 1 -i "$1" -i "$2" -lavfi "
            [0]scale=640:360,setsar=1,setpts=N,format=yuv420p[one];
            [1]scale=640:360,setsar=1,setpts=N,format=yuv420p[film];
            [film][one]ssim=shortest=1:stats_file=/tmp/ssim" -f null - \
        && sed -n "s/.* All:\([0-9.]*\) .*/\1/p" /tmp/ssim | sort -g | tail -1' sh "$1" "$2"
}
found() {
    local what="$1" like
    like=$(likeness "$2" "$3")
    if awk -v like="${like:-0}" -v least="$ALIKE" 'BEGIN { exit !(like >= least) }'; then
        said ok "$what (SSIM $like)"
    else
        said FAIL "$what: SSIM ${like:-not measured}, less than $ALIKE"
    fi
}

# --- the clients: started, told to dial, told to say what they show and send

start_baresip() {
    image baresip <<'RECIPE' || return 1
FROM fedora:44
RUN dnf -y -q install baresip baresip-vp8 baresip-snapshot && dnf clean all
RECIPE
    docker run -d --name "$PREFIX-client" --network "$NETWORK" \
        -v "$HERE:/video:ro" -v "$WORK:/films" sipral-video-baresip:local \
        bash /video/baresip.sh >/dev/null
}
tell_baresip() {
    docker exec "$PREFIX-client" bash -c "printf '/%s\\n' '$1' >/dev/udp/127.0.0.1/5555"
}
baresip_talks() { :; }
baresip_shows() {
    tell_baresip "snapshot_recv /films/shown.png"
    tell_baresip "snapshot_send /films/camera.png"
}

start_linphone() {
    image linphone <<'RECIPE' || return 1
FROM debian:trixie-slim
RUN apt-get update && apt-get install -y --no-install-recommends linphone-cli && rm -rf /var/lib/apt/lists/*
RECIPE
    docker run -d --name "$PREFIX-client" --network "$NETWORK" \
        -v "$HERE:/video:ro" -v "$WORK:/films" sipral-video-linphone:local \
        sh /video/linphone.sh >/dev/null
}
# Its still picture is sent once a second unless a call that runs is told
# otherwise; told again and again, its encoder starts over each time.
linphone_talks() {
    local tries=0
    until [ "$(docker logs "$PREFIX-client" 2>&1 | grep -c 'Media streams established.*video')" -ge "$1" ]; do
        [ "$tries" -lt 300 ] || return
        tries=$((tries + 1))
        sleep 0.1
    done
    tell_linphone 'staticpic fps 10'
}
tell_linphone() { docker exec "$PREFIX-client" sh -c "printf '%s\\n' '$1' >/tmp/in"; }
linphone_shows() {
    tell_linphone "snapshot /films/shown.jpg"
    cp "$WORK/still.jpg" "$WORK/camera.jpg"
}

# A client called directly and calling directly: each way, the harness's own
# checks, then the two pictures.
direct() {
    local client="$1" suffix="$2" to way calls=0
    "start_$client" || return
    sleep 3
    to=$(address "$PREFIX-client")
    for way in called calling; do
        rm -f "$WORK/shown.$suffix" "$WORK/camera.$suffix" "$WORK/partner.ivf"
        if [ "$way" = called ]; then
            harness call "sip:$client@$to:5060" "$to:5060"
        else
            harness take "$to:5060"
            "tell_$client" "$(dial_$client "$(told dial)")"
        fi
        calls=$((calls + 1))
        "${client}_talks" "$calls"
        if told look >/dev/null; then
            sleep 1
            "${client}_shows"
        fi
        if finished; then
            found "$client, $way: the picture on its screen is of the film" "shown.$suffix" film.ivf
            found "$client, $way: the picture it sends arrives" "camera.$suffix" partner.ivf
        else
            docker logs "$PREFIX-client" 2>&1 | tail -15 | sed 's/^/    client  /'
        fi
    done
    gone
}
dial_baresip() { printf 'dial %s' "$1"; }
dial_linphone() { printf 'call %s' "$1"; }

# Chrome, in a page that is a phone at the lab's Kamailio, called and then
# calling in one run of the harness: the network has to be the lab's, with
# that proxy on it.
chrome() {
    local way status count=0 films=(partner.called.ivf partner.ivf)
    ffmpeg_ -f lavfi -i "testsrc=size=640x360:rate=25" -frames:v 50 -pix_fmt yuv420p camera.y4m \
        || { said FAIL "chrome: no film for its camera"; return; }
    rm -f "$WORK/partner.ivf"
    docker run -d --name "$PREFIX-client" --network "$NETWORK" --shm-size 256m \
        -v "$HERE:/video:ro" -v "$WORK:/films" --entrypoint sh sipral-lab-browser \
        -c 'cp /video/chrome/page.js . && npx esbuild page.js --bundle --format=iife --platform=browser \
                --log-level=error --outfile=/tmp/page.bundle.js && cp /video/chrome/run.mjs video.mjs \
            && exec node video.mjs' >/dev/null
    harness browser kamailio:5060
    for way in called calling; do
        count=$((count + 1))
        told look "$count" >/dev/null || break
        docker exec "$PREFIX-client" touch /films/look
        sleep 2
        mv "$WORK/shown.png" "$WORK/shown.$way.png"
        [ "$way" = calling ] || { told dial >/dev/null && mv "$WORK/partner.ivf" "$WORK/partner.called.ivf"; }
    done
    finished
    status=$(timeout 60 docker wait "$PREFIX-client") || status=1
    docker logs "$PREFIX-client" 2>&1
    [ "$status" = 0 ] || STATUS=1
    count=0
    for way in called calling; do
        found "chrome, $way: the picture on its screen is of the film" "shown.$way.png" film.ivf
        ffmpeg_ -i "${films[$count]}" -update 1 last.png
        found "chrome, $way: the picture it sends arrives" last.png camera.y4m
        count=$((count + 1))
    done
    gone
}

# one keyframe in the film, and twenty seconds to the next: a client that lost
# a picture has to ask, Chrome after three seconds without one it can decode
image tools <<'RECIPE' || exit 1
FROM debian:trixie-slim
RUN apt-get update && apt-get install -y --no-install-recommends ffmpeg && rm -rf /var/lib/apt/lists/*
RECIPE
ffmpeg_ -f lavfi -i "testsrc2=size=640x360:rate=25" -frames:v 500 -pix_fmt yuv420p \
    -c:v libvpx -deadline realtime -cpu-used 4 -b:v 900k -g 9999 -keyint_min 9999 -f ivf film.ivf \
    && ffmpeg_ -f lavfi -i "smptehdbars=size=640x360" -frames:v 1 -q:v 2 still.jpg \
    || { said FAIL "the films were not made"; exit 1; }

for client in "$@"; do
    case $client in
        baresip) direct baresip png ;;
        linphone) direct linphone jpg ;;
        chrome) chrome ;;
        *) said FAIL "$client is not a client this calls" ;;
    esac
done
exit "$STATUS"
