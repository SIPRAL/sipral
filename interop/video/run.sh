#!/usr/bin/env bash
# SPDX-License-Identifier: AGPL-3.0-only OR LicenseRef-Sipral-Commercial
# Copyright (c) 2026 Sipral

# A film beside a call, for `scripts/lab.sh video`: FFmpeg makes one in H.264
# and one in VP8, plays each into this stack's RTP and records each out of it,
# with no call between them; then the harness plays them in calls to each
# server's echo (interop/harness/src/video.rs), and FFmpeg decodes what came
# back beside what went out. The two have to be the same pictures.
#
#   run.sh <harness> [<server>:<port> ...]     without a server, the RTP alone
#
# FFmpeg and its encoders are run and nothing of theirs is linked or kept.

set -u
HARNESS="$1"
shift
FILMS=$(mktemp -d)
trap 'rm -rf "$FILMS"' EXIT
STATUS=0
PICTURES=150

quietly() { ffmpeg -hide_banner -loglevel error -nostdin -y "$@"; }
said() { printf '  %-5s %s\n' "$1" "$2"; [ "$1" = ok ] || STATUS=1; }

# the hash of every picture a decoder makes of a film
decoded() { quietly -i "$1" -f framemd5 - | grep -v '^#' | awk -F, '{ print $NF }'; }
same_pictures() {
    local want got
    want=$(decoded "$1") && got=$(decoded "$2") || return 1
    [ "$(printf '%s\n' "$want" | wc -l)" -eq "$PICTURES" ] && [ "$want" = "$got" ]
}

SOURCE=(-f lavfi -i "testsrc2=size=640x360:rate=25" -frames:v "$PICTURES" -pix_fmt yuv420p)
quietly "${SOURCE[@]}" -c:v libx264 -profile:v baseline -level 3.1 -preset veryfast \
    -tune zerolatency -b:v 900k -maxrate 900k -bufsize 450k -g 50 \
    -x264-params aud=1:repeat-headers=1 -f h264 "$FILMS/film.h264" \
    && quietly "${SOURCE[@]}" -c:v libvpx -deadline realtime -cpu-used 4 -b:v 900k -g 50 \
        -f ivf "$FILMS/film.ivf" \
    || { said FAIL "the films were not made"; exit 1; }

for kind in h264 vp8; do
    case $kind in
        h264) film="$FILMS/film.h264"; payload=97; name=H264; fmtp="packetization-mode=1" ;;
        vp8) film="$FILMS/film.ivf"; payload=96; name=VP8; fmtp="" ;;
    esac
    back="$FILMS/ours.${film##*.}"
    "$HARNESS" --video-rtp receive $kind 127.0.0.1:5004 "$film" "$back" &
    receiver=$!
    sleep 1
    quietly -re -fflags +genpts -i "$film" -c copy -payload_type $payload \
        -f rtp "rtp://127.0.0.1:5004?pkt_size=1200" >/dev/null
    if wait "$receiver" && same_pictures "$film" "$back"; then
        said ok "$name: FFmpeg's packets, read here"
    else
        said FAIL "$name: FFmpeg's packets, read here"
    fi

    {
        printf 'v=0\r\no=- 0 0 IN IP4 127.0.0.1\r\ns=film\r\nc=IN IP4 127.0.0.1\r\nt=0 0\r\n'
        printf 'm=video 5006 RTP/AVP %s\r\na=rtpmap:%s %s/90000\r\n' $payload $payload $name
        [ -n "$fmtp" ] && printf 'a=fmtp:%s %s\r\n' $payload "$fmtp"
    } >"$FILMS/film.sdp"
    theirs="$FILMS/theirs.${film##*.}"
    timeout 30 ffmpeg -hide_banner -loglevel error -nostdin -y \
        -protocol_whitelist file,udp,rtp -i "$FILMS/film.sdp" \
        -c copy -frames:v "$PICTURES" "$theirs" &
    recorder=$!
    sleep 2
    "$HARNESS" --video-rtp send $kind 127.0.0.1:5006 "$film"
    if wait "$recorder" && same_pictures "$film" "$theirs"; then
        said ok "$name: this stack's packets, read by FFmpeg"
    else
        said FAIL "$name: this stack's packets, read by FFmpeg"
    fi
done

for server in "$@"; do
    printf '  note  a film at %s\n' "${server%:*}"
    rm -f "$FILMS"/back-*
    SIPRAL_FLOWS=video SIPRAL_VIDEO_DIR="$FILMS" \
        "$HARNESS" "${server%:*}" "${server##*:}" 9000 || STATUS=1
    for back in "$FILMS"/back-*; do
        film="$FILMS/film.${back##*.}"
        if same_pictures "$film" "$back"; then
            said ok "${back##*/}: decoded, the pictures that were sent"
        else
            said FAIL "${back##*/}: decoded, not the pictures that were sent"
        fi
    done
done
exit "$STATUS"
