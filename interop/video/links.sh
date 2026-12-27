#!/usr/bin/env bash
# SPDX-License-Identifier: AGPL-3.0-only OR LicenseRef-Sipral-Commercial
# Copyright (c) 2026 Sipral

# A call with video over the voice lab's bad links, for `scripts/lab.sh video`:
#
#   links.sh <harness>
#
# Both ends are the harness (interop/harness/src/video/rough.rs), in one
# container whose loopback goes through interop/voice/shaper.py, with the
# links and the seeds of interop/voice/lab.py. The encoder is Chrome's own
# (interop/video/encoder/), which makes a keyframe when the call's stream asks
# for one and aims for the bit rate it names. FFmpeg then decodes what left
# and what arrived, and compares each with the film by SSIM, picture for
# picture: one that never arrived is the one before it still on the screen.
#
# Set for a run: SIPRAL_VIDEO_LINKS, SIPRAL_VIDEO_SEEDS (1 2 3),
# SIPRAL_VIDEO_SECONDS of each call (60) and SIPRAL_VIDEO_CODECS (vp8).

set -u
HARNESS="$1"
HERE=$(cd "$(dirname "$0")" && pwd)
VOICE=$(cd "$HERE/../voice" && pwd)
PREFIX="${COMPOSE_PROJECT_NAME:-sipral-interop}-video-$$"
SECONDS_LONG="${SIPRAL_VIDEO_SECONDS:-60}"
PICTURES=250
STATUS=0
WORK=$(mktemp -d "${SIPRAL_VIDEO_WORK:-${TMPDIR:-/tmp}}/sipral-links.XXXXXX")

said() { printf '  %-5s %s\n' "$1" "$2"; [ "$1" != FAIL ] || STATUS=1; }
gone() { docker rm -f "$PREFIX-ends" "$PREFIX-encoder" >/dev/null 2>&1; }
ends() { docker exec "$PREFIX-ends" "$@"; }
trap 'gone; docker run --rm -v "$WORK:/w" sipral-video-links:local sh -c "rm -rf /w/*" 2>/dev/null; rmdir "$WORK"' EXIT

# What a link has to leave of the picture: the least SSIM of what is on the
# screen, and the longest the picture may stand still, in milliseconds. What
# keeps a clean link from its limits is this stack or the encoder.
limits() {
    case $1 in
        clean) echo "0.90 500" ;;
        loss10 | loss20 | mobile) echo "0.70 3000" ;;
        # the link itself is gone for three seconds of it
        blackout) echo "0.70 5000" ;;
        *) echo "0.80 2000" ;;
    esac
}

# How like the film the pictures of $1 are, by SSIM: the mean, and the mean of
# the worst second.
likeness() {
    # fatal alone: the muxer complains of each picture that is shown twice
    ends sh -c 'ffmpeg -hide_banner -loglevel fatal -nostdin -copyts -i "/films/$1" \
            -stream_loop -1 -f rawvideo -pix_fmt yuv420p -s 640x360 -r 25 -i /films/source.yuv \
            -lavfi "[0]fps=25:start_time=0,tpad=stop=-1:stop_mode=clone,trim=end_frame=$2,setpts=N/25/TB,format=yuv420p[got];
                [1]trim=end_frame=$2,setpts=N/25/TB[film];
                [got][film]ssim=shortest=1:stats_file=/tmp/ssim" -f null - \
        && sed -n "s/.* All:\([0-9.]*\) .*/\1/p" /tmp/ssim \
        | awk "{ sum += \$1; second += \$1 }
            NR % 25 == 0 { if (worst == \"\" || second < worst) worst = second; second = 0 }
            END { if (NR == $2) printf \"%.4f %.4f\", sum / NR, worst / 25 }"' \
        sh "$1" $((SECONDS_LONG * 25))
}

call() {
    local link="$1" seed="$2" codec="$3" spec least still figures shown sent stood worst why=()
    read -r least still <<<"$(limits "$link")"
    spec=$(cd "$VOICE" && python3 -c 'import sys, lab; print(lab.link_spec(sys.argv[1]))' "$link") \
        || { said FAIL "$link is not a link of the voice lab"; return; }
    ends sh -c 'rm -f /films/sent.ivf /films/shown.ivf /films/shaper.*'
    docker exec -d "$PREFIX-ends" sh -c 'echo $$ >/films/shaper.pid
        exec python3 /voice/shaper.py run --spec "$1" --seed "$2" --count "$3" --video 96,97 \
            --queue-in 10 --queue-out 11 --log /films/shaper.log >/films/shaper.out 2>&1' \
        sh "$spec" "$seed" $((SECONDS_LONG * 50 + 500))
    ends sh -c 'for _ in $(seq 100); do grep -q shaping /films/shaper.out 2>/dev/null && exit; sleep 0.1; done; exit 1' \
        || { said FAIL "$link: the link did not start: $(ends cat /films/shaper.out)"; return; }
    docker rm -f "$PREFIX-encoder" >/dev/null 2>&1
    docker run -d --name "$PREFIX-encoder" --network "container:$PREFIX-ends" --shm-size 512m \
        -v "$HERE/encoder:/lab/video:ro" -v "$WORK:/films:ro" --entrypoint node \
        sipral-lab-browser /lab/video/run.mjs 127.0.0.1:5900 "$codec" >/dev/null
    figures=$(ends timeout $((SECONDS_LONG + 180)) env SIPRAL_VIDEO_DIR=/films \
        /harness --video-rough "$SECONDS_LONG" 127.0.0.1:5900 "$codec" 2>&1) || STATUS=1
    ends sh -c 'kill -TERM "$(cat /films/shaper.pid)"
        for _ in $(seq 100); do [ -s /films/shaper.log ] && exit; sleep 0.1; done; exit 1' \
        || { said FAIL "$link: the link left no log"; return; }
    printf '  %s, seed %s: %s\n' "$link" "$seed" "$(head -1 "$WORK/shaper.log" | sed 's/.*"counts": //; s/, "first.*//')"
    printf '%s\n' "$figures" | grep -v '^  figures '
    if ! printf '%s\n' "$figures" | grep -q '^  figures '; then
        docker logs "$PREFIX-encoder" 2>&1 | tail -5 | sed 's/^/    encoder  /'
        STATUS=1
        return
    fi
    read -r shown worst <<<"$(likeness shown.ivf)"
    read -r sent _ <<<"$(likeness sent.ivf)"
    stood=$(printf '%s\n' "$figures" | sed -n 's/^  figures still_ms=\([0-9]*\) .*/\1/p')
    awk -v like="${shown:-0}" -v least="$least" 'BEGIN { exit !(like >= least) }' \
        || why+=("less than $least")
    [ "$stood" -le "$still" ] || why+=("it stood still for $stood ms, more than $still")
    if [ "$link" = clean ]; then
        # nothing is lost, so nothing may be missing; and the bit rate has to
        # come near the 1200 kbit/s there is room for, not to it: a rate the
        # encoder leaves unused is raised no further
        printf '%s\n' "$figures" | grep -q "arrived=\([0-9]*\) asked=\1 " \
            || why+=("a picture is missing")
        [ "$(printf '%s\n' "$figures" | sed -n 's/^  figures .*highest_kbps=//p')" -ge 1000 ] \
            || why+=("the bit rate stayed under 1000 kbit/s")
    fi
    if [ ${#why[@]} = 0 ]; then
        said ok "$codec over $link, seed $seed: SSIM $shown on the screen, $worst its worst second, $sent as encoded"
    else
        said FAIL "$codec over $link, seed $seed: SSIM ${shown:-not measured} on the screen, ${worst:-?} its worst second, ${sent:-?} as encoded: $(IFS=';'; echo "${why[*]}")"
    fi
}

docker build -q -t sipral-video-links:local - >/dev/null <<'RECIPE' || { said FAIL "no image"; exit 1; }
FROM debian:trixie-slim
RUN apt-get update && apt-get install -y --no-install-recommends ffmpeg nftables python3 && rm -rf /var/lib/apt/lists/*
RECIPE
# the queue the link reads from; loading it needs the host's root
modprobe -a nfnetlink_queue nft_queue 2>/dev/null
docker run -d --name "$PREFIX-ends" --network bridge \
    --cap-add NET_ADMIN --cap-add NET_RAW --cap-add SYS_NICE \
    -v "$WORK:/films" -v "$HARNESS:/harness:ro" -v "$VOICE:/voice:ro" \
    -e PYTHONDONTWRITEBYTECODE=1 ${SIPRAL_HARNESS_SEED:+-e SIPRAL_HARNESS_SEED} \
    sipral-video-links:local sleep 2147483647 >/dev/null || { said FAIL "no container"; exit 1; }
docker exec -i "$PREFIX-ends" nft -f - <<'RULES' || { said FAIL "no way through the link"; exit 1; }
add table inet links
add chain inet links out { type filter hook output priority 0; }
add rule inet links out ip saddr 127.0.0.1 ip daddr 127.0.0.2 meta l4proto udp queue flags bypass to 11
add rule inet links out ip saddr 127.0.0.2 ip daddr 127.0.0.1 meta l4proto udp queue flags bypass to 10
RULES
# the film the encoder is given, and the two the ends are bound with
ends sh -c 'cd /films
    ffmpeg -hide_banner -loglevel error -f lavfi -i "testsrc2=size=640x360:rate=25" -frames:v "$1" -pix_fmt yuv420p -f rawvideo source.yuv
    ffmpeg -hide_banner -loglevel error -f lavfi -i "testsrc2=size=640x360:rate=25" -frames:v 50 -pix_fmt yuv420p -c:v libvpx film.ivf
    ffmpeg -hide_banner -loglevel error -f lavfi -i "testsrc2=size=640x360:rate=25" -frames:v 50 -pix_fmt yuv420p \
        -c:v libx264 -profile:v baseline -x264-params aud=1:repeat-headers=1 -f h264 film.h264' sh "$PICTURES" \
    || { said FAIL "the films were not made"; exit 1; }

for codec in ${SIPRAL_VIDEO_CODECS:-vp8}; do
    for link in ${SIPRAL_VIDEO_LINKS:-clean wifi bursts lossy mobile loss10 blackout}; do
        for seed in ${SIPRAL_VIDEO_SEEDS:-1 2 3}; do
            call "$link" "$seed" "$codec"
        done
    done
done
exit "$STATUS"
