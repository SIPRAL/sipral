#!/usr/bin/env bash
# SPDX-License-Identifier: AGPL-3.0-only OR LicenseRef-Sipral-Commercial
# Copyright (c) 2026 Sipral
#
# The numbers in docs/19-numbers.md, measured rather than remembered.
#
#   scripts/bench.sh            everything below, printed as the document's
#                               own table rows
#   scripts/bench.sh scale      thousands of calls held with audio, two
#                               processes on this machine (step_scale)
#
# What it measures, and what each number is worth knowing:
#
# - the shared library's size, stripped, for this platform: what an
#   application ships, and the first question every integrator asks;
# - the cost of one frame of audio, with two hundred calls running on four
#   threads (crates/sipral-ffi's own load test): what decides how many calls
#   a machine holds. Every time here is wall-clock time on the thread making
#   the calls, not the processor time the operating system charged it, so a
#   busy machine reads slower;
# - the peak memory of that run against the same run with one call: the
#   difference over a hundred and ninety-nine is what a call costs;
# - how long opening a stack takes, and how long bringing one call up takes;
# - a hundred calls' worth of signalling, then a thousand, between two stacks
#   (crates/sipral-ffi/tests/signalling_load.rs): every call challenged,
#   answered, held, resumed and hung up, with the time each end spent inside
#   the library per call set up and per transaction, the messages a second
#   one stack gets through, and the memory a live call holds at each end,
#   counted by that test's own allocator rather than read off the operating
#   system.
#
# Everything here runs in this process, against the library, with no network
# underneath it: what is measured is the library's own cost. A lab run's own
# result line (scripts/lab.sh) is where end-to-end audio is measured instead.
#
# The load test is a test, not a benchmark harness: the same run that prints
# these numbers also fails if a session was ever found locked by another
# thread, which is the claim the numbers are only interesting alongside.
set -uo pipefail

cd "$(dirname "$0")/.."
ROOT="$PWD"
# where cargo actually puts things: a container build points CARGO_TARGET_DIR
# somewhere else, and a script that assumes ./target measures nothing there
TARGET="${CARGO_TARGET_DIR:-$ROOT/target}"
RSS_FILE="$(mktemp)"
trap 'rm -f "$RSS_FILE"' EXIT

# A minute of audio per call rather than the five seconds the gate runs, so
# the per-frame figure is taken over a long enough run to settle.
FRAMES="${SIPRAL_LOAD_FRAMES:-3000}"
CALLS="${SIPRAL_LOAD_CALLS:-200}"
# The signalling runs: the hundred the gate runs as well, and ten times that,
# which is past the default ceilings on dialogs and server transactions and
# so also says what raising them costs.
SIGNALLING="${SIPRAL_SIGNALLING_RUNS:-100 1000}"

# scripts/bench.sh scale [calls...]: thousands of calls with audio between
# two processes of the lab harness on this machine (interop/harness's
# `scale` and `scale-answer` flows), five and ten thousand unless other
# counts are named. Not part of the default run: each count takes a couple of
# minutes, holds twice that many UDP sockets open, and belongs on a machine
# with the cores for it rather than on a laptop. SIPRAL_HARNESS names a
# harness already built (a container build, say) instead of building one
# here; SIPRAL_SCALE_RATE, _HOLD_MS, _THREADS and _PATIENCE_MS pass through to
# both ends.
step_scale() {
    local harness="${SIPRAL_HARNESS:-}"
    if [ -z "$harness" ]; then
        cargo build --release -q -p sipral-interop || {
            printf 'scale: cargo build -p sipral-interop failed\n'
            return 1
        }
        harness="$TARGET/release/sipral-interop"
    fi
    [ -x "$harness" ] || { printf 'scale: no harness at %s\n' "$harness"; return 1; }
    # every call is a socket at each end, and both ends are here
    ulimit -n 65536 2>/dev/null || ulimit -n "$(ulimit -Hn)"
    local port="${SIPRAL_SCALE_PORT:-5090}" status=0 calls answering said heard
    [ "$#" -gt 0 ] || set -- 5000 10000
    for calls in "$@"; do
        printf '\nscale, %s calls\n' "$calls"
        said="$(mktemp)"
        heard="$(mktemp)"
        SIPRAL_SCALE_CALLS="$calls" SIPRAL_FLOWS=scale-answer \
            "$harness" 127.0.0.1 "$port" >"$heard" 2>&1 &
        answering=$!
        sleep 1
        if ! SIPRAL_SCALE_CALLS="$calls" SIPRAL_FLOWS=scale \
            "$harness" 127.0.0.1 "$port" >"$said" 2>&1; then
            status=1
        fi
        wait "$answering" || status=1
        grep -E '^  (pass|FAIL)  scale' "$said" | sed 's/^/  caller:   /'
        grep -E '^  (pass|FAIL)  scale-answer' "$heard" | sed 's/^/  answerer: /'
        rm -f "$said" "$heard"
    done
    return "$status"
}

if [ "${1:-}" = "scale" ]; then
    shift
    step_scale "$@"
    exit $?
fi

printf 'sipral %s, %s, %s\n' \
    "$(sed -n 's/^version = "\(.*\)"/\1/p' Cargo.toml | head -1)" \
    "$(date -u +%F)" \
    "$(uname -sm)"
printf 'rustc: %s\n\n' "$(rustc --version)"

# The library, stripped the way a release artefact is: cargo's own release
# profile keeps symbols the platform's linker is happy to drop.
step_library() {
    cargo build --release -p sipral-ffi >/dev/null 2>&1 || {
        printf 'library: cargo build -p sipral-ffi failed\n'
        return 1
    }
    local lib size stripped
    for name in libsipral_ffi.dylib libsipral_ffi.so sipral_ffi.dll; do
        [ -f "$TARGET/release/$name" ] && lib="$TARGET/release/$name"
    done
    [ -n "${lib:-}" ] || { printf 'library: nothing built to measure\n'; return 1; }
    size=$(wc -c < "$lib" | tr -d ' ')
    stripped="$(mktemp)"
    cp "$lib" "$stripped"
    # -S -x on Apple's strip, plain strip elsewhere. The release profile
    # carries no debug information to begin with, so the two numbers are
    # usually the same; printing both is what says so.
    strip -S -x "$stripped" 2>/dev/null || strip "$stripped" 2>/dev/null || true
    printf 'library %s: %s bytes, %s stripped\n' \
        "$(basename "$lib")" "$size" "$(wc -c < "$stripped" | tr -d ' ')"
    rm -f "$stripped"
}

# The load test prints its own line; this runs it twice, once with the calls
# asked for and once with a single call, and reads peak memory from the
# platform's own timer around each run. The timer is put around the test's
# own binary, not around cargo: it reports the largest process under it, and
# with cargo in between that is cargo, the same forty-odd megabytes whatever
# the test does. macOS reports bytes, GNU time kilobytes, which is why each
# is read where it is printed rather than converted blind.
step_load() {
    local calls="$1" out rss
    out="$(mktemp)"
    if [ -z "$LOAD_BIN" ]; then
        printf 'load(%s): no test binary to run\n' "$calls"
        rm -f "$out"
        return 1
    fi
    if [ ! -x /usr/bin/time ]; then
        printf 'load(%s): not measured, there is no /usr/bin/time here (Debian: apt-get install time)\n' "$calls"
        rm -f "$out"
        return 1
    fi
    if /usr/bin/time -l env SIPRAL_LOAD_CALLS="$calls" SIPRAL_LOAD_FRAMES="$FRAMES" \
        "$LOAD_BIN" load:: --nocapture >"$out" 2>&1; then
        :
    elif /usr/bin/time -v env SIPRAL_LOAD_CALLS="$calls" SIPRAL_LOAD_FRAMES="$FRAMES" \
        "$LOAD_BIN" load:: --nocapture >"$out" 2>&1; then
        :
    else
        printf 'load(%s): the test did not pass; its output:\n' "$calls"
        sed 's/^/    /' "$out"
        rm -f "$out"
        return 1
    fi
    # the test's own line, which the runner prefixes with its progress dots
    grep -o 'load: .*' "$out" | sed 's/^/    /'
    # Apple's time prints "<bytes>  maximum resident set size", GNU's
    # "Maximum resident set size (kbytes): <n>": the same number with the
    # count on either side of the words, in either bytes or kilobytes
    if grep -qi 'Maximum resident set size (kbytes)' "$out"; then
        rss=$(sed -n 's/.*Maximum resident set size (kbytes): *\([0-9]*\).*/\1/p' "$out" | head -1)
        rss=$((rss * 1024))
    else
        rss=$(awk '/maximum resident set size/ {print $1; exit}' "$out")
    fi
    printf '    peak memory: %s bytes\n' "${rss:-unknown}"
    rm -f "$out"
    printf '%s' "${rss:-0}" > "$RSS_FILE"
}

# A figure that was not taken is a failed run, not a shorter table.
STATUS=0
printf 'library\n'
step_library || STATUS=1

# built before anything is measured, and run as the binary cargo built rather
# than through cargo, so that the peak memory read around it is the test's
LOAD_BIN="$(cargo test --release -q -p sipral-ffi --lib --no-run --message-format=json \
    2>/dev/null | sed -n 's/.*"executable":"\([^"]*\)".*/\1/p' | tail -1)"
[ -n "$LOAD_BIN" ] \
    || printf 'note: the load test would not build; the numbers below say so\n'
cargo test --release -q -p sipral-ffi --test signalling_load --no-run >/dev/null 2>&1 \
    || printf 'note: the signalling test would not build; the numbers below say so\n'

printf '\nload, %s calls, %s frames each\n' "$CALLS" "$FRAMES"
step_load "$CALLS" || STATUS=1
many=$(cat "$RSS_FILE" 2>/dev/null || printf '0')

printf '\nload, one call, %s frames\n' "$FRAMES"
step_load 1 || STATUS=1
one=$(cat "$RSS_FILE" 2>/dev/null || printf '0')

if [ "${many:-0}" -gt "${one:-0}" ] && [ "$CALLS" -gt 1 ]; then
    printf '\nmemory per call: %s bytes (%s calls against one)\n' \
        "$(( (many - one) / (CALLS - 1) ))" "$CALLS"
fi

# One codec against another, at the codec layer alone: crates/sipral's own
# pipeline::tests::cost_of_a_frame_by_codec, encode and decode timed apart
# for one call, then all of Codec::ALL run at the load test's own shape --
# CALLS calls (two hundred unless raised above) on four threads. The test
# always runs at a size `cargo test` can afford; these two variables are
# what raise it to match the load test's own numbers.
printf '\ncodec cost, by codec\n'
out="$(mktemp)"
if SIPRAL_CODEC_BENCH_FRAMES="$FRAMES" SIPRAL_CODEC_BENCH_CALLS="$CALLS" \
    cargo test --release -q -p sipral --lib -- --nocapture cost_of_a_frame_by_codec \
    >"$out" 2>&1; then
    grep -o 'codec cost.*' "$out" | sed 's/^/    /'
else
    printf 'codec cost: the test did not pass; its output:\n'
    sed 's/^/    /' "$out"
    STATUS=1
fi
rm -f "$out"

# The signalling test prints its own line, and fails -- printing everything
# it said -- if a call ended the wrong way or a message went missing.
for count in $SIGNALLING; do
    printf '\nsignalling, %s calls\n' "$count"
    out="$(mktemp)"
    if SIPRAL_SIGNALLING_CALLS="$count" cargo test --release -q -p sipral-ffi \
        --test signalling_load -- --nocapture >"$out" 2>&1; then
        grep -o 'signalling: .*' "$out" | sed 's/^/    /'
    else
        printf 'signalling(%s): the test did not pass; its output:\n' "$count"
        sed 's/^/    /' "$out"
        STATUS=1
    fi
    rm -f "$out"
done
exit "$STATUS"
