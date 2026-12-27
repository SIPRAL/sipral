#!/bin/sh
# SPDX-License-Identifier: AGPL-3.0-only OR LicenseRef-Sipral-Commercial
# Copyright (c) 2026 Sipral
#
# Builds the scorer of the voice lab (interop/voice/lab.py): ViSQOL v3.3.3
# (Google, Apache-2.0), from the archive of its tag, into the folder named:
#
#     interop/voice/visqol.sh /opt/visqol
#     SIPRAL_VOICE_VISQOL=/opt/visqol scripts/lab.sh voice score
#
# leaves `visqol` and `model/` there. It is built in a container
# (ubuntu:22.04, whose compiler the tag's Bazel rules were written for) and
# run in the lab's scoring image; nothing of it is linked or shipped.
#
# Three things are fetched and each is checked against the digest written
# here: the tag's archive, Bazelisk (which fetches the Bazel the tag builds
# with, 5.4.1 -- the tag names none), and Armadillo 9.860.2, a header
# library the build takes from an address that no longer answers; it is
# taken from a mirror and handed to Bazel (`--distdir`), which checks it
# against the digest the tag itself records. Bazel fetches the rest of what
# the build names, pinned by the tag's own WORKSPACE.
#
# Needs Docker, some gigabytes for the build (VISQOL_BUILD_DIR, or a
# temporary folder that is removed afterwards) and a few minutes.
set -eu

out="${1:?usage: visqol.sh FOLDER}"
mkdir -p "$out"
out=$(cd "$out" && pwd)
build="${VISQOL_BUILD_DIR:-$(mktemp -d)}"
mkdir -p "$build"

cat >"$build/build.sh" <<'BUILD'
#!/bin/bash
set -euo pipefail
fetch() {
    [ -f "$2" ] || curl -fsSL -o "$2" "$1"
    echo "$3  $2" | sha256sum -c - >/dev/null || { echo "$2 is not what this script was written against"; exit 1; }
}
export DEBIAN_FRONTEND=noninteractive
apt-get -qq update
apt-get -qq install -y --no-install-recommends build-essential git curl ca-certificates \
    python3 python3-dev python3-numpy python-is-python3 unzip zip patch xz-utils >/dev/null
mkdir -p /b/dist /b/home /b/out
fetch https://github.com/google/visqol/archive/refs/tags/v3.3.3.tar.gz /b/visqol.tar.gz \
    bce6b077b546f3f384458193cc6573f29b94c5a995a1c9e7575f35ad9791fbf0
fetch https://github.com/bazelbuild/bazelisk/releases/download/v1.31.0/bazelisk-linux-amd64 /b/bazelisk \
    37c6c243a5a0d2cb6a16a74012c108c47ae9eb5c0455251881e66e7f393a4ce1
fetch https://distfiles.macports.org/armadillo/armadillo-9.860.2.tar.xz /b/dist/armadillo-9.860.2.tar.xz \
    d856ea58c18998997bcae6689784d2d3eeb5daf1379d569fddc277fe046a996b
install -m 755 /b/bazelisk /usr/local/bin/bazel
rm -rf /b/src
mkdir /b/src
tar -xzf /b/visqol.tar.gz -C /b/src --strip-components=1
cd /b/src
export USE_BAZEL_VERSION=5.4.1 HOME=/b/home
bazel --output_user_root=/b/bazel build :visqol -c opt --distdir=/b/dist
cp -L bazel-bin/visqol /out/visqol
rm -rf /out/model
cp -r model /out/model
BUILD

docker run --rm -v "$build:/b" -v "$out:/out" ubuntu:22.04 bash /b/build.sh
[ -n "${VISQOL_BUILD_DIR:-}" ] || docker run --rm -v "$build:/b" ubuntu:22.04 rm -rf /b/bazel /b/src /b/home
[ -n "${VISQOL_BUILD_DIR:-}" ] || rm -rf "$build"
[ -x "$out/visqol" ] && printf 'ViSQOL v3.3.3 is in %s\n' "$out"
