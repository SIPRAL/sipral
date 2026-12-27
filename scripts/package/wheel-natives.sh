# SPDX-License-Identifier: AGPL-3.0-only OR LicenseRef-Sipral-Commercial
# Copyright (c) 2026 Sipral
#
# Sourced by node.sh and pub.sh: the native libraries the npm and Dart
# packages carry are the ones in the Python wheels of the same version
# (wheels.sh), each already built for its registry floor and put through the
# whole Python suite on its own platform. Nothing here builds one.

# The six platforms; wheel_tag_of has Python's words for each.
WHEEL_PLATFORMS="macos-arm64 macos-x64 linux-arm64 linux-x64 windows-arm64 windows-x64"

wheel_tag_of() {
    case "$1" in
        macos-arm64) printf 'macosx_*_arm64' ;;
        macos-x64) printf 'macosx_*_x86_64' ;;
        linux-arm64) printf 'manylinux_*_aarch64' ;;
        linux-x64) printf 'manylinux_*_x86_64' ;;
        windows-arm64) printf 'win_arm64' ;;
        windows-x64) printf 'win_amd64' ;;
    esac
}

wheel_library_of() {
    case "$1" in
        macos-*) printf 'libsipral_ffi.dylib' ;;
        windows-*) printf 'sipral_ffi.dll' ;;
        *) printf 'libsipral_ffi.so' ;;
    esac
}

# The machine this runs on, as one of WHEEL_PLATFORMS; empty for any other.
wheel_host_platform() {
    case "$(uname -s)-$(uname -m)" in
        Darwin-arm64) printf 'macos-arm64' ;;
        Darwin-x86_64) printf 'macos-x64' ;;
        Linux-aarch64) printf 'linux-arm64' ;;
        Linux-x86_64) printf 'linux-x64' ;;
    esac
}

# wheel_native WHEELS VERSION PLATFORM DIR: the library out of the one
# sipral wheel of that version and platform under WHEELS, and the licences
# of what is linked into it, written to DIR. Says why on standard error and
# answers 1 when there is not exactly one such wheel.
wheel_native() {
    local wheels="$1" version="$2" platform="$3" dir="$4" found count file
    file="$dir/$(wheel_library_of "$platform")"
    found=$(find "$wheels" -name "sipral-$version-py3-none-$(wheel_tag_of "$platform").whl" | sort)
    count=$(printf '%s' "$found" | grep -c .)
    if [ "$count" -ne 1 ]; then
        printf '%s wheels of sipral %s for %s under %s\n' "$count" "$version" "$platform" "$wheels" >&2
        return 1
    fi
    mkdir -p "$dir"
    unzip -p "$found" "sipral/$(wheel_library_of "$platform")" >"$file" && [ -s "$file" ] \
        && unzip -p "$found" "sipral-$version.dist-info/licenses/THIRD-PARTY-LICENSES.txt" \
            >"$dir/THIRD-PARTY-LICENSES.txt" && [ -s "$dir/THIRD-PARTY-LICENSES.txt" ] || {
        printf 'no library, or no licences of what it links, in %s\n' "$found" >&2
        return 1
    }
}
