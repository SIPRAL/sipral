#!/usr/bin/env bash
# SPDX-License-Identifier: AGPL-3.0-only OR LicenseRef-Sipral-Commercial
# Copyright (c) 2026 Sipral
#
# The Node.js artefacts for npm: sipral-<version>.tgz, from bindings/node,
# and one package for each platform with the native library in it,
# sipral-darwin-arm64 and its like.
#
#   scripts/package/node.sh --out DIR --wheels DIR [--publish]
#   scripts/package/node.sh --out DIR --dry-run
#
# Compiles the TypeScript layer with the package's own tsc, then packs a
# staged copy, DIR/stage: package.json, the README, the compiled dist/ and
# the licence texts from the repository root. `files` in package.json
# decides what goes in; the tarball's listing is then held to it: the
# printed binding and the layer in, the tests and node_modules out.
#
# The staged package.json names the platform packages as optional
# dependencies at this exact version, each with the `os`, `cpu` and `libc`
# it is for, so npm installs the one the machine needs. The checkout's
# package.json does not name them: they are not on the registry until this
# version is. Their libraries come out of the wheels under --wheels
# (wheel-natives.sh). With --dry-run there is one, this machine's, from
# target/release, and nothing is left in DIR to upload. Either way the
# packages are then installed in a new project outside the checkout and
# run, as a developer would.
#
# Needs bindings/node/node_modules as package-lock.json names it (`npm ci
# --prefix bindings/node`). Nothing is uploaded: --publish prints the
# commands, the platform packages first, since `sipral` names them.
set -uo pipefail

cd "$(dirname "$0")/../.."
ROOT="$PWD"
. scripts/package/wheel-natives.sh
NODE_DIR="$ROOT/bindings/node"

FAIL=0
pass() { printf '  ok    %s\n' "$1"; }
fail() { printf '  FAIL  %s\n' "$1"; FAIL=1; }
step() { printf '\n%s\n' "$1"; }
finish() {
    printf '\n'
    [ "$FAIL" -eq 0 ] && { printf 'node.sh: done%s, %s\n' "$([ "$DRY_RUN" -eq 1 ] && printf ' (dry-run)')" "${TARBALL:-$OUT}"; exit 0; }
    printf 'node.sh: failed\n'; exit 1
}

OUT=""
DRY_RUN=0
PUBLISH=0
TARBALL=""
WHEELS=""
while [ $# -gt 0 ]; do
    case "$1" in
        --out) OUT="$2"; shift 2 ;;
        --wheels) WHEELS="$2"; shift 2 ;;
        --dry-run) DRY_RUN=1; shift ;;
        --publish) PUBLISH=1; shift ;;
        *) printf 'unknown argument: %s\n' "$1" >&2; exit 2 ;;
    esac
done
[ -z "$OUT" ] || { [ -z "$WHEELS" ] && [ "$DRY_RUN" -eq 0 ]; } && {
    printf 'usage: node.sh --out DIR (--wheels DIR [--publish] | --dry-run)\n' >&2; exit 2; }
mkdir -p "$OUT"
OUT="$(cd "$OUT" && pwd)"
STAGE="$OUT/stage"

step "one version"
scripts/version.sh --check || FAIL=1
VERSION="$(scripts/version.sh)"
for tool in npm node; do
    command -v "$tool" >/dev/null 2>&1 || { fail "$tool not found"; finish; }
done

step "package.json, as npm will show it"
# name, version, description, licence, repository, homepage, keywords, and
# an author with no address in it
node -e '
const p = require(process.argv[1]);
const problems = [];
for (const k of ["name", "version", "description", "license", "homepage", "author"]) if (!p[k]) problems.push("no " + k);
if (!p.repository || !p.repository.url) problems.push("no repository url");
if (!Array.isArray(p.keywords) || p.keywords.length === 0) problems.push("no keywords");
if (JSON.stringify(p).match(/[A-Za-z0-9._%+-]+@[A-Za-z0-9.-]+\.[A-Za-z]{2,}/)) problems.push("an address");
process.stdout.write(problems.join(", "));
process.exit(problems.length ? 1 : 0);
' "$NODE_DIR/package.json" >"$OUT/manifest.txt" 2>&1 \
    && pass "name, version, description, licence, repository, homepage, keywords, author" \
    || fail "bindings/node/package.json: $(cat "$OUT/manifest.txt")"

step "the TypeScript layer"
if [ ! -d "$NODE_DIR/node_modules/koffi" ] || ! npm --prefix "$NODE_DIR" ls >/dev/null 2>&1; then
    fail "bindings/node/node_modules is missing or not what package-lock.json names: npm ci --prefix bindings/node"
    finish
fi
if (cd "$NODE_DIR" && rm -rf dist && ./node_modules/.bin/tsc -p .) >"$OUT/tsc.log" 2>&1; then
    pass "tsc -p bindings/node"
else
    fail "tsc -p bindings/node:"; tail -20 "$OUT/tsc.log" | sed 's/^/        /'; finish
fi

step "the staged package, $STAGE"
rm -rf "$STAGE"
mkdir -p "$STAGE"
cp "$NODE_DIR/package.json" "$NODE_DIR/README.md" "$STAGE/"
cp -R "$NODE_DIR/dist" "$STAGE/dist"
pass "package.json, README.md and dist/ from bindings/node"
cp LICENSE LICENSE-COMMERCIAL.md THIRD-PARTY-NOTICES.md "$STAGE/"
pass "LICENSE, LICENSE-COMMERCIAL.md and THIRD-PARTY-NOTICES.md from the repository root"

# macos-arm64 is darwin-arm64 to Node.js, windows-x64 win32-x64
npm_platform_of() { printf '%s' "$1" | sed -e 's/^macos/darwin/' -e 's/^windows/win32/'; }

step "the platform packages"
# Only names this project holds on npm: a dependency on one it does not hold
# would install whatever somebody else put there. npm refused the name
# sipral-win32-arm64 (23 December 2026); it joins once npm grants it.
NPM_PLATFORMS="$(printf '%s\n' $WHEEL_PLATFORMS | grep -vx windows-arm64 | tr '\n' ' ')"
PLATFORMS="$NPM_PLATFORMS"
[ "$DRY_RUN" -eq 1 ] && PLATFORMS="$(wheel_host_platform)"
[ -n "$PLATFORMS" ] || { fail "no library is built for $(uname -s) on $(uname -m)"; finish; }
rm -rf "$OUT/platform" "$OUT/packed"
mkdir -p "$OUT/packed"
for platform in $PLATFORMS; do
    name="sipral-$(npm_platform_of "$platform")"
    dir="$OUT/platform/$name"
    file="$(wheel_library_of "$platform")"
    mkdir -p "$dir"
    if [ "$DRY_RUN" -eq 1 ]; then
        cp "target/release/$file" "$dir/$file" 2>/dev/null \
            || { fail "target/release/$file is not there: cargo build --release -p sipral-ffi"; finish; }
    elif ! why=$(wheel_native "$WHEELS" "$VERSION" "$platform" "$dir" 2>&1); then
        fail "$name: $why"; continue
    fi
    cp LICENSE LICENSE-COMMERCIAL.md THIRD-PARTY-NOTICES.md "$dir/"
    printf '# %s\n\nThe native library of [Sipral](https://www.npmjs.com/package/sipral), a SIP stack\nfor Node.js, for this platform. `npm install sipral` brings it.\n' \
        "$name" >"$dir/README.md"
    node -e '
const [from, to, name, file, os, cpu] = process.argv.slice(1);
const p = require(from);
const out = { name, version: p.version, description: `The native library of Sipral, a SIP stack for Node.js, for ${os} on ${cpu}.`,
  license: p.license, author: p.author, homepage: p.homepage, repository: p.repository, os: [os], cpu: [cpu] };
if (os === "linux") out.libc = ["glibc"];
out.files = [file, "LICENSE-COMMERCIAL.md", "THIRD-PARTY-NOTICES.md", "THIRD-PARTY-LICENSES.txt"];
out.preferUnplugged = true;
require("fs").writeFileSync(to, JSON.stringify(out, null, 2) + "\n");
' "$NODE_DIR/package.json" "$dir/package.json" "$name" "$file" \
        "$(npm_platform_of "$platform" | cut -d- -f1)" "${platform#*-}"
    if (cd "$dir" && npm pack --silent --ignore-scripts --pack-destination "$OUT/packed") >"$OUT/pack-$name.log" 2>&1 \
        && tar -tzf "$OUT/packed/$name-$VERSION.tgz" | grep -x "package/$file" >/dev/null; then
        pass "$name-$VERSION.tgz carries $file ($(wc -c <"$dir/$file" | tr -d ' ') bytes)"
    else
        fail "npm pack, $name:"; tail -20 "$OUT/pack-$name.log" | sed 's/^/        /'
    fi
done
# every one is named, whichever were packed: what is published is
node -e '
const [file, ...names] = process.argv.slice(1);
const p = require(file);
p.optionalDependencies = Object.fromEntries(names.map((name) => [name, p.version]));
require("fs").writeFileSync(file, JSON.stringify(p, null, 2) + "\n");
' "$STAGE/package.json" $(for p in $NPM_PLATFORMS; do printf 'sipral-%s ' "$(npm_platform_of "$p")"; done) \
    && pass "named as optional dependencies at $VERSION: $NPM_PLATFORMS" \
    || fail "the optional dependencies were not written into $STAGE/package.json"

if [ "$DRY_RUN" -eq 1 ]; then
    step "npm pack --dry-run"
    PACK_ARGS=(pack --dry-run --json --ignore-scripts)
else
    step "npm pack"
    PACK_ARGS=(pack --json --ignore-scripts --pack-destination "$OUT")
fi
if (cd "$STAGE" && npm "${PACK_ARGS[@]}") >"$OUT/pack.json" 2>"$OUT/pack.log"; then
    pass "npm ${PACK_ARGS[*]}"
else
    fail "npm ${PACK_ARGS[*]}:"; tail -20 "$OUT/pack.log" | sed 's/^/        /'; finish
fi
# npm 11.20 and later print an object keyed by package name, older npm a list
node -e '
const j = require(process.argv[1]);
const r = Array.isArray(j) ? j[0] : Object.values(j)[0];
console.log(r.filename);
for (const f of r.files) console.log(f.path);
' "$OUT/pack.json" >"$OUT/pack.list"
NAME=$(head -1 "$OUT/pack.list")
[ "$NAME" = "sipral-$VERSION.tgz" ] && pass "$NAME" || fail "npm names the tarball '$NAME', not sipral-$VERSION.tgz"
for f in package.json README.md LICENSE LICENSE-COMMERCIAL.md THIRD-PARTY-NOTICES.md \
    dist/index.js dist/index.d.ts dist/sipral_abi.js dist/sipral_abi.d.ts; do
    grep -qx "$f" "$OUT/pack.list" && pass "carries $f" || fail "missing $f"
done
leaked=$(grep -E '^dist/test/|^node_modules/|^src/' "$OUT/pack.list" || true)
[ -z "$leaked" ] && pass "no tests, sources or node_modules in the tarball" || {
    fail "the tarball carries what it should not:"; printf '%s\n' "$leaked" | sed 's/^/        /'; }
count=$(($(wc -l <"$OUT/pack.list") - 1))
pass "$count files in all, listed in $OUT/pack.list"
[ "$DRY_RUN" -eq 0 ] && TARBALL="$OUT/$NAME"

# What a developer does: a new project, the package added, run with nothing
# set. Outside the checkout, whose target/ the loader would search too. The
# other platforms' packages are not on the registry before this version is,
# and npm passes over an optional dependency it cannot have.
HOST="$(wheel_host_platform)"
HOST_NAME="sipral-$(npm_platform_of "$HOST")"
if [ -n "$HOST" ] && [ -f "$OUT/packed/$HOST_NAME-$VERSION.tgz" ]; then
    step "installed and run, $HOST_NAME"
    APP="$(mktemp -d "${TMPDIR:-/tmp}/sipral-node-app.XXXXXX")"
    printf '{ "name": "app", "version": "1.0.0", "private": true, "type": "module" }\n' >"$APP/package.json"
    cat >"$APP/app.mjs" <<'EOF'
import { abiVersion, features } from 'sipral';
const { major, minor } = abiVersion();
console.log(features() !== 0 ? `loaded, ABI ${major}.${minor}` : 'no features');
EOF
    if (cd "$STAGE" && npm pack --silent --ignore-scripts --pack-destination "$APP") >"$OUT/install.log" 2>&1 \
        && (cd "$APP" && npm install --prefer-offline --no-audit --no-fund \
            "./sipral-$VERSION.tgz" "$OUT/packed/$HOST_NAME-$VERSION.tgz") >>"$OUT/install.log" 2>&1 \
        && (cd "$APP" && env -u SIPRAL_LIBRARY node app.mjs) >"$OUT/run.log" 2>&1 \
        && grep '^loaded' "$OUT/run.log" >/dev/null; then
        pass "npm install in a new project, then node: $(cat "$OUT/run.log")"
    else
        fail "a new project with sipral $VERSION does not start:"
        tail -15 "$OUT/install.log" "$OUT/run.log" 2>/dev/null | sed 's/^/        /'
    fi
    rm -rf "$APP"
fi
[ "$DRY_RUN" -eq 1 ] && rm -rf "$OUT/platform" "$OUT/packed"

if [ "$PUBLISH" -eq 1 ]; then
    step "publish"
    printf '  not run: the owner publishes, logged in to npm, the platform packages first:\n'
    for platform in $PLATFORMS; do
        printf '    npm publish %s --access public\n' "$OUT/packed/sipral-$(npm_platform_of "$platform")-$VERSION.tgz"
    done
    printf '    npm publish %s --access public\n' "${TARBALL:-$OUT/sipral-$VERSION.tgz}"
fi

finish
