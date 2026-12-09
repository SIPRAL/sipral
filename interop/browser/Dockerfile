# SPDX-License-Identifier: AGPL-3.0-only OR LicenseRef-Sipral-Commercial
# Copyright (c) 2026 Sipral
#
# The browsers of scripts/lab.sh's `browser` step, three engines in one image:
#
#   Chrome     Chrome for Testing, the build of the Stable channel Google
#              publishes for automation, at CHROME_VERSION
#   Firefox    Mozilla's own release build at FIREFOX_VERSION, from its
#              release archive, driven over WebDriver BiDi
#   WebKit     the WebKit build the Playwright release in package.json drives
#              (WebKit has no Linux release of its own; this is the engine
#              of the Safari release named in its version)
#
# Playwright's image gives the libraries all three need and the WebKit build;
# the other two come from their makers' release channels, each checked
# against the SHA-256 written here. PulseAudio, run by run.mjs for Firefox
# alone, is an output for its audio graph: without one, Firefox keeps every
# AudioContext suspended. package-lock.json pins the three packages --
# Playwright, JsSIP for the page's SIP over WebSocket, and esbuild, which
# bundles phone.js with JsSIP into the one script the page loads. Chrome and
# Playwright are BSD and Apache-2.0, Firefox MPL-2.0, WebKit LGPL and BSD,
# JsSIP and esbuild MIT, PulseAudio LGPL; none of it is shipped or linked, it
# is the far end of a lab call the way Asterisk is.

FROM mcr.microsoft.com/playwright:v1.65.2-noble

ARG CHROME_VERSION=159.0.8154.59
ARG CHROME_SHA256=90a50ae501264dcba9ebacf3986475a8ca4fc42c455d06e431da85bea4cca423
ARG FIREFOX_VERSION=162.0
ARG FIREFOX_SHA256=3cd015b2a42a2ae679680bfc711c3fcc1e18efc76c0c1a91e3a020b5a1747c03

RUN apt-get update \
    && DEBIAN_FRONTEND=noninteractive apt-get install -y --no-install-recommends \
        unzip xz-utils pulseaudio \
    && rm -rf /var/lib/apt/lists/*

RUN curl -sSfL -o /tmp/chrome.zip \
        "https://storage.googleapis.com/chrome-for-testing-public/${CHROME_VERSION}/linux64/chrome-linux64.zip" \
    && echo "${CHROME_SHA256}  /tmp/chrome.zip" | sha256sum -c - \
    && unzip -q /tmp/chrome.zip -d /opt \
    && mv /opt/chrome-linux64 /opt/chrome \
    && rm /tmp/chrome.zip

RUN curl -sSfL -o /tmp/firefox.tar.xz \
        "https://ftp.mozilla.org/pub/firefox/releases/${FIREFOX_VERSION}/linux-x86_64/en-US/firefox-${FIREFOX_VERSION}.tar.xz" \
    && echo "${FIREFOX_SHA256}  /tmp/firefox.tar.xz" | sha256sum -c - \
    && tar -xJf /tmp/firefox.tar.xz -C /opt \
    && rm /tmp/firefox.tar.xz

WORKDIR /lab
COPY package.json package-lock.json ./
RUN npm ci --no-audit --no-fund
COPY phone.js meter.js run.mjs ./
RUN npx esbuild phone.js --bundle --format=iife --platform=browser --outfile=phone.bundle.js

ENTRYPOINT ["node", "/lab/run.mjs"]
