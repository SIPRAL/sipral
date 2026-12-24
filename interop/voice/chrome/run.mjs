// SPDX-License-Identifier: AGPL-3.0-only OR LicenseRef-Sipral-Commercial
// Copyright (c) 2026 Sipral

// Chrome as a client of the voice lab, run inside interop/browser's image
// (Chrome for Testing, Playwright, JsSIP) with this folder mounted at
// /lab/voice: a headless Chrome opens page.js's phone, registers it over
// Asterisk's plain WebSocket as the line named in VOICE_USER, takes the one
// call the lab places, and leaves in /out what every other client of the lab
// leaves:
//
//   heard.wav    what the browser rendered of the call, 48 kHz
//   ear.log      "instant sample" lines: the CLOCK_MONOTONIC nanosecond at
//                which the browser's output asked for the sound starting at
//                that sample of the recording
//   chrome.json  getStats() on the received stream at the end of the call
//
// The marks come from Date.now() in the audio rendering thread, the only
// clock it has; this process reads the same clock beside CLOCK_MONOTONIC
// (process.hrtime) and moves them over. A millisecond is what that is worth.
//
// The microphone is Chrome's fake capture device playing VOICE_SAY. The
// process ends by itself once the call is over and the files are written.

import { readFile, writeFile } from 'node:fs/promises';
import { createServer } from 'node:http';
import { chromium } from 'playwright';

const CALL_PATIENCE_MS = 120000;
const user = process.env.VOICE_USER;
const line = {
  socket: `ws://${process.env.VOICE_REGISTRAR}:8088/ws`,
  uri: `sip:${user}@asterisk`,
  user,
  password: process.env.VOICE_PASS,
};

// The nanosecond of CLOCK_MONOTONIC at which the wall clock read `ms`.
// Date.now() counts whole milliseconds, so the instant it changes is the one
// instant it is exact: this waits for that, a few times, and keeps the time
// it was seen soonest after. A mark that reads a millisecond was made
// somewhere in it, half of it gone on average.
function monotonic() {
  let best = null;
  for (let turn = 0; turn < 8; turn += 1) {
    const was = Date.now();
    let now = was;
    let at = process.hrtime.bigint();
    while (now === was) {
      now = Date.now();
      at = process.hrtime.bigint();
    }
    if (!best || at - BigInt(now) * 1000000n < best.at - BigInt(best.wall) * 1000000n) best = { wall: now, at };
  }
  return (ms) => best.at + BigInt(Math.round((ms + 0.5 - best.wall) * 1e6));
}

// The first mark of each batch of render quanta. The browser's output asks
// the graph for some milliseconds at a time and the graph renders that many
// quanta at once: the first is rendered when its sound is wanted, the others
// early by their place in the batch.
function batches(marks) {
  const first = [];
  let before = null;
  for (let index = 0; index + 1 < marks.length; index += 2) {
    if (before === null || marks[index] - before >= 2) first.push([marks[index], marks[index + 1]]);
    before = marks[index];
  }
  return first;
}

function wav(samples, rate) {
  const header = Buffer.alloc(44);
  header.write('RIFF', 0);
  header.writeUInt32LE(36 + samples.length, 4);
  header.write('WAVEfmt ', 8);
  header.writeUInt32LE(16, 16);
  header.writeUInt16LE(1, 20);
  header.writeUInt16LE(1, 22);
  header.writeUInt32LE(rate, 24);
  header.writeUInt32LE(rate * 2, 28);
  header.writeUInt16LE(2, 32);
  header.writeUInt16LE(16, 34);
  header.write('data', 36);
  header.writeUInt32LE(samples.length, 40);
  return Buffer.concat([header, samples]);
}

async function main() {
  const bundle = await readFile('/tmp/page.bundle.js');
  const recorder = await readFile(new URL('./recorder.js', import.meta.url));
  // the page from a server on loopback: a secure context a browser may open
  // a microphone in, and one that may open a plain WebSocket
  const server = createServer((request, response) => {
    if (request.url === '/page.js' || request.url === '/recorder.js') {
      response.writeHead(200, { 'Content-Type': 'text/javascript' });
      response.end(request.url === '/page.js' ? bundle : recorder);
      return;
    }
    response.writeHead(200, { 'Content-Type': 'text/html' });
    response.end('<!doctype html><meta charset="utf-8"><title>voice lab</title><script src="/page.js"></script>');
  });
  await new Promise((resolve) => {
    server.listen(0, '127.0.0.1', resolve);
  });
  const browser = await chromium.launch({
    executablePath: '/opt/chrome/chrome',
    headless: true,
    args: [
      '--use-fake-ui-for-media-stream',
      '--use-fake-device-for-media-stream',
      `--use-file-for-fake-audio-capture=${process.env.VOICE_SAY}`,
      '--autoplay-policy=no-user-gesture-required',
      // host candidates by address, not by a .local name Asterisk cannot use
      '--disable-features=WebRtcHideLocalIpsWithMdns',
    ],
  });
  let status = 1;
  try {
    const page = await (await browser.newContext()).newPage();
    page.on('console', (message) => {
      if (message.type() === 'error' || message.type() === 'warning') console.log(`page: ${message.text()}`);
    });
    page.on('pageerror', (error) => console.log(`page error: ${error.message}`));
    await page.goto(`http://127.0.0.1:${server.address().port}/`);
    console.log(`Chrome ${browser.version()}, ${line.socket} as ${line.user}`);
    await page.evaluate((options) => window.voice.start(options), line);
    console.log('registered');
    const call = await page.evaluate((ms) => window.voice.call(ms), CALL_PATIENCE_MS);
    const toMonotonic = monotonic();
    const samples = Buffer.from(call.samples, 'base64');
    await writeFile('/out/heard.wav', wav(samples, call.rate));
    const marks = batches(call.marks).map(([ms, sample]) => `${toMonotonic(ms)} ${sample}`);
    await writeFile('/out/ear.log', `${marks.join('\n')}\n`);
    await writeFile('/out/chrome.json', JSON.stringify({
      version: browser.version(), stats: call.stats, ending: call.ending, story: call.story, clocks: call.clocks,
    }));
    console.log(`ended ${call.ending}; ${samples.length / 2} samples, ${JSON.stringify(call.stats)}`);
    await page.evaluate((ms) => window.voice.stop(ms), 3000);
    status = 0;
  } catch (error) {
    console.log(`the browser's run stopped: ${error.message.split('\n')[0]}`);
  } finally {
    await browser.close();
    server.close();
  }
  process.exit(status);
}

main();
