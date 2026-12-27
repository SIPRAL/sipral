// SPDX-License-Identifier: AGPL-3.0-only OR LicenseRef-Sipral-Commercial
// Copyright (c) 2026 Sipral

// The encoder of interop/video/links.sh, inside interop/browser's image: the
// one Chrome has, through WebCodecs, on the film at /films/source.yuv. It
// connects to the harness (interop/harness/src/video/rough.rs, which says
// what crosses) and encodes the picture it is told, at the bit rate it is
// told, as a keyframe when it is told and never by itself.

import { readFile } from 'node:fs/promises';
import { createServer } from 'node:http';
import { connect } from 'node:net';
import { createInterface } from 'node:readline';
import { chromium } from 'playwright';

const [address, codec] = process.argv.slice(2);
const [host, port] = address.split(':');
const pause = (ms) => new Promise((resolve) => {
  setTimeout(resolve, ms);
});

const files = {
  '/': ['text/html', '<!doctype html><meta charset="utf-8"><title>encoder</title><body><script src="/page.js"></script>'],
  '/page.js': ['text/javascript', await readFile(new URL('page.js', import.meta.url))],
  '/source': ['application/octet-stream', await readFile('/films/source.yuv')],
};
// from a server on loopback: a secure context, which has WebCodecs
const server = createServer((request, response) => {
  const [type, body] = files[request.url] ?? files['/'];
  response.writeHead(200, { 'Content-Type': type });
  response.end(body);
});
await new Promise((resolve) => {
  server.listen(0, '127.0.0.1', resolve);
});

async function reach() {
  for (;;) {
    const socket = connect({ host, port: Number(port), noDelay: true });
    const there = await new Promise((resolve) => {
      socket.once('connect', () => resolve(true));
      socket.once('error', () => resolve(false));
    });
    if (there) return socket;
    await pause(100);
  }
}

const browser = await chromium.launch({ executablePath: '/opt/chrome/chrome', headless: true });
try {
  const page = await (await browser.newContext()).newPage();
  await page.goto(`http://127.0.0.1:${server.address().port}/`);
  console.log(`  note  Chrome ${browser.version()}: ${await page.evaluate((name) => window.encoder.start(name), codec)}`);
  const socket = await reach();
  socket.on('error', () => {});
  for await (const line of createInterface({ input: socket })) {
    const [number, bitRate, keyframe] = line.split(' ').map(Number);
    const { key, data } = await page.evaluate(
      (told) => window.encoder.encode(told),
      { number, bitRate, keyframe: keyframe === 1 },
    );
    const picture = Buffer.from(data, 'base64');
    const head = Buffer.alloc(5);
    head.writeUInt8(key ? 1 : 0, 0);
    head.writeUInt32BE(picture.length, 1);
    socket.write(Buffer.concat([head, picture]));
  }
} finally {
  await browser.close();
  server.close();
}
