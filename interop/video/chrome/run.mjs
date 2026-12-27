// SPDX-License-Identifier: AGPL-3.0-only OR LicenseRef-Sipral-Commercial
// Copyright (c) 2026 Sipral

// Chrome as the other end of interop/video/partners.sh's calls, inside
// interop/browser's image with interop/video at /video and the films at
// /films: a headless Chrome opens page.js's phone, whose camera is Chrome's
// fake capture device playing /films/camera.y4m, registers it over Kamailio's
// WebSocket as `webrtc-browser`, takes the harness's call and then calls the
// harness. The proxy carries the signalling only, so ICE, DTLS and SRTP on
// the video line are Chrome's against this stack's.
//
// /films/shown.png is what the page shows when /films/look appears. Each call
// is judged on what the browser says: its pictures decoded, a keyframe sent
// for each time it was asked, one it asked for, and the line secured.

import { access, readFile, rm, writeFile } from 'node:fs/promises';
import { createServer } from 'node:http';
import { chromium } from 'playwright';

const HARNESS = 'sip:webrtc-sipral@kamailio';
const DECODED_WANTED = 100;
const ASKED_OF_IT = 3;
const CALL_MS = 90000;
const REDIAL_MS = 1000;

const line = {
  socket: 'ws://kamailio:8080/ws',
  uri: 'sip:webrtc-browser@kamailio',
  user: 'webrtc-browser',
  password: 'webrtcpass',
};
let failed = false;
const pause = (ms) => new Promise((resolve) => {
  setTimeout(resolve, ms);
});

async function judge(page, what) {
  let over = false;
  const finish = page.evaluate((ms) => window.video.finish(ms), CALL_MS).finally(() => {
    over = true;
  });
  finish.catch(() => {});
  while (!over) {
    const look = await access('/films/look').then(() => true, () => false);
    if (look) {
      const picture = await page.evaluate(() => window.video.picture());
      if (picture) await writeFile('/films/shown.png', Buffer.from(picture, 'base64'));
      await rm('/films/look');
    }
    await pause(100);
  }
  const { ending, stats, story } = await finish;
  const wrong = [];
  if (!(stats.decoded >= DECODED_WANTED)) wrong.push(`${stats.decoded ?? 'no'} pictures decoded`);
  if (!(stats.wasAsked >= ASKED_OF_IT)) wrong.push(`${stats.wasAsked ?? 0} requests for a keyframe arrived`);
  if (!(stats.keyframesEncoded > ASKED_OF_IT)) wrong.push(`${stats.keyframesEncoded ?? 0} keyframes sent`);
  if (!(stats.asked >= 1)) wrong.push('it never asked for a keyframe');
  if (stats.dtls !== 'connected' || !stats.srtp) wrong.push(`DTLS ${stats.dtls}, SRTP ${stats.srtp}`);
  if (!stats.path) wrong.push('no path chosen for the video');
  if (!ending.startsWith('remote')) wrong.push(`it ended ${ending}`);
  failed ||= wrong.length > 0;
  const text = `${stats.codec}, ${stats.decoded} pictures decoded, ${stats.encoded} sent of width ${stats.width}; `
    + `${stats.wasAsked} requests in and ${stats.keyframesEncoded} keyframes out, ${stats.asked} requests out; `
    + `video to ${stats.path}, ${stats.srtp}${story.length > 0 ? `; ${story.join(', ')}` : ''}`;
  console.log(`  ${wrong.length === 0 ? 'pass ' : 'FAIL '} Chrome, ${what}: ${wrong.concat(text).join('; ')}`);
}

const bundle = await readFile('/tmp/page.bundle.js');
// from a server on loopback: a secure context, which may open a camera and a
// plain WebSocket
const server = createServer((request, response) => {
  const script = request.url === '/page.js';
  response.writeHead(200, { 'Content-Type': script ? 'text/javascript' : 'text/html' });
  response.end(script ? bundle : '<!doctype html><meta charset="utf-8"><title>video</title><body><script src="/page.js"></script>');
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
    '--use-file-for-fake-video-capture=/films/camera.y4m',
    '--autoplay-policy=no-user-gesture-required',
    // host candidates by address, not by a .local name
    '--disable-features=WebRtcHideLocalIpsWithMdns',
  ],
});
try {
  const page = await (await browser.newContext()).newPage();
  page.on('pageerror', (error) => console.log(`  note  page error: ${error.message}`));
  await page.goto(`http://127.0.0.1:${server.address().port}/`);
  await page.evaluate((options) => window.video.start(options), line);
  console.log(`  note  Chrome ${browser.version()}, registered`);
  await page.evaluate((ms) => window.video.take(ms), CALL_MS);
  await judge(page, 'called');
  // the harness writes the first call down before it takes another
  await pause(REDIAL_MS);
  for (let tries = 0; ; tries += 1) {
    try {
      await page.evaluate((target) => window.video.dial(target), HARNESS);
      break;
    } catch (error) {
      console.log(`  note  a call from it: ${error.message.split('\n')[0]}`);
      if (tries === 5) throw error;
      await pause(REDIAL_MS);
    }
  }
  await judge(page, 'calling');
  await page.evaluate(() => window.video.stop());
} catch (error) {
  failed = true;
  console.log(`  FAIL  the browser's run stopped: ${error.message.split('\n')[0]}`);
} finally {
  await browser.close();
  server.close();
}
process.exit(failed ? 1 : 0);
