// SPDX-License-Identifier: AGPL-3.0-only OR LicenseRef-Sipral-Commercial
// Copyright (c) 2026 Sipral

// The browser's half of scripts/lab.sh's `browser` step, run inside
// interop/browser/Dockerfile's image: a headless browser, driven by
// Playwright, opens interop/browser/phone.js's page and makes it a phone on
// one of the lab's two SIP over WebSocket servers, named by the first
// argument.
//
//   asterisk   wss://, Asterisk's TLS listener on 8089 (interop/wss/), as
//              labuser-browser, a webrtc=yes endpoint: Asterisk carries the
//              media of each call itself, one WebRTC leg to this page and
//              one to the harness's WebRTC line
//   kamailio   ws://, Kamailio's WebSocket listener on 8080, as
//              webrtc-browser: the proxy carries the signalling only, and
//              the media goes from this page to the harness and back, with
//              trickle ICE both ways
//
// The second argument is the engine: `chrome` (Chrome for Testing, over the
// DevTools protocol), `firefox` (Mozilla's release build, over WebDriver
// BiDi) or `webkit` (Playwright's WebKit build). The page is the same for the
// three; what differs is how each is told to open a fake microphone without
// asking, to play audio without a gesture, to write its host addresses
// rather than `.local` names, and to trust the run's certificate.
//
// The far end is the Rust harness's `browser` flow
// (interop/harness/src/browser.rs), started beside this one. It calls this
// phone first and hangs up; then this phone calls it and hangs up. Each call
// is judged here on what the browser itself reports: the harness's tone
// heard, DTLS connected and SRTP keyed, the pair ICE chose, and what was
// trickled. A line per call, `pass` or `FAIL`, in the harness's own form; a
// `note` for what an engine does differently and the stack takes as it is;
// the exit status says whether all of them passed.

import { appendFile, mkdir, readFile, writeFile } from 'node:fs/promises';
import { spawnSync } from 'node:child_process';
import { createServer } from 'node:http';
import { chromium, firefox, webkit } from 'playwright';

const LISTEN_MS = 4000;
const PATIENCE_MS = 20000;
const CALLED_PATIENCE_MS = 120000;
const DIAL_PATIENCE_MS = 30000;
const DIAL_RETRY_MS = 2000;
const HEARD_WANTED = 25;
// JsSIP's causes for a call its RTCPeerConnection would not take
const MEDIA_CAUSES = ['Bad Media Description', 'WebRTC Error'];

// The lab authority's certificate, mounted by lab.sh for the secure
// WebSocket, and the name Asterisk's certificate carries
// (scripts/lab.sh's TLS_NAME), which lab.sh points at Asterisk
const AUTHORITY = '/lab-tls/ca.pem';
const where = process.argv[2];
const engine = process.argv[3];
const lines = {
  asterisk: {
    socket: 'wss://asterisk.lab.sipral.test:8089/ws',
    uri: 'sip:labuser-browser@asterisk',
    user: 'labuser-browser',
    password: 'labpass',
    target: 'sip:9062@asterisk',
    trickle: false,
  },
  kamailio: {
    socket: 'ws://kamailio:8080/ws',
    uri: 'sip:webrtc-browser@kamailio',
    user: 'webrtc-browser',
    password: 'webrtcpass',
    target: 'sip:webrtc-sipral@kamailio',
    trickle: true,
  },
};
const line = lines[where];
if (!line || !['chrome', 'firefox', 'webkit'].includes(engine)) {
  console.log(`usage: run.mjs asterisk|kamailio chrome|firefox|webkit (not ${where} ${engine})`);
  process.exit(2);
}

// The lab authority's certificate when lab.sh mounted it (the secure
// WebSocket only), or null
async function authority() {
  try {
    return await readFile(AUTHORITY);
  } catch (error) {
    if (error.code === 'ENOENT') return null;
    throw error;
  }
}

// Chrome for Testing: a fake microphone granted without asking, audio
// played without a gesture, and the run's certificate taken by its key
async function chrome() {
  const args = [
    '--use-fake-ui-for-media-stream',
    '--use-fake-device-for-media-stream',
    '--autoplay-policy=no-user-gesture-required',
    // Chrome names its host candidates by a random .local name (mDNS) unless
    // told not to. The stack drops a candidate it cannot read as an address
    // and finds the browser by the checks it sends (a peer-reflexive
    // candidate); Asterisk 22 tries to send to the name and never completes
    // ICE. With the addresses written, what is trickled is a candidate
    // either end can pair
    '--disable-features=WebRtcHideLocalIpsWithMdns',
  ];
  // Asterisk's certificate is made for the run, by the lab's own authority;
  // Chrome is told to take that certificate's key and no other
  if (process.env.SIPRAL_BROWSER_SPKI) {
    args.push(`--ignore-certificate-errors-spki-list=${process.env.SIPRAL_BROWSER_SPKI}`);
  }
  const browser = await chromium.launch({ executablePath: '/opt/chrome/chrome', headless: true, args });
  return { browser, context: await browser.newContext(), name: 'Chrome' };
}

// Firefox: the same three by preference, the run's authority installed by
// enterprise policy, and PulseAudio's null sink as the audio output Firefox
// will not run an AudioContext without
async function firefoxRelease() {
  const runtime = '/tmp/pulse-runtime';
  await mkdir(runtime, { recursive: true, mode: 0o700 });
  const pulse = spawnSync('pulseaudio', [
    '--daemonize', '--exit-idle-time=-1', '-n',
    '--load=module-native-protocol-unix auth-anonymous=1',
    '--load=module-null-sink sink_name=lab',
  ], { env: { ...process.env, XDG_RUNTIME_DIR: runtime }, encoding: 'utf8' });
  if (pulse.status !== 0) throw new Error(`PulseAudio did not start: ${pulse.stderr.trim()}`);
  if (await authority()) {
    await mkdir('/opt/firefox/distribution', { recursive: true });
    await writeFile('/opt/firefox/distribution/policies.json',
      JSON.stringify({ policies: { Certificates: { Install: [AUTHORITY] } } }));
  }
  const browser = await firefox.launch({
    channel: 'moz-firefox',
    executablePath: '/opt/firefox/firefox',
    headless: true,
    env: { ...process.env, PULSE_SERVER: `unix:${runtime}/pulse/native` },
    firefoxUserPrefs: {
      'media.navigator.streams.fake': true,
      'media.navigator.permission.disabled': true,
      'media.autoplay.default': 0,
      'media.autoplay.block-webaudio': false,
      'media.peerconnection.ice.obfuscate_host_addresses': false,
    },
  });
  return { browser, context: await browser.newContext(), name: 'Firefox' };
}

// WebKit: the microphone granted to the context, its mock capture device
// behind it, and the run's authority added to the system's trust store,
// which is the one WebKit's TLS reads on Linux
async function webkitBuild() {
  const pem = await authority();
  if (pem) await appendFile('/etc/ssl/certs/ca-certificates.crt', pem);
  const browser = await webkit.launch({ headless: true });
  return { browser, context: await browser.newContext({ permissions: ['microphone'] }), name: 'WebKit' };
}

let failed = false;
const pass = (what) => console.log(`  pass  ${what}`);
const note = (what) => console.log(`  note  ${what}`);
const fail = (what) => {
  failed = true;
  console.log(`  FAIL  ${what}`);
};

// Where the browser wrote its side of the calls in a way the stack meets
// only end to end, through Kamailio: each is allowed, and taken as it is,
// and is said once as a note with the section that allows it.
function differences(calls) {
  if (calls.some((call) => call.sessionFingerprint)) {
    note('its fingerprint is written at session level, not on the stream: RFC 8122 section 5 allows either, '
      + 'and the stack reads both');
  }
  const tcp = calls.reduce((sum, call) => sum + call.tcpCandidates, 0);
  if (tcp > 0) {
    note(`it gathered ${tcp} TCP candidates (RFC 6544), trickled with the rest: RFC 8839 section 5.1 defines `
      + 'UDP alone, which is what the stack gathers and pairs, and it passes these over');
  }
  const rtcp = calls.reduce((sum, call) => sum + call.rtcpCandidates, 0);
  if (rtcp > 0) {
    note(`it offered ${rtcp} RTCP candidates, component 2, beside a=rtcp-mux, the fallback RFC 5761 section `
      + '5.1.3 has an offer carry: the stack answers multiplexed and pairs component 1 alone');
  }
}

// What one call came to, from the browser's side, or why it is not enough.
function judged(said, expect) {
  const { stats } = said;
  const trickle = said.trickle;
  const problems = [];
  if (said.heard < HEARD_WANTED) problems.push(`only ${said.heard} of ${said.windows} windows held the harness's tone`);
  if (stats.dtlsState !== 'connected') problems.push(`DTLS is ${stats.dtlsState}`);
  if (stats.transportReported && !stats.srtpCipher) problems.push('no SRTP suite');
  if (!stats.packetsReceived) problems.push('no RTP received');
  if (expect.trickle) {
    if (said.sentCandidates !== 0) problems.push(`its description carried ${said.sentCandidates} candidates`);
    if (trickle.infosSent === 0 || trickle.candidatesSent === 0) problems.push('nothing was trickled out');
    if (expect.trickledIn && trickle.infosReceived === 0) problems.push('nothing was trickled in');
  }
  const text = `${said.heard} of ${said.windows} windows heard the harness's 444 Hz, `
    + `${said.own} held this end's own tone; ${stats.codec}, ${stats.packetsSent} sent, `
    + `${stats.packetsReceived} received`
    + `${stats.samplesReceived !== undefined ? ` (${stats.samplesConcealed} of ${stats.samplesReceived} samples concealed)` : ''}; `
    + (stats.transportReported
      ? `DTLS ${stats.dtlsState} as ${stats.dtlsRole} (${stats.tlsVersion}, ${stats.dtlsCipher}), SRTP ${stats.srtpCipher}; `
      : `DTLS ${stats.dtlsState}, its role and suites not in getStats(); `)
    + `pair ${stats.local} -> ${stats.remote}, ${stats.remoteCandidates} remote candidates; `
    + `the far end's description carried ${said.offeredCandidates} candidates, this end's `
    + `${said.sentCandidates}; trickled out ${trickle.infosSent} INFOs, ${trickle.candidatesSent} `
    + `candidates${trickle.endSent ? ' and their end' : ''}; trickled in ${trickle.infosReceived} INFOs, `
    + `${trickle.candidatesAdded} candidates and ${trickle.endsAdded} ends taken`
    + `${said.story.length > 0 ? `; ${said.story.join(', ')}` : ''}`;
  return { problems, text };
}

async function main() {
  const bundle = await readFile(new URL('./phone.bundle.js', import.meta.url));
  const meter = await readFile(new URL('./meter.js', import.meta.url));
  // the page from a server on loopback, a secure context a browser may open
  // a microphone in, and the most private address space there is: what it
  // reaches on the lab's network is then no less private, and Chrome's local
  // network access checks let it through
  const server = createServer((request, response) => {
    if (request.url === '/phone.js' || request.url === '/meter.js') {
      response.writeHead(200, { 'Content-Type': 'text/javascript' });
      response.end(request.url === '/phone.js' ? bundle : meter);
      return;
    }
    response.writeHead(200, { 'Content-Type': 'text/html' });
    response.end('<!doctype html><meta charset="utf-8"><title>lab phone</title><script src="/phone.js"></script>');
  });
  await new Promise((resolve) => {
    server.listen(0, '127.0.0.1', resolve);
  });
  const launch = { chrome, firefox: firefoxRelease, webkit: webkitBuild }[engine];
  let opened;
  try {
    opened = await launch();
  } catch (error) {
    fail(`${engine} did not start: ${error.message.split('\n')[0]}`);
    server.close();
    process.exit(1);
  }
  const { browser, context, name } = opened;
  const said = [];
  try {
    const page = await context.newPage();
    page.on('console', (message) => {
      if (message.type() === 'error' || message.type() === 'warning') said.push(message.text());
    });
    page.on('pageerror', (error) => said.push(`page error: ${error.message}`));
    await page.goto(`http://127.0.0.1:${server.address().port}/`);
    console.log(`browser: ${name} ${browser.version()}, ${line.socket} as ${line.user}`);

    await page.evaluate((options) => window.lab.start(options), line);
    pass(`registered over ${line.socket.split(':')[0]}`);
    if (engine === 'webkit') {
      note('WebKit gives an audio graph that takes a received G.711 track before samples are decoded from it '
        + 'silence for the rest of the call; the page takes it in once getStats() reports decoded samples');
    }

    // the harness calls first, and hangs up
    const caller = await page.evaluate((ms) => window.lab.answerNext(ms), CALLED_PATIENCE_MS);
    const first = await page.evaluate((ms) => window.lab.listen(ms), LISTEN_MS);
    const firstJudged = judged(first, { trickle: line.trickle, trickledIn: true });
    try {
      const firstEnd = await page.evaluate((ms) => window.lab.farEnd(ms), PATIENCE_MS);
      if (firstEnd.originator !== 'remote') firstJudged.problems.push(`it ended ${firstEnd.originator}: ${firstEnd.cause}`);
    } catch (error) {
      firstJudged.problems.push(error.message.split('\n')[0]);
    }
    if (firstJudged.problems.length === 0) {
      pass(`called by ${caller}, answered, hung up by the far end (${firstJudged.text})`);
    } else {
      fail(`called by ${caller}: ${firstJudged.problems.join('; ')} (${firstJudged.text})`);
    }

    // then this phone calls the harness, and hangs up
    const started = Date.now();
    for (;;) {
      try {
        await page.evaluate(({ target, ms }) => window.lab.dial(target, ms), { target: line.target, ms: PATIENCE_MS });
        break;
      } catch (error) {
        // a far end not ready yet is called again; one whose description
        // this browser refused would be refused again
        if (Date.now() - started > DIAL_PATIENCE_MS || MEDIA_CAUSES.some((cause) => error.message.includes(cause))) {
          throw error;
        }
        await new Promise((resolve) => {
          setTimeout(resolve, DIAL_RETRY_MS);
        });
      }
    }
    const second = await page.evaluate((ms) => window.lab.listen(ms), LISTEN_MS);
    const secondEnd = await page.evaluate((ms) => window.lab.hangUp(ms), PATIENCE_MS);
    const secondJudged = judged(second, { trickle: line.trickle, trickledIn: false });
    if (secondEnd.originator !== 'local') secondJudged.problems.push(`it ended ${secondEnd.originator}: ${secondEnd.cause}`);
    if (secondJudged.problems.length === 0) {
      pass(`called ${line.target}, answered, hung up from here (${secondJudged.text})`);
    } else {
      fail(`called ${line.target}: ${secondJudged.problems.join('; ')} (${secondJudged.text})`);
    }

    await page.evaluate((ms) => window.lab.stop(ms), PATIENCE_MS);
    pass('the binding given back');
    if (line.trickle) differences([first.written, second.written]);
  } catch (error) {
    fail(`the browser's run stopped: ${error.message.split('\n')[0]}`);
  } finally {
    await browser.close();
    server.close();
  }
  if (failed) {
    for (const text of said) console.log(`  browser: ${text}`);
  }
  process.exit(failed ? 1 : 0);
}

main();
