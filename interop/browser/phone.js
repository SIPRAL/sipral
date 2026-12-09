// SPDX-License-Identifier: AGPL-3.0-only OR LicenseRef-Sipral-Commercial
// Copyright (c) 2026 Sipral

// The browser's end of scripts/lab.sh's `browser` step: a phone in a page,
// JsSIP (MIT) for the SIP over WebSocket and the browser's own
// RTCPeerConnection for the media, the same two any web softphone is made of.
// interop/browser/run.mjs opens the page in a headless Chrome, Firefox or
// WebKit and drives it through `window.lab`; this file holds what only the
// page can see, written once for the three.
//
// The microphone is a sine at SENT_HZ made by the page's own audio graph, so
// what reaches the far end is the tone as written in every engine, whatever
// its fake capture device would have played; the capture device is still
// opened, since a page that captures is the one a browser shows its host
// addresses to. What arrives is read off the received track in the audio
// graph (interop/browser/meter.js), in 20 ms windows, and measured at
// HEARD_HZ, the harness's own tone (interop/harness/src/audio.rs), and at
// SENT_HZ: a window counts as heard only when the far end's tone is there and
// this end's is not the louder. The graph runs at 48 kHz, WebRTC's own rate.
// The track is taken into the graph once the browser reports samples decoded
// from it: WebKit gives a graph that takes a G.711 track before then silence
// for the rest of the call, while one that takes it after hears it.
//
// Trickle ICE (RFC 8838) over the `trickle-ice` Info Package (RFC 8840),
// when the run asks for it: every description this phone sends goes without
// a candidate, port 9 and 0.0.0.0 as RFC 8840 section 4.1.1 has it, and the
// candidates follow in INFO requests, each repeating those before it, one in
// flight at a time (section 10.9), once the far end has listed the package in
// its Recv-Info and holds the dialog (section 4.3). The INFOs that arrive are
// read the same way back: candidates of the current generation handed to the
// peer connection, the end of candidates too.

import JsSIP from 'jssip';

const HEARD_HZ = 444;
const SENT_HZ = 1000;
const SENT_LEVEL = 0.33;
const WINDOW_MS = 20;
const HEARD_LEVEL = 0.05;
const GRAPH_RATE = 48000;
const DECODED_POLL_MS = 50;
const TRICKLE_TYPE = 'application/trickle-ice-sdpfrag';
const TRICKLE_HEADERS = ['Recv-Info: trickle-ice', 'Supported: trickle-ice'];
const INFO_HEADERS = ['Info-Package: trickle-ice', 'Content-Disposition: Info-Package'];

let ua = null;
let graph = null;
let capture = null;
let microphone = null;
let trickling = false;
let current = null;
let incoming = [];
let waiting = null;

function level(samples, rate, hz) {
  const coefficient = 2 * Math.cos((2 * Math.PI * hz) / rate);
  let before = 0;
  let last = 0;
  for (const sample of samples) {
    const next = sample + coefficient * last - before;
    before = last;
    last = next;
  }
  const power = before * before + last * last - coefficient * before * last;
  return (2 * Math.sqrt(Math.max(power, 0))) / Math.max(samples.length, 1);
}

// Whether the browser has decoded samples from the call's received audio
async function decoded(call) {
  const report = await call.pc.getStats();
  let samples = 0;
  report.forEach((entry) => {
    if (entry.type === 'inbound-rtp' && entry.kind === 'audio') samples += entry.totalSamplesReceived || 0;
  });
  return samples > 0;
}

// The received track into the audio graph once samples have been decoded
// from it, and through meter.js, which hands its samples back here; the
// graph's output goes nowhere audible (a gain of zero) but keeps the meter
// pulled in every engine
async function measure(call, track) {
  while (!call.over && !(await decoded(call))) {
    await new Promise((resolve) => {
      setTimeout(resolve, DECODED_POLL_MS);
    });
  }
  if (call.over) return;
  const rate = graph.sampleRate;
  const window = Math.round((rate * WINDOW_MS) / 1000);
  const source = graph.createMediaStreamSource(new MediaStream([track]));
  const meter = new AudioWorkletNode(graph, 'lab-meter');
  const silent = graph.createGain();
  silent.gain.value = 0;
  source.connect(meter).connect(silent).connect(graph.destination);
  let held = new Float32Array(0);
  meter.port.onmessage = (event) => {
    if (call.over) {
      meter.port.onmessage = null;
      source.disconnect();
      meter.disconnect();
      silent.disconnect();
      return;
    }
    const joined = new Float32Array(held.length + event.data.length);
    joined.set(held);
    joined.set(event.data, held.length);
    let from = 0;
    while (joined.length - from >= window) {
      const samples = joined.subarray(from, from + window);
      from += window;
      call.windows += 1;
      const heard = level(samples, rate, HEARD_HZ);
      const own = level(samples, rate, SENT_HZ);
      if (heard >= HEARD_LEVEL && heard > own) call.heard += 1;
      if (own >= HEARD_LEVEL && own > heard) call.own += 1;
    }
    held = joined.slice(from);
  };
}

function credentials(sdp) {
  const ufrag = /^a=ice-ufrag:(\S+)/m.exec(sdp);
  const pwd = /^a=ice-pwd:(\S+)/m.exec(sdp);
  return ufrag && pwd ? { ufrag: ufrag[1], pwd: pwd[1] } : null;
}

function withoutCandidates(sdp) {
  const lines = sdp.split('\r\n').filter((line) => line !== '');
  const kept = lines
    .filter((line) => !line.startsWith('a=candidate:') && line !== 'a=end-of-candidates')
    .map((line) => {
      if (line.startsWith('c=IN IP4 ')) return 'c=IN IP4 0.0.0.0';
      if (line.startsWith('m=')) return line.replace(/^(m=\S+) \d+ /, '$1 9 ');
      return line;
    });
  return `${kept.join('\r\n')}\r\n`;
}

function candidateCount(sdp) {
  return sdp.split('\r\n').filter((line) => line.startsWith('a=candidate:')).length;
}

function fragment(call) {
  const local = call.pc.localDescription ? credentials(call.pc.localDescription.sdp) : null;
  if (!local) return null;
  const lines = [`a=ice-ufrag:${local.ufrag}`, `a=ice-pwd:${local.pwd}`];
  const mids = [...new Set(call.gathered.map((candidate) => candidate.mid))];
  if (mids.length === 0 && call.gatheringOver) mids.push(call.mid);
  for (const mid of mids) {
    lines.push('m=audio 9 RTP/AVP 0', `a=mid:${mid}`);
    for (const candidate of call.gathered.filter((one) => one.mid === mid)) {
      lines.push(`a=${candidate.line}`);
    }
    if (call.gatheringOver) lines.push('a=end-of-candidates');
  }
  return `${lines.join('\r\n')}\r\n`;
}

function sendTrickle(call) {
  if (!call.mayTrickle || call.infoInFlight || !call.trickleDirty || call.over) return;
  const body = fragment(call);
  if (!body) return;
  call.trickleDirty = false;
  call.infoInFlight = true;
  try {
    call.session.sendInfo(TRICKLE_TYPE, body, { extraHeaders: INFO_HEADERS });
    call.infosSent += 1;
    call.candidatesSent = call.gathered.length;
    call.endSent = call.gatheringOver;
  } catch (error) {
    call.infoInFlight = false;
    call.trickleDirty = true;
    call.story.push(`an INFO could not go: ${error.message}`);
  }
}

function addRemote(call, entry) {
  call.pc
    .addIceCandidate(entry)
    .then(() => {
      if (entry.candidate === '') call.endsAdded += 1;
      else call.candidatesAdded += 1;
    })
    .catch((error) => call.story.push(`a trickled candidate refused: ${error.message}`));
}

function takeTrickle(call, body) {
  call.infosReceived += 1;
  const lines = body.split(/\r?\n/).filter((line) => line !== '');
  let ufrag = null;
  let mid = null;
  let sessionEnded = false;
  const entries = [];
  for (const line of lines) {
    if (line.startsWith('a=ice-ufrag:')) ufrag = line.slice('a=ice-ufrag:'.length);
    else if (line.startsWith('m=')) mid = null;
    else if (line.startsWith('a=mid:')) mid = line.slice('a=mid:'.length);
    else if (line.startsWith('a=candidate:')) entries.push({ candidate: line.slice(2), sdpMid: mid ?? call.mid });
    else if (line === 'a=end-of-candidates') {
      if (mid === null && entries.length === 0) sessionEnded = true;
      entries.push({ candidate: '', sdpMid: mid ?? call.mid });
    }
  }
  if (sessionEnded && !entries.some((entry) => entry.candidate === '')) {
    entries.push({ candidate: '', sdpMid: call.mid });
  }
  call.pendingRemote.push({ ufrag, entries });
  applyTrickle(call);
}

function applyTrickle(call) {
  const remote = call.pc && call.pc.remoteDescription ? credentials(call.pc.remoteDescription.sdp) : null;
  if (!remote) return;
  const pending = call.pendingRemote;
  call.pendingRemote = [];
  for (const { ufrag, entries } of pending) {
    if (ufrag !== null && ufrag !== remote.ufrag) {
      call.story.push('an INFO of another generation, dropped');
      continue;
    }
    for (const entry of entries) {
      const key = `${entry.sdpMid} ${entry.candidate}`;
      if (call.seenRemote.has(key)) continue;
      call.seenRemote.add(key);
      addRemote(call, entry);
    }
  }
}

function watch(call, pc) {
  call.pc = pc;
  pc.addEventListener('track', (event) => {
    if (event.track.kind === 'audio' && !call.measuring) {
      call.measuring = true;
      // Chrome decodes a received track only while something plays it out,
      // as an ear would: an audio element, whose output a headless browser
      // sends to no device
      const earpiece = new Audio();
      earpiece.srcObject = new MediaStream([event.track]);
      earpiece.play().catch((error) => call.story.push(`the earpiece did not play: ${error.message}`));
      measure(call, event.track).catch((error) => call.story.push(`the earpiece failed: ${error.message}`));
    }
  });
  pc.addEventListener('icecandidate', (event) => {
    if (event.candidate && event.candidate.candidate) {
      call.gathered.push({ line: event.candidate.candidate, mid: event.candidate.sdpMid ?? call.mid });
    } else {
      call.gatheringOver = true;
    }
    call.trickleDirty = true;
    sendTrickle(call);
  });
  pc.addEventListener('signalingstatechange', () => applyTrickle(call));
}

function farListsPackage(message) {
  if (!message || !message.getHeaders) return false;
  return message
    .getHeaders('Recv-Info')
    .some((value) => value.split(',').some((item) => item.split(';')[0].trim().toLowerCase() === 'trickle-ice'));
}

function newCall(session, direction) {
  const call = {
    session,
    direction,
    pc: null,
    mid: '0',
    over: false,
    ended: null,
    measuring: false,
    windows: 0,
    heard: 0,
    own: 0,
    gathered: [],
    gatheringOver: false,
    trickleDirty: false,
    mayTrickle: false,
    infoInFlight: false,
    infosSent: 0,
    candidatesSent: 0,
    endSent: false,
    infosReceived: 0,
    candidatesAdded: 0,
    endsAdded: 0,
    pendingRemote: [],
    seenRemote: new Set(),
    farListed: false,
    offeredCandidates: null,
    sentCandidates: null,
    confirmed: null,
    story: [],
  };
  call.ended = new Promise((resolve) => {
    const finish = (originator, cause) => {
      call.over = true;
      resolve({ originator, cause });
    };
    session.on('ended', (event) => finish(event.originator, event.cause));
    session.on('failed', (event) => finish(event.originator, event.cause));
  });
  call.confirmed = new Promise((resolve, reject) => {
    session.on('confirmed', () => resolve());
    session.on('failed', (event) => reject(new Error(`${event.originator} ${event.cause}`
      + `${call.story.length > 0 ? ` (${call.story.join(', ')})` : ''}`)));
  });
  // a call this phone places has its peer connection made inside ua.call(),
  // before anything here could listen for it; one it answers, in answer()
  if (session.connection) watch(call, session.connection);
  else session.on('peerconnection', (event) => watch(call, event.peerconnection));
  session.on('sdp', (event) => {
    if (event.originator === 'remote') {
      call.offeredCandidates = candidateCount(event.sdp);
      const mid = /^a=mid:(\S+)/m.exec(event.sdp);
      if (mid) call.mid = mid[1];
      return;
    }
    if (trickling) event.sdp = withoutCandidates(event.sdp);
    call.sentCandidates = candidateCount(event.sdp);
  });
  session.on('icecandidate', (event) => {
    if (trickling) event.ready();
  });
  // what the browser's own RTCPeerConnection refused, which JsSIP reports
  // only as a "WebRTC Error"
  for (const step of ['createoffer', 'createanswer', 'setlocaldescription', 'setremotedescription']) {
    session.on(`peerconnection:${step}failed`, (error) => {
      call.story.push(`${step} failed: ${error && error.message ? error.message : error}`);
    });
  }
  session.on('accepted', (event) => {
    if (direction === 'out') call.farListed = farListsPackage(event.response);
  });
  session.on('confirmed', () => {
    call.mayTrickle = trickling && call.farListed;
    sendTrickle(call);
  });
  session.on('newInfo', (event) => {
    if (event.originator === 'local') {
      const done = () => {
        call.infoInFlight = false;
        sendTrickle(call);
      };
      event.info.on('succeeded', done);
      event.info.on('failed', (failure) => {
        call.story.push(`an INFO was answered ${failure.response ? failure.response.status_code : 'with nothing'}`);
        done();
      });
      return;
    }
    const type = (event.info.contentType || '').split(';')[0].trim();
    if (type === TRICKLE_TYPE) takeTrickle(call, event.info.body || '');
  });
  return call;
}

async function stats(call) {
  if (!call.pc) return { dtlsState: 'never started' };
  const report = await call.pc.getStats();
  const all = new Map();
  report.forEach((entry) => all.set(entry.id, entry));
  const said = { transportReported: false };
  const describe = (pair) => {
    if (!pair) return;
    const local = all.get(pair.localCandidateId);
    const remote = all.get(pair.remoteCandidateId);
    // WebKit gives a candidate's port and type but withholds its address
    const named = (candidate) => `${candidate.candidateType} ${candidate.address ?? 'withheld'}:${candidate.port}`;
    said.local = local ? named(local) : null;
    said.remote = remote ? named(remote) : null;
  };
  for (const entry of all.values()) {
    if (entry.type === 'transport') {
      said.transportReported = true;
      said.dtlsState = entry.dtlsState;
      said.dtlsRole = entry.dtlsRole;
      said.tlsVersion = entry.tlsVersion;
      said.dtlsCipher = entry.dtlsCipher;
      said.srtpCipher = entry.srtpCipher;
      describe(all.get(entry.selectedCandidatePairId));
    }
    if (entry.type === 'inbound-rtp' && entry.kind === 'audio') {
      said.packetsReceived = entry.packetsReceived;
      said.samplesReceived = entry.totalSamplesReceived;
      said.samplesConcealed = entry.concealedSamples;
      const codec = all.get(entry.codecId);
      said.codec = codec ? `${codec.mimeType}/${codec.clockRate}` : null;
    }
    if (entry.type === 'outbound-rtp' && entry.kind === 'audio') said.packetsSent = entry.packetsSent;
    if (entry.type === 'remote-candidate') {
      said.remoteCandidates = (said.remoteCandidates || 0) + 1;
    }
  }
  // Firefox gives no `transport` entry (webrtc-stats' RTCTransportStats):
  // the DTLS state is then the sender's RTCDtlsTransport's, the pair the one
  // its candidate-pair entries mark selected, and the suites go unreported
  if (!said.transportReported) {
    const dtls = call.pc.getSenders().map((sender) => sender.transport).find(Boolean);
    said.dtlsState = dtls ? dtls.state : 'not reported';
    const pairs = [...all.values()].filter((entry) => entry.type === 'candidate-pair');
    describe(pairs.find((pair) => pair.selected)
      || pairs.find((pair) => pair.nominated && pair.state === 'succeeded'));
  }
  return said;
}

// How this browser wrote its own side of the call, in the ways the three
// engines differ: where its fingerprint stands, and which of its candidates
// are TCP (RFC 6544) or RTCP's, component 2
function written(call) {
  const sdp = call.pc && call.pc.localDescription ? call.pc.localDescription.sdp : '';
  const session = sdp.split(/\r\nm=/)[0];
  const fields = call.gathered.map((candidate) => candidate.line.split(' '));
  return {
    sessionFingerprint: /^a=fingerprint:/m.test(session),
    tcpCandidates: fields.filter((field) => (field[2] || '').toLowerCase() === 'tcp').length,
    rtcpCandidates: fields.filter((field) => field[1] === '2').length,
  };
}

function summary(call, measured) {
  return {
    direction: call.direction,
    windows: call.windows,
    heard: call.heard,
    own: call.own,
    written: written(call),
    offeredCandidates: call.offeredCandidates,
    sentCandidates: call.sentCandidates,
    trickle: {
      infosSent: call.infosSent,
      candidatesSent: call.candidatesSent,
      endSent: call.endSent,
      infosReceived: call.infosReceived,
      candidatesAdded: call.candidatesAdded,
      endsAdded: call.endsAdded,
      farListed: call.farListed,
    },
    stats: measured,
    story: call.story,
  };
}

function within(promise, ms, what) {
  return Promise.race([
    promise,
    new Promise((resolve, reject) => {
      setTimeout(() => reject(new Error(`${what}: nothing after ${ms} ms`)), ms);
    }),
  ]);
}

window.lab = {
  async start({ socket, uri, user, password, trickle }) {
    trickling = trickle;
    capture = await navigator.mediaDevices.getUserMedia({ audio: true });
    graph = new AudioContext({ sampleRate: GRAPH_RATE });
    await within(graph.resume(), 20000, 'the audio graph');
    if (graph.state !== 'running') throw new Error(`the audio graph is ${graph.state}`);
    await graph.audioWorklet.addModule('/meter.js');
    const sine = graph.createOscillator();
    sine.frequency.value = SENT_HZ;
    const volume = graph.createGain();
    volume.gain.value = SENT_LEVEL;
    const line = graph.createMediaStreamDestination();
    line.channelCount = 1;
    sine.connect(volume).connect(line);
    sine.start();
    microphone = line.stream;
    ua = new JsSIP.UA({
      sockets: [new JsSIP.WebSocketInterface(socket)],
      uri,
      authorization_user: user,
      password,
      register: true,
      register_expires: 300,
    });
    ua.on('newRTCSession', (event) => {
      if (event.originator !== 'remote') return;
      const call = newCall(event.session, 'in');
      call.farListed = farListsPackage(event.request);
      if (waiting) {
        const take = waiting;
        waiting = null;
        take(call);
      } else {
        incoming.push(call);
      }
    });
    const registered = new Promise((resolve, reject) => {
      ua.on('registered', () => resolve('registered'));
      ua.on('registrationFailed', (event) => reject(new Error(`the registration failed: ${event.cause}`)));
    });
    ua.start();
    return within(registered, 20000, 'the registration');
  },

  async answerNext(ms) {
    const arrived = incoming.length > 0
      ? Promise.resolve(incoming.shift())
      : new Promise((resolve) => {
        waiting = resolve;
      });
    const call = await within(arrived, ms, 'the call to this phone');
    current = call;
    call.session.answer({
      mediaStream: microphone,
      extraHeaders: trickling ? TRICKLE_HEADERS : [],
    });
    await within(call.confirmed, ms, 'the ACK of this phone\'s answer');
    return call.session.remote_identity.uri.toString();
  },

  async dial(target, ms) {
    const session = ua.call(target, {
      mediaStream: microphone,
      extraHeaders: trickling ? TRICKLE_HEADERS : [],
    });
    const call = newCall(session, 'out');
    current = call;
    await within(call.confirmed, ms, 'the call from this phone');
    return 'confirmed';
  },

  async listen(ms) {
    const call = current;
    await new Promise((resolve) => {
      setTimeout(resolve, ms);
    });
    return summary(call, await stats(call));
  },

  async hangUp(ms) {
    const call = current;
    call.session.terminate();
    return within(call.ended, ms, 'the BYE from this phone');
  },

  async farEnd(ms) {
    return within(current.ended, ms, 'the far end\'s BYE');
  },

  async stop(ms) {
    const unregistered = new Promise((resolve) => {
      ua.on('unregistered', () => resolve('unregistered'));
    });
    ua.unregister();
    const said = await within(unregistered, ms, 'the unregistration');
    ua.stop();
    capture.getTracks().forEach((track) => track.stop());
    await graph.close();
    return said;
  },
};
