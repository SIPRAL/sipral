// SPDX-License-Identifier: AGPL-3.0-only OR LicenseRef-Sipral-Commercial
// Copyright (c) 2026 Sipral

// Chrome as a client of the voice lab (interop/voice/lab.py): a phone in a
// page, JsSIP (MIT) for the SIP over WebSocket and the browser's own
// RTCPeerConnection for the media, which is WebRTC's receiver -- its jitter
// buffer and its concealment -- with nothing of ours in it.
// interop/voice/chrome/run.mjs opens the page and drives it through
// `window.voice`.
//
// The phone answers the one call the lab places, plays it through an audio
// element as a web phone does, and takes the same track into an audio graph
// where recorder.js keeps its samples and the instant each was rendered. The
// microphone is the browser's fake capture device, which run.mjs gives the
// lab's sample to play.
//
// What the browser itself says of the call is kept beside the recording:
// getStats()'s inbound-rtp entry, polled while the call is up, with the time
// its samples spent in the jitter buffer and how many it made up.

import JsSIP from 'jssip';

const GRAPH_RATE = 48000;
const POLL_MS = 250;
const KEPT = [
  'packetsReceived', 'packetsLost', 'packetsDiscarded', 'fecPacketsReceived', 'fecPacketsDiscarded',
  'jitter', 'jitterBufferDelay', 'jitterBufferTargetDelay', 'jitterBufferMinimumDelay',
  'jitterBufferEmittedCount', 'totalSamplesReceived', 'concealedSamples', 'silentConcealedSamples',
  'concealmentEvents', 'insertedSamplesForDeceleration', 'removedSamplesForAcceleration',
  'totalProcessingDelay', 'totalSamplesDuration',
];

let ua = null;
let graph = null;
let microphone = null;
let arrived = null;
const taken = new Promise((resolve) => {
  arrived = resolve;
});

function within(promise, ms, what) {
  return Promise.race([
    promise,
    new Promise((_, reject) => {
      setTimeout(() => reject(new Error(`${what} took more than ${ms} ms`)), ms);
    }),
  ]);
}

async function inbound(pc) {
  const report = await pc.getStats();
  const said = {};
  report.forEach((entry) => {
    if (entry.type === 'inbound-rtp' && entry.kind === 'audio') {
      for (const name of KEPT) said[name] = entry[name];
      const codec = report.get(entry.codecId);
      if (codec) {
        said.codec = codec.mimeType;
        said.fmtp = codec.sdpFmtpLine;
      }
    }
  });
  return said;
}

// The received track into the graph and through the recorder, whose output
// goes nowhere audible (a gain of zero) but keeps it pulled
function record(call, track) {
  const source = graph.createMediaStreamSource(new MediaStream([track]));
  const recorder = new AudioWorkletNode(graph, 'voice-recorder');
  const silent = graph.createGain();
  silent.gain.value = 0;
  source.connect(recorder).connect(silent).connect(graph.destination);
  recorder.port.onmessage = ({ data }) => {
    if (call.over) return;
    call.blocks.push(data.samples);
    for (const mark of data.marks) call.marks.push(mark);
  };
}

function follow(call, pc) {
  call.pc = pc;
  pc.addEventListener('track', (event) => {
    if (event.track.kind !== 'audio' || call.hearing) return;
    call.hearing = true;
    // Chrome decodes a received track only while something plays it out
    const earpiece = new Audio();
    earpiece.srcObject = new MediaStream([event.track]);
    earpiece.play().catch((error) => call.story.push(`the earpiece did not play: ${error.message}`));
    record(call, event.track);
  });
  call.polling = setInterval(() => {
    inbound(pc).then((said) => {
      if (said.packetsReceived !== undefined) call.stats = said;
    }).catch(() => {});
  }, POLL_MS);
}

function base64(samples) {
  const octets = new Uint8Array(samples.buffer, samples.byteOffset, samples.byteLength);
  let text = '';
  for (let from = 0; from < octets.length; from += 0x8000) {
    text += String.fromCharCode.apply(null, octets.subarray(from, from + 0x8000));
  }
  return btoa(text);
}

window.voice = {
  async start({ socket, uri, user, password }) {
    microphone = await navigator.mediaDevices.getUserMedia({ audio: true });
    graph = new AudioContext({ sampleRate: GRAPH_RATE });
    await within(graph.resume(), 20000, 'the audio graph');
    if (graph.state !== 'running') throw new Error(`the audio graph is ${graph.state}`);
    await graph.audioWorklet.addModule('/recorder.js');
    ua = new JsSIP.UA({
      sockets: [new JsSIP.WebSocketInterface(socket)],
      uri,
      authorization_user: user,
      password,
      register: true,
      register_expires: 300,
    });
    ua.on('newRTCSession', ({ originator, session }) => {
      if (originator !== 'remote') return;
      const call = { session, blocks: [], marks: [], stats: {}, story: [], over: false };
      session.on('peerconnection', ({ peerconnection }) => follow(call, peerconnection));
      call.ended = new Promise((resolve) => {
        const end = (event) => {
          call.over = true;
          clearInterval(call.polling);
          resolve(`${event.originator}: ${event.cause}`);
        };
        session.on('ended', end);
        session.on('failed', end);
      });
      session.answer({ mediaStream: microphone });
      arrived(call);
    });
    const registered = new Promise((resolve, reject) => {
      ua.on('registered', () => resolve('registered'));
      ua.on('registrationFailed', (event) => reject(new Error(`the registration failed: ${event.cause}`)));
    });
    ua.start();
    return within(registered, 20000, 'the registration');
  },

  // The one call the lab places, from its arrival to its end: what was
  // heard, sixteen bits a sample, and when each render quantum was asked for
  async call(ms) {
    const call = await within(taken, ms, 'the call to this phone');
    const ending = await within(call.ended, ms, 'the end of the call');
    let length = 0;
    for (const block of call.blocks) length += block.length;
    const samples = new Int16Array(length);
    let at = 0;
    for (const block of call.blocks) {
      for (let index = 0; index < block.length; index += 1) {
        samples[at + index] = Math.max(-32768, Math.min(32767, Math.round(block[index] * 32768)));
      }
      at += block.length;
    }
    return {
      rate: graph.sampleRate,
      samples: base64(samples),
      marks: call.marks,
      stats: call.stats,
      ending,
      story: call.story,
      // this page's clock beside the one the marks were read off
      clocks: [performance.timeOrigin + performance.now(), Date.now()],
    };
  },

  async stop(ms) {
    const gone = new Promise((resolve) => {
      ua.on('unregistered', resolve);
      ua.on('registrationFailed', resolve);
    });
    ua.unregister();
    await within(gone, ms, 'giving the binding back').catch(() => {});
    ua.stop();
  },
};
