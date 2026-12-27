// SPDX-License-Identifier: AGPL-3.0-only OR LicenseRef-Sipral-Commercial
// Copyright (c) 2026 Sipral

// A phone with a camera in a page, for interop/video/partners.sh: JsSIP (MIT)
// for the SIP over WebSocket and the browser's own RTCPeerConnection for the
// media, as in the voice lab's page (interop/voice/chrome/page.js), with a
// video stream beside the sound. interop/video/chrome/run.mjs opens the page
// and drives it through `window.video`: it takes one call, then places one.
//
// What arrives is shown by a video element, and what that element shows is
// what `picture()` hands back. What the browser says of the two video streams
// and of the transport that carries them is kept from getStats() while the
// call is up.

import JsSIP from 'jssip';

const POLL_MS = 200;

let ua = null;
let camera = null;
let current = null;
let arrived = null;

function within(promise, ms, what) {
  return Promise.race([
    promise,
    new Promise((_, reject) => {
      setTimeout(() => reject(new Error(`${what} took more than ${ms} ms`)), ms);
    }),
  ]);
}

async function said(pc) {
  const report = await pc.getStats();
  const video = {};
  report.forEach((entry) => {
    if (entry.kind !== 'video') return;
    if (entry.type === 'inbound-rtp') {
      video.decoded = entry.framesDecoded;
      video.keyframesDecoded = entry.keyFramesDecoded;
      video.asked = (entry.pliCount || 0) + (entry.firCount || 0);
      video.codec = report.get(entry.codecId)?.mimeType;
      const transport = report.get(entry.transportId);
      const pair = transport && report.get(transport.selectedCandidatePairId);
      const remote = pair && report.get(pair.remoteCandidateId);
      video.dtls = transport?.dtlsState;
      video.srtp = transport?.srtpCipher;
      video.path = remote && `${remote.address}:${remote.port}`;
    }
    if (entry.type === 'outbound-rtp') {
      video.encoded = entry.framesEncoded;
      video.keyframesEncoded = entry.keyFramesEncoded;
      video.wasAsked = (entry.pliCount || 0) + (entry.firCount || 0);
      video.width = entry.frameWidth;
    }
  });
  return video;
}

function follow(session) {
  const call = { session, stats: {}, story: [] };
  const watch = (pc) => {
    pc.addEventListener('track', ({ track }) => {
      const element = document.createElement(track.kind === 'video' ? 'video' : 'audio');
      element.autoplay = true;
      element.srcObject = new MediaStream([track]);
      if (track.kind === 'video') call.screen = element;
      element.play().catch((error) => call.story.push(`${track.kind} did not play: ${error.message}`));
    });
    call.polling = setInterval(() => {
      said(pc).then((stats) => {
        if (stats.decoded !== undefined) call.stats = stats;
      }).catch(() => {});
    }, POLL_MS);
  };
  if (session.connection) watch(session.connection);
  else session.on('peerconnection', ({ peerconnection }) => watch(peerconnection));
  for (const step of ['createoffer', 'createanswer', 'setlocaldescription', 'setremotedescription']) {
    session.on(`peerconnection:${step}failed`, (error) => call.story.push(`${step} failed: ${error.message}`));
  }
  call.confirmed = new Promise((resolve, reject) => {
    session.on('confirmed', resolve);
    session.on('failed', ({ originator, cause }) => {
      reject(new Error(`${originator}: ${cause} ${call.story.join(', ')}`));
    });
  });
  call.confirmed.catch(() => {});
  call.ended = new Promise((resolve) => {
    const end = ({ originator, cause }) => {
      clearInterval(call.polling);
      resolve(`${originator}: ${cause}`);
    };
    session.on('ended', end);
    session.on('failed', end);
  });
  current = call;
  return call;
}

// Offer VP8 for the picture and nothing else, as a phone that knows its far
// end does. Chrome's own offer names fourteen codecs in a hundred and twenty
// attributes, past what the stack reads of one stream (sixty-four,
// `sipral_core::sdp::Limits`): it then takes the call for one that offered
// nothing.
function offerVp8(pc) {
  const add = pc.addTrack.bind(pc);
  pc.addTrack = (track, ...streams) => {
    const sender = add(track, ...streams);
    if (track.kind === 'video') {
      const { codecs } = RTCRtpReceiver.getCapabilities('video');
      pc.getTransceivers().find((one) => one.sender === sender)
        .setCodecPreferences(codecs.filter(({ mimeType }) => mimeType === 'video/VP8'));
    }
    return sender;
  };
}

window.video = {
  async start({ socket, uri, user, password }) {
    camera = await navigator.mediaDevices.getUserMedia({ audio: true, video: { width: 640, height: 360 } });
    ua = new JsSIP.UA({
      sockets: [new JsSIP.WebSocketInterface(socket)],
      uri,
      authorization_user: user,
      password,
      register: true,
      register_expires: 300,
    });
    arrived = new Promise((resolve) => {
      ua.on('newRTCSession', ({ originator, session }) => {
        if (originator !== 'remote') return;
        const call = follow(session);
        session.answer({ mediaStream: camera });
        resolve(call);
      });
    });
    const registered = new Promise((resolve, reject) => {
      ua.on('registered', resolve);
      ua.on('registrationFailed', ({ cause }) => reject(new Error(`the registration failed: ${cause}`)));
    });
    ua.start();
    await within(registered, 20000, 'the registration');
  },

  async take(ms) {
    const call = await within(arrived, ms, 'the call to this phone');
    await within(call.confirmed, 20000, 'the ACK');
  },

  async dial(target) {
    const call = follow(ua.call(target, {
      mediaStream: camera,
      eventHandlers: { peerconnection: ({ peerconnection }) => offerVp8(peerconnection) },
    }));
    await within(call.confirmed, 20000, 'the call from this phone');
  },

  // What the page shows of the call now, as a PNG in base64
  picture() {
    const { screen } = current;
    if (!screen || !screen.videoWidth) return null;
    const canvas = document.createElement('canvas');
    canvas.width = screen.videoWidth;
    canvas.height = screen.videoHeight;
    canvas.getContext('2d').drawImage(screen, 0, 0);
    return canvas.toDataURL('image/png').split(',')[1];
  },

  async finish(ms) {
    const ending = await within(current.ended, ms, 'the end of the call');
    return { ending, stats: current.stats, story: current.story };
  },

  async stop() {
    const gone = new Promise((resolve) => {
      ua.on('unregistered', resolve);
    });
    ua.unregister();
    await within(gone, 5000, 'giving the binding back').catch(() => {});
    ua.stop();
  },
};
