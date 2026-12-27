// SPDX-License-Identifier: AGPL-3.0-only OR LicenseRef-Sipral-Commercial
// Copyright (c) 2026 Sipral

// The page of run.mjs beside this: WebCodecs' encoder set for a call.

const WIDTH = 640;
const HEIGHT = 360;
const FRAME = (WIDTH * HEIGHT * 3) / 2;
const RATE = 25;
const CODECS = {
  vp8: { codec: 'vp8' },
  // constrained baseline, level 3.1
  h264: { codec: 'avc1.42e01f', avc: { format: 'annexb' } },
};

let film;
let encoder;
let settings;
let made = [];
let failure;

window.encoder = {
  async start(name) {
    film = new Uint8Array(await (await fetch('/source')).arrayBuffer());
    settings = {
      ...CODECS[name],
      width: WIDTH,
      height: HEIGHT,
      framerate: RATE,
      latencyMode: 'realtime',
      bitrate: 300000,
    };
    const { supported } = await VideoEncoder.isConfigSupported(settings);
    if (!supported) throw new Error(`no encoder for ${name}`);
    encoder = new VideoEncoder({
      output: (chunk) => made.push(chunk),
      error: (error) => {
        failure = error;
      },
    });
    encoder.configure(settings);
    return `${settings.codec}, ${film.length / FRAME} pictures of ${WIDTH}x${HEIGHT}`;
  },

  async encode({ number, bitRate, keyframe }) {
    if (failure) throw failure;
    if (bitRate !== settings.bitrate) {
      settings = { ...settings, bitrate: bitRate };
      encoder.configure(settings);
    }
    const at = (number % (film.length / FRAME)) * FRAME;
    const picture = new VideoFrame(film.subarray(at, at + FRAME), {
      format: 'I420',
      codedWidth: WIDTH,
      codedHeight: HEIGHT,
      timestamp: Math.round((number * 1e6) / RATE),
      duration: Math.round(1e6 / RATE),
    });
    const before = made.length;
    encoder.encode(picture, { keyFrame: keyframe });
    picture.close();
    // an answer to a flush would make the next picture a keyframe: the one
    // picture is waited for instead, and given up when it is long overdue
    const late = performance.now() + 1000;
    while (made.length === before && !failure && performance.now() < late) {
      await new Promise((resolve) => {
        const { port1, port2 } = new MessageChannel();
        port1.onmessage = resolve;
        port2.postMessage(0);
      });
    }
    if (failure) throw failure;
    const chunk = made.shift();
    if (!chunk) return { key: false, data: '' };
    const bytes = new Uint8Array(chunk.byteLength);
    chunk.copyTo(bytes);
    return { key: chunk.type === 'key', data: bytes.toBase64() };
  },
};
