// SPDX-License-Identifier: AGPL-3.0-only OR LicenseRef-Sipral-Commercial
// Copyright (c) 2026 Sipral

// The earpiece's ear in interop/browser/phone.js: an AudioWorklet processor
// that hands the first channel of what it is given to the page, a block of
// BLOCK samples at a time, so the page can measure it in windows of its own.
// It runs in each browser's audio rendering thread, where the received
// track's samples are; the same in Chrome, Firefox and WebKit, which do not
// share any other way of reading a track's samples.

const BLOCK = 960;

class Meter extends AudioWorkletProcessor {
  constructor() {
    super();
    this.block = new Float32Array(BLOCK);
    this.filled = 0;
  }

  process(inputs) {
    const channel = inputs[0] && inputs[0][0];
    if (!channel) return true;
    let from = 0;
    while (from < channel.length) {
      const taken = Math.min(channel.length - from, BLOCK - this.filled);
      this.block.set(channel.subarray(from, from + taken), this.filled);
      this.filled += taken;
      from += taken;
      if (this.filled === BLOCK) {
        this.port.postMessage(this.block);
        this.block = new Float32Array(BLOCK);
        this.filled = 0;
      }
    }
    return true;
  }
}

registerProcessor('lab-meter', Meter);
