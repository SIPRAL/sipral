// SPDX-License-Identifier: AGPL-3.0-only OR LicenseRef-Sipral-Commercial
// Copyright (c) 2026 Sipral

// The ear of interop/voice/chrome/page.js: an AudioWorklet processor that
// keeps every sample of the received track it is given, and the instant each
// render quantum was asked of it. It runs in the browser's audio rendering
// thread, the one that hands the call's sound on towards the earpiece, so
// the instant a quantum is rendered is the instant its sound was handed
// over. The only clock that thread has is Date.now(), in milliseconds.
//
// A quantum with nothing connected is kept as silence, so a sample's place
// in the recording is always its place in time.

const BLOCK = 4800;

class Recorder extends AudioWorkletProcessor {
  constructor() {
    super();
    this.samples = new Float32Array(BLOCK);
    this.filled = 0;
    this.marks = [];
    this.written = 0;
  }

  process(inputs) {
    const channel = inputs[0] && inputs[0][0];
    const length = channel ? channel.length : 128;
    this.marks.push(Date.now(), this.written);
    this.written += length;
    let from = 0;
    while (from < length) {
      const taken = Math.min(length - from, BLOCK - this.filled);
      if (channel) this.samples.set(channel.subarray(from, from + taken), this.filled);
      this.filled += taken;
      from += taken;
      if (this.filled === BLOCK) {
        this.port.postMessage({ samples: this.samples, marks: this.marks });
        this.samples = new Float32Array(BLOCK);
        this.filled = 0;
        this.marks = [];
      }
    }
    return true;
  }
}

registerProcessor('voice-recorder', Recorder);
