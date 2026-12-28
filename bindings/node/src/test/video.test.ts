// SPDX-License-Identifier: AGPL-3.0-only OR LicenseRef-Sipral-Commercial
// Copyright (c) 2026 Sipral
//
// Video between two stacks, and against the harness's picture echo, with
// frames that only look like H.264: what an encoder and a decoder would
// exchange, without either.

import assert from 'node:assert/strict';
import { spawn } from 'node:child_process';
import { createSocket } from 'node:dgram';
import { once } from 'node:events';
import { createInterface } from 'node:readline';
import { afterEach, beforeEach, describe, test } from 'node:test';

import {
  type Call,
  type Picture,
  SipralCallState,
  SipralDirection,
  SipralError,
  SipralEventKind,
  SipralIce,
  SipralMediaFault,
  SipralNat,
  SipralSrtp,
  SipralStatus,
  SipralTransport,
  SipralVideoChange,
  SipralVideoCodec,
  Stack,
  type Video,
  type VideoOptions,
} from '../index.js';
import { TurnServer, kind, reachableHost, until, up } from './helpers.js';

let stacks: Stack[] = [];
let calls: Call[] = [];

async function open(options: Parameters<typeof Stack.open>[0] = {}): Promise<Stack> {
  const made = await Stack.open({ bindHost: '127.0.0.1', codecs: 'PCMU', ...options });
  stacks.push(made);
  return made;
}

beforeEach(() => {
  stacks = [];
  calls = [];
});

afterEach(async () => {
  for (const call of calls) {
    call.close();
  }
  for (const stack of stacks) {
    await stack.close();
  }
});

/** What an application's encoder and decoder would see of one call's video. */
class Pictures {
  readonly frames: Picture[] = [];
  readonly bitRates: number[] = [];
  wanted = 0;

  constructor(video: Video) {
    video.on('frame', (picture) => this.frames.push(picture));
    video.on('keyframeWanted', () => {
      this.wanted += 1;
    });
    video.on('bitRate', (rate) => this.bitRates.push(rate));
  }
}

/** How often each change of a call's video was told. */
function counting(call: Call): (change: number) => number {
  const told: number[] = [];
  call.on('videoChange', ({ change }) => told.push(change));
  return (change) => told.filter((one) => one === change).length;
}

async function filmed(alice?: VideoOptions, bob?: VideoOptions, a?: Stack, b?: Stack): Promise<[Call, Call]> {
  const pair = await up(a ?? (await open()), b ?? (await open()), { video: alice }, { video: bob });
  calls.push(...pair);
  return pair;
}

function unit(header: number, size: number, fill: number): Buffer {
  return Buffer.concat([Buffer.from([0, 0, 0, 1, header]), Buffer.alloc(size, fill | 0x80)]);
}

/** One of 3000 bytes takes more than a packet: a source is believed after two in a row (RFC 3550 A.1). */
function keyframe(fill = 1, size = 3000): Buffer {
  return Buffer.concat([
    Buffer.from([0, 0, 0, 1, 0x67, 0x42, 0xe0, 0x1f, 0, 0, 0, 1, 0x68, 0xce, 0x06, 0xe2]),
    unit(0x65, size, fill),
  ]);
}

/** A keyframe arrives on the other side as it was sent. */
async function crosses(sender: Video, to: Pictures, fill: number, size = 3000): Promise<void> {
  const frame = keyframe(fill, size);
  assert.equal(sender.sendFrame(frame), 'queued');
  await until(() => to.frames.some((one) => one.data.equals(frame)));
  assert.equal(to.frames.find((one) => one.data.equals(frame))?.keyframe, true);
}

describe('video in a call', () => {
  test('crosses both ways, and keyframes are asked for', async () => {
    const [callA, callB] = await filmed({ codecs: 'H264' }, {});
    const [alice, bob] = [await callA.videoStarted(), await callB.videoStarted()];
    for (const video of [alice, bob]) {
      const { codec, direction, sending, encrypted, h264SendLevel } = video.info();
      assert.deepEqual([codec, direction, sending, encrypted, h264SendLevel], [SipralVideoCodec.H264, SipralDirection.SendRecv, true, false, 31]);
      assert.equal(video.parameterSets().length, 0);
      video.setBitRate(4_000_000);
    }
    const atAlice = new Pictures(alice);
    await crosses(bob, atAlice, 2);

    // one that nobody took is made up for with a keyframe once somebody does
    alice.sendFrame(keyframe());
    await until(() => bob.statistics().framesReceived === 1);
    const before = atAlice.wanted;
    const atBob = new Pictures(bob);
    await until(() => atAlice.wanted > before);

    // larger than the buffer a frame is first read in
    await crosses(alice, atBob, 3, 90_000);
    const small = unit(0x41, 2000, 4);
    alice.sendFrame(small);
    await until(() => atBob.frames.at(-1)?.data.equals(small) === true);
    const last = atBob.frames.at(-1) as Picture;
    assert.deepEqual([last.keyframe, last.afterLoss, last.codec], [false, false, SipralVideoCodec.H264]);
    assert.ok(last.arrivedMs > 0 && last.arrivedMs <= callB.stack.nowMs());
    assert.ok(last.showAtMs >= last.arrivedMs && last.showAtMs <= last.arrivedMs + 3000);

    const wanted = atAlice.wanted;
    bob.requestKeyframe();
    await until(() => atAlice.wanted > wanted);
    const sent = alice.statistics();
    assert.deepEqual([sent.framesSent, sent.keyframesSent], [3, 2]);
    assert.ok(sent.bytesSent > 92_000);
    assert.equal(bob.statistics().packetsLost, 0);

    await callA.removeVideo();
    await until(() => callA.video === null);
    assert.throws(() => alice.info(), SipralError);
    assert.equal(alice.sendFrame(small), 'not-sending');
    assert.equal(alice.statistics().framesSent, 3);
  });

  test('is refused by an end that takes none, and the offer taken back', async () => {
    const alice = await open();
    const bob = await open();
    const ringing = kind(bob, SipralEventKind.IncomingCall);
    const connected = filmed({}, undefined, alice, bob);
    assert.equal(bob.offersVideo(await ringing), true);
    const [callA] = await connected;
    assert.equal(callA.video, null);
    assert.equal(alice.videos.places.size, 1);
    await callA.removeVideo();
    await until(() => alice.videos.places.size === 0);
  });

  test('tells the refusal', async () => {
    const alice = await open();
    const bob = await open();
    const line = alice.addAccount('sip:alice@sipral.invalid', { registrarAddress: bob.bindAddress });
    bob.addAccount('sip:bob@sipral.invalid', { registrarAddress: alice.bindAddress });
    const ringing = kind(bob, SipralEventKind.IncomingCall);
    const placed = await alice.placeCall(line, `sip:bob@${bob.bindAddress}`, { video: {} });
    const told = counting(placed);
    calls.push(placed, await bob.answerCall(await ringing));
    await until(() => told(SipralVideoChange.Refused) === 1);
  });

  test('joins a call and leaves it, twice', async () => {
    const [callA, callB] = await filmed();
    const [atA, atB] = [counting(callA), counting(callB)];
    for (const round of [1, 2]) {
      await callA.addVideo();
      await until(() => atB(SipralVideoChange.Offered) === round);
      assert.equal(callB.offersVideo, true);
      // the first offer is refused until this end offers its own back
      for (let taken = false; !taken; ) {
        try {
          await callB.addVideo();
          taken = true;
        } catch (busy) {
          assert.equal((busy as SipralError).status, SipralStatus.WrongState);
          await new Promise((resolve) => callB.stack.once('event', resolve));
        }
      }
      const [alice, bob] = [await callA.videoStarted(), await callB.videoStarted()];
      const atBob = new Pictures(bob);
      await crosses(alice, atBob, round);

      await callA.directVideo(SipralDirection.RecvOnly);
      await until(() => !alice.info().sending);
      assert.equal(alice.sendFrame(keyframe(1, 10)), 'not-sending');
      await until(() => callB.video?.info().direction === SipralDirection.SendOnly);
      await callA.directVideo(SipralDirection.SendRecv);
      await until(() => alice.info().sending);
      await crosses(alice, atBob, round + 10);

      await callA.removeVideo();
      await until(() => atA(SipralVideoChange.Ended) === round && atB(SipralVideoChange.Ended) === round);
      assert.equal(callA.video, null);
      await until(() => callA.stack.videos.places.size + callB.stack.videos.places.size === 0);
      assert.equal(callA.state, SipralCallState.Confirmed);
    }
  });

  test('follows its call to other sockets', async () => {
    const [callA, callB] = await filmed({}, {});
    const [alice, bob] = [await callA.videoStarted(), await callB.videoStarted()];
    const [atAlice, atBob] = [new Pictures(alice), new Pictures(bob)];
    await crosses(alice, atBob, 1);
    const left = alice.localAddress;
    const changed = callA.next((event) => event.kind === SipralEventKind.SessionChanged);
    await callA.readdress('127.0.0.1');
    await changed;
    assert.notEqual(alice.localAddress, left);
    assert.equal(callA.stack.videos.places.size, 1);
    assert.equal(callA.video, alice);
    await crosses(alice, atBob, 2);
    await crosses(bob, atAlice, 3);
  });

  test('outlives a lost path, and started anew keeps its socket', async () => {
    const [callA, callB] = await filmed({}, {});
    const alice = await callA.videoStarted();
    const atBob = new Pictures(await callB.videoStarted());
    const say = (change: number, fault: number = SipralMediaFault.None): void =>
      callA.deliverVideo({ call: callA.handle, change, fault });
    say(SipralVideoChange.Failed, SipralMediaFault.Ice);
    callA.settleVideo();
    assert.equal(callA.video, alice);

    say(SipralVideoChange.Ended);
    say(SipralVideoChange.Started);
    callA.settleVideo();
    const again = callA.video as Video | null;
    assert.ok(again !== null && again !== alice);
    assert.equal(again.localAddress, alice.localAddress);
    await crosses(again, atBob, 1);
  });

  test('says the bit rate, and refuses a frame too many', async () => {
    const [callA] = await filmed({}, {});
    const alice = await callA.videoStarted();
    const atAlice = new Pictures(alice);
    await until(() => atAlice.wanted > 0);
    alice.adaptBitRate(900_000);
    await until(() => atAlice.bitRates.length > 0);
    assert.equal(atAlice.bitRates[0], 300_000);
    assert.throws(
      () => alice.sendFrame(unit(0x65, 100, 1)),
      (error: SipralError) => error.status === SipralStatus.InvalidArgument,
    );
    // more than two seconds of the rate: the frame is gone, and a keyframe is
    // wanted in its place
    const wanted = atAlice.wanted;
    const outcomes = Array.from({ length: 40 }, () => alice.sendFrame(keyframe(1, 30_000)));
    assert.ok(outcomes.includes('too-fast'));
    await until(() => atAlice.wanted > wanted);
  });

  test('rung before the answer stays through it', async () => {
    const alice = await open();
    const bob = await open();
    const line = alice.addAccount('sip:alice@sipral.invalid', { registrarAddress: bob.bindAddress });
    bob.addAccount('sip:bob@sipral.invalid', { registrarAddress: alice.bindAddress });
    const ringing = kind(bob, SipralEventKind.IncomingCall);
    const placed = await alice.placeCall(line, `sip:bob@${bob.bindAddress}`, { video: {} });
    const taken = await bob.ringCall(await ringing, { media: true, video: {} });
    calls.push(placed, taken);
    const atAlice = new Pictures(await placed.videoStarted());
    await crosses(await taken.videoStarted(), atAlice, 1);
    assert.notEqual(taken.state, SipralCallState.Confirmed);
    taken.answer();
    await taken.confirmed();
    assert.equal(bob.videos.places.size, 1);
    await crosses(taken.video as Video, atAlice, 2);
  });

  test('over ICE has a path, keys and a relay of its own', async () => {
    // the INVITE is over what a datagram carries and no TCP is to be had: it
    // goes as one once that is known
    const host = await reachableHost();
    assert.ok(host !== null, 'no address on this machine for ICE to gather a host candidate from');
    const turn = await TurnServer.open(host, 'alice-turn', 'turn-secret-47');
    try {
      const secured = { bindHost: host, ice: SipralIce.Required, srtp: SipralSrtp.DtlsRequired };
      const a = await open({
        ...secured,
        nat: SipralNat.Stun,
        stunServer: turn.address,
        turnServer: turn.address,
        turnUsername: 'alice-turn',
        turnPassword: 'turn-secret-47',
        datagramWithoutStreamBytes: 8000,
      });
      const [callA, callB] = await filmed({ codecs: 'H264' }, {}, a, await open(secured));
      const [alice, bob] = [await callA.videoStarted(), await callB.videoStarted()];
      const [atAlice, atBob] = [new Pictures(alice), new Pictures(bob)];
      await until(() => atAlice.wanted > 0 && atBob.wanted > 0);
      assert.deepEqual([alice.info().sending, alice.info().encrypted], [true, true]);
      await crosses(alice, atBob, 1);
      await crosses(bob, atAlice, 2);
      const first = alice.localAddress;
      assert.ok(turn.asked(3, first).length > 0, 'no relay was asked for the video');

      const changed = callA.next((event) => event.kind === SipralEventKind.SessionChanged);
      callA.restartIce();
      await changed;
      assert.equal(alice.localAddress, first);
      await until(() => alice.info().sending);
      await crosses(alice, atBob, 3);

      const released = (local: string): boolean =>
        turn
          .asked(4, local)
          .some(
            (refresh) =>
              refresh.attributes.get(0x000d)?.equals(Buffer.alloc(4)) === true &&
              refresh.attributes.get(0x0015)?.toString('utf8') === TurnServer.nextNonce,
          );
      await callA.readdress(host);
      const second = alice.localAddress;
      assert.notEqual(second, first);
      assert.equal(a.videos.places.size, 1);
      await until(() => released(first));
      await until(() => alice.info().sending && bob.info().sending);
      await crosses(alice, atBob, 4);
      await crosses(bob, atAlice, 5);

      await callA.removeVideo();
      await until(() => released(second));
      await until(() => a.videos.places.size === 0);
    } finally {
      turn.close();
    }
  });

  test('reaches a relay over TCP on a connection of its own', async () => {
    const host = await reachableHost();
    assert.ok(host !== null, 'no address on this machine for ICE to gather a host candidate from');
    const turn = await TurnServer.open(host, 'alice-turn', 'turn-secret-48');
    try {
      const secured = { bindHost: host, ice: SipralIce.Required };
      const a = await open({
        ...secured,
        nat: SipralNat.Stun,
        stunServer: turn.address,
        turnServer: turn.streamAddress,
        turnUsername: 'alice-turn',
        turnPassword: 'turn-secret-48',
        turnTransport: SipralTransport.Tcp,
        datagramWithoutStreamBytes: 8000,
      });
      const [callA] = await filmed({}, {}, a, await open(secured));
      await callA.videoStarted();
      const relayed = (method: number): number =>
        new Set(turn.requests.filter((request) => request.method === method).map((request) => request.from)).size;
      assert.equal(relayed(3), 2);
      // its path is checked through the relay too, as the audio's is
      await until(() => relayed(8) === 2);
    } finally {
      turn.close();
    }
  });
});

test('pictures sent to the echo come back as they left', async () => {
  const tool = process.env.SIPRAL_VIDEO_ECHO;
  assert.ok(tool !== undefined, 'SIPRAL_VIDEO_ECHO names the harness: cargo build -p sipral-interop --features video');
  const spare = createSocket('udp4');
  await new Promise<void>((resolve) => spare.bind(0, '127.0.0.1', resolve));
  const there = `127.0.0.1:${spare.address().port}`;
  await new Promise<void>((resolve) => spare.close(() => resolve()));
  const echo = spawn(tool, ['--video-echo', there], { stdio: ['ignore', 'pipe', 'ignore'] });
  try {
    const [ready] = (await once(createInterface(echo.stdout), 'line')) as [string];
    assert.match(ready, /^echoing pictures/);
    const stack = await open();
    const line = stack.addAccount('sip:caller@sipral.invalid', { registrarAddress: there });
    const call = await stack.placeCall(line, `sip:echo@${there}`, { video: {} });
    calls.push(call);
    const video = await call.videoStarted();
    const back = new Pictures(video);
    const came = (frame: Buffer): boolean => back.frames.at(-1)?.data.equals(frame) === true;
    for (let at = 1; at <= 10; at++) {
      const frame = keyframe(at);
      // like an encoder, which goes on: the echo drops what comes before the
      // ACK that brings its call up
      const patience = Date.now() + 15_000;
      while (!came(frame)) {
        assert.ok(Date.now() < patience, `picture ${at} never came back`);
        assert.equal(video.sendFrame(frame), 'queued');
        await until(() => came(frame), 500).catch(() => undefined);
      }
    }
  } finally {
    echo.kill('SIGKILL');
    await once(echo, 'exit');
  }
});
