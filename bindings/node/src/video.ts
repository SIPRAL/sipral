// SPDX-License-Identifier: AGPL-3.0-only OR LicenseRef-Sipral-Commercial
// Copyright (c) 2026 Sipral
//
// A call's video: encoded pictures both ways, the two sockets they travel
// on, and what the stack does for them around each poll. The camera, the
// codec and the screen are the application's.

import { type Socket, createSocket } from 'node:dgram';
import { EventEmitter } from 'node:events';
import { isIP } from 'node:net';

import type { Call } from './call.js';
import {
  ADDRESS_BYTES,
  PACKET_BYTES,
  check,
  checkNow,
  config,
  formatAddress,
  handle,
  parseAddress,
  plain,
  read,
  record,
  retryingClockBehind,
  text,
  within,
} from './internal.js';
import {
  type SipralVideoEvent,
  type SipralVideoFrame,
  type SipralVideoPacket,
  SipralMediaFault,
  SipralStatus,
  SipralTransport,
  SipralVideoChange,
  SipralVideoNews,
} from './sipral_abi.js';
import type { Stack } from './stack.js';

const FIRST_FRAME_BYTES = 64 * 1024;

/** What a call's video may be; everything left out is the stack's own choice. */
export interface VideoOptions {
  /** The codecs, most preferred first: `'H264,VP8'`. */
  codecs?: string;
  /** The H.264 `profile-level-id` as a number, `0x42e01f` by default. */
  h264ProfileLevelId?: number;
  /** A `SipralH264Input` value: how the encoder writes a frame, Annex B or with each unit's length in front. */
  h264Input?: number;
  /** A `SipralDirection` value: `RecvOnly` has this end's camera off. */
  direction?: number;
  /** Where the video's socket binds: beside the call's audio by default. */
  host?: string;
  /** The port, 0 for any (or one from the stack's RTP range); RTCP uses the one after it. */
  port?: number;
}

/** What became of a call's video. */
export interface VideoNotice {
  /** A `SipralVideoChange` value. */
  readonly change: number;
  /** A `SipralMediaFault` value: why, for `Failed`. */
  readonly fault: number;
}

/** What `sipral_video_info` says about a call's video now. */
export interface VideoInfo {
  /** The codec to send, a `SipralVideoCodec` value. */
  readonly codec: number;
  /** A `SipralDirection` value. */
  readonly direction: number;
  /** Whether frames are taken for sending. */
  readonly sending: boolean;
  readonly encrypted: boolean;
  readonly h264ProfileLevelId: number;
  /** The highest H.264 level to encode at, as a `level_idc`. */
  readonly h264SendLevel: number;
  /** The far end's VP8 limits, zero for none said. */
  readonly vp8MaxFrameRate: number;
  readonly vp8MaxMacroblocks: number;
  readonly roundTripUs: number | null;
}

/** What a call's video has counted since it started. */
export interface VideoStatistics {
  readonly packetsSent: number;
  readonly bytesSent: number;
  readonly framesSent: number;
  readonly keyframesSent: number;
  readonly keyframesRequested: number;
  readonly packetsReceived: number;
  readonly packetsLost: number;
  readonly framesReceived: number;
  readonly framesDropped: number;
  readonly keyframesNeeded: number;
  readonly jitterUs: number;
  /** Null until the far end reported. */
  readonly farLost: number | null;
}

/** One encoded frame of the far end's, whole. */
export interface Picture {
  /** H.264 as an Annex B stream, or a VP8 frame. */
  readonly data: Buffer;
  /** A `SipralVideoCodec` value. */
  readonly codec: number;
  readonly keyframe: boolean;
  /** Whether something was lost since the frame before it. */
  readonly afterLoss: boolean;
  /** Its RTP timestamp, on the 90 kHz clock. */
  readonly timestamp: number;
  /** When its last packet came, on {@link Stack.nowMs}'s clock. */
  readonly arrivedMs: number;
  /** When to show it for the picture to match the sound, on the same clock. */
  readonly showAtMs: number;
}

/**
 * What became of a frame given to {@link Video.sendFrame}: `queued`;
 * `too-fast`, dropped because more waits already than leaves at the
 * encoder's bit rate, with `keyframeWanted` following; or `not-sending`,
 * dropped because the call is held, its direction does not send, it has no
 * keys or no path yet, or the video is over.
 */
export type VideoSent = 'queued' | 'too-fast' | 'not-sending';

/** What a call's video emits. */
export interface VideoEvents {
  /** A frame for the decoder. Those that come with nobody listening are dropped, and a keyframe is asked for once somebody is. */
  frame: [Picture];
  /**
   * The far end needs a keyframe: the encoder's next frame should be one.
   * Said when frames can go too: once the video starts and has the keys and
   * the path its call asks for, when a lost path is found again, and after a
   * frame `too-fast`.
   */
  keyframeWanted: [];
  /** What the encoder is to aim for, in bits a second: said once {@link Video.adaptBitRate} was called, then whenever it moves. */
  bitRate: [number];
}

/** @internal A `sipral_video_packet_t` with room of its own. */
class VideoPacket {
  private readonly data = Buffer.alloc(PACKET_BYTES);
  private readonly to = Buffer.alloc(ADDRESS_BYTES);
  readonly packet = record('sipral_video_packet_t');

  prepare(): Buffer {
    this.packet.set(
      record('sipral_video_packet_t', {
        data: this.data,
        capacity: this.data.length,
        destination: this.to,
        destination_capacity: this.to.length,
      }),
    );
    return this.packet;
  }

  filled(): SipralVideoPacket {
    return read<SipralVideoPacket>(this.packet, 'sipral_video_packet_t');
  }

  payload(filled: SipralVideoPacket): Buffer {
    return Buffer.from(this.data.subarray(0, Number(filled.len)));
  }

  destination(filled: SipralVideoPacket): string {
    return this.to.toString('utf8', 0, Number(filled.destination_len));
  }
}

/** @internal A video's socket and, on the port after it, the one RTCP uses unless the ends agree to share a port. */
export class VideoSockets {
  /** `host:port` of the first, the name the stack knows it by. */
  readonly address: string;
  readonly port: number;
  /** The video that reads them, once there is one. */
  running: Video | null = null;

  constructor(
    readonly rtp: Socket,
    readonly rtcp: Socket,
  ) {
    const bound = rtp.address();
    this.port = bound.port;
    this.address = formatAddress(bound.address, bound.port);
  }

  holds(port: number): boolean {
    return port === this.port || port === this.port + 1;
  }

  send(port: number, payload: Buffer, destination: string): void {
    const to = parseAddress(destination);
    if (to !== null) {
      (port === this.port ? this.rtp : this.rtcp).send(payload, to.port, to.host);
    }
  }
}

/**
 * A call's running video: {@link Call.video}, from `SipralVideoChange.Started`
 * until it ends; one that starts again is another object. It reads its sockets
 * as they have something, and sends when the library says it is due.
 */
export class Video extends EventEmitter<VideoEvents> {
  /** The call it is the video of. */
  readonly call: Call;
  /** The `sipral_call_video` handle. */
  readonly handle: bigint;

  private readonly stack: Stack;
  private sockets: VideoSockets;
  private room = Buffer.alloc(FIRST_FRAME_BYTES);
  private readonly packet = new VideoPacket();
  private readonly onDatagram = (data: Buffer, from: { address: string; port: number }): void => this.receive(data, from);
  private timer: NodeJS.Timeout | undefined;
  private woken = false;
  private running = true;
  private counted: VideoStatistics | null = null;
  // what arrived with nobody to take it is said once there is
  private frameMissed = false;
  private keyframeOwed = false;
  private rateOwed = 0;

  /** @internal Built by the call. */
  constructor(call: Call, sockets: VideoSockets) {
    super();
    this.call = call;
    this.stack = call.stack;
    const out = new BigUint64Array(1);
    checkNow(this.stack.sipral, 'sipral_call_video', () =>
      this.stack.sipral.sipral_call_video(this.stack.handle, call.handle, out),
    );
    this.handle = handle(out[0] ?? 0n);
    this.sockets = sockets;
    this.listen();
    this.on('newListener', () => this.wake());
    this.wake();
  }

  /** Where its socket is bound, `host:port`. */
  get localAddress(): string {
    return this.sockets.address;
  }

  /** `sipral_video_info`, read fresh. */
  info(): VideoInfo {
    const memory = record('sipral_video_info_t');
    check(this.stack.sipral, 'sipral_video_info', this.stack.sipral.sipral_video_info(this.handle, memory));
    const { sending, encrypted, hasRoundTrip, roundTripUs, ...rest } = plain(memory, 'sipral_video_info_t');
    return {
      ...(rest as Pick<VideoInfo, 'codec' | 'direction' | 'h264ProfileLevelId' | 'h264SendLevel' | 'vp8MaxFrameRate' | 'vp8MaxMacroblocks'>),
      sending: sending !== 0,
      encrypted: encrypted !== 0,
      roundTripUs: hasRoundTrip !== 0 ? (roundTripUs as number) : null,
    };
  }

  /** `sipral_video_statistics`; once the video is over, what it had counted by then. */
  statistics(): VideoStatistics {
    if (this.counted !== null) {
      return this.counted;
    }
    const memory = record('sipral_video_stats_t');
    check(this.stack.sipral, 'sipral_video_statistics', this.stack.sipral.sipral_video_statistics(this.handle, memory));
    const { hasFarLost, farLost, ...rest } = plain(memory, 'sipral_video_stats_t');
    return { ...rest, farLost: hasFarLost !== 0 ? farLost : null } as VideoStatistics;
  }

  /** The H.264 parameter sets out of the far end's description, as Annex B; empty when it gave none. */
  parameterSets(): Buffer {
    const needed = new BigUint64Array(1);
    let room = Buffer.alloc(512);
    let status = this.stack.sipral.sipral_video_parameter_sets(this.handle, room, room.length, needed);
    if (status === SipralStatus.BufferTooSmall) {
      room = Buffer.alloc(Number(needed[0]));
      status = this.stack.sipral.sipral_video_parameter_sets(this.handle, room, room.length, needed);
    }
    check(this.stack.sipral, 'sipral_video_parameter_sets', status);
    return room.subarray(0, Number(needed[0]));
  }

  /**
   * `sipral_video_send_frame`: one encoded frame, captured at `capturedMs`
   * on {@link Stack.nowMs}'s clock, or now. The first H.264 keyframe carries
   * its parameter sets, and any keyframe they changed at: one without any
   * before it throws with `SipralStatus.InvalidArgument`.
   */
  sendFrame(frame: Uint8Array, capturedMs: number = this.stack.nowMs()): VideoSent {
    const status = this.stack.sipral.sipral_video_send_frame(this.handle, frame, frame.length, capturedMs, null);
    if (status === SipralStatus.WrongState || status === SipralStatus.StaleHandle) {
      return 'not-sending';
    }
    if (status !== SipralStatus.Exhausted) {
      check(this.stack.sipral, 'sipral_video_send_frame', status);
    }
    this.wake();
    return status === SipralStatus.Ok ? 'queued' : 'too-fast';
  }

  /**
   * `sipral_video_adapt_bit_rate`: have the far end's reports settle the
   * encoder's bit rate, up to `most` bits a second. `bitRate` says what to
   * aim for, 300 kbit/s to begin with.
   */
  adaptBitRate(most: number): void {
    check(
      this.stack.sipral,
      'sipral_video_adapt_bit_rate',
      this.stack.sipral.sipral_video_adapt_bit_rate(this.handle, most, this.stack.nowMs()),
    );
    this.wake();
  }

  /** `sipral_video_set_bit_rate`: what an encoder that does not follow {@link adaptBitRate} is set to, so that its frames are paced to match. */
  setBitRate(bitsPerSecond: number): void {
    check(
      this.stack.sipral,
      'sipral_video_set_bit_rate',
      this.stack.sipral.sipral_video_set_bit_rate(this.handle, bitsPerSecond, this.stack.nowMs()),
    );
  }

  /** `sipral_video_request_keyframe`: ask the far end for a keyframe, after a decoder failed or was made anew. */
  requestKeyframe(): void {
    check(
      this.stack.sipral,
      'sipral_video_request_keyframe',
      this.stack.sipral.sipral_video_request_keyframe(this.handle, this.stack.nowMs()),
    );
    this.wake();
  }

  /** @internal Look, once the running code has returned: something changed that no datagram of the video's says. */
  wake(): void {
    if (this.running && !this.woken) {
      this.woken = true;
      setImmediate(() => {
        this.woken = false;
        this.pump();
      });
    }
  }

  /** @internal Carry the video on `fresh` from now on; the sockets before are the call's to close. */
  moveTo(fresh: VideoSockets): void {
    this.deafen();
    this.sockets = fresh;
    this.listen();
    this.wake();
  }

  /** @internal Stop and release the handle. The sockets stay the call's, which has a goodbye to send from them. */
  close(): void {
    if (!this.running) {
      return;
    }
    this.running = false;
    clearTimeout(this.timer);
    this.deafen();
    this.counted = this.statistics();
    this.stack.sipral.sipral_video_release(this.handle);
    this.removeAllListeners();
  }

  private listen(): void {
    this.sockets.running = this;
    this.sockets.rtp.on('message', this.onDatagram);
    this.sockets.rtcp.on('message', this.onDatagram);
  }

  private deafen(): void {
    this.sockets.rtp.off('message', this.onDatagram);
    this.sockets.rtcp.off('message', this.onDatagram);
  }

  private receive(data: Buffer, from: { address: string; port: number }): void {
    const [source, length] = text(formatAddress(from.address, from.port));
    // refused or over: one datagram's worth, and the next look finds out
    this.stack.sipral.sipral_video_receive(this.handle, data, data.length, source, length, this.stack.nowMs(), null);
    this.wake();
  }

  /** Hand over what arrived and send what is due, until neither has more. */
  private pump(): void {
    if (!this.running) {
      return;
    }
    clearTimeout(this.timer);
    try {
      while (this.news() && this.transmit()) {
        // the library had news that came with no datagram
      }
    } catch (error) {
      this.stack.report(error);
    }
  }

  /** Whether the video goes on. */
  private news(): boolean {
    if (this.rateOwed !== 0) {
      this.aimFor(this.rateOwed);
    }
    if (this.keyframeOwed) {
      this.wantKeyframe();
    }
    if (this.frameMissed && this.listenerCount('frame') > 0) {
      this.frameMissed = false;
      this.stack.sipral.sipral_video_request_keyframe(this.handle, this.stack.nowMs());
    }
    while (this.running) {
      const memory = record('sipral_video_frame_t', { data: this.room, capacity: this.room.length });
      const status = this.stack.sipral.sipral_video_next(this.handle, memory);
      const frame = read<SipralVideoFrame>(memory, 'sipral_video_frame_t');
      if (status === SipralStatus.BufferTooSmall) {
        this.room = Buffer.alloc(Math.ceil(Number(frame.len) * 1.5));
        continue;
      }
      if (status !== SipralStatus.Ok) {
        return false;
      }
      switch (frame.kind) {
        case SipralVideoNews.Frame:
          this.frameMissed = !this.emit('frame', {
            data: Buffer.from(this.room.subarray(0, Number(frame.len))),
            codec: frame.codec,
            keyframe: frame.keyframe !== 0,
            afterLoss: frame.after_loss !== 0,
            timestamp: frame.timestamp,
            arrivedMs: Number(frame.arrived_ms),
            showAtMs: Number(frame.show_at_ms),
          });
          break;
        case SipralVideoNews.KeyframeRequested:
          this.wantKeyframe();
          break;
        case SipralVideoNews.BitRate:
          this.aimFor(frame.bit_rate);
          break;
        default:
          return true;
      }
    }
    return false;
  }

  private wantKeyframe(): void {
    this.keyframeOwed = !this.emit('keyframeWanted');
  }

  private aimFor(bitsPerSecond: number): void {
    this.rateOwed = this.emit('bitRate', bitsPerSecond) ? 0 : bitsPerSecond;
  }

  /** Send what is due and set the clock for the rest; whether there is news to read first. */
  private transmit(): boolean {
    while (this.running) {
      const status = this.stack.sipral.sipral_video_poll_transmit(this.handle, this.stack.nowMs(), this.packet.prepare());
      if (status !== SipralStatus.Ok) {
        return false;
      }
      const packet = this.packet.filled();
      if (Number(packet.len) === 0) {
        if (packet.has_news !== 0) {
          return true;
        }
        if (packet.has_deadline !== 0) {
          this.timer = setTimeout(() => this.pump(), Number(packet.next_poll_in_ms));
        }
        return false;
      }
      const own = this.sockets.holds(packet.from_port) ? this.sockets : this.stack.videos.at(packet.from_port);
      if (own !== undefined) {
        this.stack.videos.send(own, this.packet, packet);
      }
    }
    return false;
  }
}

/** @internal One entry of `sipral_stack_poll_video_event`, for its call. */
export interface VideoSaid extends VideoNotice {
  readonly call: bigint;
}

/** @internal The sockets of one stack's videos, and what its poll does for them. */
export class StackVideos {
  /** Every pair still open, by the first one's address. */
  readonly places = new Map<string, VideoSockets>();
  // those of videos that are over, until their goodbyes are out
  private leaving: VideoSockets[] = [];
  private over: VideoSockets[] = [];
  private readonly packet = new VideoPacket();

  constructor(private readonly stack: Stack) {}

  /** A pair of sockets, RTCP on the odd port after the even one (RFC 3550 section 11). */
  async open(host: string, port = 0): Promise<VideoSockets> {
    let failure: unknown = null;
    for (let attempt = 0; attempt < (port === 0 ? 64 : 1); attempt++) {
      const rtp = await this.stack.openMediaSocket(host, port);
      const at = rtp.address().port;
      if (port === 0 && at % 2 !== 0) {
        this.stack.closeMediaSocket(rtp);
        continue;
      }
      const rtcp = createSocket(isIP(host) === 6 ? 'udp6' : 'udp4');
      try {
        await new Promise<void>((resolve, reject) => {
          rtcp.once('error', reject);
          rtcp.bind(at + 1, host, () => {
            rtcp.off('error', reject);
            resolve();
          });
        });
      } catch (error) {
        failure = error;
        rtcp.close();
        this.stack.closeMediaSocket(rtp);
        continue;
      }
      const pair = new VideoSockets(rtp, rtcp);
      this.places.set(pair.address, pair);
      return pair;
    }
    throw failure ?? new Error("sipral: no free pair of ports for a call's video");
  }

  /** The pair one of which is at `port`. */
  at(port: number): VideoSockets | undefined {
    return [...this.places.values()].find((pair) => pair.holds(port));
  }

  /** One packet from its socket, or on the socket's TURN connection. */
  send(sockets: VideoSockets, from: VideoPacket, packet: SipralVideoPacket): void {
    if (packet.protocol === SipralTransport.Tcp || packet.protocol === SipralTransport.Tls) {
      this.stack.writeTurn(sockets.address, from.payload(packet));
    } else {
      sockets.send(packet.from_port, from.payload(packet), from.destination(packet));
    }
  }

  /** Close sockets no call was described with, and give their relay back. */
  giveBack(sockets: VideoSockets): void {
    this.drop(sockets);
    this.stack.forgetMediaSocket(sockets.address);
    this.stack.closeCallSocket(sockets.rtp, sockets.address);
  }

  /** For sockets a video moved from: what gives their relay back leaves from them. */
  leave(sockets: VideoSockets): void {
    this.drop(sockets);
    this.stack.leaveMediaSocket(sockets.rtp, sockets.address);
    this.stack.closeCallSocket(sockets.rtp, sockets.address);
  }

  /** Close a finished video's sockets once what it still owes has left from them. */
  close(sockets: VideoSockets): void {
    this.leaving.push(sockets);
  }

  beforePoll(): void {
    this.over.push(...this.leaving);
    this.leaving = [];
  }

  /** What became of each call's video, after the goodbyes of those that ended and the end of their sockets. */
  afterPoll(): VideoSaid[] {
    const { sipral, handle: stack } = this.stack;
    const said: VideoSaid[] = [];
    for (;;) {
      const memory = record('sipral_video_event_t');
      if (retryingClockBehind(() => sipral.sipral_stack_poll_video_event(stack, memory)) !== SipralStatus.Ok) {
        break;
      }
      const event = read<SipralVideoEvent>(memory, 'sipral_video_event_t');
      if (event.change === SipralVideoChange.None) {
        break;
      }
      said.push({ call: handle(event.call), change: event.change, fault: event.fault });
    }
    const of = new BigUint64Array(1);
    while (retryingClockBehind(() => sipral.sipral_stack_poll_video_farewell(stack, of, this.packet.prepare())) === SipralStatus.Ok) {
      const packet = this.packet.filled();
      if (Number(packet.len) === 0) {
        break;
      }
      const sockets = this.at(packet.from_port);
      if (sockets !== undefined) {
        this.send(sockets, this.packet, packet);
      }
    }
    for (const sockets of this.over) {
      this.drop(sockets);
      this.stack.closeCallSocket(sockets.rtp, sockets.address);
    }
    this.over = [];
    return said;
  }

  closeAll(): void {
    for (const sockets of [...this.places.values()]) {
      this.drop(sockets);
      this.stack.closeMediaSocket(sockets.rtp);
    }
  }

  private drop(sockets: VideoSockets): void {
    if (this.places.delete(sockets.address)) {
      sockets.rtcp.close();
    }
  }
}

/** @internal The `sipral_video_config_t` of `options` on the socket at `address`. */
export function videoConfig(options: VideoOptions, address: string): Buffer {
  return config('sipral_video_config_t', { ...options, address });
}

/** @internal The video side of one call: its sockets, whether or not the video runs. */
export class CallVideo {
  video: Video | null = null;
  // what `ringMedia` described, which the answer keeps
  rung: VideoOptions | null = null;
  // the sockets of a video that ended, until it is known whether it started
  // again on them
  private over: VideoSockets | null = null;
  private closed = false;

  constructor(
    private readonly call: Call,
    // a far end that refused the video may still add it: they stay until the
    // offer is taken back
    private sockets: VideoSockets | null,
  ) {}

  private get stack(): Stack {
    return this.call.stack;
  }

  /** The config an answer is given with: what the call rang with, or `options`; null for one without video. */
  answered(options: VideoOptions | undefined): Buffer | null {
    const video = this.rung ?? options;
    return video === undefined || this.sockets === null ? null : videoConfig(video, this.sockets.address);
  }

  async add(options: VideoOptions): Promise<void> {
    const stack = this.stack;
    const beside = parseAddress(this.call.mediaAddress)?.host ?? '127.0.0.1';
    const fresh = await stack.videos.open(options.host ?? beside, options.port);
    let before: VideoSockets | null = null;
    try {
      await stack.mapMediaSocket(fresh.rtp, fresh.address);
      const made = videoConfig(options, fresh.address);
      // in place first: the far end's answer may start the video before this
      // returns
      before = this.sockets;
      this.sockets = fresh;
      await stack.asking('sipral_call_add_video', () =>
        stack.sipral.sipral_call_add_video(stack.handle, this.call.handle, made, stack.nowMs()),
      );
    } catch (error) {
      if (this.sockets === fresh) {
        this.sockets = before;
      }
      stack.videos.giveBack(fresh);
      throw error;
    }
    if (before !== null) {
      stack.videos.close(before);
    }
  }

  async remove(): Promise<void> {
    const stack = this.stack;
    await stack.asking('sipral_call_remove_video', () =>
      stack.sipral.sipral_call_remove_video(stack.handle, this.call.handle, stack.nowMs()),
    );
    // one that never started ends without a word
    if (this.video === null && this.sockets !== null) {
      stack.videos.close(this.sockets);
      this.sockets = null;
    }
  }

  async direct(direction: number): Promise<void> {
    const stack = this.stack;
    await stack.asking('sipral_call_direct_video', () =>
      stack.sipral.sipral_call_direct_video(stack.handle, this.call.handle, direction, stack.nowMs()),
    );
  }

  /** Act on one notice; whether the application is told. {@link video} is right before it is. */
  deliver(said: VideoSaid): boolean {
    switch (said.change) {
      case SipralVideoChange.Started:
        this.end();
        this.start();
        return true;
      case SipralVideoChange.Failed:
      case SipralVideoChange.Ended:
        if (said.change === SipralVideoChange.Failed && said.fault === SipralMediaFault.Ice && this.video !== null) {
          // the video stays, for `restartIce` to find it another path
          this.video.wake();
          return true;
        }
        this.end();
        this.over = this.sockets;
        return true;
      default:
        this.video?.wake();
        // `keyframeWanted` tells that one, like one asked for by RTCP
        return said.change !== SipralVideoChange.KeyframeRequested;
    }
  }

  private start(): void {
    this.over = null;
    if (this.closed || this.sockets === null) {
      return;
    }
    this.stack.releaseStunSocket(this.sockets.address);
    try {
      this.video = new Video(this.call, this.sockets);
    } catch (gone) {
      const status = (gone as { status?: number }).status;
      if (status !== SipralStatus.WrongState && status !== SipralStatus.StaleHandle) {
        throw gone;
      }
      // over already, and the end is on its way
    }
  }

  private end(): void {
    this.video?.close();
    this.video = null;
  }

  /** All that became of the video in one poll was told: the sockets of one that ended, and did not start again, are not needed. */
  settle(): void {
    if (this.over !== null && this.over === this.sockets) {
      this.stack.videos.close(this.over);
      this.sockets = null;
    }
    this.over = null;
  }

  /** The sockets to move with the call, or null with none. */
  get described(): VideoSockets | null {
    return this.sockets;
  }

  /** `sipral_call_move_video`; false for a call with no video to move. */
  tellAt(at: VideoSockets): boolean {
    const [address, length] = text(at.address);
    const { sipral, handle: stack } = this.stack;
    const status = retryingClockBehind(() => sipral.sipral_call_move_video(stack, this.call.handle, address, length, null, 0));
    if (status === SipralStatus.WrongState) {
      return false;
    }
    check(sipral, 'sipral_call_move_video', status);
    return true;
  }

  /** The video goes on from `fresh`, unless it ended or was replaced on the way. */
  move(old: VideoSockets, fresh: VideoSockets): void {
    if (this.sockets !== old) {
      this.stack.videos.giveBack(fresh);
      return;
    }
    this.sockets = fresh;
    if (this.video !== null) {
      this.stack.releaseStunSocket(fresh.address);
      this.video.moveTo(fresh);
    }
    this.stack.videos.leave(old);
  }

  close(): void {
    this.closed = true;
    this.end();
    if (this.sockets !== null) {
      this.stack.videos.close(this.sockets);
      this.sockets = null;
    }
  }
}

/** @internal Resolve with the call's video once it has started. */
export function videoStarted(call: Call, timeoutMs: number): Promise<Video> {
  if (call.video !== null) {
    return Promise.resolve(call.video);
  }
  return within(
    new Promise<Video>((resolve) => {
      const listener = (): void => {
        if (call.video !== null) {
          call.off('videoChange', listener);
          resolve(call.video);
        }
      };
      call.on('videoChange', listener);
    }),
    timeoutMs,
    "the call's video starting",
  );
}
