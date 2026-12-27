// SPDX-License-Identifier: AGPL-3.0-only OR LicenseRef-Sipral-Commercial
// Copyright (c) 2026 Sipral
//
// A call's video: encoded pictures both ways, the two sockets they travel
// on, and what the stack does for them around each poll. The camera, the
// codec and the screen are the application's.

part of 'idiomatic.dart';

const int _firstFrameBytes = 64 * 1024;

/// What a call's video may be; everything left out is the library's choice.
final class SipralVideoOptions {
  const SipralVideoOptions({
    this.codecs,
    this.h264ProfileLevelId = 0,
    this.h264Input = 0,
    this.direction = 0,
    this.host,
    this.port = 0,
  });

  /// The codecs, most preferred first: `'H264,VP8'`.
  final String? codecs;

  /// The H.264 `profile-level-id` as a number, `0x42e01f` by default.
  final int h264ProfileLevelId;

  /// A `SipralH264Input` value: how the encoder writes a frame, Annex B or
  /// with each unit's length in front.
  final int h264Input;

  /// A `SipralDirection` value: `recvOnly` has this end's camera off.
  final int direction;

  /// Where the video's socket binds: beside the call's audio by default.
  final String? host;

  /// Its port, 0 for any; RTCP uses the one after it.
  final int port;

  ffi.Pointer<SipralVideoConfig> _config(Arena arena, String address) {
    final config = arena<SipralVideoConfig>();
    final addressText = _text(arena, address);
    final codecsText = _text(arena, codecs);
    config.ref
      ..size = ffi.sizeOf<SipralVideoConfig>()
      ..address = addressText.$1
      ..addressLen = addressText.$2
      ..codecs = codecsText.$1
      ..codecsLen = codecsText.$2
      ..h264ProfileLevelId = h264ProfileLevelId
      ..h264Input = h264Input
      ..direction = direction;
    return config;
  }
}

/// What became of a call's video: a `SipralVideoChange` value, and for
/// `failed` a `SipralMediaFault` value that says why.
typedef SipralVideoNotice = ({int change, int fault});

/// What a call's video runs with now, from `sipral_video_info`.
final class SipralVideoSnapshot {
  SipralVideoSnapshot._(SipralVideoInfo info)
    : codec = info.codec,
      direction = info.direction,
      sending = info.sending != 0,
      encrypted = info.encrypted != 0,
      h264ProfileLevelId = info.h264ProfileLevelId,
      h264SendLevel = info.h264SendLevel,
      vp8MaxFrameRate = info.vp8MaxFrameRate,
      vp8MaxMacroblocks = info.vp8MaxMacroblocks,
      roundTripUs = info.hasRoundTrip != 0 ? info.roundTripUs : null;

  /// The codec to send, a `SipralVideoCodec` value.
  final int codec;

  /// A `SipralDirection` value.
  final int direction;

  /// Whether frames are taken for sending.
  final bool sending;

  /// Whether the stream is encrypted.
  final bool encrypted;

  /// The far end's H.264 `profile-level-id`; zero for VP8.
  final int h264ProfileLevelId;

  /// The highest H.264 level to encode at, as a `level_idc`.
  final int h264SendLevel;

  /// The most VP8 frames a second the far end decodes, zero for none said.
  final int vp8MaxFrameRate;

  /// The most macroblocks in a VP8 frame it decodes, zero for none said.
  final int vp8MaxMacroblocks;

  /// The round trip in microseconds, or null before it is known.
  final int? roundTripUs;
}

/// What a call's video has counted since it started, from
/// `sipral_video_statistics`.
final class SipralVideoStatistics {
  SipralVideoStatistics._(SipralVideoStats stats)
    : packetsSent = stats.packetsSent,
      bytesSent = stats.bytesSent,
      framesSent = stats.framesSent,
      keyframesSent = stats.keyframesSent,
      keyframesRequested = stats.keyframesRequested,
      packetsReceived = stats.packetsReceived,
      packetsLost = stats.packetsLost,
      framesReceived = stats.framesReceived,
      framesDropped = stats.framesDropped,
      keyframesNeeded = stats.keyframesNeeded,
      jitterUs = stats.jitterUs,
      farLost = stats.hasFarLost != 0 ? stats.farLost : null;

  /// RTP packets sent.
  final int packetsSent;

  /// Their bytes, headers included.
  final int bytesSent;

  /// Frames taken for sending.
  final int framesSent;

  /// Those of them that were keyframes.
  final int keyframesSent;

  /// Times the encoder was asked for a keyframe.
  final int keyframesRequested;

  /// RTP packets of the far end's taken.
  final int packetsReceived;

  /// Packets that never came.
  final int packetsLost;

  /// Frames of the far end's put together whole.
  final int framesReceived;

  /// Frames given up on.
  final int framesDropped;

  /// Times this end needed a keyframe of the far end's.
  final int keyframesNeeded;

  /// Interarrival jitter, in microseconds.
  final int jitterUs;

  /// Packets the far end counted lost, or null until it reported.
  final int? farLost;
}

/// One encoded frame of the far end's, whole.
final class SipralPicture {
  SipralPicture._(SipralVideoFrame frame)
    : data = Uint8List.fromList(frame.data.asTypedList(frame.len)),
      codec = frame.codec,
      keyframe = frame.keyframe != 0,
      afterLoss = frame.afterLoss != 0,
      timestamp = frame.timestamp,
      arrivedMs = frame.arrivedMs,
      showAtMs = frame.showAtMs;

  /// H.264 as an Annex B stream, or a VP8 frame.
  final Uint8List data;

  /// A `SipralVideoCodec` value.
  final int codec;

  /// Whether it decodes on its own.
  final bool keyframe;

  /// Whether something was lost since the frame before it.
  final bool afterLoss;

  /// Its RTP timestamp, on the 90 kHz clock.
  final int timestamp;

  /// When its last packet came, on [SipralStack.nowMs]'s clock.
  final int arrivedMs;

  /// When to show it for the picture to match the sound, on the same clock.
  final int showAtMs;
}

/// What became of a frame given to [SipralVideo.sendFrame].
enum SipralVideoSent {
  /// On its way, paced.
  queued,

  /// Dropped: more waits already than leaves at the encoder's bit rate. What
  /// depends on it is of no use, so [SipralVideo.keyframesWanted] follows.
  tooFast,

  /// Dropped: the direction does not send, the video has no keys or no path
  /// yet, or it is over.
  notSending,
}

/// One reusable `sipral_video_packet_t` with its own buffers.
final class _VideoPacket {
  final ffi.Pointer<SipralVideoPacket> packet = calloc<SipralVideoPacket>();
  final ffi.Pointer<ffi.Uint8> _data = calloc<ffi.Uint8>(_packetBytes);
  final ffi.Pointer<ffi.Uint8> _to = calloc<ffi.Uint8>(_addressBytes);

  ffi.Pointer<SipralVideoPacket> prepare() {
    packet.ref
      ..size = ffi.sizeOf<SipralVideoPacket>()
      ..data = _data
      ..capacity = _packetBytes
      ..len = 0
      ..destination = _to.cast()
      ..destinationCapacity = _addressBytes
      ..destinationLen = 0;
    return packet;
  }

  Uint8List payload() => Uint8List.fromList(_data.asTypedList(packet.ref.len));

  String destination() => _decode(_to, packet.ref.destinationLen);

  void free() {
    calloc
      ..free(packet)
      ..free(_data)
      ..free(_to);
  }
}

/// A video's socket and, on the port after it, the one RTCP uses unless the
/// ends agree to share a port.
final class _VideoSockets {
  _VideoSockets(this._rtp, this._rtcp)
    : address = _formatAddress(_rtp.address, _rtp.port),
      port = _rtp.port {
    for (final socket in [_rtp, _rtcp]) {
      // what comes before the video runs waits in the socket
      socket.readEventsEnabled = false;
      socket.writeEventsEnabled = false;
      socket.listen((event) {
        if (event == RawSocketEvent.read) {
          _running?._receive(socket);
        } else if (event == RawSocketEvent.write) {
          _flush(socket);
        }
      });
    }
  }

  final RawDatagramSocket _rtp;
  final RawDatagramSocket _rtcp;

  /// The first's `host:port`, the name the stack knows it by.
  final String address;
  final int port;

  /// What a full socket did not take: a datagram lost freezes the picture
  /// until the next keyframe.
  final Map<RawDatagramSocket, List<(Uint8List, InternetAddress, int)>>
  _waiting = {};

  /// The video that reads them, once there is one.
  SipralVideo? _running;

  void _readBy(SipralVideo? video) {
    _running = video;
    _rtp.readEventsEnabled = video != null;
    _rtcp.readEventsEnabled = video != null;
  }

  bool holds(int one) => one == port || one == port + 1;

  void send(_VideoPacket packet) {
    final to = _parseAddress(packet.destination());
    if (to == null) {
      return;
    }
    final socket = packet.packet.ref.fromPort == port ? _rtp : _rtcp;
    final payload = packet.payload();
    final waiting = _waiting[socket];
    if (waiting != null) {
      waiting.add((payload, to.$1, to.$2));
    } else if (socket.send(payload, to.$1, to.$2) == 0) {
      _waiting[socket] = [(payload, to.$1, to.$2)];
      socket.writeEventsEnabled = true;
    }
  }

  void _flush(RawDatagramSocket socket) {
    final waiting = _waiting[socket];
    while (waiting != null && waiting.isNotEmpty) {
      final (payload, host, port) = waiting.first;
      if (socket.send(payload, host, port) == 0) {
        socket.writeEventsEnabled = true;
        return;
      }
      waiting.removeAt(0);
    }
    _waiting.remove(socket);
  }

  void close() {
    _waiting.clear();
    _rtp.close();
    _rtcp.close();
  }
}

/// A call's running video: [SipralCall.video], from
/// `SipralVideoChange.started` until it ends; one that starts again is
/// another object. It reads its sockets as they have something, and sends
/// when the library says it is due.
final class SipralVideo {
  SipralVideo._(this.call, this.handle, this._sockets) {
    _sockets._readBy(this);
    _wake();
  }

  /// The video of [call], or null when it is over already and its end on the
  /// way.
  static SipralVideo? _of(SipralCall call, _VideoSockets sockets) =>
      using((arena) {
        final sipral = call.stack._sipral;
        final out = arena<SipralHandle>();
        final status = sipral.callVideo(call.stack.handle, call.handle, out);
        if (SipralMedia._gone(status)) {
          return null;
        }
        _check(sipral, 'sipral_call_video', status);
        return SipralVideo._(call, out.value, sockets);
      });

  /// The call it is the video of.
  final SipralCall call;

  /// The video handle.
  final int handle;

  final _VideoSockets _sockets;
  final _VideoPacket _packet = _VideoPacket();
  final ffi.Pointer<ffi.Uint8> _received = calloc<ffi.Uint8>(_packetBytes);
  final ffi.Pointer<ffi.Uint8> _from = calloc<ffi.Uint8>(_addressBytes);
  final ffi.Pointer<SipralVideoFrame> _frame = calloc<SipralVideoFrame>();
  ffi.Pointer<ffi.Uint8> _room = calloc<ffi.Uint8>(_firstFrameBytes);
  int _capacity = _firstFrameBytes;
  // sent when somebody listens, too: what came with nobody there is said once
  // there is
  late final StreamController<SipralPicture> _frames =
      StreamController.broadcast(onListen: _wake);
  late final StreamController<void> _keyframesWanted =
      StreamController.broadcast(onListen: _wake);
  late final StreamController<int> _bitRates = StreamController.broadcast(
    onListen: _wake,
  );
  bool _frameMissed = false;
  bool _keyframeOwed = false;
  int _rateOwed = 0;
  bool _woken = false;
  bool _running = true;
  Timer? _clock;
  SipralVideoStatistics? _counted;

  Sipral get _sipral => call.stack._sipral;

  /// Where its socket is bound, `host:port`.
  String get localAddress => _sockets.address;

  /// The far end's frames, for the decoder. Those that come with nobody
  /// listening are dropped, and a keyframe is asked for once somebody is.
  Stream<SipralPicture> get frames => _frames.stream;

  /// The far end needs a keyframe: the encoder's next frame should be one.
  /// Said when frames can go too: once the video starts and has the keys and
  /// the path its call asks for, when a lost path is found again, and after
  /// [SipralVideoSent.tooFast].
  Stream<void> get keyframesWanted => _keyframesWanted.stream;

  /// What the encoder is to aim for, in bits a second: said once
  /// [adaptBitRate] was called, then whenever it moves.
  Stream<int> get bitRates => _bitRates.stream;

  /// `sipral_video_info`, read fresh.
  SipralVideoSnapshot info() => using((arena) {
    final info = arena<SipralVideoInfo>();
    info.ref.size = ffi.sizeOf<SipralVideoInfo>();
    _check(_sipral, 'sipral_video_info', _sipral.videoInfo(handle, info));
    return SipralVideoSnapshot._(info.ref);
  });

  /// `sipral_video_statistics`; once the video is over, what it had counted
  /// by then.
  SipralVideoStatistics statistics() =>
      _counted ??
      using((arena) {
        final stats = arena<SipralVideoStats>();
        stats.ref.size = ffi.sizeOf<SipralVideoStats>();
        _check(
          _sipral,
          'sipral_video_statistics',
          _sipral.videoStatistics(handle, stats),
        );
        return SipralVideoStatistics._(stats.ref);
      });

  /// The H.264 parameter sets out of the far end's description, as Annex B,
  /// for a decoder that wants them before the first keyframe; empty when it
  /// gave none.
  Uint8List parameterSets() => using((arena) {
    var capacity = 512;
    final needed = arena<ffi.Size>();
    while (true) {
      final room = arena<ffi.Uint8>(capacity);
      final status = _sipral.videoParameterSets(handle, room, capacity, needed);
      if (status == SipralStatus.bufferTooSmall && needed.value > capacity) {
        capacity = needed.value;
        continue;
      }
      _check(_sipral, 'sipral_video_parameter_sets', status);
      return Uint8List.fromList(room.asTypedList(needed.value));
    }
  });

  /// `sipral_video_send_frame`: one encoded frame, captured at [capturedMs]
  /// on [SipralStack.nowMs]'s clock, or now.
  ///
  /// The first H.264 keyframe carries its parameter sets, and any keyframe
  /// they changed at: one without any before it throws [SipralException] with
  /// `SipralStatus.invalidArgument`.
  SipralVideoSent sendFrame(List<int> frame, {int? capturedMs}) =>
      using((arena) {
        final data = arena<ffi.Uint8>(max(1, frame.length));
        data.asTypedList(frame.length).setAll(0, frame);
        final status = _sipral.videoSendFrame(
          handle,
          data,
          frame.length,
          capturedMs ?? call.stack.nowMs(),
          ffi.nullptr,
        );
        if (SipralMedia._gone(status)) {
          return SipralVideoSent.notSending;
        }
        if (status != SipralStatus.exhausted) {
          _check(_sipral, 'sipral_video_send_frame', status);
        }
        _wake();
        return status == SipralStatus.ok
            ? SipralVideoSent.queued
            : SipralVideoSent.tooFast;
      });

  /// `sipral_video_adapt_bit_rate`: have the far end's reports settle the
  /// encoder's bit rate, up to [most] bits a second. [bitRates] says what to
  /// aim for, 300 kbit/s to begin with.
  void adaptBitRate(int most) {
    _check(
      _sipral,
      'sipral_video_adapt_bit_rate',
      _sipral.videoAdaptBitRate(handle, most, call.stack.nowMs()),
    );
    _wake();
  }

  /// `sipral_video_set_bit_rate`: what an encoder that does not follow
  /// [adaptBitRate] is set to, so that its frames are paced to match.
  void setBitRate(int bitsPerSecond) {
    _check(
      _sipral,
      'sipral_video_set_bit_rate',
      _sipral.videoSetBitRate(handle, bitsPerSecond, call.stack.nowMs()),
    );
  }

  /// `sipral_video_request_keyframe`: ask the far end for a keyframe, after
  /// a decoder failed or was made anew.
  void requestKeyframe() {
    _check(
      _sipral,
      'sipral_video_request_keyframe',
      _sipral.videoRequestKeyframe(handle, call.stack.nowMs()),
    );
    _wake();
  }

  /// Look, once the running code has returned.
  void _wake() {
    if (_running && !_woken) {
      _woken = true;
      Timer.run(() {
        _woken = false;
        _pump();
      });
    }
  }

  void _receive(RawDatagramSocket socket) {
    while (_running) {
      final datagram = socket.receive();
      if (datagram == null) {
        break;
      }
      final length = min(datagram.data.length, _packetBytes);
      _received.asTypedList(length).setAll(0, datagram.data.take(length));
      final from = utf8.encode(_formatAddress(datagram.address, datagram.port));
      _from.asTypedList(from.length).setAll(0, from);
      // refused or over: one datagram's worth, and the next look finds out
      _sipral.videoReceive(
        handle,
        _received,
        length,
        _from.cast(),
        from.length,
        call.stack.nowMs(),
        ffi.nullptr,
      );
    }
    _wake();
  }

  /// Hand over what arrived and send what is due, until neither has more.
  void _pump() {
    if (!_running) {
      return;
    }
    _clock?.cancel();
    while (_news() && _transmit()) {}
  }

  /// Whether the video goes on.
  bool _news() {
    if (_rateOwed != 0) {
      _aimFor(_rateOwed);
    }
    if (_keyframeOwed) {
      _wantKeyframe();
    }
    if (_frameMissed && _frames.hasListener) {
      _frameMissed = false;
      _sipral.videoRequestKeyframe(handle, call.stack.nowMs());
    }
    while (true) {
      final frame =
          _frame.ref
            ..size = ffi.sizeOf<SipralVideoFrame>()
            ..data = _room
            ..capacity = _capacity;
      final status = _sipral.videoNext(handle, _frame);
      if (status == SipralStatus.bufferTooSmall) {
        calloc.free(_room);
        _capacity = frame.len * 3 ~/ 2;
        _room = calloc<ffi.Uint8>(_capacity);
        continue;
      }
      if (status != SipralStatus.ok) {
        return false;
      }
      switch (frame.kind) {
        case SipralVideoNews.frame:
          _frameMissed = !_frames.hasListener;
          if (!_frameMissed) {
            _frames.add(SipralPicture._(frame));
          }
        case SipralVideoNews.keyframeRequested:
          _wantKeyframe();
        case SipralVideoNews.bitRate:
          _aimFor(frame.bitRate);
        default:
          return true;
      }
    }
  }

  void _wantKeyframe() {
    _keyframeOwed = !_keyframesWanted.hasListener;
    if (!_keyframeOwed) {
      _keyframesWanted.add(null);
    }
  }

  void _aimFor(int bitsPerSecond) {
    _rateOwed = _bitRates.hasListener ? 0 : bitsPerSecond;
    if (_rateOwed == 0) {
      _bitRates.add(bitsPerSecond);
    }
  }

  /// Send what is due and set the clock for the rest; whether there is news
  /// to read first.
  bool _transmit() {
    while (true) {
      final status = _sipral.videoPollTransmit(
        handle,
        call.stack.nowMs(),
        _packet.prepare(),
      );
      if (status != SipralStatus.ok) {
        return false;
      }
      final packet = _packet.packet.ref;
      if (packet.len == 0) {
        if (packet.hasNews != 0) {
          return true;
        }
        if (packet.hasDeadline != 0) {
          _clock = Timer(Duration(milliseconds: packet.nextPollInMs), _pump);
        }
        return false;
      }
      _sockets.send(_packet);
    }
  }

  /// The sockets stay the call's, which has a goodbye to send from them.
  void _close() {
    if (!_running) {
      return;
    }
    _running = false;
    _clock?.cancel();
    _sockets._readBy(null);
    _counted = statistics();
    _sipral.videoRelease(handle);
    calloc
      ..free(_received)
      ..free(_from)
      ..free(_frame)
      ..free(_room);
    _packet.free();
    _frames.close();
    _keyframesWanted.close();
    _bitRates.close();
  }
}

/// The sockets of one stack's videos, and what its poll does for them.
final class _StackVideos {
  _StackVideos(this._stack);

  final SipralStack _stack;
  final _VideoPacket _packet = _VideoPacket();

  /// Every pair still open.
  final Set<_VideoSockets> places = {};

  /// Those of videos that are over, until their goodbyes are out.
  final List<_VideoSockets> _leaving = [];
  final List<_VideoSockets> _over = [];

  /// A pair of sockets, RTCP on the odd port after the even one (RFC 3550
  /// section 11).
  Future<_VideoSockets> open(String host, [int port = 0]) async {
    Object? failure;
    for (var attempt = 0; attempt < (port == 0 ? 64 : 1); attempt++) {
      final rtp = await RawDatagramSocket.bind(host, port);
      if (port == 0 && rtp.port.isOdd) {
        rtp.close();
        continue;
      }
      try {
        final rtcp = await RawDatagramSocket.bind(host, rtp.port + 1);
        final pair = _VideoSockets(rtp, rtcp);
        places.add(pair);
        return pair;
      } on SocketException catch (taken) {
        failure = taken;
        rtp.close();
      }
    }
    throw failure ??
        const SocketException("no free pair of ports for a call's video");
  }

  void drop(_VideoSockets sockets) {
    if (places.remove(sockets)) {
      sockets.close();
    }
  }

  /// Close a finished video's sockets once what it still owes has left from
  /// them.
  void close(_VideoSockets sockets) => _leaving.add(sockets);

  void beforePoll() {
    _over.addAll(_leaving);
    _leaving.clear();
  }

  /// What became of each call's video, the goodbyes of those that ended, and
  /// then their sockets.
  void afterPoll() {
    final sipral = _stack._sipral;
    using((arena) {
      final event = arena<SipralVideoEvent>();
      while (true) {
        event.ref.size = ffi.sizeOf<SipralVideoEvent>();
        if (sipral.stackPollVideoEvent(_stack.handle, event) !=
                SipralStatus.ok ||
            event.ref.change == SipralVideoChange.none) {
          break;
        }
        _stack._calls[event.ref.call]?._deliverVideo(
          event.ref.change,
          event.ref.fault,
        );
      }
      final of = arena<SipralHandle>();
      while (sipral.stackPollVideoFarewell(
                _stack.handle,
                of,
                _packet.prepare(),
              ) ==
              SipralStatus.ok &&
          _packet.packet.ref.len > 0) {
        places
            .where((pair) => pair.holds(_packet.packet.ref.fromPort))
            .firstOrNull
            ?.send(_packet);
      }
    });
    _over
      ..forEach(drop)
      ..clear();
    for (final call in _stack._calls.values.toList()) {
      call._settleVideo();
    }
  }

  void release() {
    places.toList().forEach(drop);
    _packet.free();
  }
}
