// SPDX-License-Identifier: AGPL-3.0-only OR LicenseRef-Sipral-Commercial
// Copyright (c) 2026 Sipral
//
// Video between two stacks, and against the harness's picture echo, with
// frames that only look like H.264: what an encoder and a decoder would
// exchange, without either.

import 'dart:async';
import 'dart:convert';
import 'dart:io';
import 'dart:typed_data';

import 'package:sipral/sipral.dart';
import 'package:test/test.dart';

import 'loopback_test.dart' show until;

/// What an application's encoder and decoder would see of one call's video.
class Pictures {
  Pictures(SipralVideo video) {
    video.frames.listen(frames.add);
    video.keyframesWanted.listen((_) => wanted++);
    video.bitRates.listen(bitRates.add);
  }

  final List<SipralPicture> frames = [];
  final List<int> bitRates = [];
  int wanted = 0;

  bool has(List<int> frame) => frames.any((one) => same(one.data, frame));
}

bool same(List<int> one, List<int> other) {
  if (one.length != other.length) {
    return false;
  }
  for (var at = 0; at < one.length; at++) {
    if (one[at] != other[at]) {
      return false;
    }
  }
  return true;
}

Uint8List unit(int header, int size, int fill) =>
    Uint8List.fromList([0, 0, 0, 1, header, ...List.filled(size, fill | 0x80)]);

/// One of 3000 bytes takes more than a packet: a source is believed after two
/// in a row (RFC 3550 A.1).
Uint8List keyframe([int fill = 1, int size = 3000]) => Uint8List.fromList([
  ...const [0, 0, 0, 1, 0x67, 0x42, 0xe0, 0x1f],
  ...const [0, 0, 0, 1, 0x68, 0xce, 0x06, 0xe2],
  ...unit(0x65, size, fill),
]);

/// A keyframe arrives on the other side as it was sent.
Future<void> crosses(
  SipralVideo sender,
  Pictures to,
  int fill, [
  int size = 3000,
]) async {
  final frame = keyframe(fill, size);
  expect(sender.sendFrame(frame), SipralVideoSent.queued);
  await until(() => to.has(frame));
  expect(to.frames.firstWhere((one) => same(one.data, frame)).keyframe, isTrue);
}

/// How often each change of a call's video was told.
int Function(int change) counting(SipralCall call) {
  final told = <int>[];
  call.videoChanges.listen((notice) => told.add(notice.change));
  return (change) => told.where((one) => one == change).length;
}

/// Whether the socket at [address] was given back.
Future<bool> free(String address) async {
  final colon = address.lastIndexOf(':');
  try {
    final socket = await RawDatagramSocket.bind(
      address.substring(0, colon),
      int.parse(address.substring(colon + 1)),
      reuseAddress: false,
    );
    socket.close();
    return true;
  } on SocketException {
    return false;
  }
}

Future<SipralVideo> started(SipralCall call) async {
  await until(() => call.video != null);
  return call.video!;
}

void main() {
  final stacks = <SipralStack>[];

  Future<SipralStack> open({String host = '127.0.0.1'}) async {
    final stack = await SipralStack.open(
      bindHost: host,
      datagramWithoutStreamBytes: 8000,
    );
    stacks.add(stack);
    return stack;
  }

  tearDown(() async {
    for (final stack in stacks) {
      await stack.close();
    }
    stacks.clear();
  });

  /// Alice calls Bob, each with what it asks of video, both confirmed.
  Future<(SipralCall, SipralCall)> filmed(
    SipralVideoOptions? alice,
    SipralVideoOptions? bob, {
    String host = '127.0.0.1',
    bool webrtc = false,
    void Function(SipralCall placed)? onPlaced,
    void Function(SipralStack stack, SipralStackEvent incoming)? onRinging,
  }) async {
    final a = await open(host: host);
    final b = await open(host: host);
    final line = a.addAccount(
      'sip:alice@sipral.invalid',
      registrarAddress: b.bindAddress,
      webrtc: webrtc,
    );
    b.addAccount(
      'sip:bob@sipral.invalid',
      registrarAddress: a.bindAddress,
      webrtc: webrtc,
    );
    final ringing = b.events.firstWhere(
      (event) => event.kind == SipralEventKind.incomingCall,
    );
    final placed = await a.placeCall(
      line,
      'sip:bob@${b.bindAddress}',
      video: alice,
    );
    onPlaced?.call(placed);
    final incoming = await ringing.timeout(const Duration(seconds: 15));
    onRinging?.call(b, incoming);
    final taken = await b.answerCall(incoming, video: bob);
    await Future.wait([placed.confirmed(), taken.confirmed()]);
    return (placed, taken);
  }

  const any = SipralVideoOptions();

  test('video crosses both ways, and keyframes are asked for', () async {
    final (callA, callB) = await filmed(
      const SipralVideoOptions(codecs: 'H264'),
      any,
    );
    final alice = await started(callA);
    final bob = await started(callB);
    for (final video in [alice, bob]) {
      final now = video.info();
      expect(now.codec, SipralVideoCodec.h264);
      expect(now.direction, SipralDirection.sendRecv);
      expect(
        (now.sending, now.encrypted, now.h264SendLevel),
        (true, false, 31),
      );
      expect(video.parameterSets(), isEmpty);
      video.setBitRate(4000000);
    }
    final atAlice = Pictures(alice);
    await crosses(bob, atAlice, 2);

    // one that nobody took is made up for with a keyframe once somebody does
    alice.sendFrame(keyframe());
    await until(() => bob.statistics().framesReceived == 1);
    final before = atAlice.wanted;
    final atBob = Pictures(bob);
    await until(() => atAlice.wanted > before);

    // larger than the buffer a frame is first read in
    await crosses(alice, atBob, 3, 90000);
    final small = unit(0x41, 2000, 4);
    alice.sendFrame(small);
    await until(() => atBob.has(small));
    final last = atBob.frames.last;
    expect(
      (last.keyframe, last.afterLoss, last.codec),
      (false, false, SipralVideoCodec.h264),
    );
    expect(last.arrivedMs, inInclusiveRange(1, callB.stack.nowMs()));
    expect(
      last.showAtMs,
      inInclusiveRange(last.arrivedMs, last.arrivedMs + 3000),
    );

    final wanted = atAlice.wanted;
    bob.requestKeyframe();
    await until(() => atAlice.wanted > wanted);
    final sent = alice.statistics();
    expect((sent.framesSent, sent.keyframesSent), (3, 2));
    expect(sent.bytesSent, greaterThan(92000));
    expect(bob.statistics().packetsLost, 0);

    await callA.removeVideo();
    await until(() => callA.video == null);
    expect(alice.info, throwsA(isA<SipralException>()));
    expect(alice.sendFrame(small), SipralVideoSent.notSending);
    expect(alice.statistics().framesSent, 3);
  });

  test(
    'an end that takes none refuses it, and the offer is taken back',
    () async {
      late int Function(int) told;
      final (callA, _) = await filmed(
        any,
        null,
        onPlaced: (placed) => told = counting(placed),
        onRinging: (bob, incoming) => expect(bob.offersVideo(incoming), isTrue),
      );
      await until(() => told(SipralVideoChange.refused) == 1);
      expect(callA.video, isNull);
      await callA.removeVideo();
      // the call can offer it again: nothing of the first offer stands
      await until(() => callA.state == SipralCallState.confirmed);
      for (var offered = false; !offered;) {
        try {
          await callA.addVideo();
          offered = true;
        } on SipralException catch (busy) {
          expect(busy.status, SipralStatus.wrongState);
          await callA.stack.events.first;
        }
      }
      await until(() => told(SipralVideoChange.refused) == 2);
    },
  );

  test('video joins a call and leaves it, twice', () async {
    final (callA, callB) = await filmed(null, null);
    final atA = counting(callA);
    final atB = counting(callB);
    for (final round in [1, 2]) {
      await callA.addVideo();
      await until(() => atB(SipralVideoChange.offered) == round);
      expect(callB.offersVideo, isTrue);
      // the first offer is refused until this end offers its own back
      for (var taken = false; !taken;) {
        try {
          await callB.addVideo();
          taken = true;
        } on SipralException catch (busy) {
          expect(busy.status, SipralStatus.wrongState);
          await callB.stack.events.first;
        }
      }
      final alice = await started(callA);
      final bob = await started(callB);
      final atBob = Pictures(bob);
      await crosses(alice, atBob, round);

      await callA.directVideo(SipralDirection.recvOnly);
      await until(() => !alice.info().sending);
      expect(alice.sendFrame(keyframe(1, 10)), SipralVideoSent.notSending);
      await until(() => bob.info().direction == SipralDirection.sendOnly);
      await callA.directVideo(SipralDirection.sendRecv);
      await until(() => alice.info().sending);
      await crosses(alice, atBob, round + 10);

      final places = [alice.localAddress, bob.localAddress];
      expect(await free(places.first), isFalse);
      await callA.removeVideo();
      await until(
        () =>
            atA(SipralVideoChange.ended) == round &&
            atB(SipralVideoChange.ended) == round,
      );
      expect(callA.video, isNull);
      for (final place in places) {
        final patience = Stopwatch()..start();
        while (!await free(place)) {
          expect(patience.elapsed, lessThan(const Duration(seconds: 15)));
        }
      }
      expect(callA.state, SipralCallState.confirmed);
    }
  });

  test('the bit rate is said, and a frame too many refused', () async {
    final (callA, _) = await filmed(any, any);
    final alice = await started(callA);
    final atAlice = Pictures(alice);
    await until(() => atAlice.wanted > 0);
    alice.adaptBitRate(900000);
    await until(() => atAlice.bitRates.isNotEmpty);
    expect(atAlice.bitRates.first, 300000);
    expect(
      () => alice.sendFrame(unit(0x65, 100, 1)),
      throwsA(
        isA<SipralException>().having(
          (refused) => refused.status,
          'status',
          SipralStatus.invalidArgument,
        ),
      ),
    );
    // more than two seconds of the rate: the frame is gone, and a keyframe is
    // wanted in its place
    final wanted = atAlice.wanted;
    final outcomes = [
      for (var at = 0; at < 40; at++) alice.sendFrame(keyframe(1, 30000)),
    ];
    expect(outcomes, contains(SipralVideoSent.tooFast));
    await until(() => atAlice.wanted > wanted);
  });

  test('a WebRTC line\'s video has a path and keys of its own', () async {
    // loopback is no candidate: ICE wants an address of this machine's
    final host = routeHost('192.0.2.1:5060');
    expect(host, isNot('127.0.0.1'), reason: 'this machine has no route out');
    final (callA, callB) = await filmed(any, any, host: host, webrtc: true);
    final alice = await started(callA);
    final bob = await started(callB);
    final atAlice = Pictures(alice);
    final atBob = Pictures(bob);
    await until(() => atAlice.wanted > 0 && atBob.wanted > 0);
    expect((alice.info().sending, alice.info().encrypted), (true, true));
    await crosses(alice, atBob, 1);
    await crosses(bob, atAlice, 2);
  });

  test('pictures sent to the echo come back as they left', () async {
    final tool = Platform.environment['SIPRAL_VIDEO_ECHO'];
    expect(
      tool,
      isNotNull,
      reason:
          'SIPRAL_VIDEO_ECHO names the harness: '
          'cargo build -p sipral-interop --features video',
    );
    final spare = await RawDatagramSocket.bind('127.0.0.1', 0);
    final there = '127.0.0.1:${spare.port}';
    spare.close();
    final echo = await Process.start(tool!, ['--video-echo', there]);
    unawaited(echo.stderr.drain<void>());
    try {
      // read to the end, or the echo dies writing its next line
      final lines = <String>[];
      echo.stdout
          .transform(utf8.decoder)
          .transform(const LineSplitter())
          .listen(lines.add);
      await until(() => lines.isNotEmpty);
      expect(lines.first, startsWith('echoing pictures'));
      final stack = await open();
      final line = stack.addAccount(
        'sip:caller@sipral.invalid',
        registrarAddress: there,
      );
      final call = await stack.placeCall(line, 'sip:echo@$there', video: any);
      final video = await started(call);
      final back = Pictures(video);
      for (var at = 1; at <= 10; at++) {
        final frame = keyframe(at);
        // like an encoder, which goes on: the echo drops what comes before
        // the ACK that brings its call up
        final patience = Stopwatch()..start();
        while (!back.has(frame)) {
          expect(
            patience.elapsed,
            lessThan(const Duration(seconds: 15)),
            reason: 'picture $at never came back',
          );
          expect(video.sendFrame(frame), SipralVideoSent.queued);
          final next = Stopwatch()..start();
          while (!back.has(frame) && next.elapsedMilliseconds < 500) {
            await Future<void>.delayed(const Duration(milliseconds: 5));
          }
        }
      }
    } finally {
      echo.kill(ProcessSignal.sigkill);
      await echo.exitCode;
    }
  });
}
