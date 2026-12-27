// SPDX-License-Identifier: AGPL-3.0-only OR LicenseRef-Sipral-Commercial
// Copyright (c) 2026 Sipral
//
// Two stacks on 127.0.0.1, one calling the other directly with no
// registrar between them: placed, answered, confirmed, RTP both ways,
// digits over, hung up from one side and ended on both.

import 'dart:async';
import 'dart:ffi';
import 'dart:io';
import 'dart:typed_data';

import 'package:ffi/ffi.dart';
import 'package:sipral/sipral.dart';
import 'package:sipral/sipral_abi.dart'
    show Sipral, SipralCodec, SipralEvent, SipralStreamStats;
import 'package:test/test.dart';

/// Poll [probe] every 20 ms until it holds, or fail after [within].
Future<void> until(
  bool Function() probe, {
  Duration within = const Duration(seconds: 15),
}) async {
  final deadline = DateTime.now().add(within);
  while (!probe()) {
    if (DateTime.now().isAfter(deadline)) {
      fail('nothing within $within');
    }
    await Future<void>.delayed(const Duration(milliseconds: 20));
  }
}

void main() {
  late SipralStack alice;
  late SipralStack bob;

  setUp(() async {
    alice = await SipralStack.open(userAgent: 'sipral-dart-test');
    bob = await SipralStack.open();
  });

  tearDown(() async {
    await alice.close();
    await bob.close();
  });

  test('a call between two stacks on loopback', () async {
    final fromAlice = alice.addAccount(
      'sip:alice@sipral.invalid',
      registrarAddress: bob.bindAddress,
    );
    bob.addAccount(
      'sip:bob@sipral.invalid',
      registrarAddress: alice.bindAddress,
    );

    // subscribed before the INVITE can arrive, so it cannot be missed
    final ringing = bob.events.firstWhere(
      (event) => event.kind == SipralEventKind.incomingCall,
    );
    final callA = await alice.placeCall(
      fromAlice,
      'sip:bob@${bob.bindAddress}',
    );
    final incoming = await ringing.timeout(const Duration(seconds: 15));
    expect(incoming.callState, isNotNull);
    final callB = await bob.answerCall(incoming);
    expect(callB.incoming, isTrue);

    await Future.wait([
      callA.confirmed(timeout: const Duration(seconds: 15)),
      callB.confirmed(timeout: const Duration(seconds: 15)),
    ]);
    expect(callA.state, SipralCallState.confirmed);
    expect(callB.state, SipralCallState.confirmed);

    await until(() => callA.media != null && callB.media != null);
    final mediaA = callA.media!;
    final mediaB = callB.media!;
    await until(
      () =>
          mediaA.statistics().packetsReceived > 0 &&
          mediaB.statistics().packetsReceived > 0,
    );
    expect(mediaA.statistics().packetsSent, greaterThan(0));
    expect(mediaB.statistics().packetsSent, greaterThan(0));

    // audio queued on one end is played out as frames on the other
    final heard = mediaB.frames.first.timeout(const Duration(seconds: 15));
    mediaA.sendAudio(
      Int16List.fromList(List.filled(mediaA.frameSamples * 5, 1000)),
    );
    expect((await heard).length, mediaB.frameSamples);

    final digits = <String>[];
    final listening = callB.digits.listen(digits.add);
    callA.sendDtmf('42#');
    await until(() => digits.length >= 3);
    await listening.cancel();
    expect(digits, ['4', '2', '#']);

    final bobEnded = callB.whenEnded(timeout: const Duration(seconds: 15));
    final recorded = alice.events
        .firstWhere(
          (event) =>
              event.kind == SipralEventKind.mediaStatistics &&
              event.call == callA.handle,
        )
        .timeout(const Duration(seconds: 15));
    callA.hangup();
    await callA.whenEnded(timeout: const Duration(seconds: 15));
    await bobEnded;
    expect(callA.ended && callB.ended, isTrue);
    expect(callA.state, SipralCallState.terminated);

    // the end-of-call record travels in its event, is kept on the call, and
    // is what the media answers with once the library has nothing left
    final record = (await recorded).statistics;
    expect(record, isNotNull);
    expect(record!.packetsSent, greaterThan(0));
    expect(callA.finalStatistics?.packetsSent, record.packetsSent);
    expect(mediaA.statistics().packetsSent, record.packetsSent);

    callA.close();
    callB.close();
    expect(callA.media, isNull);
  });

  test("the far end's report is read out of its own members, and is null "
      'until there is one', () {
    final record = calloc<SipralStreamStats>();
    addTearDown(() => calloc.free(record));
    record.ref
      ..feedbackSuppressed = 3
      ..farLossRate256 = 64
      ..farPacketsLost = 7
      ..farJitterUs = 1500
      ..farReportAgeMs = 900;
    expect(SipralMediaStatistics.fromRecord(record.ref).farEnd, isNull);
    record.ref.hasFarReport = 1;
    final heard = SipralMediaStatistics.fromRecord(record.ref).farEnd!;
    expect(heard.lossRate, 0.25);
    expect(heard.packetsLost, 7);
    expect(heard.jitterUs, 1500);
    expect(heard.ageMs, 900);
  });

  test('a handshake is answered between two frames', () async {
    // Five flights cross before the keys are out. A clock that answers them
    // once a frame spends a frame on each exchange, so the caller has had two
    // frames at least by then; answered as they arrive, one at most. Counted
    // in frames, not in time: every frame played is one captured, and one
    // captured with the keys is one packet. A machine too busy to turn the
    // loop for a whole frame gets another call.
    final alice = await SipralStack.open(srtp: SipralSrtp.dtlsRequired);
    final bob = await SipralStack.open(srtp: SipralSrtp.dtlsRequired);
    addTearDown(alice.close);
    addTearDown(bob.close);
    final fromAlice = alice.addAccount(
      'sip:alice@sipral.invalid',
      registrarAddress: bob.bindAddress,
    );
    bob.addAccount(
      'sip:bob@sipral.invalid',
      registrarAddress: alice.bindAddress,
    );
    final unkeyed = <int>[];
    while (!unkeyed.any((frames) => frames <= 1) && unkeyed.length < 5) {
      const patience = Duration(seconds: 15);
      final ringing = bob.events.firstWhere(
        (event) => event.kind == SipralEventKind.incomingCall,
      );
      final callA = await alice.placeCall(
        fromAlice,
        'sip:bob@${bob.bindAddress}',
      );
      Future<SipralStackEvent> next(int kind) => alice.events
          .firstWhere(
            (event) => event.kind == kind && event.call == callA.handle,
          )
          .timeout(patience);
      var played = 0;
      final started = next(SipralEventKind.mediaStarted);
      final secured = next(SipralEventKind.mediaSecured);
      final callB = await bob.answerCall(await ringing.timeout(patience));
      await started;
      final listening = callA.media!.frames.listen((_) => played += 1);
      await secured;
      callA.hangup();
      await until(() => callA.finalStatistics != null);
      unkeyed.add(played - callA.finalStatistics!.packetsSent);
      await listening.cancel();
      callA.close();
      callB.close();
    }
    expect(unkeyed, contains(lessThanOrEqualTo(1)));
  });

  test('frames cross at the rate the application chose', () async {
    final fromAlice = alice.addAccount(
      'sip:alice@sipral.invalid',
      registrarAddress: bob.bindAddress,
    );
    bob.addAccount(
      'sip:bob@sipral.invalid',
      registrarAddress: alice.bindAddress,
    );
    final ringing = bob.events.firstWhere(
      (event) => event.kind == SipralEventKind.incomingCall,
    );
    final callA = await alice.placeCall(
      fromAlice,
      'sip:bob@${bob.bindAddress}',
    );
    final callB = await bob.answerCall(
      await ringing.timeout(const Duration(seconds: 15)),
    );
    await Future.wait([
      callA.confirmed(timeout: const Duration(seconds: 15)),
      callB.confirmed(timeout: const Duration(seconds: 15)),
    ]);
    await until(() => callA.media != null && callB.media != null);
    final mediaA = callA.media!;
    final mediaB = callB.media!;
    final codecRate = mediaB.sampleRate;

    // both ends at 24 kHz: 20 ms is 480 samples whatever the codec
    for (final media in [mediaA, mediaB]) {
      media.setAppRate(24000);
      expect(media.sampleRate, 24000);
      expect(media.frameSamples, 480);
    }
    // a rate outside the four is refused and changes nothing
    expect(
      () => mediaB.setAppRate(44100),
      throwsA(
        isA<SipralException>().having(
          (refused) => refused.status,
          'status',
          SipralStatus.invalidArgument,
        ),
      ),
    );
    expect(mediaB.frameSamples, 480);

    final heard = mediaB.frames
        .firstWhere((frame) => frame.length == 480)
        .timeout(const Duration(seconds: 15));
    mediaA.sendAudio(Int16List.fromList(List.filled(480 * 5, 1000)));
    expect((await heard).length, 480);

    mediaB.setAppRate(0);
    expect(mediaB.sampleRate, codecRate);

    callA.hangup();
    await callA.whenEnded(timeout: const Duration(seconds: 15));
    callA.close();
    callB.close();
  });

  test('an event\'s whole payload is read through the raw event', () async {
    // the codec a call's media started on is in no field SipralStackEvent
    // copies out; the raw event carries every arm the ABI declares
    final codecs = <int>[];
    final confirmedStates = <int>[];
    alice.onRawEvent = (SipralEvent event) {
      if (event.kind == SipralEventKind.mediaStarted) {
        codecs.add(event.payload.media.codec);
      }
      if (event.kind == SipralEventKind.callConfirmed) {
        confirmedStates.add(event.payload.call.state);
      }
    };
    final fromAlice = alice.addAccount(
      'sip:alice@sipral.invalid',
      registrarAddress: bob.bindAddress,
    );
    bob.addAccount(
      'sip:bob@sipral.invalid',
      registrarAddress: alice.bindAddress,
    );
    final ringing = bob.events.firstWhere(
      (event) => event.kind == SipralEventKind.incomingCall,
    );
    final call = await alice.placeCall(fromAlice, 'sip:bob@${bob.bindAddress}');
    final answered = await bob.answerCall(
      await ringing.timeout(const Duration(seconds: 15)),
    );
    await call.confirmed(timeout: const Duration(seconds: 15));
    await until(() => codecs.isNotEmpty);
    expect(codecs.first, isNot(SipralCodec.unknown));
    expect(confirmedStates, contains(SipralCallState.confirmed));
    call.hangup();
    await call.whenEnded(timeout: const Duration(seconds: 15));
    call.close();
    answered.close();
  });

  // An answer keeps the offer's order (RFC 3264 §6.1). Placing, the call's
  // own order beats the stack's, which would settle on Opus; answering, it
  // leaves G.722 out of an offer that puts G.722 first.
  Future<List<int>> codecsOf({String? place, String? answer}) async {
    final codecs = <int>[];
    void started(SipralEvent event) {
      if (event.kind == SipralEventKind.mediaStarted) {
        codecs.add(event.payload.media.codec);
      }
    }

    alice.onRawEvent = started;
    bob.onRawEvent = started;
    final fromAlice = alice.addAccount(
      'sip:alice@sipral.invalid',
      registrarAddress: bob.bindAddress,
    );
    bob.addAccount(
      'sip:bob@sipral.invalid',
      registrarAddress: alice.bindAddress,
    );
    final ringing = bob.events.firstWhere(
      (event) => event.kind == SipralEventKind.incomingCall,
    );
    final call = await alice.placeCall(
      fromAlice,
      'sip:bob@${bob.bindAddress}',
      codecs: place,
    );
    final answered = await bob.answerCall(
      await ringing.timeout(const Duration(seconds: 15)),
      codecs: answer,
    );
    await call.confirmed(timeout: const Duration(seconds: 15));
    await until(() => codecs.length == 2);
    call.close();
    answered.close();
    return codecs;
  }

  test('a call placed with PCMA first negotiates PCMA', () async {
    expect(await codecsOf(place: 'PCMA,PCMU'), [
      SipralCodec.pcma,
      SipralCodec.pcma,
    ]);
  });

  test('a call answered with PCMA and PCMU takes PCMA from an offer of '
      'both', () async {
    expect(await codecsOf(place: 'G722,PCMA,PCMU', answer: 'PCMA,PCMU'), [
      SipralCodec.pcma,
      SipralCodec.pcma,
    ]);
  });

  test(
    'closed twice at once with a call up, a stack is let go of once',
    () async {
      final fromAlice = alice.addAccount(
        'sip:alice@sipral.invalid',
        registrarAddress: bob.bindAddress,
      );
      bob.addAccount(
        'sip:bob@sipral.invalid',
        registrarAddress: alice.bindAddress,
      );
      final ringing = bob.events.firstWhere(
        (event) => event.kind == SipralEventKind.incomingCall,
      );
      final call = await alice.placeCall(
        fromAlice,
        'sip:bob@${bob.bindAddress}',
      );
      final answered = await bob.answerCall(
        await ringing.timeout(const Duration(seconds: 15)),
      );
      await call.confirmed(timeout: const Duration(seconds: 15));
      await until(() => answered.media != null);
      // the first waits for the BYE to go; the second comes in meanwhile, as from dispose() and a
      // lifecycle handler both
      await Future.wait([alice.close(), alice.close()]);
      await alice.close();
      expect(
        () => alice.addAccount('sip:carol@sipral.invalid'),
        throwsStateError,
      );
      answered.close();
    },
  );

  // The caller's MEDIA_STARTED and the CALL_ENDED its close makes come in one
  // batch: by the time the first is delivered, the call's media is gone.
  test('a stack closed as soon as its call is confirmed throws nothing '
      'for the media it never had', () async {
    final fromAlice = alice.addAccount(
      'sip:alice@sipral.invalid',
      registrarAddress: bob.bindAddress,
    );
    bob.addAccount(
      'sip:bob@sipral.invalid',
      registrarAddress: alice.bindAddress,
    );
    final ringing = bob.events.firstWhere(
      (event) => event.kind == SipralEventKind.incomingCall,
    );
    final call = await alice.placeCall(fromAlice, 'sip:bob@${bob.bindAddress}');
    final answered = await bob.answerCall(
      await ringing.timeout(const Duration(seconds: 15)),
    );
    await call.confirmed(timeout: const Duration(seconds: 15));
    await alice.close();
    await answered.whenEnded(timeout: const Duration(seconds: 15));
    answered.close();
  });

  test(
    'a call names its own caller, or withholds its number, by itself',
    () async {
      final from = <String>[];
      bob.onRawEvent = (SipralEvent event) {
        if (event.kind == SipralEventKind.incomingCall) {
          final call = event.payload.call;
          from.add(
            String.fromCharCodes(call.fromUri.asTypedList(call.fromUriLen)),
          );
        }
      };
      final fromAlice = alice.addAccount(
        'sip:alice@sipral.invalid',
        registrarAddress: bob.bindAddress,
      );
      bob.addAccount(
        'sip:bob@sipral.invalid',
        registrarAddress: alice.bindAddress,
      );
      final shown = await alice.placeCall(
        fromAlice,
        'sip:bob@${bob.bindAddress}',
        caller: 'sip:+40215550100@sipral.invalid',
      );
      await until(() => from.length == 1);
      final withheld = await alice.placeCall(
        fromAlice,
        'sip:bob@${bob.bindAddress}',
        privacy: Sipral.privacyId,
      );
      await until(() => from.length == 2);
      expect(from, [
        'sip:+40215550100@sipral.invalid',
        'sip:anonymous@anonymous.invalid',
      ]);
      shown.close();
      withheld.close();
    },
  );

  test('a call that is refused ends without being confirmed', () async {
    final fromAlice = alice.addAccount(
      'sip:alice@sipral.invalid',
      registrarAddress: bob.bindAddress,
    );
    bob.addAccount(
      'sip:bob@sipral.invalid',
      registrarAddress: alice.bindAddress,
    );
    final ringing = bob.events.firstWhere(
      (event) => event.kind == SipralEventKind.incomingCall,
    );
    final call = await alice.placeCall(fromAlice, 'sip:bob@${bob.bindAddress}');
    bob.rejectCall(
      await ringing.timeout(const Duration(seconds: 15)),
      code: 486,
    );
    await expectLater(
      call.confirmed(timeout: const Duration(seconds: 15)),
      throwsStateError,
    );
    await call.whenEnded(timeout: const Duration(seconds: 15));
    call.close();
  });

  test(
    'a call rung by the far end reaches the caller as 180 Ringing',
    () async {
      final fromAlice = alice.addAccount(
        'sip:alice@sipral.invalid',
        registrarAddress: bob.bindAddress,
      );
      bob.addAccount(
        'sip:bob@sipral.invalid',
        registrarAddress: alice.bindAddress,
      );
      final ringing = bob.events.firstWhere(
        (event) => event.kind == SipralEventKind.incomingCall,
      );
      // subscribed before the 180 can come
      final heard = alice.events.firstWhere(
        (event) =>
            event.kind == SipralEventKind.callProgress &&
            event.statusCode == 180,
      );
      final call = await alice.placeCall(
        fromAlice,
        'sip:bob@${bob.bindAddress}',
      );
      final incoming = await ringing.timeout(const Duration(seconds: 15));
      bob.ringCall(incoming);
      final progress = await heard.timeout(const Duration(seconds: 15));
      expect(progress.call, call.handle);
      bob.rejectCall(incoming, code: 603);
      await call.whenEnded(timeout: const Duration(seconds: 15));
      call.close();
    },
  );

  test('a call placed past maxDialogs is refused, and the ceiling is read '
      'back', () async {
    final capped = await SipralStack.open(maxDialogs: 1);
    addTearDown(capped.close);
    expect(alice.settings().maxDialogs, 128);
    expect(alice.settings().maxServerTransactions, 256);
    expect(capped.settings().maxDialogs, 1);
    final fromCapped = capped.addAccount(
      'sip:capped@sipral.invalid',
      registrarAddress: bob.bindAddress,
    );
    // bob lets the first call ring, so its room is not given back
    bob.addAccount(
      'sip:bob@sipral.invalid',
      registrarAddress: capped.bindAddress,
    );
    final first = await capped.placeCall(
      fromCapped,
      'sip:bob@${bob.bindAddress}',
    );
    addTearDown(first.close);
    await expectLater(
      capped.placeCall(fromCapped, 'sip:bob@${bob.bindAddress}'),
      throwsA(
        isA<SipralException>().having(
          (error) => error.status,
          'status',
          SipralStatus.limitReached,
        ),
      ),
    );

    final roomy = await SipralStack.open(
      maxDialogs: 1000,
      maxServerTransactions: 3256,
    );
    addTearDown(roomy.close);
    expect(roomy.settings().maxDialogs, 1000);
    expect(roomy.settings().maxServerTransactions, 3256);
    await expectLater(SipralStack.open(maxDialogs: -1), throwsArgumentError);
  });

  test(
    'two WebRTC lines call each other keyed by a handshake (ABI 1.4)',
    () async {
      // a WebRTC line offers ICE, which keeps loopback out of its candidates
      // (RFC 8445 §5.1.1.1): two stacks of their own, on this host's address
      final interfaces = await NetworkInterface.list(
        type: InternetAddressType.IPv4,
      );
      final host =
          interfaces
              .expand((interface) => interface.addresses)
              .where((address) => !address.isLoopback)
              .firstOrNull
              ?.address;
      if (host == null) {
        markTestSkipped(
          'no address but loopback for ICE to gather a host candidate from',
        );
        return;
      }
      final caller = await SipralStack.open(bindHost: host);
      final callee = await SipralStack.open(bindHost: host);
      addTearDown(caller.close);
      addTearDown(callee.close);
      final fromCaller = caller.addAccount(
        'sip:alice@sipral.invalid',
        registrarAddress: callee.bindAddress,
        webrtc: true,
      );
      callee.addAccount(
        'sip:bob@sipral.invalid',
        registrarAddress: caller.bindAddress,
        webrtc: true,
      );
      final ringing = callee.events.firstWhere(
        (event) => event.kind == SipralEventKind.incomingCall,
      );
      final secured = caller.events.firstWhere(
        (event) => event.kind == SipralEventKind.mediaSecured,
      );
      // one codec keeps the INVITE under RFC 3261 §18.1.1's 1300 bytes,
      // with no stream to move it to here
      final callA = await caller.placeCall(
        fromCaller,
        'sip:bob@${callee.bindAddress}',
        mediaHost: host,
        codecs: 'PCMU',
      );
      final callB = await callee.answerCall(
        await ringing.timeout(const Duration(seconds: 15)),
        mediaHost: host,
      );
      final event = await secured.timeout(const Duration(seconds: 15));
      expect(event.call, callA.handle);
      callA.hangup();
      await callA.whenEnded(timeout: const Duration(seconds: 15));
      await until(() => callB.ended);
    },
  );

  test('a library call that fails throws with the library\'s own words', () {
    expect(
      () => alice.addAccount('not a uri', registrarAddress: 'nowhere'),
      throwsA(
        isA<SipralException>()
            .having((e) => e.detail, 'detail', isNotEmpty)
            // the library counts the trailing NUL in the length it reports;
            // the message is the text before it
            .having(
              (e) => e.detail.contains('\u0000'),
              'a NUL in the detail',
              isFalse,
            ),
      ),
    );
  });
}
