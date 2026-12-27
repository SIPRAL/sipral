// SPDX-License-Identifier: AGPL-3.0-only OR LicenseRef-Sipral-Commercial
// Copyright (c) 2026 Sipral
//
// One call, its media socket, and its media once the session is up.

part of 'idiomatic.dart';

/// A call placed with [SipralStack.placeCall] or answered with
/// [SipralStack.answerCall].
final class SipralCall {
  SipralCall._(
    this.stack,
    this.handle,
    this._mediaSocket,
    this.mediaAddress, {
    required this.incoming,
    _VideoSockets? videoSockets,
  }) : _videoSockets = videoSockets;

  /// The stack it belongs to.
  final SipralStack stack;

  /// The call's handle.
  final int handle;

  /// Whether the far end placed it.
  final bool incoming;

  /// Where its media socket is bound, `host:port`: what its SDP offers.
  final String mediaAddress;

  final RawDatagramSocket _mediaSocket;
  final Completer<void> _confirmed = Completer();
  final Completer<void> _ended = Completer();
  bool _closed = false;

  /// The call's media, from `SipralEventKind.mediaStarted` until the call
  /// is closed; null before and after, and throughout for a call that ended
  /// before its `mediaStarted` was delivered.
  SipralMedia? get media => _media;
  SipralMedia? _media;

  /// The call's video, set before `SipralVideoChange.started` is told and
  /// null once it ended.
  SipralVideo? get video => _video;
  SipralVideo? _video;

  /// The sockets video was given for this call, whether or not it runs: a
  /// far end that refused it may still add it.
  _VideoSockets? _videoSockets;

  /// Those of a video that ended, until it is known whether it started again
  /// on them.
  _VideoSockets? _videoOver;

  final StreamController<SipralVideoNotice> _videoChanges =
      StreamController.broadcast();

  /// What becomes of this call's video, in order.
  Stream<SipralVideoNotice> get videoChanges => _videoChanges.stream;

  /// `sipral_call_offers_video`: whether the far end's last description has
  /// video.
  bool get offersVideo => stack._offersVideo(handle);

  /// Whether `SipralEventKind.callEnded` has been delivered.
  bool get ended => _ended.isCompleted;

  /// The final media statistics from `SipralEventKind.mediaStatistics`, which
  /// arrives right after `SipralEventKind.callEnded`. Null before that or when
  /// media never started.
  SipralMediaStatistics? get finalStatistics => _finalStatistics;
  SipralMediaStatistics? _finalStatistics;

  /// Every event about this call, in order.
  Stream<SipralStackEvent> get events =>
      stack.events.where((event) => event.call == handle);

  /// Each digit the far end sends, RFC 4733 or SIP INFO alike.
  Stream<String> get digits => events
      .where(
        (event) =>
            event.kind == SipralEventKind.digitReceived && event.digit != null,
      )
      .map((event) => event.digit!);

  /// Where the call is, a `SipralCallState` value; `terminated` once it has
  /// ended.
  int get state {
    if (ended) {
      return SipralCallState.terminated;
    }
    return using((arena) {
      final out = arena<ffi.Uint32>();
      _check(
        stack._sipral,
        'sipral_call_state',
        stack._sipral.callState(stack.handle, handle, out),
      );
      return out.value;
    });
  }

  /// Complete once the call is confirmed; complete with a [StateError] if
  /// it ends first, and with a [TimeoutException] after [timeout].
  Future<void> confirmed({Duration timeout = const Duration(seconds: 30)}) =>
      _confirmed.future.timeout(timeout);

  /// Complete once the call has ended, and with a [TimeoutException] after
  /// [timeout].
  Future<void> whenEnded({Duration timeout = const Duration(seconds: 30)}) =>
      _ended.future.timeout(timeout);

  /// Send [digits] (`0`-`9`, `*`, `#`, `A`-`D`), [via] 1 for RFC 4733
  /// events, each lasting [durationMs].
  void sendDtmf(String digits, {int via = 1, int durationMs = 100}) {
    stack._ensureOpen();
    using((arena) {
      final text = _text(arena, digits);
      _checkNow(
        stack._sipral,
        'sipral_call_send_dtmf',
        () => stack._sipral.callSendDtmf(
          stack.handle,
          handle,
          text.$1,
          text.$2,
          via,
          durationMs,
          stack.nowMs(),
        ),
      );
    });
    stack._poll();
  }

  /// `sipral_call_add_video`: offer video in a running call that has none, or
  /// take what the far end added (`SipralVideoChange.offered`), with a
  /// re-INVITE; [videoChanges] says what came of it. Throws [SipralException]
  /// with `SipralStatus.wrongState` for a call that has video, or with another
  /// change still unanswered.
  Future<void> addVideo([
    SipralVideoOptions options = const SipralVideoOptions(),
  ]) async {
    stack._ensureOpen();
    final fresh = await stack._videos.open(
      options.host ??
          mediaAddress
              .substring(0, mediaAddress.lastIndexOf(':'))
              .replaceAll(RegExp(r'[\[\]]'), ''),
      options.port,
    );
    // in place first: the far end's answer may start the video at once
    final before = _videoSockets;
    _videoSockets = fresh;
    try {
      stack._ensureOpen();
      await using((arena) async {
        final config = options._config(arena, fresh.address);
        await stack._asking(
          'sipral_call_add_video',
          () => stack._sipral.callAddVideo(
            stack.handle,
            handle,
            config,
            stack.nowMs(),
          ),
        );
      });
    } catch (_) {
      _videoSockets = before;
      stack._videos.drop(fresh);
      rethrow;
    }
    if (before != null) {
      stack._videos.close(before);
    }
    stack._poll();
  }

  /// `sipral_call_remove_video`: take the video out and leave the audio;
  /// `SipralVideoChange.ended` once the far end agrees. After `refused` it
  /// takes back the offer, which stands until then, and nothing is said.
  Future<void> removeVideo() async {
    stack._ensureOpen();
    await stack._asking(
      'sipral_call_remove_video',
      () => stack._sipral.callRemoveVideo(stack.handle, handle, stack.nowMs()),
    );
    // one that never started ends without a word
    final unused = _videoSockets;
    if (_video == null && unused != null) {
      stack._videos.close(unused);
      _videoSockets = null;
    }
    stack._poll();
  }

  /// `sipral_call_direct_video`: which way pictures may flow, a
  /// `SipralDirection` value. `recvOnly` turns this end's camera off and keeps
  /// the far end's picture; `SipralVideoChange.changed` once the far end
  /// agrees.
  Future<void> directVideo(int direction) async {
    stack._ensureOpen();
    await stack._asking(
      'sipral_call_direct_video',
      () => stack._sipral.callDirectVideo(
        stack.handle,
        handle,
        direction,
        stack.nowMs(),
      ),
    );
    stack._poll();
  }

  /// Hang up: a BYE once confirmed, a CANCEL while still ringing out.
  void hangup() {
    stack._ensureOpen();
    _checkNow(
      stack._sipral,
      'sipral_call_hangup',
      () => stack._sipral.callHangup(stack.handle, handle, stack.nowMs()),
    );
    stack._poll();
  }

  /// Release the media and close the media socket. The call is forgotten by
  /// its stack; hang it up first if it is still up.
  void close() {
    if (_closed) {
      return;
    }
    _closed = true;
    _media?._close();
    _media = null;
    _mediaSocket.close();
    _endVideo();
    final sockets = _videoSockets;
    if (sockets != null) {
      stack._videos.close(sockets);
      _videoSockets = null;
    }
    _videoChanges.close();
    stack._forget(this);
  }

  /// Act on one `sipral_video_event_t`: [video] is right before it is told.
  void _deliverVideo(int change, int fault) {
    switch (change) {
      case SipralVideoChange.started:
        _endVideo();
        _videoOver = null;
        final sockets = _videoSockets;
        if (!_closed && sockets != null) {
          _video = SipralVideo._of(this, sockets);
        }
      case SipralVideoChange.failed
          when fault == SipralMediaFault.ice && _video != null:
        // a lost path may be found again: the video stays
        _video?._wake();
      case SipralVideoChange.failed || SipralVideoChange.ended:
        _endVideo();
        _videoOver = _videoSockets;
      case SipralVideoChange.keyframeRequested:
        // [SipralVideo.keyframesWanted] tells it, like one asked for by RTCP
        _video?._wake();
        return;
      default:
        _video?._wake();
    }
    if (!_videoChanges.isClosed) {
      _videoChanges.add((change: change, fault: fault));
    }
  }

  void _endVideo() {
    _video?._close();
    _video = null;
  }

  /// All that became of the video in one poll was told: the sockets of one
  /// that ended, and did not start again, are not needed.
  void _settleVideo() {
    final over = _videoOver;
    _videoOver = null;
    if (over != null && identical(over, _videoSockets)) {
      _videoSockets = null;
      stack._videos.close(over);
    }
  }

  void _deliver(SipralStackEvent event) {
    switch (event.kind) {
      case SipralEventKind.mediaStarted:
        if (_media == null && !_closed) {
          _media = SipralMedia._of(this, _mediaSocket);
        }
      case SipralEventKind.callConfirmed:
        if (!_confirmed.isCompleted) {
          _confirmed.complete();
        }
      case SipralEventKind.mediaStatistics:
        _finalStatistics = event.statistics ?? _finalStatistics;
      case SipralEventKind.callEnded:
        if (!_confirmed.isCompleted) {
          _confirmed.completeError(
            StateError('sipral: the call ended before it was confirmed'),
          );
          // nobody may be waiting for a confirmation that never came
          _confirmed.future.ignore();
        }
        if (!_ended.isCompleted) {
          _ended.complete();
        }
    }
  }

  void _sendPacket(_MediaPacket packet) {
    if (_closed) {
      return;
    }
    final to = _parseAddress(packet.destination());
    if (to != null) {
      _mediaSocket.send(packet.payload(), to.$1, to.$2);
    }
  }
}
