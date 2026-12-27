// SPDX-License-Identifier: AGPL-3.0-only OR LicenseRef-Sipral-Commercial
// Copyright (c) 2026 Sipral
//
// One `sipral_stack_create` handle, its signalling socket and its poll.

part of 'idiomatic.dart';

/// Where an account's own connection goes, what it is checked against and
/// what it presents, as `SipralEventKind.transportWanted` named them: the
/// server's name and pin, each empty for none, and the tag of the client
/// certificate, empty for the stack's. One connection is opened for each,
/// since a certificate valid for one tenant's domain says nothing of
/// another's at the same address, and a server that admits clients by
/// certificate takes all a connection carries as from the user it presented.
typedef _StreamTarget =
    ({String destination, String serverName, String pin, String clientTag});

/// A SIP stack on one UDP socket: the class an application opens first.
///
/// [open] binds the socket and creates the stack; [close] hangs up what is
/// still up, destroys the stack exactly once and closes every socket this
/// layer opened. Everything happens on the isolate that opened it.
final class SipralStack {
  SipralStack._(
    this._sipral,
    this._socket,
    this._bindAddress,
    this._resolver,
    this._routes,
    this._tlsServerName,
    this._clientCertificate,
  );

  /// Bind a socket on [bindHost]:[bindPort] (0 for any port) and create a
  /// stack on it in application mode: this layer carries each call's PCM.
  /// [userAgent] goes in `User-Agent` and `Server`.
  ///
  /// Without [bindHost] the socket listens on every interface and each
  /// account is advertised at the route toward its own server
  /// (`sipral_advertised_address`). A loopback address is never advertised
  /// to a remote peer: the library refuses with
  /// `SipralStatus.unreachableAddress`.
  ///
  /// [srtp] is a `SipralSrtp` value; `bestEffort` offers SDES on plain
  /// `RTP/AVP` and encrypts only if the answer takes a key. [srtpSuites] are
  /// RFC 4568 / RFC 7714 suite names, most preferred first. [pathMtu] is 0
  /// for unknown, else 576 or more. [datagramWithoutStreamBytes] deliberately
  /// deviates from RFC 3261 §18.1.1 for UDP-only servers: requests up to this
  /// size stay on UDP (0 for never, at most 65 507), logged as
  /// `transport.kept.datagram` in [diagnosticsJson]. [pseudonymSalt] (16+
  /// bytes) keys the log pseudonyms so runs compare line by line; treat it as
  /// a secret. [diagnosticTrace] writes whole SIP messages at trace level,
  /// credentials removed. [resolver] answers `SipralEventKind.lookupWanted`
  /// ([SipralDns.platform] by default). [tlsServerName] is checked on an
  /// account's own TLS connection when it has no `tlsPin`, else the domain of
  /// its `serverUri` (RFC 5922 §7.3), else the address connected to, by the
  /// HTTPS rules `dart:io` applies: it refuses a certificate that names the
  /// domain only as a `sip:` URI before this layer could tell a name it
  /// refused from a chain it refused, so RFC 5922's reading is not offered
  /// here. [clientCertificate] is what that connection presents when the server
  /// asks for one and the account names none of its own. [heldAudio] is a
  /// `SipralHeldAudio` value: silence by default while holding, since the
  /// frames may be a microphone's; `application` sends what the application
  /// sends (hold music, a voice agent).
  ///
  /// [maxDialogs] caps concurrent calls (0 for 128): past it an incoming
  /// call gets 503 with `Retry-After: 2` and [placeCall] throws
  /// `SipralStatus.limitReached`. [maxServerTransactions] (0 for 256) should
  /// be raised alongside, to three per call plus 256, since an answered
  /// INVITE and a BYE each hold one for 32 seconds over UDP (`docs/08-ffi.md`).
  static Future<SipralStack> open({
    String? bindHost,
    int bindPort = 0,
    String? userAgent,
    Sipral? library,
    int srtp = 0,
    List<String> srtpSuites = const [],
    int pathMtu = 0,
    int datagramWithoutStreamBytes = 0,
    List<int>? pseudonymSalt,
    bool? diagnosticTrace,
    SipralResolver? resolver,
    String? tlsServerName,
    SipralClientCertificate? clientCertificate,
    int heldAudio = SipralHeldAudio.default$,
    int maxDialogs = 0,
    int maxServerTransactions = 0,
  }) async {
    for (final (name, value) in [
      ('maxDialogs', maxDialogs),
      ('maxServerTransactions', maxServerTransactions),
    ]) {
      if (value < 0 || value > 0xFFFFFFFF) {
        throw ArgumentError.value(value, name, 'is 0 to 4294967295');
      }
    }
    final sipral = library ?? _library();
    final socket = await RawDatagramSocket.bind(
      bindHost ?? InternetAddress.anyIPv4,
      bindPort,
    );
    final bound =
        bindHost == null
            ? '127.0.0.1:${socket.port}'
            : _formatAddress(socket.address, socket.port);
    final stack = SipralStack._(
      sipral,
      socket,
      bound,
      resolver ?? SipralDns.platform,
      bindHost == null,
      tlsServerName,
      clientCertificate,
    );
    try {
      stack._create(
        userAgent,
        srtp: srtp,
        srtpSuites: srtpSuites,
        pathMtu: pathMtu,
        datagramWithoutStreamBytes: datagramWithoutStreamBytes,
        pseudonymSalt: pseudonymSalt,
        diagnosticTrace: diagnosticTrace,
        heldAudio: heldAudio,
        maxDialogs: maxDialogs,
        maxServerTransactions: maxServerTransactions,
      );
    } catch (_) {
      stack._release();
      socket.close();
      rethrow;
    }
    stack._start();
    return stack;
  }

  final Sipral _sipral;
  final RawDatagramSocket _socket;

  /// Where the signalling socket is reached, `host:port`, as every `Via`
  /// carries it. Without `bindHost`, the route toward the first account's
  /// server.
  String get bindAddress => _bindAddress;
  String _bindAddress;

  /// Opened without `bindHost`, so the stack picks its own address.
  final bool _routes;
  bool _routeChosen = false;

  final SipralResolver _resolver;

  final String? _tlsServerName;

  final SipralClientCertificate? _clientCertificate;

  /// Per-account stream connections, keyed by transport number, with what
  /// each is checked against; and those being opened.
  final Map<int, Socket> _streams = {};
  final Map<int, _StreamTarget> _streamTargets = {};
  final Set<_StreamTarget> _streamsOpening = {};
  int _nextStream = _firstStream;

  /// The attempts under way, each done once the stack was told how it went.
  final Set<Future<void>> _openings = {};

  /// The stack's handle.
  int get handle => _handle;
  int _handle = 0;

  final Stopwatch _clock = Stopwatch();
  late final ffi.NativeCallable<SipralEventCallback> _callback;
  final StreamController<SipralStackEvent> _events =
      StreamController.broadcast();
  final Map<int, SipralCall> _calls = {};
  final Map<int, SipralAccount> _accounts = {};
  StreamSubscription<RawSocketEvent>? _reading;
  Timer? _ticker;
  bool _closed = false;

  final ffi.Pointer<ffi.Uint8> _received = calloc<ffi.Uint8>(_packetBytes);
  final ffi.Pointer<ffi.Uint8> _from = calloc<ffi.Uint8>(_addressBytes);
  final ffi.Pointer<SipralPollResult> _result = calloc<SipralPollResult>();
  final ffi.Pointer<SipralTransmit> _transmit = calloc<SipralTransmit>();
  final ffi.Pointer<ffi.Uint8> _transmitData = calloc<ffi.Uint8>(_packetBytes);
  final ffi.Pointer<ffi.Uint8> _transmitTo = calloc<ffi.Uint8>(_addressBytes);
  final ffi.Pointer<SipralHandle> _farewellCall = calloc<SipralHandle>();
  final _MediaPacket _farewell = _MediaPacket();
  late final _StackVideos _videos = _StackVideos(this);

  /// Every event this stack raises, in order, as it raises them. A call's
  /// own are also on [SipralCall.events].
  Stream<SipralStackEvent> get events => _events.stream;

  /// Called with the raw `sipral_event_t` before its copy reaches [events],
  /// for payload arms [SipralStackEvent] does not copy out. It runs inside
  /// the poll, and the struct and its pointers are valid only until it
  /// returns: copy what you keep, and call nothing on this stack from it.
  void Function(SipralEvent event)? onRawEvent;

  /// Callables given to `sipral_stack_message_hook`, closed with the stack.
  final List<ffi.NativeCallable<SipralMessageHookCallback>> _hookCallbacks = [];

  /// See, change or drop every SIP message just before it is sent and just
  /// after it arrives (`sipral_stack_message_hook`); null removes the hook.
  ///
  /// `hook(outgoing, message, remote)` gets true for a message on its way
  /// out, the whole message, and the far end as `host:port` (this end's
  /// address for a message that came in on the stack's own TCP or TLS
  /// connection), and answers
  /// [SipralMessageVerdict.keep], [SipralMessageVerdict.replace]
  /// (`Content-Length` must match the body) or [SipralMessageVerdict.drop]:
  /// not sent, or not read. It runs inside the stack's lock, inside the call
  /// into the stack that moved the message, on this isolate's thread: it
  /// must not call back into this stack, and should return quickly. A hook
  /// that throws keeps the message as it is.
  void setMessageHook(
    SipralMessageVerdict Function(
      bool outgoing,
      Uint8List message,
      String remote,
    )?
    hook,
  ) {
    _ensureOpen();
    if (hook == null) {
      _check(
        _sipral,
        'sipral_stack_message_hook',
        _sipral.stackMessageHook(_handle, ffi.nullptr, ffi.nullptr),
      );
      return;
    }
    int ask(ffi.Pointer<SipralHookedMessage> hooked, ffi.Pointer<ffi.Void> _) {
      try {
        final seen = hooked.ref;
        final remote = _decode(seen.remote.cast(), seen.remoteLen);
        final message = Uint8List.fromList(
          seen.message.asTypedList(seen.messageLen),
        );
        final verdict = hook(
          seen.direction == Sipral.hookOutgoing,
          message,
          remote,
        );
        final replacement = verdict._replacement;
        if (replacement == null) {
          return verdict._answer;
        }
        return using((arena) {
          final bytes = arena<ffi.Uint8>(max(1, replacement.length));
          bytes.asTypedList(replacement.length).setAll(0, replacement);
          return _sipral.hookedMessageReplace(bytes, replacement.length) ==
                  SipralStatus.ok
              ? Sipral.hookReplace
              : Sipral.hookKeep;
        });
      } on Object {
        // nothing may unwind into the library: the message goes on as it is
        return Sipral.hookKeep;
      }
    }

    final callback = ffi.NativeCallable<SipralMessageHookCallback>.isolateLocal(
      ask,
      exceptionalReturn: Sipral.hookKeep,
    );
    _hookCallbacks.add(callback);
    _check(
      _sipral,
      'sipral_stack_message_hook',
      _sipral.stackMessageHook(_handle, callback.nativeFunction, ffi.nullptr),
    );
  }

  /// Milliseconds since the stack was created, the clock of every `now_ms`.
  int nowMs() => _clock.elapsedMilliseconds;

  void _create(
    String? userAgent, {
    required int srtp,
    required List<String> srtpSuites,
    required int pathMtu,
    required int datagramWithoutStreamBytes,
    required List<int>? pseudonymSalt,
    required bool? diagnosticTrace,
    required int heldAudio,
    required int maxDialogs,
    required int maxServerTransactions,
  }) {
    _callback = ffi.NativeCallable<SipralEventCallback>.isolateLocal(_onEvent);
    using((arena) {
      final random = Random.secure();
      ffi.Pointer<ffi.Uint8> seed() {
        final bytes = arena<ffi.Uint8>(32);
        for (var index = 0; index < 32; index++) {
          bytes[index] = random.nextInt(256);
        }
        return bytes;
      }

      final config = arena<SipralStackConfig>();
      final bind = _text(arena, bindAddress);
      final agent = _text(arena, userAgent);
      final suites = _text(
        arena,
        srtpSuites.isEmpty ? null : srtpSuites.join(','),
      );
      final salt = pseudonymSalt ?? const <int>[];
      final saltBytes = arena<ffi.Uint8>(max(1, salt.length));
      saltBytes.asTypedList(salt.length).setAll(0, salt);
      config.ref
        ..size = ffi.sizeOf<SipralStackConfig>()
        ..eventCallback = _callback.nativeFunction
        ..transport = SipralTransport.udp
        ..bindAddress = bind.$1
        ..bindAddressLen = bind.$2
        ..userAgent = agent.$1
        ..userAgentLen = agent.$2
        ..entropy = seed()
        ..entropyLen = 32
        ..mediaSeed = seed()
        ..mediaSeedLen = 32
        // the wall clock the RTCP sender reports carry (RFC 3550 §6.4.1)
        ..mediaClockUnixSeconds = DateTime.now().millisecondsSinceEpoch ~/ 1000
        ..audio = SipralAudio.application
        ..srtp = srtp
        ..srtpSuites = suites.$1
        ..srtpSuitesLen = suites.$2
        ..pathMtu = pathMtu
        ..datagramWithoutStreamBytes = datagramWithoutStreamBytes
        ..pseudonymSalt = salt.isEmpty ? ffi.nullptr : saltBytes
        ..pseudonymSaltLen = salt.length
        ..diagnosticTrace = _toggle(diagnosticTrace)
        ..heldAudio = heldAudio
        ..maxDialogs = maxDialogs
        ..maxServerTransactions = maxServerTransactions;
      final out = arena<SipralHandle>();
      _clock.start();
      _check(_sipral, 'sipral_stack_create', _sipral.stackCreate(config, out));
      _handle = out.value;
    });
  }

  void _start() {
    _reading = _socket.listen((event) {
      if (event == RawSocketEvent.read) {
        _readSignalling();
      }
    });
    _ticker = Timer.periodic(const Duration(milliseconds: 10), (_) => _poll());
  }

  /// Add an account whose requests go to [registrarAddress], `host:port`.
  /// With [registrar] it can register ([SipralAccount.register]) as
  /// [authUser]/[authPassword]; without one [registrarAddress] is only its
  /// outbound proxy. [contact] defaults to the user part of [aor] at the
  /// route toward its server, or at [bindAddress].
  ///
  /// [serverUri] (`sip:pbx.example.com`, `sips:example.com:5061`) is located
  /// by RFC 3263 instead of [registrarAddress]; give exactly one.
  /// `SipralEventKind.located` / `locateFailed` report the outcome.
  /// [serverNaptr] asks for NAPTR before SRV (RFC 3263 §4.1). [keepaliveMs]
  /// sends a double CRLF at that interval, 1 000 to 120 000, 0 for never.
  /// [tlsPin] is the SHA-256 fingerprint of the one certificate the account
  /// trusts, in any form [sipralPinDigest] reads (else [ArgumentError]).
  ///
  /// [streamProtocol] (`SipralTransport.tcp`, `tls`, `ws` or `wss`) puts the
  /// account on its own connection to its server; the stack asks for it with
  /// `SipralEventKind.transportWanted` and this layer opens it, reopening it
  /// when it closes or when the stack lets it go, as it does when the server
  /// stops answering keep-alive pings. With a [tlsPin] only the pinned
  /// certificate is trusted; otherwise the platform's authorities under
  /// `tlsServerName` or the server's host. Until it is open, placing a call
  /// throws `SipralStatus.transportDown`. Any other value is an
  /// [ArgumentError].
  /// `ws`/`wss` run a WebSocket (RFC 7118) asking for [websocketResource]
  /// (`/ws`) with [websocketHost] as `Host` (the server's address).
  ///
  /// [realms] are the realms the password answers (RFC 3261 §22.1). Empty
  /// means the realm of the first challenge plus every realm REGISTER is
  /// challenged with; an SBC challenging calls under its own realm needs both
  /// named. A challenge for any other realm is not answered and raises
  /// `SipralEventKind.challengeDeclined`.
  ///
  /// [webrtc] makes the account a PBX WebRTC line (Asterisk's `webrtc=yes`):
  /// its calls offer and require DTLS-SRTP on `UDP/TLS/RTP/SAVPF` with ICE
  /// and BUNDLE, whatever the stack's SRTP policy says.
  ///
  /// [unsolicitedMwi] accepts a `message-summary` NOTIFY no subscription
  /// asked for, sent to the account from its registrar's address: it is
  /// answered 200 and raised as `SipralEventKind.messagesWaiting` with
  /// [SipralStackEvent.account] naming the account and no
  /// [SipralMessageSummary.subscription]. This departs from RFC 6665
  /// §4.1.3, which answers such a NOTIFY 481, on purpose, for PBXs that tie
  /// the mailbox to the extension and notify unasked. Off by default, and
  /// off it is answered 481 and nothing is raised.
  ///
  /// [subscriptionRetryMaxSeconds] is the longest a subscription of this
  /// account waits before trying again after failing: the wait starts under
  /// 30 seconds and doubles with each failure in a row up to this, for a
  /// busy-lamp panel that wants its lamps back within minutes. Zero keeps
  /// RFC 5626 §4.5's 1800, under 30 is taken as 30, and a `Retry-After` from
  /// the notifier is still honoured above it; 0 to 4294967295.
  ///
  /// [registrationRetryMaxSeconds] is the same for the account's
  /// registration, so that a phone is reachable again soon after a long
  /// outage of its registrar. The lower it is, the more a registrar that has
  /// just come back is asked at once. Zero keeps RFC 5626 §4.5's 1800, under
  /// 30 is taken as 30, and a `Retry-After` from the registrar is still
  /// honoured above it; 0 to 4294967295.
  ///
  /// [clientCertificate] is what its TLS or WSS connection presents when the
  /// server asks for one; the stack's `clientCertificate` when null.
  /// Accounts given different [SipralClientCertificate] objects never share
  /// a connection, even to one server; give one object to accounts that are
  /// to share one. A refusal is `SipralEventKind.transportFailed` with
  /// [SipralStackEvent.tlsFailure] saying why.
  ///
  /// [instanceId] is the RFC 5626 §4.1 `+sip.instance` URN (`urn:uuid:...`)
  /// on the `Contact` of every REGISTER: a push proxy (RFC 8599) refuses a
  /// REGISTER without it. [headers] go on every REGISTER of the account, the
  /// answer to a challenge, the refresh and the de-registration included;
  /// `Expires` is the stack's, and they need a [registrar].
  SipralAccount addAccount(
    String aor, {
    String? registrarAddress,
    String? registrar,
    String? contact,
    String? authUser,
    String? authPassword,
    String? displayName,
    String? serverUri,
    bool serverNaptr = false,
    int keepaliveMs = 0,
    String? tlsPin,
    int? streamProtocol,
    List<String> realms = const [],
    String? websocketHost,
    String? websocketResource,
    bool webrtc = false,
    bool unsolicitedMwi = false,
    int subscriptionRetryMaxSeconds = 0,
    SipralClientCertificate? clientCertificate,
    String? instanceId,
    List<(String, String)> headers = const [],
    int registrationRetryMaxSeconds = 0,
  }) {
    _ensureOpen();
    if ((registrarAddress == null) == (serverUri == null)) {
      throw ArgumentError(
        'an account names its server by registrarAddress or by serverUri, '
        'one of the two',
      );
    }
    if (subscriptionRetryMaxSeconds < 0 ||
        subscriptionRetryMaxSeconds > 0xFFFFFFFF) {
      throw ArgumentError.value(
        subscriptionRetryMaxSeconds,
        'subscriptionRetryMaxSeconds',
        'is 0 to 4294967295',
      );
    }
    if (registrationRetryMaxSeconds < 0 ||
        registrationRetryMaxSeconds > 0xFFFFFFFF) {
      throw ArgumentError.value(
        registrationRetryMaxSeconds,
        'registrationRetryMaxSeconds',
        'is 0 to 4294967295',
      );
    }
    if (streamProtocol != null && !_ownStreams.contains(streamProtocol)) {
      throw ArgumentError.value(
        streamProtocol,
        'streamProtocol',
        'is SipralTransport.tcp, .tls, .ws or .wss',
      );
    }
    final advertised =
        contact == null && registrarAddress != null && _routes
            ? _advertiseToward(registrarAddress)
            : null;
    final handle = using((arena) {
      final config = arena<SipralAccountConfig>();
      final aorText = _text(arena, aor);
      final proxy = _text(arena, registrarAddress);
      final registrarText = _text(arena, registrar);
      final contactText = _text(
        arena,
        contact ??
            _defaultContact(
              aor,
              advertised ?? bindAddress,
              _contactParameters(streamProtocol),
            ),
      );
      final serverText = _text(arena, serverUri);
      // read here, in every form [sipralPinDigest] takes, and handed over
      // as the bare digits every library takes
      final pinText = _text(
        arena,
        tlsPin == null
            ? null
            : sipralPinDigest(
              tlsPin,
            ).map((byte) => byte.toRadixString(16).padLeft(2, '0')).join(),
      );
      final user = _text(arena, authUser);
      final password = _text(arena, authPassword);
      final display = _text(arena, displayName);
      final realmsText = _text(
        arena,
        realms.isEmpty ? null : realms.join('\n'),
      );
      final websocketHostText = _text(arena, websocketHost);
      final websocketResourceText = _text(arena, websocketResource);
      final instanceText = _text(arena, instanceId);
      // a connection presents one certificate, so the stack keeps accounts
      // whose certificates differ on connections apart
      final tagText = _text(arena, clientCertificate?._tag);
      final fields = arena<SipralHeader>(headers.isEmpty ? 1 : headers.length);
      for (var index = 0; index < headers.length; index++) {
        final (name, value) = headers[index];
        final nameText = _text(arena, name);
        final valueText = _text(arena, value);
        fields[index]
          ..name = nameText.$1
          ..nameLen = nameText.$2
          ..value = valueText.$1
          ..valueLen = valueText.$2;
      }
      config.ref
        ..size = ffi.sizeOf<SipralAccountConfig>()
        ..aor = aorText.$1
        ..aorLen = aorText.$2
        ..registrarAddress = proxy.$1
        ..registrarAddressLen = proxy.$2
        ..registrar = registrarText.$1
        ..registrarLen = registrarText.$2
        ..contact = contactText.$1
        ..contactLen = contactText.$2
        ..authUser = user.$1
        ..authUserLen = user.$2
        ..authPassword = password.$1
        ..authPasswordLen = password.$2
        ..displayName = display.$1
        ..displayNameLen = display.$2
        ..serverUri = serverText.$1
        ..serverUriLen = serverText.$2
        ..serverNaptr = serverNaptr ? SipralToggle.on : 0
        ..keepaliveMs = keepaliveMs
        ..tlsPinSha256 = pinText.$1
        ..tlsPinSha256Len = pinText.$2
        ..tlsClientTag = tagText.$1
        ..tlsClientTagLen = tagText.$2
        ..streamProtocol = streamProtocol ?? 0
        ..realms = realmsText.$1
        ..realmsLen = realmsText.$2
        ..websocketHost = websocketHostText.$1
        ..websocketHostLen = websocketHostText.$2
        ..websocketResource = websocketResourceText.$1
        ..websocketResourceLen = websocketResourceText.$2
        ..webrtc = webrtc ? SipralToggle.on : 0
        ..unsolicitedMwi = unsolicitedMwi ? SipralToggle.on : 0
        ..subscriptionRetryMaxSeconds = subscriptionRetryMaxSeconds
        ..registrationRetryMaxSeconds = registrationRetryMaxSeconds
        ..instanceId = instanceText.$1
        ..instanceIdLen = instanceText.$2
        ..headers = headers.isEmpty ? ffi.nullptr : fields
        ..headersLen = headers.length;
      final out = arena<SipralHandle>();
      _check(
        _sipral,
        'sipral_account_add',
        _sipral.accountAdd(_handle, config, out),
      );
      return out.value;
    });
    final account = SipralAccount._(
      this,
      handle,
      aor,
      registrarAddress ?? '',
      serverUri,
      contact == null,
      advertised,
      streamProtocol,
      tlsPin,
      clientCertificate,
    );
    _accounts[handle] = account;
    return account;
  }

  /// The route toward [peer] on this stack's port. The first one chosen
  /// also becomes the stack's `Via` address.
  String _advertiseToward(String peer) {
    final port = bindAddress.substring(bindAddress.lastIndexOf(':') + 1);
    final address = '${routeHost(peer, library: _sipral)}:$port';
    if (!_routeChosen) {
      _routeChosen = true;
      if (address != bindAddress) {
        using((arena) {
          final local = _text(arena, address);
          _checkNow(
            _sipral,
            'sipral_stack_transport_bind',
            () => _sipral.stackTransportBind(
              _handle,
              Sipral.transportMain,
              SipralTransport.udp,
              local.$1,
              local.$2,
              ffi.nullptr,
              0,
              nowMs(),
              ffi.nullptr,
            ),
          );
        });
        _bindAddress = address;
      }
    }
    return address;
  }

  String _mediaHost(
    String? mediaHost,
    SipralAccount? account,
    String? destination,
  ) {
    if (mediaHost != null) {
      return mediaHost;
    }
    for (final peer in [destination, account?.registrarAddress]) {
      if (peer != null && _parseAddress(peer) != null) {
        return routeHost(peer, library: _sipral);
      }
    }
    return bindAddress.substring(0, bindAddress.lastIndexOf(':'));
  }

  /// A resolver that threw still answers `failed`: the locate procedure
  /// waits for every lookup.
  Future<void> _lookUp(int account, String name, int record) async {
    SipralLookup answer;
    try {
      answer = await _resolver(name, record);
    } catch (_) {
      answer = SipralLookup.failed;
    }
    if (_closed) {
      return;
    }
    using((arena) {
      final nameText = _text(arena, name);
      final records = _text(
        arena,
        answer.records.isEmpty ? null : answer.records.join(','),
      );
      // an account removed while the resolver ran is let go of quietly
      retryingClockBehind(
        () => _sipral.accountLookedUp(
          _handle,
          account,
          nameText.$1,
          nameText.$2,
          record,
          answer.answer,
          records.$1,
          records.$2,
          nowMs(),
        ),
      );
    });
    _poll();
  }

  void _located(int handle, String target) {
    final account = _accounts[handle];
    if (account == null || _closed) {
      return;
    }
    account.registrarAddress = target;
    if (!_routes || !account._derivesContact) {
      return;
    }
    final advertised = _advertiseToward(target);
    if (advertised == (account._advertised ?? bindAddress)) {
      return;
    }
    using((arena) {
      final remote = _text(arena, target);
      final contact = _text(
        arena,
        _defaultContact(
          account.aor,
          advertised,
          _contactParameters(account.streamProtocol),
        ),
      );
      _checkNow(
        _sipral,
        'sipral_account_rebind',
        () => _sipral.accountRebind(
          _handle,
          handle,
          Sipral.transportMain,
          remote.$1,
          remote.$2,
          contact.$1,
          contact.$2,
          nowMs(),
        ),
      );
    });
    account._advertised = advertised;
    _poll();
  }

  /// Start a network test (`sipral_stack_network_test`) and return its
  /// number; the result arrives as `SipralEventKind.networkTest`. [account]'s
  /// server gets an `OPTIONS`. [echoCall], a call to an echo service, is
  /// measured for [echoMs] (8000 by default) and then hung up by the test.
  /// Parts silent after [timeoutMs] (30000 by default) count as failed.
  int networkTest({
    SipralAccount? account,
    SipralCall? echoCall,
    int echoMs = 0,
    int timeoutMs = 0,
  }) {
    _ensureOpen();
    final test = using((arena) {
      final config = arena<SipralNetworkTestConfig>();
      config.ref
        ..size = ffi.sizeOf<SipralNetworkTestConfig>()
        ..account = account?.handle ?? 0
        ..echoCall = echoCall?.handle ?? 0
        ..echoMs = echoMs
        ..timeoutMs = timeoutMs;
      final out = arena<ffi.Uint32>();
      _checkNow(
        _sipral,
        'sipral_stack_network_test',
        () => _sipral.stackNetworkTest(_handle, config, nowMs(), out),
      );
      return out.value;
    });
    _poll();
    return test;
  }

  /// Switch the trace between whole SIP messages and pseudonymised ones
  /// (`sipral_stack_diagnostic_trace`); credentials are removed either way.
  void setDiagnosticTrace(bool on) {
    _ensureOpen();
    _check(
      _sipral,
      'sipral_stack_diagnostic_trace',
      _sipral.stackDiagnosticTrace(_handle, _toggle(on)),
    );
  }

  /// `sipral_audio_set_system_echo_cancellation`. This layer opens no audio
  /// device, so the library always refuses it with `SipralStatus.wrongState`.
  void setSystemEchoCancellation(bool on) {
    _ensureOpen();
    _check(
      _sipral,
      'sipral_audio_set_system_echo_cancellation',
      _sipral.audioSetSystemEchoCancellation(_handle, _toggle(on)),
    );
  }

  /// The settings in effect, defaults filled in (`sipral_stack_settings`).
  SipralSettings settings() {
    _ensureOpen();
    return using((arena) {
      final raw = arena<SipralStackSettings>();
      raw.ref.size = ffi.sizeOf<SipralStackSettings>();
      _check(
        _sipral,
        'sipral_stack_settings',
        _sipral.stackSettings(_handle, raw),
      );
      final count = raw.ref.srtpSuiteCount;
      final suites = arena<ffi.Uint32>(max(1, count));
      final written = arena<ffi.Size>();
      _check(
        _sipral,
        'sipral_stack_srtp_suite_order',
        _sipral.stackSrtpSuiteOrder(_handle, suites, count, written),
      );
      return SipralSettings._(raw.ref, List.of(suites.asTypedList(count)));
    });
  }

  /// Each decision the stack made and why, as JSON
  /// (`sipral_stack_diagnostics_json`).
  String diagnosticsJson() {
    _ensureOpen();
    var capacity = 4096;
    while (true) {
      final text = using((arena) {
        final buffer = arena<ffi.Char>(capacity);
        final needed = arena<ffi.Size>();
        final status = _sipral.stackDiagnosticsJson(
          _handle,
          buffer,
          capacity,
          needed,
        );
        if (status == SipralStatus.bufferTooSmall) {
          capacity = needed.value;
          return null;
        }
        _check(_sipral, 'sipral_stack_diagnostics_json', status);
        return _decode(buffer.cast(), max(0, needed.value - 1));
      });
      if (text != null) {
        return text;
      }
    }
  }

  static int _toggle(bool? value) => switch (value) {
    null => SipralToggle.default$,
    true => SipralToggle.on,
    false => SipralToggle.off,
  };

  String _defaultContact(String aor, String at, [String parameters = '']) {
    final colon = aor.indexOf(':');
    final scheme = colon < 0 ? 'sip' : aor.substring(0, colon);
    final rest = colon < 0 ? aor : aor.substring(colon + 1);
    final user = rest.indexOf('@');
    return user < 0
        ? '$scheme:$at$parameters'
        : '$scheme:${rest.substring(0, user)}@$at$parameters';
  }

  /// The `Contact` transport parameter (RFC 3261 §19.1.1).
  static String _contactParameters(int? streamProtocol) =>
      switch (streamProtocol) {
        SipralTransport.tcp => ';transport=tcp',
        SipralTransport.tls => ';transport=tls',
        SipralTransport.ws => ';transport=ws',
        SipralTransport.wss => ';transport=wss',
        _ => '',
      };

  /// What an account's own connection may be: TCP, TLS, or a WebSocket on
  /// either.
  static const _ownStreams = {
    SipralTransport.tcp,
    SipralTransport.tls,
    SipralTransport.ws,
    SipralTransport.wss,
  };

  /// The 64 hexadecimal digits a fingerprint is, upper case, in any form an
  /// account's `tlsPin` takes; empty for none.
  static String _pinDigits(String? pin) {
    var text = (pin ?? '').trim();
    final lowered = text.toLowerCase();
    for (final prefix in const ['sha256 fingerprint=', 'sha-256 ', 'sha256=']) {
      if (lowered.startsWith(prefix)) {
        text = text.substring(prefix.length);
        break;
      }
    }
    return text.replaceAll(RegExp('[: ]'), '').toUpperCase();
  }

  /// Say that the connection about to be made under [id] is checked
  /// against [target] and presents its certificate
  /// (`sipral_stack_stream_opening`), so that once bound it carries the
  /// accounts of that identity alone.
  void _sayOpening(int id, _StreamTarget target, int protocol) {
    using((arena) {
      final destination = _text(arena, target.destination);
      final name = _text(arena, target.serverName);
      final pin = _text(arena, target.pin);
      final tag = _text(arena, target.clientTag);
      final opening = arena<SipralStreamOpening>();
      opening.ref
        ..size = ffi.sizeOf<SipralStreamOpening>()
        ..transport = id
        ..protocol = protocol
        ..destination = destination.$1
        ..destinationLen = destination.$2
        ..serverName = name.$1
        ..serverNameLen = name.$2
        ..tlsPinSha256 = pin.$1
        ..tlsPinSha256Len = pin.$2
        ..tlsClientTag = tag.$1
        ..tlsClientTagLen = tag.$2;
      _checkNow(
        _sipral,
        'sipral_stack_stream_opening',
        () => _sipral.stackStreamOpening(_handle, opening),
      );
    });
  }

  /// [entryPoint], and once more when its request was too large for a
  /// datagram: the stack refuses it with nothing sent and asks for a
  /// connection, so it is asked again once that is open or known not to be.
  Future<void> _asking(String operation, int Function() entryPoint) async {
    final status = retryingClockBehind(entryPoint);
    if (status != SipralStatus.notSent) {
      _check(_sipral, operation, status);
      return;
    }
    // the connection is asked for in one poll and attempted right after it
    _poll();
    await Future<void>(() {});
    await Future.wait(_openings.toList());
    _ensureOpen();
    _checkNow(_sipral, operation, entryPoint);
  }

  /// Answers `SipralEventKind.transportWanted`, one connection for each
  /// identity asked for at a destination, said with [_sayOpening] and
  /// checked against it; WS/WSS go over TCP/TLS. A failed connection is
  /// reported, which moves on the accounts of that identity alone; the stack
  /// asks again with the account's next REGISTER.
  Future<void> _openStream(_StreamTarget target, int protocol) async {
    final destination = target.destination;
    if (_closed ||
        _streamsOpening.contains(target) ||
        _streamTargets.containsValue(target)) {
      return;
    }
    final address = _parseAddress(destination);
    if (address == null) {
      return;
    }
    _streamsOpening.add(target);
    final id = _nextStream++;
    final tls =
        protocol == SipralTransport.tls || protocol == SipralTransport.wss;
    // one of the accounts the connection is for, whose pin is the one asked
    // for and whose certificate, the one the stack named by its tag, it
    // presents
    final account =
        _accounts.values
            .where(
              (one) =>
                  one.streamProtocol == protocol &&
                  one.registrarAddress == destination &&
                  (sipDomainOf(one.serverUri)?.toLowerCase() ?? '') ==
                      target.serverName &&
                  _pinDigits(one._tlsPin) == _pinDigits(target.pin) &&
                  (one.clientCertificate?._tag ?? '') == target.clientTag,
            )
            .firstOrNull;
    final certificate =
        tls ? (account?.clientCertificate ?? _clientCertificate) : null;
    Socket socket;
    // over TLS, read from the first moment, and what came kept for the stack
    StreamSubscription<Uint8List>? early;
    final held = <Uint8List>[];
    try {
      _sayOpening(id, target, protocol);
      final pinned = target.pin.isNotEmpty;
      // a certificate that cannot be presented now is refused here, before
      // anything reaches the server
      final context =
          certificate != null
              ? certificate._context(
                withTrustedRoots: !pinned,
                now: DateTime.now().toUtc(),
              )
              : pinned
              ? SecurityContext(withTrustedRoots: false)
              : null;
      final plain = await Socket.connect(
        address.$1,
        address.$2,
        timeout: const Duration(seconds: 5),
      );
      plain.setOption(SocketOption.tcpNoDelay, true);
      if (tls) {
        final began = DateTime.now();
        final name =
            _tlsServerName ??
            (target.serverName.isEmpty
                ? address.$1.address
                : target.serverName);
        final secured = await SecureSocket.secure(
          plain,
          host: name,
          // with a pin, no authority is trusted. The pin is checked below on
          // the leaf: this callback sees the failing chain certificate, so a
          // server sending the pinned one above its own leaf would pass here
          context: context,
          onBadCertificate: pinned ? (_) => true : null,
        );
        if (pinned) {
          final leaf = secured.peerCertificate;
          if (leaf == null || account == null || !_pinned(account, leaf)) {
            secured.destroy();
            throw const HandshakeException(
              'the server\'s certificate is not the one the account pins',
            );
          }
        }
        // Under TLS 1.3 the server's verdict on the client's certificate --
        // or on its having none -- comes a round trip after this end's
        // handshake. Something written meanwhile reaches a server that has
        // already refused, which resets the connection with it unread, and
        // the reset loses the alert that said why. So nothing is handed to
        // the stack to write on until twice the handshake's time has passed
        // quietly (at least 250 ms, at most 3 s): an alert in that time
        // fails the connection with its reason, and what arrived is kept
        // for the stack. Dart says neither which version was negotiated nor
        // whether the server asked for a certificate, so every TLS
        // connection waits.
        final quietMs = (2 * DateTime.now().difference(began).inMilliseconds)
            .clamp(250, 3000);
        Object? lost;
        var ended = false;
        final settled = Completer<void>();
        early = secured.listen(
          held.add,
          onError: (Object failed) {
            lost = failed;
            if (!settled.isCompleted) {
              settled.complete();
            }
          },
          onDone: () {
            ended = true;
            if (!settled.isCompleted) {
              settled.complete();
            }
          },
          cancelOnError: true,
        );
        await Future.any([
          settled.future,
          Future<void>.delayed(Duration(milliseconds: quietMs)),
        ]);
        if (lost != null || ended) {
          secured.destroy();
          throw lost ??
              const SocketException(
                'the server closed the connection just after the TLS handshake',
              );
        }
        socket = secured;
      } else {
        socket = plain;
      }
    } catch (refused) {
      _streamsOpening.remove(target);
      _sayNoStream(
        id,
        destination,
        tls,
        refused,
        presented: certificate != null,
      );
      _poll();
      return;
    }
    _streamsOpening.remove(target);
    if (_closed) {
      unawaited(early?.cancel());
      socket.destroy();
      return;
    }
    _streams[id] = socket;
    _streamTargets[id] = target;
    // a write that fails is reported here as well as to the listener below,
    // which is the one that acts on it
    unawaited(socket.done.then<void>((_) {}, onError: (Object _) {}));
    using((arena) {
      final local = _text(arena, _formatAddress(socket.address, socket.port));
      final remote = _text(arena, destination);
      _checkNow(
        _sipral,
        'sipral_stack_transport_bind',
        () => _sipral.stackTransportBind(
          _handle,
          id,
          protocol,
          local.$1,
          local.$2,
          remote.$1,
          remote.$2,
          nowMs(),
          ffi.nullptr,
        ),
      );
    });
    void received(Uint8List bytes) => _streamReceived(id, bytes);
    void ended() => _loseStream(id);
    // a TLS 1.3 server that takes longer than the quiet time above still
    // says what it made of the client's certificate here, and is told so
    void failed(Object failed) {
      final client =
          tls
              ? _clientCertificateFailure(
                failed,
                presented: certificate != null,
              )
              : null;
      if (client == null) {
        _loseStream(id);
      } else {
        _streams.remove(id)?.destroy();
        _streamTargets.remove(id);
        if (!_closed) {
          _sayNoStream(
            id,
            destination,
            tls,
            failed,
            presented: certificate != null,
          );
          _poll();
        }
      }
    }

    if (early == null) {
      socket.listen(
        received,
        onDone: ended,
        onError: failed,
        cancelOnError: true,
      );
    } else {
      early
        ..onData(received)
        ..onDone(ended)
        ..onError(failed);
      held.forEach(received);
    }
    _poll();
  }

  static bool _pinned(SipralAccount account, X509Certificate certificate) {
    try {
      return account.checkCertificate(certificate.der) != null;
    } on SipralException {
      return false;
    }
  }

  void _sayNoStream(
    int id,
    String destination,
    bool tls,
    Object refused, {
    bool presented = false,
  }) {
    final client =
        tls ? _clientCertificateFailure(refused, presented: presented) : null;
    final error = switch (refused) {
      _ClientCertificateUnusable() => SipralTransportError.other,
      _ when client != null => SipralTransportError.connectionReset,
      SocketException(osError: OSError(errorCode: 61 || 111)) =>
        SipralTransportError.connectionRefused,
      SocketException(message: final said) when said.contains('timed out') =>
        SipralTransportError.timedOut,
      HandshakeException() => SipralTransportError.connectionReset,
      _ => SipralTransportError.other,
    };
    using((arena) {
      final said = refused.toString().replaceAll(RegExp(r'[\x00-\x1f]'), ' ');
      final detail = _text(
        arena,
        '${tls ? 'TLS' : 'TCP'} to $destination failed: $said',
      );
      final failure = arena<SipralTransportFailure>();
      failure.ref
        ..size = ffi.sizeOf<SipralTransportFailure>()
        ..transport = id
        ..error = error
        ..tls =
            client ??
            (refused is HandshakeException
                ? SipralTlsFailure.untrusted
                : SipralTlsFailure.none)
        ..detail = detail.$1
        ..detailLen = min(detail.$2, Sipral.transportDetailBytes);
      retryingClockBehind(
        () => _sipral.stackTransportFailedWith(_handle, failure, nowMs()),
      );
    });
  }

  void _streamReceived(int id, Uint8List bytes) {
    if (_closed) {
      return;
    }
    using((arena) {
      final data = arena<ffi.Uint8>(max(1, bytes.length));
      data.asTypedList(bytes.length).setAll(0, bytes);
      final status = retryingClockBehind(
        () => _sipral.stackReceiveStream(
          _handle,
          id,
          data,
          bytes.length,
          nowMs(),
        ),
      );
      if (status != SipralStatus.ok) {
        // the framing is lost: the stack retired the transport itself
        _streams.remove(id)?.destroy();
        _streamTargets.remove(id);
      }
    });
    _poll();
  }

  /// The stack asks for a new connection after `sipral_stack_stream_closed`.
  void _loseStream(int id) {
    final socket = _streams.remove(id);
    _streamTargets.remove(id);
    if (socket == null || _closed) {
      return;
    }
    socket.destroy();
    retryingClockBehind(() => _sipral.stackStreamClosed(_handle, id, nowMs()));
    _poll();
  }

  /// Place a call from [account] to [target]. The media socket is bound on
  /// [mediaHost] (by default the route toward [destination] or the account's
  /// server) before the INVITE goes out. [destination] overrides the
  /// registrar address as next hop. [codecs] (`'PCMA,PCMU'`) replaces the
  /// stack's offer and order. [followRedirects] follows a 3xx's targets (RFC
  /// 3261 §8.1.3.4); otherwise a 3xx ends the call with its status.
  ///
  /// [caller] is the URI this call's `From` names in place of the account's
  /// address of record, for a carrier that reads the calling number from
  /// `From` alone. [privacy] is this call's `Sipral.privacy*` bits in place of
  /// the account's: `Sipral.privacyId` withholds the number, `0` shows it
  /// from an account that withholds it, null keeps the account's.
  ///
  /// [video] offers video beside the audio, on a pair of sockets of its own;
  /// what becomes of it is on [SipralCall.videoChanges].
  Future<SipralCall> placeCall(
    SipralAccount account,
    String target, {
    String? mediaHost,
    String? destination,
    String? codecs,
    bool followRedirects = false,
    String? caller,
    int? privacy,
    SipralVideoOptions? video,
  }) async {
    _ensureOpen();
    final host = _mediaHost(mediaHost, account, destination);
    final media = await RawDatagramSocket.bind(host, 0);
    final mediaAddress = _formatAddress(media.address, media.port);
    final sockets = await _videoBeside(media, video, host);
    final int handle;
    try {
      handle = await using((arena) async {
        final config = arena<SipralCallConfig>();
        final targetText = _text(arena, target);
        final mediaText = _text(arena, mediaAddress);
        final destinationText = _text(arena, destination);
        final codecsText = _text(arena, codecs);
        final callerText = _text(arena, caller);
        config.ref
          ..size = ffi.sizeOf<SipralCallConfig>()
          ..target = targetText.$1
          ..targetLen = targetText.$2
          ..mediaAddress = mediaText.$1
          ..mediaAddressLen = mediaText.$2
          ..destination = destinationText.$1
          ..destinationLen = destinationText.$2
          ..codecs = codecsText.$1
          ..codecsLen = codecsText.$2
          ..followRedirects = followRedirects ? 1 : 0
          ..caller = callerText.$1
          ..callerLen = callerText.$2
          // zero is the account's to the library; a call shown says so
          ..privacy = privacy == 0 ? Sipral.privacyNone : (privacy ?? 0);
        final out = arena<SipralHandle>();
        if (video != null && sockets != null) {
          final filmed = video._config(arena, sockets.address);
          await _asking(
            'sipral_call_place_with_video',
            () => _sipral.callPlaceWithVideo(
              _handle,
              account.handle,
              config,
              filmed,
              out,
              nowMs(),
            ),
          );
          return out.value;
        }
        await _asking(
          'sipral_call_place',
          () =>
              _sipral.callPlace(_handle, account.handle, config, out, nowMs()),
        );
        return out.value;
      });
    } catch (_) {
      media.close();
      if (sockets != null) {
        _videos.drop(sockets);
      }
      rethrow;
    }
    final call = SipralCall._(
      this,
      handle,
      media,
      mediaAddress,
      incoming: false,
      videoSockets: sockets,
    );
    _calls[handle] = call;
    _poll();
    return call;
  }

  /// The sockets [video] asks for, opened beside a call's audio.
  Future<_VideoSockets?> _videoBeside(
    RawDatagramSocket media,
    SipralVideoOptions? video,
    String host,
  ) async {
    if (video == null) {
      return null;
    }
    try {
      return await _videos.open(video.host ?? host, video.port);
    } catch (_) {
      media.close();
      rethrow;
    }
  }

  /// `sipral_call_offers_video`: whether the `SipralEventKind.incomingCall`
  /// [incoming] offers video, before it is answered.
  bool offersVideo(SipralStackEvent incoming) => _offersVideo(incoming.call);

  bool _offersVideo(int call) => using((arena) {
    final offers = arena<ffi.Uint32>();
    _checkNow(
      _sipral,
      'sipral_call_offers_video',
      () => _sipral.callOffersVideo(_handle, call, offers),
    );
    return offers.value != 0;
  });

  /// Answer the `SipralEventKind.incomingCall` [incoming], with a media
  /// socket bound on [mediaHost] (by default the route toward the account's
  /// server). [codecs] (`'PCMA,PCMU'`) chooses which codecs the call takes,
  /// not their order: an answer keeps the offer's order (RFC 3264 §6.1).
  /// [video] takes the video the call offers ([offersVideo]), which is refused
  /// without it.
  Future<SipralCall> answerCall(
    SipralStackEvent incoming, {
    String? mediaHost,
    String? codecs,
    SipralVideoOptions? video,
  }) async {
    _ensureOpen();
    if (incoming.kind != SipralEventKind.incomingCall) {
      throw ArgumentError.value(
        incoming,
        'incoming',
        'is not an incoming call',
      );
    }
    final host = _mediaHost(mediaHost, _accounts[incoming.account], null);
    final media = await RawDatagramSocket.bind(host, 0);
    final mediaAddress = _formatAddress(media.address, media.port);
    final sockets = await _videoBeside(media, video, host);
    final call = SipralCall._(
      this,
      incoming.call,
      media,
      mediaAddress,
      incoming: true,
      videoSockets: sockets,
    );
    _calls[incoming.call] = call;
    try {
      await using((arena) async {
        final text = _text(arena, mediaAddress);
        if (codecs != null || video != null) {
          final codecsText = _text(arena, codecs);
          final config = arena<SipralCallConfig>();
          config.ref
            ..size = ffi.sizeOf<SipralCallConfig>()
            ..mediaAddress = text.$1
            ..mediaAddressLen = text.$2
            ..codecs = codecsText.$1
            ..codecsLen = codecsText.$2;
          if (video != null && sockets != null) {
            final filmed = video._config(arena, sockets.address);
            await _asking(
              'sipral_call_answer_with_video',
              () => _sipral.callAnswerWithVideo(
                _handle,
                incoming.call,
                config,
                filmed,
                nowMs(),
              ),
            );
            return;
          }
          await _asking(
            'sipral_call_answer_with',
            () =>
                _sipral.callAnswerWith(_handle, incoming.call, config, nowMs()),
          );
          return;
        }
        await _asking(
          'sipral_call_answer_media',
          () => _sipral.callAnswerMedia(
            _handle,
            incoming.call,
            text.$1,
            text.$2,
            nowMs(),
          ),
        );
      });
    } catch (_) {
      _calls.remove(incoming.call);
      media.close();
      if (sockets != null) {
        _videos.drop(sockets);
      }
      rethrow;
    }
    _poll();
    return call;
  }

  /// Say the `SipralEventKind.incomingCall` [incoming] is ringing: 180
  /// Ringing, once the call is shown to the person it is for (RFC 3261
  /// §13.3.1.1), so the caller hears ringback until [answerCall].
  void ringCall(SipralStackEvent incoming) {
    _ensureOpen();
    _checkNow(
      _sipral,
      'sipral_call_ring',
      () => _sipral.callRing(_handle, incoming.call, ffi.nullptr, 0, nowMs()),
    );
    _poll();
  }

  /// Refuse the `SipralEventKind.incomingCall` [incoming] with [code].
  void rejectCall(SipralStackEvent incoming, {int code = 486}) {
    _ensureOpen();
    _checkNow(
      _sipral,
      'sipral_call_reject',
      () => _sipral.callReject(_handle, incoming.call, code, nowMs()),
    );
    _poll();
  }

  /// Hang up live calls, wait briefly for the BYEs to go out, then destroy
  /// the stack and close every socket. Idempotent: a close asked for while
  /// one is under way is that one.
  Future<void> close() => _closing ??= _close();

  /// The close under way or done, once one was asked for.
  Future<void>? _closing;

  Future<void> _close() async {
    if (_closed) {
      return;
    }
    final open = _calls.values.toList();
    var hungUp = false;
    for (final call in open) {
      if (!call.ended) {
        try {
          call.hangup();
          hungUp = true;
        } on SipralException {
          // already on its way down
        }
      }
    }
    if (hungUp) {
      await Future<void>.delayed(const Duration(milliseconds: 200));
    }
    for (final call in open) {
      call.close();
    }
    _closed = true;
    _ticker?.cancel();
    await _reading?.cancel();
    // a copy: a socket's own done or error handler, which destroy() may run
    // at once, takes it out of the map this loop would still be reading
    for (final socket in List.of(_streams.values)) {
      socket.destroy();
    }
    _streams.clear();
    _streamTargets.clear();
    _sipral.stackDestroy(_handle);
    _socket.close();
    _callback.close();
    for (final hook in _hookCallbacks) {
      hook.close();
    }
    _hookCallbacks.clear();
    _release();
    await _events.close();
  }

  void _release() {
    calloc
      ..free(_received)
      ..free(_from)
      ..free(_result)
      ..free(_transmit)
      ..free(_transmitData)
      ..free(_transmitTo)
      ..free(_farewellCall);
    _farewell.free();
    _videos.release();
  }

  void _ensureOpen() {
    if (_closed) {
      throw StateError('sipral: the stack is closed');
    }
  }

  void _readSignalling() {
    while (!_closed) {
      final datagram = _socket.receive();
      if (datagram == null) {
        break;
      }
      final length = min(datagram.data.length, _packetBytes);
      _received.asTypedList(length).setAll(0, datagram.data.take(length));
      final from = utf8.encode(_formatAddress(datagram.address, datagram.port));
      _from.asTypedList(from.length).setAll(0, from);
      retryingClockBehind(
        () => _sipral.stackReceiveDatagram(
          _handle,
          Sipral.transportMain,
          _received,
          length,
          _from.cast(),
          from.length,
          ffi.nullptr,
          0,
          nowMs(),
        ),
      );
    }
    _poll();
  }

  void _poll() {
    if (_closed) {
      return;
    }
    _videos.beforePoll();
    _result.ref.size = ffi.sizeOf<SipralPollResult>();
    if (_sipral.stackPoll(_handle, nowMs(), _result) != SipralStatus.ok) {
      return;
    }
    _drainTransmit();
    _drainFarewells();
    _videos.afterPoll();
  }

  void _drainTransmit() {
    while (!_closed) {
      _transmit.ref
        ..size = ffi.sizeOf<SipralTransmit>()
        ..data = _transmitData
        ..capacity = _packetBytes
        ..destination = _transmitTo.cast()
        ..destinationCapacity = _addressBytes
        ..source = ffi.nullptr
        ..sourceCapacity = 0;
      if (_sipral.stackPollTransmit(_handle, _transmit) != SipralStatus.ok ||
          _transmit.ref.len == 0) {
        return;
      }
      final stream = _streams[_transmit.ref.transport];
      if (stream != null) {
        stream.add(
          Uint8List.fromList(_transmitData.asTypedList(_transmit.ref.len)),
        );
        continue;
      }
      final to = _parseAddress(
        _decode(_transmitTo, _transmit.ref.destinationLen),
      );
      if (to != null) {
        _socket.send(
          Uint8List.fromList(_transmitData.asTypedList(_transmit.ref.len)),
          to.$1,
          to.$2,
        );
      }
    }
  }

  /// An ended call's RTCP BYE, sent from its own socket while still open.
  void _drainFarewells() {
    while (!_closed) {
      _farewell.prepare();
      if (_sipral.stackPollFarewell(_handle, _farewellCall, _farewell.packet) !=
              SipralStatus.ok ||
          _farewell.packet.ref.len == 0) {
        return;
      }
      _calls[_farewellCall.value]?._sendPacket(_farewell);
    }
  }

  void _onEvent(ffi.Pointer<SipralEvent> raw, ffi.Pointer<ffi.Void> userData) {
    try {
      onRawEvent?.call(raw.ref);
    } catch (error, trace) {
      _report(error, trace);
    }
    try {
      final event = SipralStackEvent._read(raw.ref);
      final call = _calls[event.call];
      if (call != null && event.kind == SipralEventKind.callEnded) {
        _drainFarewells();
      }
      call?._deliver(event);
      _accounts[event.account]?._deliver(event);
      final name = event.lookupName;
      if (event.kind == SipralEventKind.lookupWanted && name != null) {
        // nothing may call back into the stack from inside its callback
        unawaited(_lookUp(event.account, name, event.lookupRecord ?? 0));
      }
      // the stack retired a connection itself, as one whose server stopped
      // answering its keep-alive pings: the socket goes too, before the
      // stack's next ask for the same server finds it still held. The stack
      // is not told again; it knows. One this layer reported itself is no
      // longer held, so nothing happens for it
      final retired = event.transport;
      if (event.kind == SipralEventKind.transportFailed && retired != null) {
        _streamTargets.remove(retired);
        _streams.remove(retired)?.destroy();
      }
      if (event.kind == SipralEventKind.transportWanted) {
        final wanted = raw.ref.payload.transportWanted;
        final destination =
            wanted.destination == ffi.nullptr
                ? null
                : _decode(wanted.destination.cast(), wanted.destinationLen);
        // one connection for each identity asked for: an account's own, or
        // that of a request that outgrew a datagram
        if (destination != null) {
          final protocol = wanted.protocol;
          final _StreamTarget target = (
            destination: destination,
            serverName: _decode(wanted.serverName.cast(), wanted.serverNameLen),
            pin: _decode(wanted.tlsPinSha256.cast(), wanted.tlsPinSha256Len),
            clientTag: _decode(
              wanted.tlsClientTag.cast(),
              wanted.tlsClientTagLen,
            ),
          );
          Timer.run(() {
            late final Future<void> opening;
            opening = _openStream(
              target,
              protocol,
            ).whenComplete(() => _openings.remove(opening));
            _openings.add(opening);
          });
        }
      }
      final targets = event.locatedTargets;
      if (event.kind == SipralEventKind.located && targets != null) {
        final first = targets.split(',').first;
        Timer.run(() {
          try {
            _located(event.account, first);
          } catch (error, trace) {
            _report(error, trace);
          }
        });
      }
      if (!_events.isClosed) {
        _events.add(event);
      }
    } catch (error, trace) {
      _report(error, trace);
    }
  }

  void _forget(SipralCall call) {
    _calls.remove(call.handle);
  }
}

/// What a [SipralStack.setMessageHook] hook answers for one message.
final class SipralMessageVerdict {
  const SipralMessageVerdict._(this._answer, this._replacement);

  /// The message goes on as it is.
  static const SipralMessageVerdict keep = SipralMessageVerdict._(
    Sipral.hookKeep,
    null,
  );

  /// The message is not sent, or not read. A transaction whose message is
  /// dropped retransmits and times out as if it were lost.
  static const SipralMessageVerdict drop = SipralMessageVerdict._(
    Sipral.hookDrop,
    null,
  );

  /// [message] goes in the message's place, from its start line to the end
  /// of its body; `Content-Length` must match the body.
  factory SipralMessageVerdict.replace(List<int> message) =>
      SipralMessageVerdict._(Sipral.hookReplace, Uint8List.fromList(message));

  final int _answer;
  final Uint8List? _replacement;

  /// The bytes of a [SipralMessageVerdict.replace], null otherwise.
  Uint8List? get replacement => _replacement;
}
