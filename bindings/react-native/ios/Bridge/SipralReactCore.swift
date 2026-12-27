// SPDX-License-Identifier: AGPL-3.0-only OR LicenseRef-Sipral-Commercial
// Copyright (c) 2026 Sipral
//
// The iOS module's logic without React Native: one SipralStack, accounts
// and calls keyed by JavaScript's handles, events flattened to the spec's
// NativeEvent. Testable on macOS against real stacks.

import Foundation
import Sipral

/// A refusal JavaScript receives as `SipralError.code`: a status's name, or
/// one of this layer's.
public struct SipralRefusal: Error, Equatable {
    public let code: String
    public let message: String

    public init(_ code: String, _ message: String) {
        self.code = code
        self.message = message
    }
}

/// What `open` takes, the fields of the spec's NativeOpenOptions.
public struct SipralOpenOptions {
    /// Nil for the route toward the server, the Swift layer's default.
    public var bindHost: String?
    public var bindPort: UInt16 = 0
    public var userAgent: String?
    public var codecs: String?
    public var signalling = "udp"
    public var signallingServer: String?
    public var stunServer: String?
    public var manualAudio = false
    /// A `SipralSrtp` case's name: "offered", "bestEffort"...
    public var srtp: String?
    /// Suite names, comma-separated.
    public var srtpSuites: String?
    public var pathMtu: UInt32 = 0
    public var datagramWithoutStreamBytes: UInt32 = 0
    /// The pseudonym salt, as hexadecimal.
    public var pseudonymSalt: String?
    public var diagnosticTrace: Bool?
    /// The fingerprint of the one certificate a TLS connection trusts.
    public var tlsPin: String?
    /// False opens the devices past the platform's echo cancellation.
    public var systemEchoCancellation: Bool?
    /// What a party this end holds is sent: "silence" or "application";
    /// nil for silence.
    public var heldAudio: String?
    /// The most calls held at once, 0 for 128.
    public var maxDialogs: UInt32 = 0
    /// The most requests from other ends worked on at once, 0 for 256.
    public var maxServerTransactions: UInt32 = 0

    public init(bindHost: String? = nil) {
        self.bindHost = bindHost
    }

    /// Read out of what JavaScript handed over; a member left out is the default.
    public init(_ options: [String: Any]) {
        bindHost = (options["bindHost"] as? String).flatMap { $0.isEmpty ? nil : $0 }
        bindPort = UInt16(clamping: (options["bindPort"] as? NSNumber)?.intValue ?? 0)
        userAgent = options["userAgent"] as? String
        codecs = options["codecs"] as? String
        signalling = options["signalling"] as? String ?? "udp"
        signallingServer = options["signallingServer"] as? String
        stunServer = options["stunServer"] as? String
        manualAudio = (options["manualAudio"] as? NSNumber)?.boolValue ?? false
        srtp = options["srtp"] as? String
        srtpSuites = options["srtpSuites"] as? String
        pathMtu = UInt32(clamping: (options["pathMtu"] as? NSNumber)?.intValue ?? 0)
        datagramWithoutStreamBytes = UInt32(clamping: (options["datagramWithoutStreamBytes"] as? NSNumber)?.intValue ?? 0)
        pseudonymSalt = options["pseudonymSalt"] as? String
        diagnosticTrace = (options["diagnosticTrace"] as? NSNumber)?.boolValue
        tlsPin = options["tlsPin"] as? String
        systemEchoCancellation = (options["systemEchoCancellation"] as? NSNumber)?.boolValue
        heldAudio = options["heldAudio"] as? String
        maxDialogs = UInt32(clamping: (options["maxDialogs"] as? NSNumber)?.int64Value ?? 0)
        maxServerTransactions = UInt32(clamping: (options["maxServerTransactions"] as? NSNumber)?.int64Value ?? 0)
    }
}

/// What `addAccount` takes, the fields of NativeAccountOptions.
public struct SipralAccountOptions {
    public var aor: String
    /// Nil for an account whose server is `serverUri`.
    public var registrarAddress: String?
    public var serverUri: String?
    public var serverNaptr = false
    public var keepaliveMs: UInt64 = 0
    public var registrar: String?
    public var contact: String?
    public var displayName: String?
    public var authUser: String?
    public var authPassword: String?
    public var expiresSeconds: UInt64 = 0
    /// "tcp", "tls", "ws" or "wss": a connection of the account's own to its server.
    public var streamProtocol: String?
    /// The fingerprint, as bare hexadecimal, of the one certificate that
    /// connection trusts.
    public var tlsPin: String?
    /// The realms the password answers, one per line.
    public var realms: String?
    /// The `Host` of a WebSocket account's handshake.
    public var websocketHost: String?
    /// The resource a WebSocket account's handshake asks for.
    public var websocketResource: String?
    /// A PBX WebRTC line: DTLS-SRTP on UDP/TLS/RTP/SAVPF, ICE and BUNDLE.
    public var webrtc = false
    /// The `+sip.instance` URN on the `Contact` of every REGISTER.
    public var instanceId: String?
    /// Header fields for every REGISTER, one `name:value` per line.
    public var headers: String?
    /// Take a `message-summary` NOTIFY no subscription asked for, from the
    /// account's server.
    public var unsolicitedMwi = false
    /// The longest, in seconds, a failed subscription of the account waits
    /// before trying again; zero for RFC 5626's 1800.
    public var subscriptionRetryMaxSeconds: UInt32 = 0
    /// The same for the account's registration.
    public var registrationRetryMaxSeconds: UInt32 = 0

    public init(aor: String, registrarAddress: String? = nil, serverUri: String? = nil) {
        self.aor = aor
        self.registrarAddress = registrarAddress
        self.serverUri = serverUri
    }

    public init(_ options: [String: Any]) {
        aor = options["aor"] as? String ?? ""
        registrarAddress = options["registrarAddress"] as? String
        serverUri = options["serverUri"] as? String
        serverNaptr = (options["serverNaptr"] as? NSNumber)?.boolValue ?? false
        keepaliveMs = UInt64(max(0, (options["keepaliveMs"] as? NSNumber)?.doubleValue ?? 0))
        registrar = options["registrar"] as? String
        contact = options["contact"] as? String
        displayName = options["displayName"] as? String
        authUser = options["authUser"] as? String
        authPassword = options["authPassword"] as? String
        expiresSeconds = UInt64(max(0, (options["expiresSeconds"] as? NSNumber)?.doubleValue ?? 0))
        streamProtocol = options["streamProtocol"] as? String
        tlsPin = options["tlsPin"] as? String
        realms = options["realms"] as? String
        websocketHost = options["websocketHost"] as? String
        websocketResource = options["websocketResource"] as? String
        webrtc = (options["webrtc"] as? NSNumber)?.boolValue ?? false
        instanceId = options["instanceId"] as? String
        headers = options["headers"] as? String
        unsolicitedMwi = (options["unsolicitedMwi"] as? NSNumber)?.boolValue ?? false
        subscriptionRetryMaxSeconds = Self.seconds(options["subscriptionRetryMaxSeconds"])
        registrationRetryMaxSeconds = Self.seconds(options["registrationRetryMaxSeconds"])
    }

    /// A count of seconds as JavaScript's number carries it, zero when left out.
    private static func seconds(_ given: Any?) -> UInt32 {
        UInt32(min(Double(UInt32.max), max(0, (given as? NSNumber)?.doubleValue ?? 0)))
    }

    /// The header fields, split at each line and at the first colon of each.
    var headerFields: [SipralHeader] {
        (headers ?? "").split(separator: "\n").map { (line: Substring) -> SipralHeader in
            guard let colon = line.firstIndex(of: ":") else {
                return SipralHeader(name: String(line), value: "")
            }
            return SipralHeader(name: String(line[..<colon]), value: String(line[line.index(after: colon)...]))
        }
    }
}

/// Where the application says who carries its calls' pictures: its own Swift,
/// with the camera and its encoder, the decoder and the view. Pictures never
/// cross into JavaScript, which only places, answers and changes the video.
public enum SipralReactVideo {
    /// A call, by the handle JavaScript knows as its `id`, has this video from
    /// now on, or none when nil. Give it a receiver here
    /// (`CallVideo.setReceiver`) for its pictures and what the encoder is
    /// asked, and frames with `CallVideo.sendFrame`, H.264 as VideoToolbox
    /// writes it (`.lengthPrefixed`). On a thread of the module's, which
    /// waits.
    public typealias Hook = @Sendable (_ call: String, _ video: CallVideo?) -> Void

    private static let lock = NSLock()
    nonisolated(unsafe) private static var held: Hook?

    /// Set before a call is placed or answered with video, which is refused
    /// until then.
    public static var hook: Hook? {
        get { lock.withLock { held } }
        set { lock.withLock { held = newValue } }
    }
}

/// One stack and what hangs off it. `emit` is called with each event,
/// flattened, on the task that reads the stack's events.
///
/// `audio` decides who runs the calls' audio: `deviceAudio` on a phone,
/// `.application` in a test that has no devices. `video` is who carries the
/// calls' pictures.
public final class SipralReactCore: @unchecked Sendable {
    private let emit: @Sendable ([String: Any]) -> Void
    private let audio: (Bool) throws -> AudioMode
    private let video: @Sendable () -> SipralReactVideo.Hook?
    private let lock = NSRecursiveLock()
    private var stack: SipralStack?
    private var reader: Task<Void, Never>?
    /// Where every call's media is bound: what JavaScript named, or nil for
    /// the route toward the far end the Swift layer picks.
    private var mediaHost: String?
    private var accounts: [String: Account] = [:]
    private var calls: [String: Call] = [:]
    private var arrived: [String: SipralEvent] = [:]
    private var transfers: [String: SipralEvent] = [:]
    /// Each mailbox subscription, and the account it is of: the library
    /// names only the subscription on what one brings.
    private var mailboxes: [String: (subscription: SipralSubscription, account: String)] = [:]
    /// What the message hook does: changed under `lock`, then the hook
    /// installed again with a copy, so it reads nothing shared while the
    /// stack is locked around it.
    private var messageRules: [SipralMessageRule] = []
    private var watchingMessages = false
    /// Where a message seen is handed to `emit`, off the stack's lock.
    private let seen = DispatchQueue(label: "org.sipral.reactnative.messages")

    public init(
        emit: @escaping @Sendable ([String: Any]) -> Void,
        audio: @escaping (Bool) throws -> AudioMode = SipralReactCore.deviceAudio,
        video: @escaping @Sendable () -> SipralReactVideo.Hook? = { SipralReactVideo.hook }
    ) {
        self.emit = emit
        self.video = video
        self.audio = audio
    }

    /// Open the stack; the address it signals from comes back.
    public func open(_ options: SipralOpenOptions) throws -> String {
        try guarded {
            try locked {
                if stack != nil {
                    throw SipralRefusal("wrongState", "a client is already open; close it first")
                }
                let signalling: SipralTransport
                switch options.signalling {
                case "udp": signalling = .udp
                case "tcp": signalling = .tcp
                case "tls": signalling = .tls
                default: throw SipralRefusal("invalidArgument", "signalling is udp, tcp or tls, not \(options.signalling)")
                }
                var srtp: SipralSrtp?
                if let named = options.srtp {
                    guard let found = Self.srtpCases.first(where: { String(describing: $0) == named }) else {
                        throw SipralRefusal("invalidArgument", "srtp is no SRTP policy: \(named)")
                    }
                    srtp = found
                }
                var trust = TLSTrust.platform
                if let pin = options.tlsPin {
                    trust = try TLSTrust.pinned(pin)
                }
                let heldAudio: SipralHeldAudio
                switch options.heldAudio {
                case nil: heldAudio = .default
                case "silence": heldAudio = .silence
                case "application": heldAudio = .application
                case let other?: throw SipralRefusal("invalidArgument", "heldAudio is silence or application, not \(other)")
                }
                let opened = try SipralStack(
                    audio: try audio(options.manualAudio),
                    bindHost: options.bindHost,
                    bindPort: options.bindPort,
                    userAgent: options.userAgent,
                    codecs: options.codecs,
                    srtp: srtp,
                    stunServer: options.stunServer,
                    maxDialogs: options.maxDialogs,
                    maxServerTransactions: options.maxServerTransactions,
                    signalling: signalling,
                    signallingServer: options.signallingServer,
                    tlsTrust: trust,
                    srtpSuites: options.srtpSuites.map { $0.split(separator: ",").map(String.init) } ?? [],
                    pathMtu: options.pathMtu,
                    datagramWithoutStreamBytes: options.datagramWithoutStreamBytes,
                    pseudonymSalt: try options.pseudonymSalt.map(Self.bytes(hex:)),
                    diagnosticTrace: options.diagnosticTrace,
                    systemEchoCancellation: options.systemEchoCancellation,
                    heldAudio: heldAudio
                )
                let events = opened.events()
                reader = Task { [weak self] in
                    for await event in events {
                        self?.deliver(event)
                    }
                }
                stack = opened
                mediaHost = options.bindHost
                return opened.bindAddress
            }
        }
    }

    public func close() {
        let closing: SipralStack? = locked {
            let was = stack
            stack = nil
            reader?.cancel()
            reader = nil
            calls.values.forEach { $0.close() }
            calls.removeAll()
            accounts.removeAll()
            arrived.removeAll()
            transfers.removeAll()
            mailboxes.removeAll()
            messageRules = []
            watchingMessages = false
            return was
        }
        closing?.close()
    }

    /// The message rules, as `setMessageRules` crosses them, in place of the
    /// ones before.
    public func setMessageRules(_ text: String) throws {
        try guarded {
            let rules = try SipralMessageRule.parse(text)
            try installMessageHook { messageRules = rules }
        }
    }

    /// Whether every message is emitted as a `messageSeen` event.
    public func watchMessages(_ on: Bool) throws {
        try guarded { try installMessageHook { watchingMessages = on } }
    }

    /// Make `change`, then give the stack the hook the rules and the watch
    /// now call for, or none.
    private func installMessageHook(after change: () -> Void) throws {
        let (stack, rules, watching) = try locked {
            let stack = try open()
            change()
            return (stack, messageRules, watchingMessages)
        }
        if rules.isEmpty && !watching {
            try stack.setMessageHook(nil)
            return
        }
        let emit = self.emit
        let seen = self.seen
        try stack.setMessageHook { outgoing, message, remote in
            let changed = SipralMessageRule.apply(rules, outgoing: outgoing, to: message)
            if watching {
                let text = String(decoding: changed ?? message, as: UTF8.self)
                seen.async {
                    emit([
                        "kind": "messageSeen", "kindName": "message seen", "account": "", "call": "",
                        "outgoing": outgoing, "message": text, "remote": remote,
                    ])
                }
            }
            return changed.map { .replace($0) } ?? .keep
        }
    }

    public func addAccount(_ options: SipralAccountOptions) throws -> String {
        try guarded {
            var stream: SipralTransport?
            switch options.streamProtocol {
            case nil: stream = nil
            case "tcp": stream = .tcp
            case "tls": stream = .tls
            case "ws": stream = .ws
            case "wss": stream = .wss
            case let other?: throw SipralRefusal("invalidArgument", "streamProtocol is tcp, tls, ws or wss, not \(other)")
            }
            let account = try open().addAccount(
                aor: options.aor,
                registrarAddress: options.registrarAddress,
                serverUri: options.serverUri,
                serverNaptr: options.serverNaptr,
                keepaliveMs: options.keepaliveMs,
                tlsPin: options.tlsPin,
                streamProtocol: stream,
                websocketHost: options.websocketHost,
                websocketResource: options.websocketResource,
                registrar: options.registrar,
                contact: options.contact,
                displayName: options.displayName,
                authUser: options.authUser,
                authPassword: options.authPassword,
                instanceId: options.instanceId,
                expiresSeconds: options.expiresSeconds,
                headers: options.headerFields,
                realms: options.realms.map { $0.split(separator: "\n").map(String.init) } ?? [],
                security: AccountSecurity(webrtc: options.webrtc),
                unsolicitedMwi: options.unsolicitedMwi,
                subscriptionRetryMaxSeconds: options.subscriptionRetryMaxSeconds,
                registrationRetryMaxSeconds: options.registrationRetryMaxSeconds
            )
            let id = String(account.handle)
            locked { accounts[id] = account }
            return id
        }
    }

    public func register(_ account: String) throws {
        try guarded { try accountOf(account).register() }
    }

    public func unregister(_ account: String) throws {
        try guarded { try accountOf(account).unregister() }
    }

    /// The OAuth 2.0 access token the account's server asked for (RFC
    /// 8898); an empty one takes it away.
    public func setAccessToken(_ account: String, token: String) throws {
        try guarded { try accountOf(account).setAccessToken(token.isEmpty ? nil : token) }
    }

    public func removeAccount(_ account: String) throws {
        try guarded {
            try accountOf(account).remove()
            locked {
                accounts.removeValue(forKey: account)
                mailboxes = mailboxes.filter { $0.value.account != account }
            }
        }
    }

    /// `account`'s `message-summary` subscription (RFC 3842) to `target`;
    /// its handle comes back. It is kept before the stack's events are read
    /// again, so the first NOTIFY finds the account it is of.
    public func subscribeMailbox(
        _ account: String, target: String, expiresSeconds: UInt32 = 0, destination: String? = nil
    ) throws -> String {
        try guarded {
            let line = try accountOf(account)
            return try locked {
                let made = try line.subscribe(
                    to: target, package: "message-summary", expiresSeconds: expiresSeconds, destination: destination
                )
                let id = String(made.handle)
                mailboxes[id] = (made, account)
                return id
            }
        }
    }

    /// Unsubscribe (`Expires: 0`); the handle goes after the notifier's last
    /// NOTIFY, which may still report the mailbox.
    public func endSubscription(_ subscription: String) throws {
        try guarded {
            guard let kept = locked({ mailboxes[subscription] }) else {
                throw SipralRefusal("invalidHandle", "no subscription \(subscription)")
            }
            try kept.subscription.end()
        }
    }

    public func placeCall(
        _ account: String, _ target: String, destination: String?, codecs: String?, followRedirects: Bool = false,
        video: VideoOptions? = nil
    ) throws -> String {
        try guarded {
            try carried(video)
            return keep(try open().placeCall(
                account: try accountOf(account), target: target, mediaHost: mediaHost,
                destination: destination, codecs: codecs, followRedirects: followRedirects, video: video
            ))
        }
    }

    public func answer(_ call: String, codecs: String? = nil, video: VideoOptions? = nil) throws {
        try guarded {
            try carried(video)
            let event = try take(call, from: \.arrived, "call \(call) is not waiting to be answered")
            do {
                _ = keep(try open().answerCall(event, mediaHost: mediaHost, codecs: codecs, video: video))
            } catch {
                locked { arrived[call] = event }
                throw error
            }
        }
    }

    /// 180 Ringing for a call that arrived and waits to be answered.
    public func ring(_ call: String) throws {
        try guarded {
            guard let event = locked({ arrived[call] }) else {
                throw SipralRefusal("wrongState", "call \(call) is not waiting to be answered")
            }
            try open().ringCall(event)
        }
    }

    public func reject(_ call: String, code: Int) throws {
        try guarded {
            let event = try take(call, from: \.arrived, "call \(call) is not waiting to be answered")
            do {
                try open().rejectCall(event, code: UInt32(clamping: code))
            } catch {
                locked { arrived[call] = event }
                throw error
            }
        }
    }

    /// A call answered or placed is hung up; one still ringing here is turned away, 486.
    public func hangup(_ call: String) throws {
        try guarded {
            if let kept = locked({ calls[call] }) {
                try kept.hangup()
            } else if let event = locked({ arrived.removeValue(forKey: call) }) {
                try open().rejectCall(event)
            } else {
                throw SipralRefusal("invalidHandle", "no call \(call)")
            }
        }
    }

    public func hold(_ call: String) throws {
        try guarded { try callOf(call).hold() }
    }

    public func resume(_ call: String) throws {
        try guarded { try callOf(call).resume() }
    }

    public func transfer(_ call: String, to target: String) throws {
        try guarded { try callOf(call).transfer(to: target) }
    }

    /// Take the transfer the far end of `call` asked for; the call placed to
    /// its target comes back.
    public func acceptTransfer(_ call: String) throws -> String {
        try guarded {
            let event = try take(call, from: \.transfers, "the far end of call \(call) asked for no transfer")
            do {
                return keep(try open().acceptReferral(event, mediaHost: mediaHost))
            } catch {
                locked { transfers[call] = event }
                throw error
            }
        }
    }

    public func rejectTransfer(_ call: String, code: Int) throws {
        try guarded {
            let event = try take(call, from: \.transfers, "the far end of call \(call) asked for no transfer")
            try open().rejectReferral(event, code: UInt32(clamping: code))
        }
    }

    public func sendDtmf(_ call: String, _ digits: String) throws {
        try guarded { try callOf(call).sendDtmf(digits) }
    }

    /// Whether the call, arrived or running, was last offered video.
    public func offersVideo(_ call: String) throws -> Bool {
        try guarded {
            if let event = locked({ arrived[call] }) {
                return try open().offersVideo(event)
            }
            return try callOf(call).offersVideo()
        }
    }

    public func addVideo(_ call: String, _ options: VideoOptions) throws {
        try guarded {
            try carried(options)
            try callOf(call).addVideo(options)
        }
    }

    public func removeVideo(_ call: String) throws {
        try guarded { try callOf(call).removeVideo() }
    }

    public func directVideo(_ call: String, _ direction: String) throws {
        try guarded { try callOf(call).setVideoDirection(try Self.videoDirection(direction)) }
    }

    /// What the call's video runs with, as the spec's NativeCallVideo.
    public func callVideo(_ call: String) throws -> [String: Any] {
        try guarded {
            let info = try videoOf(call).info()
            var read: [String: Any] = [
                "codec": String(describing: info.codec),
                "direction": String(describing: info.direction),
                "sending": info.sending,
                "encrypted": info.encrypted,
            ]
            info.roundTripUs.map { read["roundTripMs"] = Double($0) / 1000 }
            return read
        }
    }

    /// What it has counted, as the spec's NativeVideoStatistics.
    public func videoStatistics(_ call: String) throws -> [String: Any] {
        try guarded {
            let counted = try videoOf(call).statistics()
            var read: [String: Any] = [
                "packetsSent": Double(counted.packetsSent),
                "bytesSent": Double(counted.bytesSent),
                "framesSent": Double(counted.framesSent),
                "keyframesSent": Double(counted.keyframesSent),
                "keyframesRequested": Double(counted.keyframesRequested),
                "packetsReceived": Double(counted.packetsReceived),
                "packetsLost": Double(counted.packetsLost),
                "framesReceived": Double(counted.framesReceived),
                "framesDropped": Double(counted.framesDropped),
                "keyframesNeeded": Double(counted.keyframesNeeded),
                "jitterMs": Double(counted.jitterUs) / 1000,
            ]
            counted.farLost.map { read["farLost"] = Double($0) }
            return read
        }
    }

    public func requestKeyframe(_ call: String) throws {
        try guarded { try videoOf(call).requestKeyframe() }
    }

    public func adaptVideoBitRate(_ call: String, upTo most: Int) throws {
        try guarded { try videoOf(call).adaptBitRate(upTo: most) }
    }

    public func activateAudio() throws {
        try guarded { try devices().activate() }
    }

    public func deactivateAudio() throws {
        try guarded { try devices().deactivate() }
    }

    public func setMuted(_ muted: Bool) throws {
        try guarded { try devices().setMuted(muted, for: .input) }
    }

    /// `sipral_audio_set_system_echo_cancellation`: open devices reopened at
    /// once with or without the voice-processing unit, where they were.
    public func setSystemEchoCancellation(_ on: Bool) throws {
        try guarded { try devices().setSystemEchoCancellation(on) }
    }

    public func setDiagnosticTrace(_ on: Bool) throws {
        try guarded { try open().setDiagnosticTrace(on) }
    }

    /// A network test before a call: the account's server, and the echo
    /// call measured and hung up, either "" to leave it out. Returns the
    /// test's number, which its `networkTest` event carries.
    public func networkTest(_ account: String, echoCall: String, echoMs: Int, timeoutMs: Int) throws -> Int {
        try guarded {
            let stack = try open()
            let line = account.isEmpty ? nil : try accountOf(account)
            let echo = echoCall.isEmpty ? nil : try callOf(echoCall)
            return Int(try stack.networkTest(
                account: line, echoCall: echo, echoMs: UInt32(clamping: echoMs), timeoutMs: UInt32(clamping: timeoutMs)
            ))
        }
    }

    /// One call's own gain in one direction, "input" or "output".
    public func setCallGain(_ call: String, _ direction: String, _ gain: Double) throws {
        try guarded { try devices().setGain(gain, for: try Self.direction(direction), of: try callOf(call)) }
    }

    public func setCallMuted(_ call: String, _ direction: String, _ muted: Bool) throws {
        try guarded { try devices().setMuted(muted, for: try Self.direction(direction), of: try callOf(call)) }
    }

    /// One call's own gain, mute and meter in one direction, as the spec's
    /// NativeCallAudio.
    public func callAudio(_ call: String, _ direction: String) throws -> [String: Any] {
        try guarded {
            let audio = try devices()
            let kept = try callOf(call)
            let way = try Self.direction(direction)
            return [
                "gain": try audio.gain(for: way, of: kept),
                "muted": try audio.isMuted(way, of: kept),
                "level": try audio.level(for: way, of: kept),
            ]
        }
    }

    /// `sipral_media_set_app_rate`, returning NativeAppRate. `wrongState`
    /// before media or in device mode.
    public func setAppRate(_ call: String, hz: Int) throws -> [String: Any] {
        try guarded {
            guard let media = try callOf(call).media else {
                throw SipralRefusal("wrongState", "call \(call) has no audio yet")
            }
            guard let rate = UInt32(exactly: hz) else {
                throw SipralRefusal("invalidArgument", "an application rate is 8000, 16000, 24000 or 48000, or 0")
            }
            try media.setAppRate(rate)
            return ["sampleRate": media.sampleRate, "frameSamples": media.frameSamples]
        }
    }

    /// What the stack runs with, as the spec's NativeSettings.
    public func settings() throws -> [String: Any] {
        try guarded {
            let read = try open().settings()
            let transport: String
            switch read.transport {
            case .tcp?: transport = "tcp"
            case .tls?: transport = "tls"
            default: transport = "udp"
            }
            return [
                "transport": transport,
                "codecCount": read.codecCount,
                "frameMs": Int(read.frameMs),
                "srtpSuites": read.srtpSuites.map { String($0.rawValue) }.joined(separator: ","),
                "pseudonymSalted": read.pseudonymSalted,
                "diagnosticTrace": read.diagnosticTrace,
                "systemEchoCancellation": read.systemEchoCancellation,
            ]
        }
    }

    /// A direction by the name JavaScript gives it.
    static func direction(_ named: String) throws -> SipralAudioDirection {
        switch named {
        case "input": return .input
        case "output": return .output
        default: throw SipralRefusal("invalidArgument", "a direction is input or output, not \(named)")
        }
    }

    /// A video's direction by the name JavaScript gives it.
    static func videoDirection(_ named: String) throws -> SipralDirection {
        let all: [SipralDirection] = [.sendRecv, .sendOnly, .recvOnly, .inactive]
        guard let found = all.first(where: { String(describing: $0) == named }) else {
            throw SipralRefusal(
                "invalidArgument", "a video's direction is sendRecv, sendOnly, recvOnly or inactive, not \(named)"
            )
        }
        return found
    }

    /// What a call's video may be, from the members JavaScript gives.
    public static func videoOptions(_ options: [String: Any]) throws -> VideoOptions {
        var made = VideoOptions(codecs: options["videoCodecs"] as? String)
        if let named = options["videoDirection"] as? String {
            made.direction = try videoDirection(named)
        }
        return made
    }

    /// One change of a call's video as the spec's NativeEvent.
    static func videoEvent(_ call: String, _ event: CallVideoEvent) -> [String: Any] {
        var flat: [String: Any] = [
            "kind": "videoChanged", "kindName": "video changed", "account": "", "call": call,
            "videoChange": String(describing: event.change),
        ]
        if event.fault != .none {
            flat["videoFault"] = String(describing: event.fault)
        }
        return flat
    }

    /// Every SRTP policy, by the name JavaScript gives it.
    private static let srtpCases: [SipralSrtp] = [
        .notOffered, .offered, .required, .dtls, .dtlsRequired, .dtlsOrSdes, .bestEffort,
    ]

    /// The bytes [hex] writes, two digits each.
    static func bytes(hex: String) throws -> [UInt8] {
        let digits = Array(hex)
        guard digits.count % 2 == 0 else {
            throw SipralRefusal("invalidArgument", "pseudonymSalt is bytes as hexadecimal")
        }
        return try stride(from: 0, to: digits.count, by: 2).map { at in
            guard let byte = UInt8(String(digits[at...at + 1]), radix: 16) else {
                throw SipralRefusal("invalidArgument", "pseudonymSalt is bytes as hexadecimal")
            }
            return byte
        }
    }

    private func deliver(_ event: SipralEvent) {
        let id = String(event.call)
        var flat = Self.flatten(event)
        locked {
            if event.kind == .incomingCall {
                arrived[id] = event
            } else if event.kind == .transferRequested {
                transfers[id] = event
            } else if event.kind == .messagesWaiting, flat["account"] as? String == "",
                      let subscription = flat["subscription"] as? String, let kept = mailboxes[subscription] {
                // a subscription's NOTIFY names no account; the one it is of
                flat["account"] = kept.account
            }
        }
        emit(flat)
        if event.kind == .callEnded {
            let ended: Call? = locked {
                arrived.removeValue(forKey: id)
                transfers.removeValue(forKey: id)
                return calls.removeValue(forKey: id)
            }
            ended?.close()
        }
    }

    private func keep(_ call: Call) -> String {
        let id = String(call.handle)
        locked { calls[id] = call }
        watchVideo(of: call, id)
        return id
    }

    /// Tell `video` and JavaScript what becomes of the call's video, one that
    /// started before this listened included, until the call is closed.
    private func watchVideo(of call: Call, _ id: String) {
        let changes = call.videoEvents()
        let started = call.video == nil ? [] : [CallVideoEvent(change: .started)]
        Task { [emit, video] in
            var told: CallVideo?
            func tell(_ event: CallVideoEvent) {
                let now = call.video
                if event.change == .started, now === told {
                    return
                }
                if now !== told {
                    told = now
                    video()?(id, now)
                }
                emit(Self.videoEvent(id, event))
            }
            started.forEach(tell)
            for await event in changes {
                tell(event)
            }
            if told != nil {
                video()?(id, nil)
            }
        }
    }

    /// Pictures nobody carries are refused rather than sent black.
    private func carried(_ options: VideoOptions?) throws {
        if options != nil, video() == nil {
            throw SipralRefusal(
                "notSupported", "no native code of the application carries video: SipralReactVideo.hook is not set"
            )
        }
    }

    private func take(
        _ id: String, from table: ReferenceWritableKeyPath<SipralReactCore, [String: SipralEvent]>, _ why: String
    ) throws -> SipralEvent {
        guard let event = locked({ self[keyPath: table].removeValue(forKey: id) }) else {
            throw SipralRefusal("wrongState", why)
        }
        return event
    }

    private func open() throws -> SipralStack {
        guard let stack = locked({ stack }) else { throw SipralRefusal("closed", "the client is not open") }
        return stack
    }

    private func accountOf(_ id: String) throws -> Account {
        guard let account = locked({ accounts[id] }) else { throw SipralRefusal("invalidHandle", "no account \(id)") }
        return account
    }

    private func callOf(_ id: String) throws -> Call {
        guard let call = locked({ calls[id] }) else {
            throw SipralRefusal("invalidHandle", "no call \(id) answered or placed")
        }
        return call
    }

    private func videoOf(_ id: String) throws -> CallVideo {
        guard let video = try callOf(id).video else {
            throw SipralRefusal("wrongState", "call \(id) has no video running")
        }
        return video
    }

    private func devices() throws -> AudioDevices {
        guard let devices = try open().audio else {
            throw SipralRefusal("notSupported", "the library runs no audio devices on this client")
        }
        return devices
    }

    private func locked<T>(_ body: () throws -> T) rethrows -> T {
        lock.lock()
        defer { lock.unlock() }
        return try body()
    }

    /// Device mode, or a refusal where there is no engine: JavaScript cannot
    /// carry audio itself.
    public static func deviceAudio(manual: Bool) throws -> AudioMode {
        guard AudioMode.platformDefault.isDevice else {
            throw SipralRefusal("notSupported", "this build of the library runs no audio devices here")
        }
        return .device(activation: manual ? .manual : .automatic)
    }

    /// What `failure` reaches JavaScript as: a status by its name, anything
    /// else as the platform's.
    public static func refusal(of failure: Error) -> SipralRefusal {
        switch failure {
        case let refused as SipralRefusal:
            return refused
        case let failed as SipralError:
            return SipralRefusal(failed.status.map { String(describing: $0) } ?? "platform", failed.message)
        default:
            return SipralRefusal("platform", String(describing: failure))
        }
    }

    private func guarded<T>(_ body: () throws -> T) throws -> T {
        do {
            return try body()
        } catch {
            throw Self.refusal(of: error)
        }
    }

    /// One event as the spec's NativeEvent: the members its kind does not
    /// use are left out.
    public static func flatten(_ event: SipralEvent) -> [String: Any] {
        var flat: [String: Any] = [
            "kind": event.kind.map { String(describing: $0) } ?? "unknown",
            "kindName": event.kindName,
            "account": event.account == Sipral.handleNone ? "" : String(event.account),
            "call": event.call == Sipral.handleNone ? "" : String(event.call),
        ]
        if let registration = event.registrationData {
            if let state = registration.state {
                flat["registrationState"] = String(describing: state)
            }
            if let failure = SipralRegistrationFailure(rawValue: registration.failure), failure != .none {
                flat["registrationFailure"] = String(describing: failure)
            }
            flat["statusCode"] = Int(registration.statusCode)
            flat["retryInMs"] = Double(registration.retryInMs)
        } else if let call = event.callData {
            if let state = call.state {
                flat["callState"] = String(describing: state)
            }
            if let reason = call.endReason {
                flat["endReason"] = String(describing: reason)
            }
            flat["statusCode"] = Int(call.statusCode)
            flat["retryInMs"] = Double(call.retryInMs)
            flat["heldHere"] = call.heldHere
            flat["heldThere"] = call.heldThere
            call.fromUri.map { flat["fromUri"] = $0 }
            call.fromDisplay.map { flat["fromDisplay"] = $0 }
            call.toUri.map { flat["toUri"] = $0 }
        } else if let transfer = event.transferData {
            flat["statusCode"] = Int(transfer.statusCode)
            flat["attended"] = transfer.attended
            transfer.target.map { flat["target"] = $0 }
        } else if event.kind == .digitReceived || event.kind == .inBandDigit, let digit = event.mediaData?.digit {
            flat["digit"] = String(digit)
        } else if let found = event.networkTestData {
            flat["test"] = Int(found.test)
            found.verdict.map { flat["verdict"] = String(describing: $0) }
            found.stun.map { flat["stun"] = String(describing: $0) }
            found.nat.map { flat["nat"] = String(describing: $0) }
            found.turn.map { flat["turn"] = String(describing: $0) }
            found.server.map { flat["server"] = String(describing: $0) }
            flat["serverStatus"] = Int(found.serverStatus)
            flat["serverRoundTripMs"] = Int(found.serverRoundTripMs)
            found.echo.map { flat["echo"] = String(describing: $0) }
            found.echoVerdict.map { flat["echoVerdict"] = String(describing: $0) }
            flat["lossPercent"] = Double(found.lossPercent)
            flat["jitterMs"] = Double(found.jitterMs)
            found.roundTripMs.map { flat["roundTripMs"] = Int($0) }
            flat["rFactor"] = Int(found.rFactor)
            flat["mos"] = Double(found.mos)
            found.local.map { flat["local"] = $0 }
            found.mapped.map { flat["mapped"] = $0 }
        } else if let token = event.tokenData {
            token.error.map { flat["tokenError"] = String(describing: $0) }
            token.errorCode.map { flat["tokenErrorCode"] = $0 }
            flat["tokenProxy"] = token.proxy
            token.server.map { flat["tokenServer"] = $0 }
            flat["tokenRealm"] = token.realm
            token.scope.map { flat["tokenScope"] = $0 }
            token.authzServer.map { flat["tokenAuthzServer"] = $0 }
        } else if let challenge = event.challengeData {
            challenge.refusal.map { flat["challengeRefusal"] = String(describing: $0) }
            challenge.server.map { flat["challengeServer"] = $0 }
            flat["challengeRealms"] = challenge.realms.joined(separator: "\n")
        } else if event.kind == .messagesWaiting, let mailbox = event.messageData {
            flat["subscription"] = mailbox.subscription == Sipral.handleNone ? "" : String(mailbox.subscription)
            flat["waiting"] = mailbox.waiting
            flat["newMessages"] = Double(mailbox.newMessages)
            flat["oldMessages"] = Double(mailbox.oldMessages)
            flat["urgentNewMessages"] = Double(mailbox.urgentNewMessages)
            flat["urgentOldMessages"] = Double(mailbox.urgentOldMessages)
            mailbox.messageAccount.map { flat["messageAccount"] = $0 }
        } else if let locate = event.locateData {
            locate.targets.map { flat["targets"] = $0 }
            if event.kind == .locateFailed, let failure = SipralLocateFailure(rawValue: locate.failureRaw) {
                flat["locateFailure"] = String(describing: failure)
                flat["retryInMs"] = Double(locate.retryInMs)
            }
        }
        return flat
    }
}
