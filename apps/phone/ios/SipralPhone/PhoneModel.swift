// SPDX-License-Identifier: AGPL-3.0-only OR LicenseRef-Sipral-Commercial
// Copyright (c) 2026 Sipral

@preconcurrency import AVFoundation
import CallKit
import Foundation
import Sipral
import UIKit

/// The phone: one stack, one account, one call at a time.
///
/// On a device CallKit shows every call, so the lock screen, a headset, a
/// car and a cellular call arriving over this one all work as they do for
/// the phone's own calls; the iOS simulator refuses CallKit, so there the
/// application rings and dials in its own screen. Calls arrive while the
/// application is open: in the background with no call, the account is
/// unregistered (so the server sends callers to voicemail rather than to
/// a phone that cannot answer) and registered again on return. Every
/// call's audio is a `CallAudio` over `VoiceProcessingAudioDevice`, fed by
/// `AudioSessionObserver` and, with CallKit, by `CallKitBridge`.
@MainActor
final class PhoneModel: ObservableObject {
    enum Registration: Equatable {
        case off
        case registering
        case registered(since: Date)
        case failed(String)

        var isRegistered: Bool {
            if case .registered = self { return true }
            return false
        }
    }

    /// What the server says is waiting in the voicemail box (RFC 3842).
    struct Messages: Equatable {
        var waiting: Bool
        var new: Int
        var old: Int
    }

    enum Microphone {
        case undetermined, granted, denied
    }

    @Published private(set) var settings: PhoneSettings
    @Published private(set) var password: String
    @Published private(set) var setupDone: Bool
    @Published private(set) var registration = Registration.off
    @Published private(set) var session: CallSession?
    @Published private(set) var offer: IncomingOffer?
    @Published private(set) var networkText = "-"
    @Published private(set) var localAddress = "-"
    @Published private(set) var serverAddress = "-"
    /// The last final answer to a REGISTER, zero before one.
    @Published private(set) var lastStatus: UInt32 = 0
    @Published private(set) var registrationFailure: UInt32 = 0
    /// The server answered a REGISTER since the account was opened.
    @Published private(set) var registrationAnswered = false
    /// From the stack's start to the first registration.
    @Published private(set) var timeToReadyMs: UInt64?
    @Published private(set) var messages: Messages?
    /// The voicemail number the server named (`Message-Account`), used
    /// when none was typed.
    @Published private(set) var serverVoicemail: String?
    /// Why the last call placed here did not happen, for the keypad.
    @Published var callError: String?
    @Published private(set) var microphone = Microphone.undetermined
    @Published private(set) var moreFeaturesClosedAt: Date?

    let log: EvidenceLog
    let history: CallHistory
    /// CallKit: on a device, never on the simulator.
    let systemCalls: Bool

    private let store: SettingsStore
    private let script: LaunchScript
    private var callKit: CallKitAdapter?
    private var bridge: CallKitBridge?
    private var stack: SipralStack?
    private var account: Account?
    private var voicemailWatch: SipralSubscription?
    /// The registration kept across processes: one that was stopped with
    /// its binding standing leaves it on the server, and a server that
    /// takes a single device refuses the next until it lapses.
    private let lifecycle = SipralAppLifecycle(store: KeychainSnapshotStore(service: "org.sipral.phone.registration"))
    private var monitor: NetworkMonitor?
    private var eventTask: Task<Void, Never>?
    private var inBackground = false
    /// Unregistered and suspended for the background; registered again on
    /// return.
    private var suspended = false
    /// The stack is being closed for another (new settings): a call placed
    /// now would be hung up with it.
    private var replacing = false
    /// A call taken or placed and waiting for CallKit, not yet a session:
    /// one call at a time counts it, so a second one is not attached over it.
    private var callStarting = false

    init() {
        let support = FileManager.default.urls(for: .applicationSupportDirectory, in: .userDomainMask)[0]
        log = EvidenceLog(directory: support.appendingPathComponent("Logs", isDirectory: true))
        history = CallHistory.standard()
        store = SettingsStore(defaults: .standard, secrets: KeychainSecretStore(service: "org.sipral.phone"))
        script = LaunchScript.current
        #if targetEnvironment(simulator)
        systemCalls = false
        #else
        systemCalls = true
        #endif
        let settings = script.settings ?? store.load()
        let password = script.password ?? ((try? store.password()) ?? "")
        self.settings = settings
        self.password = password
        if script.saves, script.settings != nil {
            try? store.save(settings, password: password)
            store.setupDone = true
        }
        setupDone = script.settings != nil || (store.setupDone && store.load().isComplete)
        moreFeaturesClosedAt = store.moreFeaturesClosedAt
        let log = self.log
        history.saveFailed = { error in log.note("recents not saved: \(error)") }
        lifecycle.storageFailed = { error in log.note("registration record: \(error)") }
        readMicrophone()
    }

    private func note(_ text: String) {
        log.note(text)
    }

    // MARK: - launch

    func launch() {
        let info = Bundle.main.infoDictionary
        note("launch \(info?["CFBundleShortVersionString"] ?? "?") (\(info?["CFBundleVersion"] ?? "?")), "
            + "\(UIDevice.current.systemName) \(UIDevice.current.systemVersion), \(Self.machine()), "
            + "CallKit \(systemCalls ? "on" : "off (the simulator refuses it)")")
        UIApplication.shared.isIdleTimerDisabled = script.keepsScreenOn
        if systemCalls {
            setUpSystemCalls()
        }
        if setupDone || script.settings != nil, settings.isComplete {
            register()
        }
        script.run(on: self)
    }

    /// An account is up to place a call on.
    var canDial: Bool { stack != nil && account != nil && !replacing }

    private func setUpSystemCalls() {
        let configuration = CXProviderConfiguration()
        configuration.supportsVideo = true
        configuration.maximumCallGroups = 1
        configuration.maximumCallsPerCallGroup = 1
        configuration.supportedHandleTypes = [.generic, .phoneNumber]
        configuration.includesCallsInRecents = true
        let adapter = CallKitAdapter(configuration: configuration)
        let bridge = CallKitBridge(provider: adapter)
        adapter.bridge = bridge
        callKit = adapter
        self.bridge = bridge
    }

    // MARK: - the account

    /// The first run's or Settings' account form: saved, then registered.
    func connect(_ settings: PhoneSettings, password: String) {
        var kept = settings
        kept.voicemail = self.settings.voicemail
        self.settings = kept
        self.password = password
        do {
            try store.save(kept, password: password)
            note("account saved: \(kept.aor) via \(kept.serverText) \(kept.transport.label)")
        } catch {
            note("account not saved: \(error)")
        }
        register()
    }

    func setVoicemail(_ number: String) {
        settings.voicemail = Dialling.cleaned(number)
        try? store.save(settings, password: password)
    }

    /// The first run is over: the tabs from now on, at every launch.
    func finishSetup() {
        store.setupDone = true
        setupDone = true
    }

    /// Unregisters, forgets the account and its password, and starts the
    /// first run again. Recents and the log stay.
    func removeAccount() {
        Task {
            await tearDown()
            do {
                try store.remove()
            } catch {
                note("account not removed from the keychain: \(error)")
            }
            settings = PhoneSettings()
            password = ""
            messages = nil
            serverVoicemail = nil
            setupDone = false
            note("account removed")
        }
    }

    /// A stack for the current settings, the account added and registered.
    /// Whatever ran before is unregistered and closed first.
    func register() {
        let settings = self.settings
        let password = self.password
        guard stack != nil else {
            open(settings, password: password)
            return
        }
        replacing = true
        Task {
            await tearDown()
            open(settings, password: password)
            replacing = false
        }
    }

    private func open(_ settings: PhoneSettings, password: String) {
        registrationAnswered = false
        registrationFailure = 0
        lastStatus = 0
        timeToReadyMs = nil
        guard settings.isComplete else {
            registration = .failed("The account is incomplete.")
            return
        }
        registration = .registering
        let hop = settings.firstHop
        guard let ip = NetworkMonitor.resolve(hop.host) else {
            registrationAnswered = true
            registration = .failed("\(hop.host) was not found. Check the server name and the connection.")
            note("\(hop.host) does not resolve")
            return
        }
        let server = "\(ip):\(hop.port)"
        serverAddress = server
        let monitor = NetworkMonitor()
        let network = monitor.start(toward: server) { [weak self] network in
            Task { @MainActor in self?.networkChanged(network) }
        }
        self.monitor = monitor
        networkText = Self.describe(network)
        do {
            let transport: SipralTransport
            switch settings.transport {
            case .udp: transport = .udp
            case .tcp: transport = .tcp
            case .tls: transport = .tls
            }
            let stack = try SipralStack(
                audio: .application,
                userAgent: "SipralPhone/\(Bundle.main.infoDictionary?["CFBundleShortVersionString"] ?? "0")",
                ice: settings.ice ? .offered : nil,
                stunServer: settings.stunServer.isEmpty ? nil : settings.stunServer,
                network: network,
                signalling: transport,
                signallingServer: transport == .udp ? nil : server,
                tlsServerName: transport == .tls ? hop.host : nil,
                pathMtu: script.pathMtu,
                diagnosticTrace: true
            )
            self.stack = stack
            try stack.setLog(level: .trace) { [log] level, target, message, suppressed in
                let text = suppressed == 0 ? message : "\(message) (\(suppressed) lines turned away before this one)"
                log.stack(level: "\(level)", target: target, message: text)
            }
            try lifecycle.launched(stack)
            let events = stack.events()
            eventTask = Task { [weak self] in
                for await event in events {
                    self?.handle(event)
                }
            }
            let srtp: SipralSrtp
            switch settings.srtp {
            case .off: srtp = .notOffered
            case .offered: srtp = .offered
            case .required: srtp = .required
            }
            let account = try stack.addAccount(
                aor: settings.aor,
                registrarAddress: server,
                keepaliveMs: settings.keepAliveSeconds.map { UInt64($0) * 1000 } ?? 0,
                registrar: settings.registers ? settings.registrar : nil,
                displayName: settings.displayName.isEmpty ? nil : settings.displayName,
                authUser: password.isEmpty ? nil : settings.effectiveAuthUser,
                authPassword: password.isEmpty ? nil : password,
                expiresSeconds: settings.registerSeconds.map { UInt64($0) } ?? 0,
                security: AccountSecurity(srtp: srtp),
                unsolicitedMwi: true
            )
            self.account = account
            localAddress = stack.bindAddress
            note("stack on \(stack.bindAddress) (\(settings.transport.label) to \(server)), account \(settings.aor)")
            if settings.registers {
                if lifecycle.restore(account, key: settings.aor) {
                    // the record says where the binding stood; only an answer says it still stands
                    note("continuing the registration the last run left")
                    try account.refreshBinding()
                } else {
                    try account.register()
                }
            } else {
                registration = .off
                note("not registering: calls go straight to \(server)")
            }
        } catch {
            registrationAnswered = true
            registration = .failed("Sipral could not start the account: \(error)")
            note("could not open the account: \(error)")
            eventTask?.cancel()
            eventTask = nil
            monitor.stop()
            self.monitor = nil
            account = nil
            lifecycle.stack = nil
            stack?.close()
            stack = nil
        }
    }

    /// Unregisters and closes.
    func unregister() {
        Task { await tearDown() }
    }

    /// Unregisters, waiting up to two seconds for the registrar's answer so
    /// its challenge is not left unanswered, and closes the stack.
    private func tearDown() async {
        guard let stack else { return }
        if let session {
            try? session.call.hangup()
            session.finish()
            self.session = nil
        }
        offer = nil
        await unregisterAccount()
        if let account { lifecycle.forget(key: account.aor) }
        lifecycle.stack = nil
        eventTask?.cancel()
        eventTask = nil
        monitor?.stop()
        monitor = nil
        account = nil
        self.stack = nil
        stack.close()
        suspended = false
        registration = .off
        note("stack closed")
    }

    /// The voicemail watch ended and an unregister sent, waited for.
    private func unregisterAccount() async {
        if let voicemailWatch {
            try? voicemailWatch.end()
            self.voicemailWatch = nil
        }
        guard let account, account.wantsRegistration else { return }
        try? account.unregister()
        note("unregistering \(account.aor)")
        for _ in 0..<40 {
            if case .off = registration { break }
            try? await Task.sleep(nanoseconds: 50_000_000)
        }
    }

    /// Watches the account's voicemail box (RFC 3842). A server that
    /// refuses the subscription and notifies unasked is heard too
    /// (`unsolicitedMwi`).
    private func watchVoicemail() {
        guard voicemailWatch == nil, let account else { return }
        do {
            voicemailWatch = try account.subscribe(to: settings.aor, package: "message-summary")
        } catch {
            note("voicemail not watched: \(error)")
        }
    }

    // MARK: - events

    private func handle(_ event: SipralEvent) {
        note("event \(event.kindName)\(Self.detail(of: event))")
        switch event.kind {
        case .registrationChanged?:
            registrationChanged(event)
        case .incomingCall?:
            incoming(event)
        case .callEnded?:
            if let offer, offer.event.call == event.call {
                self.offer = nil
                history.add(CallRecord(startedAt: offer.arrivedAt, incoming: true, number: offer.number,
                                       name: offer.name, outcome: .missed, seconds: 0))
            }
        case .messagesWaiting?:
            if let data = event.messageData {
                messages = Messages(waiting: data.waiting, new: Int(data.newMessages), old: Int(data.oldMessages))
                if let account = data.messageAccount, !account.isEmpty {
                    serverVoicemail = Dialling.user(of: account)
                }
            }
        default:
            break
        }
    }

    private func registrationChanged(_ event: SipralEvent) {
        guard let data = event.registrationData, let state = data.state else { return }
        if data.statusCode != 0 {
            lastStatus = data.statusCode
            registrationAnswered = true
        }
        registrationFailure = data.failure
        switch state {
        case .registered:
            registrationAnswered = true
            // a binding stands only on a 2xx, whether or not the event names it
            if data.statusCode == 0 { lastStatus = 200 }
            if !registration.isRegistered {
                registration = .registered(since: Date())
            }
            if timeToReadyMs == nil, let account, let ready = try? account.timeToReadyMs() {
                timeToReadyMs = ready
                note("time to ready \(ready) ms from the stack's start")
            }
            watchVoicemail()
        case .registering, .refreshing, .retrying, .unverified, .restored:
            if registration.isRegistered, state == .refreshing { return }
            if state == .retrying, let problem = PlainWords.registrationProblem(
                registered: false, failure: data.failure, status: data.statusCode, answered: registrationAnswered
            ) {
                registration = .failed(problem)
                return
            }
            registration = .registering
        case .failed:
            registrationAnswered = true
            registration = .failed(PlainWords.registrationProblem(
                registered: false, failure: data.failure, status: data.statusCode, answered: true
            ) ?? "The server refused the account.")
        case .unregistered, .idle, .notRegistering:
            registration = .off
        case .unknown:
            break
        }
    }

    // MARK: - calls

    /// Dials what the keypad, Recents or Contacts hold. An emergency number
    /// goes to the phone's own dialler.
    func dial(_ typed: String, name: String? = nil) {
        callError = nil
        let number = Dialling.cleaned(typed)
        guard !number.isEmpty else {
            if !typed.trimmingCharacters(in: .whitespacesAndNewlines).isEmpty {
                callError = "That is not a number or a SIP address."
            }
            return
        }
        if Dialling.isEmergency(number), let url = URL(string: "tel://\(number)") {
            note("emergency number \(number) handed to the phone's dialler")
            UIApplication.shared.open(url)
            return
        }
        guard let stack, let account, session == nil, !callStarting, !replacing else {
            callError = registration.isRegistered || session != nil || callStarting
                ? "A call is already in progress."
                : "Not connected to the server yet. Check Settings > Account test."
            return
        }
        let target = settings.target(for: number)
        note("dialling \(target)")
        let placedAt = Date()
        let video = script.video == .calls
        if let callKit {
            callStarting = true
            Task {
                do {
                    let options = video ? VideoControl.options(.recvOnly) : nil
                    let (uuid, call) = try await callKit.startOutgoingCall(callee: number) {
                        try stack.placeCall(account: account, target: target, video: options)
                    }
                    let session = CallSession(call: call, uuid: uuid, remote: target, name: name, outgoing: true,
                                              placedAt: placedAt)
                    if options != nil { session.video.offered(.recvOnly) }
                    attach(session)
                } catch {
                    callStarting = false
                    callNotPlaced(error)
                }
            }
        } else {
            do {
                let options = video ? VideoControl.options(.sendRecv) : nil
                let call = try stack.placeCall(account: account, target: target, video: options)
                let session = CallSession(call: call, uuid: nil, remote: target, name: name, outgoing: true,
                                          placedAt: placedAt)
                if options != nil { session.video.offered(.sendRecv) }
                attach(session)
            } catch {
                callNotPlaced(error)
            }
        }
    }

    private func callNotPlaced(_ error: Error) {
        note("call not placed: \(error)")
        if let refused = error as? SipralError, refused.status == .transportDown {
            callError = "No connection to the server right now. Try again in a moment."
        } else if let refused = error as? SipralError, refused.status == .notSent, refused.message.contains("too large") {
            callError = "The call is too large for this server over UDP. Choose TCP or TLS in the account's settings."
        } else {
            callError = "The call could not start: \(error)"
        }
    }

    /// The voicemail number typed in Settings, else the one the server
    /// named.
    var voicemailNumber: String? {
        let typed = settings.voicemail.trimmingCharacters(in: .whitespaces)
        return typed.isEmpty ? serverVoicemail : typed
    }

    func callVoicemail() {
        guard let number = voicemailNumber else { return }
        dial(number, name: "Voicemail")
    }

    private func incoming(_ event: SipralEvent) {
        guard let stack else { return }
        let caller = event.callData?.fromUri ?? "unknown"
        let name = event.callData?.callerName
        // One call at a time: a second one hears busy and shows in Recents.
        guard session == nil, offer == nil, !callStarting else {
            note("busy: \(caller) refused with 486")
            try? stack.rejectCall(event, code: 486)
            history.add(CallRecord(startedAt: Date(), incoming: true, number: Dialling.user(of: caller), name: name,
                                   outcome: .missed, seconds: 0, endText: "Busy"))
            return
        }
        let video = (try? stack.offersVideo(event)) == true
        if video { note("video offered with the call") }
        guard let bridge else {
            offer = IncomingOffer(event: event, caller: caller, name: name, video: video)
            // rung on the application's own screen, so the caller hears it
            do {
                try stack.ringCall(event)
            } catch {
                note("ringing not sent: \(error)")
            }
            if script.answers {
                answer(video: script.video != .off)
            }
            return
        }
        do {
            let call = try stack.takeIncomingCall(event)
            // answered on the system's screen, the camera waits for the person to turn it on
            if video { call.videoAnswer = VideoControl.options(.recvOnly) }
            callStarting = true
            Task {
                do {
                    let uuid = try await bridge.reportIncomingCall(callerId: Dialling.user(of: caller), displayName: name)
                    bridge.bind(uuid: uuid, to: call)
                    let session = CallSession(call: call, uuid: uuid, remote: caller, name: name, outgoing: false)
                    if video {
                        callKit?.reportVideo(uuid: uuid, true)
                        session.video.offered(.recvOnly, camera: script.video != .off)
                    }
                    attach(session)
                    session.phase = .ringing
                } catch {
                    callStarting = false
                    note("CallKit refused the call: \(error)")
                    try? call.reject(code: 486)
                    call.close()
                    history.add(CallRecord(startedAt: Date(), incoming: true, number: Dialling.user(of: caller),
                                           name: name, outcome: .missed, seconds: 0))
                }
            }
        } catch {
            note("incoming call lost: \(error)")
        }
    }

    /// The application's own Answer, where CallKit does not show the call,
    /// with the video the caller offers or without.
    func answer(video: Bool = false) {
        guard let stack, let offer else { return }
        self.offer = nil
        do {
            let call = try stack.takeIncomingCall(offer.event)
            let session = CallSession(call: call, uuid: nil, remote: offer.caller, name: offer.name, outgoing: false,
                                      placedAt: offer.arrivedAt)
            let options = video && offer.video ? VideoControl.options(.sendRecv) : nil
            if options != nil { session.video.offered(.sendRecv) }
            attach(session)
            try call.answer(video: options)
        } catch {
            note("answer failed: \(error)")
        }
    }

    func decline() {
        guard let stack, let offer else { return }
        self.offer = nil
        try? stack.rejectCall(offer.event, code: 603)
        history.add(CallRecord(startedAt: offer.arrivedAt, incoming: true, number: offer.number, name: offer.name,
                               outcome: .declined, seconds: 0))
    }

    private func attach(_ session: CallSession) {
        callStarting = false
        self.session = session
        let call = session.call
        let events = call.events()
        session.tasks.append(Task { [weak self, weak session] in
            for await event in events {
                guard let self, let session else { return }
                self.callEvent(event, session: session)
            }
        })
        session.tasks.append(Task { [weak self, weak session] in
            while !Task.isCancelled {
                try? await Task.sleep(nanoseconds: 1_000_000_000)
                guard let self, let session else { return }
                self.sample(session)
            }
        })
        note("call \(session.outgoing ? "to" : "from") \(session.remote)\(session.uuid.map { ", CallKit \($0)" } ?? "")")
        session.video.begin(drawn: script.drawsPicture, note: { [log] in log.note($0) }) { [weak self, weak session] on in
            guard let self, let session else { return }
            self.videoRuns(on, session: session)
        }
        script.drive(session, on: self)
        if session.outgoing, let digits = script.digits {
            Task { [weak self] in
                try? await Task.sleep(nanoseconds: 3_000_000_000)
                self?.sendDigits(digits)
            }
        }
        if let seconds = script.callSeconds {
            Task { [weak self] in
                try? await Task.sleep(nanoseconds: UInt64(seconds) * 1_000_000_000)
                self?.hangUp()
            }
        }
    }

    private func callEvent(_ event: SipralEvent, session: CallSession) {
        // a closed call's handle names nothing any more
        guard self.session === session else { return }
        if let data = event.callData {
            if data.statusCode != 0 { session.statusCode = data.statusCode }
            session.held = data.heldHere
        }
        if event.kind != .callEnded, let state = try? session.call.state {
            switch state {
            case .ringing, .earlyMedia, .incoming: if session.phase == .calling { session.phase = .ringing }
            case .confirmed: session.phase = .connected
            default: break
            }
        }
        switch event.kind {
        case .callConfirmed?:
            session.phase = .connected
            if session.confirmedAt == nil {
                let now = Date()
                session.confirmedAt = now
                note(String(format: "call confirmed %.0f ms after it was %@", now.timeIntervalSince(session.placedAt) * 1000,
                            session.outgoing ? "placed" : "taken"))
            }
        case .mediaStarted?:
            startAudio(session)
        case .callAddressWanted?:
            session.path.want(after: 0)
            findPath(session)
        case .mediaFailed? where event.mediaData?.fault == SipralMediaFault.ice.rawValue:
            note("the sound lost its path")
            session.path.soundLost = true
            findPath(session)
        case .mediaPathChosen?:
            session.path.soundLost = false
        case .transferProgress?:
            session.transferText = "Transferring…"
        case .transferDone?:
            let status = event.transferData?.statusCode ?? 0
            session.transferText = PlainWords.transferOutcome(status: status)
            if (200..<300).contains(status) {
                session.transferredTo = event.transferData?.target.map(Dialling.user(of:)) ?? session.transferredTo
            }
        case .sessionChanged?:
            _ = session.path.settled(refused: false, again: 0)
        case .sessionChangeFailed?:
            if session.path.settled(refused: true, again: session.outgoing ? 2 : 4) {
                note("the far end did not take the other path")
            } else {
                session.video.changeRefused()
            }
        case .callEnded?:
            ended(session, event: event)
        default:
            break
        }
    }

    // MARK: - video

    /// The in-call Video button: added, or taken away.
    func toggleVideo() {
        guard let session else { return }
        if session.video.state == .running || session.video.state == .asked {
            session.video.remove()
        } else {
            session.video.add()
        }
    }

    /// The call is to go another way: its network changed, or ICE lost the
    /// one it had. Asked off the main thread, since a new socket waits for
    /// the STUN server, and at the next second again while another change of
    /// the call is unanswered.
    private func findPath(_ session: CallSession) {
        if !session.path.soundLost, !session.video.pathLost {
            session.path.found()
        } else if !session.path.wanted {
            // the two ends lose it together, and only one is to ask first
            session.path.want(after: session.path.asked ? 10 : session.outgoing ? 0 : 4, lost: true)
        }
        guard session.path.due(at: Date()) else { return }
        let call = session.call
        let sameSockets = session.path.begin()
        Task { [weak self, weak session] in
            let refusal = await Task.detached(priority: .userInitiated) { () -> Error? in
                do {
                    try sameSockets ? call.restartIce() : call.moveMedia()
                    return nil
                } catch {
                    return error
                }
            }.value
            guard let self, let session, self.session === session else { return }
            if let refusal, (refusal as? SipralError)?.status == .wrongState {
                session.path.busy()
                return
            }
            session.path.done(sent: refusal == nil)
            self.note(refusal.map { "the call could not move: \($0)" } ?? "call offered on another path")
        }
    }

    /// A video call is held at arm's length: on the speaker unless the person
    /// wears something, and the screen stays on.
    private func videoRuns(_ on: Bool, session: CallSession) {
        UIApplication.shared.isIdleTimerDisabled = on || script.keepsScreenOn
        if let uuid = session.uuid {
            callKit?.reportVideo(uuid: uuid, on)
        }
        guard self.session === session else { return }
        let output = AVAudioSession.sharedInstance().currentRoute.outputs.first?.portType
        if on, output == .builtInReceiver {
            session.speakerForVideo = true
            setSpeaker(true)
        } else if !on, session.speakerForVideo {
            session.speakerForVideo = false
            if output == .builtInSpeaker { setSpeaker(false) }
        }
    }

    private func startAudio(_ session: CallSession) {
        guard session.audio == nil, let media = session.call.media else { return }
        let audio = CallAudio(media: media, device: VoiceProcessingAudioDevice(managesSession: bridge == nil))
        session.audio = audio
        audio.follow(session.call)
        if let bridge, let uuid = session.uuid {
            bridge.attach(audio, to: uuid)
        }
        session.observer = AudioSessionObserver(audio: audio)
        let transitions = audio.transitions()
        session.tasks.append(Task { [weak self, weak session] in
            for await transition in transitions {
                guard let self, let session else { return }
                self.note("audio \(transition)")
                if case .routeChanged(let route) = transition {
                    session.route = route.output
                    session.speaker = route.outputType == AVAudioSession.Port.builtInSpeaker.rawValue
                }
                if case .muteChanged(let muted) = transition {
                    session.muted = muted
                }
            }
        })
        audio.start()
        let output = AVAudioSession.sharedInstance().currentRoute.outputs.first
        session.route = output?.portName ?? ""
        session.speaker = output?.portType == .builtInSpeaker
        note("audio started at \(media.sampleRate) Hz, route \(session.route)")
    }

    private func sample(_ session: CallSession) {
        session.video.tick()
        findPath(session)
        if let report = session.video.report, Int(Date().timeIntervalSince(session.placedAt)) % 10 == 0 {
            note("video \(report)")
        }
        guard let media = session.call.media else { return }
        if let info = try? media.info() {
            session.encrypted = info.secured != 0
        }
        guard let stats = try? media.statistics() else { return }
        if stats.packets_received > 0 {
            session.quality = PlainWords.quality(score: stats.score, suffering: stats.suffering != 0)
        }
        if Int(Date().timeIntervalSince(session.placedAt)) % 10 == 0 {
            note("media sent \(stats.packets_sent), received \(stats.packets_received), lost \(stats.packets_lost), score \(stats.score)")
        }
    }

    private func ended(_ session: CallSession, event: SipralEvent) {
        let reason = event.callData?.endReason
        let status = event.callData?.statusCode ?? session.statusCode
        if let stats = session.call.finalStatistics {
            note("call ended (\(reason.map { "\($0)" } ?? "?"), SIP \(status)): sent \(stats.packets_sent), "
                + "received \(stats.packets_received), lost \(stats.packets_lost)")
        } else {
            note("call ended (\(reason.map { "\($0)" } ?? "?"), SIP \(status))")
        }
        record(session, status: status, reason: reason)
        session.phase = .ended
        session.finish()
        session.call.close()
        if self.session === session {
            self.session = nil
        }
        script.callEnded(on: self)
        if inBackground {
            suspendForBackground()
        }
    }

    /// The call in Recents, and for one placed here that did not get
    /// through, why, on the keypad.
    private func record(_ session: CallSession, status: UInt32, reason: SipralCallEndReason?) {
        var record = CallRecord(startedAt: session.placedAt, incoming: !session.outgoing, number: session.number,
                                name: session.name, outcome: .answered, seconds: 0, transferredTo: session.transferredTo)
        if let confirmed = session.confirmedAt {
            record.seconds = Int(Date().timeIntervalSince(confirmed))
        } else if session.outgoing {
            let why = PlainWords.callFailure(status: status, reason: reason)
            record.outcome = .notAnswered
            record.endText = why ?? (reason == .localHangup || reason == .cancelled ? "Cancelled" : nil)
            callError = why
        } else {
            record.outcome = session.declined || reason == .localHangup ? .declined : .missed
        }
        history.add(record)
    }

    // MARK: - in a call

    func hangUp() {
        guard let session else { return }
        if !session.outgoing, session.confirmedAt == nil {
            session.declined = true
        }
        if let callKit, let uuid = session.uuid {
            request(CXEndCallAction(call: uuid), via: callKit)
        } else {
            try? session.call.hangup()
        }
    }

    func setMuted(_ muted: Bool) {
        guard let session else { return }
        if let callKit, let uuid = session.uuid {
            request(CXSetMutedCallAction(call: uuid, muted: muted), via: callKit)
        } else {
            session.audio?.setMuted(muted)
            session.muted = muted
        }
    }

    func setHeld(_ held: Bool) {
        guard let session else { return }
        if let callKit, let uuid = session.uuid {
            request(CXSetHeldCallAction(call: uuid, onHold: held), via: callKit)
            return
        }
        do {
            if held {
                session.audio?.pause(.held)
                try session.call.hold()
            } else {
                session.audio?.resume(.held)
                try session.call.resume()
            }
            session.held = held
        } catch {
            note("hold failed: \(error)")
        }
    }

    /// Keypad tones, the way Settings says: in the audio through CallKit
    /// (which plays them to the person too), or one SIP INFO each.
    func sendDigits(_ digits: String) {
        guard let session else { return }
        session.digits += digits
        note("digits \(digits)")
        if settings.dtmf == .info {
            do {
                try session.call.sendDtmf(digits, via: .infoRelay)
            } catch {
                note("digits not sent: \(error)")
            }
        } else if let callKit, let uuid = session.uuid {
            request(CXPlayDTMFCallAction(call: uuid, digits: digits, type: .singleTone), via: callKit)
        } else {
            try? session.call.sendDtmf(digits)
        }
    }

    func setSpeaker(_ on: Bool) {
        do {
            try AVAudioSession.sharedInstance().overrideOutputAudioPort(on ? .speaker : .none)
            session?.speaker = on
        } catch {
            note("speaker override failed: \(error)")
        }
    }

    /// A blind transfer (RFC 3515): the far end is asked to call `typed`;
    /// once it has, the stack ends this call.
    func transfer(to typed: String) {
        guard let session else { return }
        let number = Dialling.cleaned(typed)
        guard !number.isEmpty else { return }
        let target = settings.target(for: number)
        do {
            try session.call.transfer(to: target)
            session.transferredTo = number
            session.transferText = "Transferring…"
            note("transfer to \(target)")
        } catch {
            session.transferText = "The transfer could not start. The call is still yours."
            note("transfer failed: \(error)")
        }
    }

    private func request(_ action: CXCallAction, via callKit: CallKitAdapter) {
        Task {
            do {
                try await callKit.request(action)
            } catch {
                note("CallKit refused \(type(of: action)): \(error)")
            }
        }
    }

    // MARK: - the network and the process

    /// Another network at the same address (`LaunchScript`).
    func sayNetworkChanged() {
        guard let stack else { return }
        networkChanged(SipralStack.Network(
            link: .wired, address: UDPSocket.parse(stack.bindAddress).host, interface: "script"
        ))
    }

    private func networkChanged(_ network: SipralStack.Network) {
        networkText = Self.describe(network)
        guard let stack else { return }
        do {
            let recovery = try stack.networkChanged(to: network)
            localAddress = stack.bindAddress
            note("network changed to \(networkText): \(recovery)")
        } catch {
            note("network change to \(networkText) failed: \(error)")
        }
    }

    /// The scene moved. Into the background with no call, the account is
    /// unregistered and the stack told it is suspending; back, it resumes
    /// and registers again. A call keeps everything as it is.
    func scene(active: Bool) {
        if !active {
            guard !inBackground else { return }
            inBackground = true
            note("background")
            session?.video.scene(visible: false)
            if session == nil, offer == nil {
                suspendForBackground()
            }
        } else {
            guard inBackground else { return }
            inBackground = false
            note("foreground")
            session?.video.scene(visible: true)
            readMicrophone()
            // an account that could not open at launch (no network, no name found) is tried
            // again each time the screen comes back, not only from Check again
            if stack == nil, !replacing, setupDone, settings.isComplete {
                note("not open: trying the account again")
                register()
                return
            }
            guard suspended, let stack else { return }
            suspended = false
            do {
                try stack.resumed()
                if let account, settings.registers {
                    registration = .registering
                    try account.register()
                }
            } catch {
                note("not resumed: \(error)")
            }
        }
    }

    private func suspendForBackground() {
        guard let stack, !suspended else { return }
        suspended = true
        let held = BackgroundTime()
        held.begin(name: "unregister")
        Task {
            await unregisterAccount()
            if suspended, session == nil {
                if let report = try? stack.suspending() {
                    note("suspended: \(report.unverified) bindings no longer believed, \(report.calls) calls")
                }
            }
            held.end()
        }
    }

    // MARK: - permissions

    func readMicrophone() {
        if #available(iOS 17.0, *) {
            switch AVAudioApplication.shared.recordPermission {
            case .granted: microphone = .granted
            case .denied: microphone = .denied
            default: microphone = .undetermined
            }
        } else {
            switch AVAudioSession.sharedInstance().recordPermission {
            case .granted: microphone = .granted
            case .denied: microphone = .denied
            default: microphone = .undetermined
            }
        }
    }

    func allowMicrophone() async {
        let granted: Bool
        if #available(iOS 17.0, *) {
            granted = await AVAudioApplication.requestRecordPermission()
        } else {
            granted = await withCheckedContinuation { continuation in
                AVAudioSession.sharedInstance().requestRecordPermission { continuation.resume(returning: $0) }
            }
        }
        note("microphone \(granted ? "allowed" : "refused")")
        readMicrophone()
    }

    // MARK: - More features

    /// The card shows until closed, and again a month after.
    var showsMoreFeatures: Bool {
        guard session == nil else { return false }
        guard let closed = moreFeaturesClosedAt else { return true }
        return Date().timeIntervalSince(closed) > 30 * 24 * 3600
    }

    func closeMoreFeatures() {
        let now = Date()
        store.moreFeaturesClosedAt = now
        moreFeaturesClosedAt = now
    }

    // MARK: - connection details and the log

    var version: String {
        let info = Bundle.main.infoDictionary
        return "\(info?["CFBundleShortVersionString"] ?? "?") (\(info?["CFBundleVersion"] ?? "?"))"
    }

    var sipralVersion: String {
        (try? Sipral.abiVersion()).map { "C ABI \($0.major).\($0.minor).\($0.patch)" } ?? "-"
    }

    var registrationText: String {
        switch registration {
        case .off: return inBackground || suspended ? "Not connected while the app is closed" : "Not connected"
        case .registering: return "Connecting"
        case .registered(let since): return "Connected since \(since.formatted(date: .omitted, time: .shortened))"
        case .failed(let why): return why
        }
    }

    func refreshDetails() {
        guard let stack else { return }
        localAddress = stack.bindAddress
    }

    /// The log file, written into the caches, for the share sheet: what the
    /// phone and the stack were, and every line logged, the password taken
    /// out.
    func writeEvidence() -> URL? {
        refreshDetails()
        log.flush()
        var about: [(String, String)] = [
            ("written", EvidenceLog.timestamp(Date())),
            ("application", "\(Bundle.main.bundleIdentifier ?? "?") \(version)"),
            ("Sipral", sipralVersion),
            ("device", "\(Self.machine()), \(UIDevice.current.systemName) \(UIDevice.current.systemVersion)"),
            ("CallKit", systemCalls ? "on" : "off (simulator)"),
            ("account", "\(settings.aor), server \(settings.serverText) (\(serverAddress)) over \(settings.transport.label)"),
            ("outbound proxy", settings.outboundProxy.isEmpty ? "none" : settings.outboundProxy),
            ("auth user", settings.effectiveAuthUser),
            ("encryption", settings.srtp.rawValue),
            ("keypad tones", settings.dtmf.rawValue),
            ("ice", settings.ice ? "on" : "off"),
            ("stun", settings.stunServer.isEmpty ? "none" : settings.stunServer),
            ("registration", registrationText),
            ("last SIP answer", lastStatus == 0 ? "none" : "\(lastStatus)"),
            ("time to ready", timeToReadyMs.map { "\($0) ms" } ?? "-"),
            ("local address", localAddress),
            ("network", networkText),
            ("battery", Self.battery()),
        ]
        if let session {
            about.append(("call", "\(session.remote), \(session.phase), quality \(session.quality ?? "-")"))
        }
        do {
            let url = try EvidenceBundle.write(
                into: FileManager.default.urls(for: .cachesDirectory, in: .userDomainMask)[0]
                    .appendingPathComponent("Evidence", isDirectory: true),
                about: about,
                logFiles: log.files,
                decisions: try? stack?.diagnosticsJson(),
                state: try? stack?.state(),
                secrets: [password, script.password ?? ""]
            )
            note("log written: \(url.lastPathComponent)")
            return url
        } catch {
            note("log not written: \(error)")
            return nil
        }
    }

    // MARK: - helpers

    static func describe(_ network: SipralStack.Network) -> String {
        PlainWords.link(network.link) + (network.address.map { ", \($0)" } ?? "")
    }

    /// The link alone, for the in-call pill.
    var linkText: String {
        networkText.components(separatedBy: ",").first ?? networkText
    }

    static func machine() -> String {
        var name = utsname()
        uname(&name)
        return withUnsafeBytes(of: &name.machine) { raw in
            String(decoding: raw.prefix { $0 != 0 }, as: UTF8.self)
        }
    }

    static func battery() -> String {
        UIDevice.current.isBatteryMonitoringEnabled = true
        let level = UIDevice.current.batteryLevel
        let state: String
        switch UIDevice.current.batteryState {
        case .charging: state = "charging"
        case .full: state = "full"
        case .unplugged: state = "unplugged"
        default: state = "unknown"
        }
        return level < 0 ? "unknown" : String(format: "%.0f%% (%@)", level * 100, state)
    }

    static func detail(of event: SipralEvent) -> String {
        if let registration = event.registrationData {
            return ": \(registration.state.map { "\($0)" } ?? "?") status \(registration.statusCode)"
        }
        if let call = event.callData, event.kind == .incomingCall || event.kind == .callEnded {
            let reason = event.kind == .callEnded ? call.endReason.map { " \($0)" } ?? "" : ""
            return ": \(call.fromUri ?? "?")\(reason)"
        }
        if let message = event.messageData, event.kind == .messagesWaiting {
            return ": waiting \(message.waiting), new \(message.newMessages), old \(message.oldMessages)"
        }
        return ""
    }
}

/// A few seconds of running time asked of iOS after the application left
/// the screen, given back once the work is done or when iOS wants it.
@MainActor
final class BackgroundTime {
    private var task = UIBackgroundTaskIdentifier.invalid

    func begin(name: String) {
        task = UIApplication.shared.beginBackgroundTask(withName: name) { [weak self] in
            Task { @MainActor in self?.end() }
        }
    }

    func end() {
        guard task != .invalid else { return }
        UIApplication.shared.endBackgroundTask(task)
        task = .invalid
    }
}
