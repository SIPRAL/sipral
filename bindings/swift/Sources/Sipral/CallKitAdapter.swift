// SPDX-License-Identifier: AGPL-3.0-only OR LicenseRef-Sipral-Commercial
// Copyright (c) 2026 Sipral

// `canImport(CallKit)` is true on macOS, where every type is unavailable;
// `os(iOS)` covers iOS and Mac Catalyst.
#if canImport(CallKit) && os(iOS)
@preconcurrency import AVFoundation
import CallKit
import Foundation

/// The real `CXProvider`-backed `CallKitProviding`.
///
/// iOS and Mac Catalyst only. Not unit-tested: the logic lives in
/// `CallKitBridge`, tested against a recorder; this is a thin wrapper.
public final class CallKitAdapter: NSObject, CallKitProviding, @unchecked Sendable {
    private let provider: CXProvider
    private let controller = CXCallController()
    public weak var bridge: CallKitBridge?

    private let stateQueue = DispatchQueue(label: "org.sipral.callkit.adapter")
    /// Calls placed through `startOutgoingCall`, and those of them already
    /// reported connected; guarded by `stateQueue`.
    private var outgoing: Set<UUID> = []
    private var connected: Set<UUID> = []
    /// The configuration last given to the provider; guarded by `stateQueue`.
    private var current: CXProviderConfiguration

    public init(configuration: CXProviderConfiguration) {
        current = Self.copied(configuration)
        provider = CXProvider(configuration: configuration)
        super.init()
        provider.setDelegate(self, queue: nil)
    }

    /// What the provider shows calls with now: a copy, so changing it changes
    /// nothing until it is given to `update(configuration:)`. Kept here, since
    /// a `CXProvider` the system refuses (the Simulator's) does not give its
    /// configuration back.
    public var configuration: CXProviderConfiguration {
        stateQueue.sync { Self.copied(current) }
    }

    /// Show calls with `configuration` from the next one iOS is told of,
    /// such as a ringtone the user has just picked in the application's
    /// settings. The provider, its delegate and the CallKit and PushKit
    /// bridges over it stay as they are; a call already on screen keeps what
    /// it was reported with.
    public func update(configuration: CXProviderConfiguration) {
        let kept = Self.copied(configuration)
        stateQueue.sync { current = kept }
        provider.configuration = kept
    }

    private static func copied(_ configuration: CXProviderConfiguration) -> CXProviderConfiguration {
        // NSCopying hands back the same class
        configuration.copy() as? CXProviderConfiguration ?? configuration
    }

    /// Ring with `sound`, a file in the application's main bundle (as
    /// `CXProviderConfiguration.ringtoneSound`), or with the phone's own
    /// ringtone when it is `nil`, from the next incoming call; the rest of the
    /// configuration is kept.
    public func updateRingtone(_ sound: String?) {
        let changed = configuration
        changed.ringtoneSound = sound
        update(configuration: changed)
    }

    public func reportIncomingCall(uuid: UUID, callerId: String, completion: @Sendable @escaping (Error?) -> Void) {
        reportIncomingCall(uuid: uuid, callerId: callerId, displayName: nil, completion: completion)
    }

    /// The caller's URI as the call's generic handle, and `displayName`,
    /// when there is one, as the name the screen and recents show.
    public func reportIncomingCall(
        uuid: UUID, callerId: String, displayName: String?, completion: @Sendable @escaping (Error?) -> Void
    ) {
        let update = CXCallUpdate()
        update.remoteHandle = CXHandle(type: .generic, value: callerId)
        update.localizedCallerName = displayName
        update.hasVideo = false
        provider.reportNewIncomingCall(with: uuid, update: update, completion: completion)
    }

    /// Only the name changes; the handle stays the one reported.
    public func reportCallerName(uuid: UUID, displayName: String) {
        let update = CXCallUpdate()
        update.localizedCallerName = displayName
        provider.reportCall(with: uuid, updated: update)
    }

    /// The handle and, when there is one, the name: for a screen a push
    /// raised without naming the caller.
    public func reportCaller(uuid: UUID, callerId: String, displayName: String?) {
        let update = CXCallUpdate()
        update.remoteHandle = CXHandle(type: .generic, value: callerId)
        if let displayName {
            update.localizedCallerName = displayName
        }
        provider.reportCall(with: uuid, updated: update)
    }

    /// Whether the call has video, as it is offered, starts and ends: a video
    /// call answered on the lock screen opens the application. The
    /// configuration's `supportsVideo` is the application's to set.
    public func reportVideo(uuid: UUID, _ hasVideo: Bool) {
        let update = CXCallUpdate()
        update.hasVideo = hasVideo
        provider.reportCall(with: uuid, updated: update)
    }

    /// An outgoing call's progress is the system's to show
    /// (`reportOutgoingCall(with:startedConnectingAt:)`); an incoming
    /// call's needs no report, since fulfilling `CXAnswerCallAction` says it.
    public func reportCallConnecting(uuid: UUID) {
        guard isOutgoing(uuid) else { return }
        provider.reportOutgoingCall(with: uuid, startedConnectingAt: nil)
    }

    /// Reported once per outgoing call, on its first confirmation or media.
    public func reportCallConnected(uuid: UUID) {
        let first = stateQueue.sync { outgoing.contains(uuid) && connected.insert(uuid).inserted }
        guard first else { return }
        provider.reportOutgoingCall(with: uuid, connectedAt: nil)
    }

    public func reportCallEnded(uuid: UUID, reason: CallKitBridge.EndReason) {
        stateQueue.sync {
            outgoing.remove(uuid)
            connected.remove(uuid)
        }
        let cxReason: CXCallEndedReason
        switch reason {
        case .localHangup, .remoteHangup: cxReason = .remoteEnded
        case .failed: cxReason = .failed
        case .unanswered: cxReason = .unanswered
        case .answeredElsewhere: cxReason = .answeredElsewhere
        }
        provider.reportCall(with: uuid, endedAt: nil, reason: cxReason)
    }

    private func isOutgoing(_ uuid: UUID) -> Bool {
        stateQueue.sync { outgoing.contains(uuid) }
    }

    /// Asks the system for an outgoing call to `callee`
    /// (`CXStartCallAction`), then runs `dial` (normally
    /// `SipralStack.placeCall`) and binds the call it returns to `bridge`.
    /// Nothing is dialled if the system refuses; a `dial` that throws is
    /// reported failed before the error is rethrown. The call then shows in
    /// the system's call screen and recents, and a cellular call holds it
    /// as it would an incoming one.
    public func startOutgoingCall(callee: String, dial: () throws -> Call) async throws -> (uuid: UUID, call: Call) {
        guard let bridge else { throw CallKitBridgeError.notAttached }
        let uuid = UUID()
        stateQueue.sync { _ = outgoing.insert(uuid) }
        let start = CXStartCallAction(call: uuid, handle: CXHandle(type: .generic, value: callee))
        do {
            try await controller.request(CXTransaction(action: start))
        } catch {
            stateQueue.sync { _ = outgoing.remove(uuid) }
            throw error
        }
        let call: Call
        do {
            call = try dial()
        } catch {
            reportCallEnded(uuid: uuid, reason: .failed)
            throw error
        }
        reportCallConnecting(uuid: uuid)
        bridge.bind(uuid: uuid, to: call)
        return (uuid, call)
    }

    /// The consultation leg of an attended transfer, shown as a second call
    /// while `held` waits on hold: one transaction asks the system to hold
    /// `held` (`CXSetHeldCallAction`, which comes back through this
    /// delegate to `CallKitBridge.handleHold(uuid:onHold:)`) and to start a
    /// call to `callee`. Then `dial` runs, normally `Call.consult(target:)`
    /// on `held`'s call, and the call it returns is bound with
    /// `CallKitBridge.bindConsultation(uuid:to:holding:)`: the
    /// application's transfer button calls `CallKitBridge.handleTransfer`,
    /// and ending the consultation takes `held` off hold again. Nothing is
    /// dialled if the system refuses; a `dial` that throws is reported
    /// failed, and `held` taken off hold, before the error is rethrown.
    public func startConsultation(
        holding held: UUID, callee: String, dial: () throws -> Call
    ) async throws -> (uuid: UUID, call: Call) {
        guard let bridge else { throw CallKitBridgeError.notAttached }
        let uuid = UUID()
        stateQueue.sync { _ = outgoing.insert(uuid) }
        let hold = CXSetHeldCallAction(call: held, onHold: true)
        let start = CXStartCallAction(call: uuid, handle: CXHandle(type: .generic, value: callee))
        do {
            try await controller.request(CXTransaction(actions: [hold, start]))
        } catch {
            stateQueue.sync { _ = outgoing.remove(uuid) }
            throw error
        }
        let call: Call
        do {
            call = try dial()
        } catch {
            reportCallEnded(uuid: uuid, reason: .failed)
            requestUnhold(uuid: held)
            throw error
        }
        reportCallConnecting(uuid: uuid)
        bridge.bindConsultation(uuid: uuid, to: call, holding: held)
        return (uuid, call)
    }

    /// Takes `uuid` off hold as the system's own button would; a refusal
    /// leaves it held, for the person to resume.
    public func requestUnhold(uuid: UUID) {
        controller.request(CXTransaction(action: CXSetHeldCallAction(call: uuid, onHold: false))) { _ in }
    }

    /// Asks the system to perform `action` on a call it shows: a mute, a
    /// hold, digits or the end, from the application's own buttons. The
    /// system's screen and the application's then agree, and the action
    /// comes back through this delegate to `bridge` like one the system
    /// started.
    public func request(_ action: CXCallAction) async throws {
        try await controller.request(CXTransaction(action: action))
    }
}

extension CallKitAdapter: CXProviderDelegate {
    public func providerDidReset(_ provider: CXProvider) {
        bridge?.providerDidReset()
    }

    /// Configure category and mode only; with CallKit the system activates
    /// the session (`provider(_:didActivate:)`).
    public static func configureAudioSession(_ session: AVAudioSession = .sharedInstance()) throws {
        try session.setCategory(.playAndRecord, mode: .voiceChat, options: [.allowBluetoothHFP])
    }

    /// Fulfilled once the call is really answered: at once for a call that
    /// has arrived, when its INVITE is matched for one a push showed first
    /// (`CallKitBridge.handleAnswer(uuid:completion:)`).
    public func provider(_ provider: CXProvider, perform action: CXAnswerCallAction) {
        do {
            try Self.configureAudioSession()
        } catch {
            action.fail()
            return
        }
        guard let bridge else {
            action.fail()
            return
        }
        bridge.handleAnswer(uuid: action.callUUID) { error in
            if error == nil {
                action.fulfill()
            } else {
                action.fail()
            }
        }
    }

    /// An Answer that waited too long for its INVITE: the call is ended
    /// and its INVITE, if it comes, declined.
    public func provider(_ provider: CXProvider, timedOutPerforming action: CXAction) {
        if let answer = action as? CXAnswerCallAction {
            bridge?.answerTimedOut(uuid: answer.callUUID)
        }
    }

    /// The call `startOutgoingCall` asked for: the session's category set,
    /// the dialling left to it.
    public func provider(_ provider: CXProvider, perform action: CXStartCallAction) {
        do {
            try Self.configureAudioSession()
            action.fulfill()
        } catch {
            action.fail()
        }
    }

    public func provider(_ provider: CXProvider, didActivate audioSession: AVAudioSession) {
        bridge?.audioSessionActivated()
    }

    public func provider(_ provider: CXProvider, didDeactivate audioSession: AVAudioSession) {
        bridge?.audioSessionDeactivated()
    }

    public func provider(_ provider: CXProvider, perform action: CXSetMutedCallAction) {
        do {
            try bridge?.handleMute(uuid: action.callUUID, muted: action.isMuted)
            action.fulfill()
        } catch {
            action.fail()
        }
    }

    public func provider(_ provider: CXProvider, perform action: CXEndCallAction) {
        do {
            try bridge?.handleEnd(uuid: action.callUUID)
            action.fulfill()
        } catch {
            action.fail()
        }
    }

    public func provider(_ provider: CXProvider, perform action: CXSetHeldCallAction) {
        do {
            try bridge?.handleHold(uuid: action.callUUID, onHold: action.isOnHold)
            action.fulfill()
        } catch {
            action.fail()
        }
    }

    public func provider(_ provider: CXProvider, perform action: CXPlayDTMFCallAction) {
        do {
            try bridge?.handleDtmf(uuid: action.callUUID, digits: action.digits)
            action.fulfill()
        } catch {
            action.fail()
        }
    }
}
#endif
