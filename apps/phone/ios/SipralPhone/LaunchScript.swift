// SPDX-License-Identifier: AGPL-3.0-only OR LicenseRef-Sipral-Commercial
// Copyright (c) 2026 Sipral

import Foundation

/// A run driven from the launch environment instead of the screen, for the
/// simulator and the lab, where nobody taps: `xcrun simctl launch` hands
/// the application every `SIMCTL_CHILD_<NAME>` as `<NAME>`, and Xcode's
/// scheme editor does the same on a phone. Read in debug builds only; a
/// release build ignores the environment. Nothing given here is saved
/// unless `SIPRAL_PHONE_SAVE=1` says so, and an account given here skips
/// the first-run screens for this run.
///
/// - `SIPRAL_PHONE_SERVER`, `_PORT`, `_TRANSPORT` (udp, tcp, tls), `_USER`,
///   `_AUTH_USER`, `_PASSWORD`, `_PROXY`, `_SRTP` (off, offered,
///   required), `_DTMF_MODE` (rfc4733, info), `_VOICEMAIL`, `_REGISTER=0` for a
///   peer with no registrar, `_ICE=1`, `_STUN`: the account for this run.
///   `SIPRAL_PHONE_SAVE=1` keeps it as the account form's Connect would.
///   `SIPRAL_PHONE_PATH_MTU`: how large a datagram gets to that peer, for one
///   that takes no TCP.
/// - `SIPRAL_PHONE_NETWORK_AFTER`: that many seconds after the call was placed
///   or taken, the stack is told of another network at the same address.
/// - `SIPRAL_PHONE_CALL`: what to dial once registered (or after five
///   seconds), `SIPRAL_PHONE_CALL_AFTER` seconds later (default none);
///   `SIPRAL_PHONE_CALL_SECONDS`: hang up that long after the call is
///   placed; `SIPRAL_PHONE_DTMF`: digits sent three seconds in.
/// - `SIPRAL_PHONE_ANSWER=1`: answer a call ringing in the application's
///   own screen (the simulator's) at once.
/// - `SIPRAL_PHONE_VIDEO=1`: calls go out with video, and calls that offer it
///   are answered with it; `SIPRAL_PHONE_VIDEO=accept`: only what the far
///   end offers, with the call or in it, is taken.
///   `SIPRAL_PHONE_CAMERA=drawn`: a drawn picture with a frame counter in
///   the camera's place (always so on the simulator).
///   `SIPRAL_PHONE_VIDEO_AFTER`, `_VIDEO_OFF_AFTER`, `_CAMERA_OFF_AFTER`,
///   `_CAMERA_ON_AFTER`, `_CAMERA_SWITCH_AFTER`: what the in-call buttons do,
///   that many seconds after the call was placed or taken.
/// - `SIPRAL_PHONE_EVIDENCE=1`: write the log file when a call ends;
///   `SIPRAL_PHONE_UNREGISTER=1`: unregister when it ends.
/// - `SIPRAL_PHONE_SCREEN_ON=1`: keep the screen on while the application
///   is in front.
struct LaunchScript {
    enum Video {
        case off, accepted, calls
    }

    let settings: PhoneSettings?
    let password: String?
    let call: String?
    let callAfter: Int
    let callSeconds: Int?
    let digits: String?
    let answers: Bool
    let evidence: Bool
    let unregisters: Bool
    let keepsScreenOn: Bool
    let saves: Bool
    let video: Video
    let drawsPicture: Bool
    let videoAfter: Int?
    let videoOffAfter: Int?
    let cameraOffAfter: Int?
    let cameraOnAfter: Int?
    let cameraSwitchAfter: Int?
    let networkAfter: Int?
    let pathMtu: UInt32

    /// The process's own environment in a debug build, none in a release.
    static var current: LaunchScript {
        #if DEBUG
        return LaunchScript(environment: ProcessInfo.processInfo.environment)
        #else
        return LaunchScript(environment: [:])
        #endif
    }

    init(environment: [String: String]) {
        func value(_ name: String) -> String? {
            environment["SIPRAL_PHONE_\(name)"].flatMap { $0.isEmpty ? nil : $0 }
        }
        if let server = value("SERVER"), let user = value("USER") {
            var settings = PhoneSettings()
            settings.server = server
            settings.user = user
            settings.port = value("PORT").flatMap(UInt16.init)
            settings.transport = value("TRANSPORT").flatMap(SignallingChoice.init(rawValue:)) ?? .udp
            settings.authUser = value("AUTH_USER") ?? ""
            settings.outboundProxy = value("PROXY") ?? ""
            settings.srtp = value("SRTP").flatMap(SrtpChoice.init(rawValue:)) ?? .off
            settings.dtmf = value("DTMF_MODE").flatMap(DtmfChoice.init(rawValue:)) ?? .rfc4733
            settings.voicemail = value("VOICEMAIL") ?? ""
            settings.registers = value("REGISTER") != "0"
            settings.ice = value("ICE") == "1"
            settings.stunServer = value("STUN") ?? ""
            self.settings = settings
        } else {
            settings = nil
        }
        password = value("PASSWORD")
        call = value("CALL")
        callAfter = value("CALL_AFTER").flatMap(Int.init) ?? 0
        callSeconds = value("CALL_SECONDS").flatMap(Int.init)
        digits = value("DTMF")
        answers = value("ANSWER") == "1"
        evidence = value("EVIDENCE") == "1"
        unregisters = value("UNREGISTER") == "1"
        keepsScreenOn = value("SCREEN_ON") == "1"
        saves = value("SAVE") == "1"
        switch value("VIDEO") {
        case "1": video = .calls
        case "accept": video = .accepted
        default: video = .off
        }
        drawsPicture = value("CAMERA") == "drawn"
        videoAfter = value("VIDEO_AFTER").flatMap(Int.init)
        videoOffAfter = value("VIDEO_OFF_AFTER").flatMap(Int.init)
        cameraOffAfter = value("CAMERA_OFF_AFTER").flatMap(Int.init)
        cameraOnAfter = value("CAMERA_ON_AFTER").flatMap(Int.init)
        cameraSwitchAfter = value("CAMERA_SWITCH_AFTER").flatMap(Int.init)
        networkAfter = value("NETWORK_AFTER").flatMap(Int.init)
        pathMtu = value("PATH_MTU").flatMap(UInt32.init) ?? 0
    }

    /// The in-call video buttons and the change of network, each at its
    /// second of `session`.
    @MainActor
    func drive(_ session: CallSession, on model: PhoneModel) {
        func after(_ seconds: Int?, _ action: @escaping @MainActor () -> Void) {
            guard let seconds else { return }
            session.tasks.append(Task {
                try? await Task.sleep(nanoseconds: UInt64(seconds) * 1_000_000_000)
                if !Task.isCancelled { action() }
            })
        }
        session.video.acceptsOffers = video != .off
        after(videoAfter) { model.toggleVideo() }
        after(videoOffAfter) { model.toggleVideo() }
        after(cameraOffAfter) { [weak session] in session?.video.setCamera(false) }
        after(cameraOnAfter) { [weak session] in session?.video.setCamera(true) }
        after(cameraSwitchAfter) { [weak session] in session?.video.switchCamera() }
        after(networkAfter) { model.sayNetworkChanged() }
    }

    @MainActor
    func run(on model: PhoneModel) {
        guard let call else { return }
        Task {
            for _ in 0..<100 {
                if case .registered = model.registration, model.canDial { break }
                try? await Task.sleep(nanoseconds: 50_000_000)
            }
            if callAfter > 0 {
                try? await Task.sleep(nanoseconds: UInt64(callAfter) * 1_000_000_000)
            }
            guard model.canDial else {
                model.log.note("scripted call to \(call) not placed: no account")
                return
            }
            model.dial(call)
        }
    }

    @MainActor
    func callEnded(on model: PhoneModel) {
        if evidence {
            _ = model.writeEvidence()
        }
        if unregisters {
            model.unregister()
        }
    }
}
