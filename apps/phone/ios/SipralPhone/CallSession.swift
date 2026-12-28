// SPDX-License-Identifier: AGPL-3.0-only OR LicenseRef-Sipral-Commercial
// Copyright (c) 2026 Sipral

import Foundation
import Sipral

/// The one call on screen: the stack's `Call`, the system's UUID for it
/// when CallKit shows it, and its audio once media has started.
@MainActor
final class CallSession: ObservableObject, Identifiable {
    enum Phase: Equatable {
        case calling, ringing, connected, ended
    }

    let id = UUID()
    let call: Call
    /// CallKit's identifier, `nil` when the system does not show the call
    /// (the simulator).
    let uuid: UUID?
    /// The far end's address.
    let remote: String
    /// What the screen and Recents name the far end by.
    let number: String
    let name: String?
    let outgoing: Bool
    let placedAt: Date
    let video: VideoControl

    @Published var phase = Phase.calling
    @Published var confirmedAt: Date?
    @Published var muted = false
    @Published var held = false
    @Published var speaker = false
    @Published var route = ""
    @Published var digits = ""
    /// The stack's 0 to 100 score in a word, once audio flows.
    @Published var quality: String?
    @Published var encrypted: Bool?
    /// What the last transfer asked came to, said for a person.
    @Published var transferText: String?
    /// The number the call was handed to, once the transfer succeeded.
    var transferredTo: String?
    /// The last SIP code seen on the call, for Recents and the error text.
    var statusCode: UInt32 = 0
    /// The speaker was turned on for the video, and goes off with it.
    var speakerForVideo = false
    /// Declined here, rather than missed.
    var declined = false

    var path = PathSearch()

    var audio: CallAudio?
    var observer: AudioSessionObserver?
    var tasks: [Task<Void, Never>] = []

    init(call: Call, uuid: UUID?, remote: String, name: String?, outgoing: Bool, placedAt: Date = Date()) {
        self.call = call
        self.uuid = uuid
        self.remote = remote
        number = Dialling.user(of: remote)
        self.name = name.flatMap { $0.isEmpty ? nil : $0 }
        self.outgoing = outgoing
        self.placedAt = placedAt
        video = VideoControl(call: call)
    }

    /// The name if the far end gave one, else the number.
    var title: String { name ?? number }

    /// How far the call has come, or how long it has lasted.
    func status(at now: Date) -> String {
        switch phase {
        case .calling: return outgoing ? "Calling…" : "Connecting…"
        case .ringing: return outgoing ? "Ringing…" : "Incoming call"
        case .ended: return "Call ended"
        case .connected:
            guard let since = confirmedAt else { return "Connected" }
            return Dialling.duration(Int(now.timeIntervalSince(since)))
        }
    }

    /// Lets go of everything the session holds; the call itself is the
    /// stack's to end.
    func finish() {
        for task in tasks {
            task.cancel()
        }
        tasks = []
        video.finish()
        observer?.cancel()
        observer = nil
        audio?.close()
        audio = nil
    }
}

/// When a call is next to ask its far end for another path, and what became
/// of the last time.
struct PathSearch {
    /// ICE lost the path of the sound.
    var soundLost = false
    private var at: Date?
    /// Wanted because the path was lost, and not for a new network.
    private var onlyWhileLost = false
    /// Asked, and not answered yet.
    private var open = false
    private var refusals = 0
    /// Asked at least once since the path was lost.
    private(set) var asked = false
    /// The request is being made now.
    private var asking = false

    var wanted: Bool { at != nil || asking }

    /// `lost`: wanted only for as long as the path is, unless it was already
    /// wanted for another reason.
    mutating func want(after seconds: TimeInterval, lost: Bool = false, now: Date = Date()) {
        onlyWhileLost = lost && (at == nil || onlyWhileLost)
        at = now.addingTimeInterval(seconds)
    }

    func due(at now: Date) -> Bool {
        guard let at, !asking else { return false }
        return now >= at
    }

    /// The request is about to be made, and `busy` or `done` is to follow;
    /// what is wanted from here on is another. Whether the network is the one
    /// it was, and the sockets are good.
    mutating func begin() -> Bool {
        at = nil
        asking = true
        return onlyWhileLost
    }

    /// Another change of the call is unanswered: due again.
    mutating func busy(now: Date = Date()) {
        asking = false
        at = at ?? now
    }

    /// The request left, or never will.
    mutating func done(sent: Bool) {
        asking = false
        open = sent
        asked = true
    }

    /// The far end took a change of the call, or refused one: whether that
    /// was this one. A refusal, which may be two requests that crossed, is
    /// answered with another a few times.
    mutating func settled(refused: Bool, again seconds: TimeInterval, now: Date = Date()) -> Bool {
        guard open else { return false }
        open = false
        refusals = refused ? refusals + 1 : 0
        if refused, refusals <= 3 { want(after: seconds, now: now) }
        return true
    }

    /// The path is back.
    mutating func found() {
        asked = false
        if onlyWhileLost { at = nil }
    }
}

/// A call ringing in the application's own screen, where CallKit does not
/// show it (the simulator).
struct IncomingOffer: Identifiable {
    let id = UUID()
    let event: SipralEvent
    let caller: String
    let name: String?
    /// The far end would show its picture, and see this end's.
    let video: Bool
    let arrivedAt = Date()

    var number: String { Dialling.user(of: caller) }
    var title: String { name.flatMap { $0.isEmpty ? nil : $0 } ?? number }
}
