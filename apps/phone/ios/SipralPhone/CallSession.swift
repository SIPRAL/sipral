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
    /// Declined here, rather than missed.
    var declined = false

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
    }

    /// The name if the far end gave one, else the number.
    var title: String { name ?? number }

    /// Lets go of everything the session holds; the call itself is the
    /// stack's to end.
    func finish() {
        for task in tasks {
            task.cancel()
        }
        tasks = []
        observer?.cancel()
        observer = nil
        audio?.close()
        audio = nil
    }
}

/// A call ringing in the application's own screen, where CallKit does not
/// show it (the simulator).
struct IncomingOffer: Identifiable {
    let id = UUID()
    let event: SipralEvent
    let caller: String
    let name: String?
    let arrivedAt = Date()

    var number: String { Dialling.user(of: caller) }
    var title: String { name.flatMap { $0.isEmpty ? nil : $0 } ?? number }
}
