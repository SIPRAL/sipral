// SPDX-License-Identifier: AGPL-3.0-only OR LicenseRef-Sipral-Commercial
// Copyright (c) 2026 Sipral

import Foundation

/// One call in Recents.
struct CallRecord: Codable, Equatable, Identifiable {
    enum Outcome: String, Codable {
        /// Talked: answered here, or the far end answered.
        case answered
        /// Rang here and nobody took it.
        case missed
        /// Declined here.
        case declined
        /// A call placed here that did not get through, or was given up
        /// while it rang.
        case notAnswered
    }

    var id = UUID()
    var startedAt: Date
    var incoming: Bool
    /// What to dial back: the user part of the far end's address, or the
    /// whole address when it has no user part worth dialling.
    var number: String
    /// The name the far end gave, if any.
    var name: String?
    var outcome: Outcome
    /// Seconds of talk; zero when nobody answered.
    var seconds: Int
    /// Why a call placed here did not get through ("Busy").
    var endText: String?
    /// The number the call was transferred to.
    var transferredTo: String?

    var title: String { name.flatMap { $0.isEmpty ? nil : $0 } ?? number }
    var isMissed: Bool { outcome == .missed }

    var symbol: String {
        switch outcome {
        case .missed: return "phone.down.fill"
        default: return incoming ? "phone.arrow.down.left" : "phone.arrow.up.right"
        }
    }

    /// `Incoming · 4:12`, `Missed`, `Outgoing · Busy`.
    var summary: String {
        var parts: [String] = []
        switch outcome {
        case .answered:
            parts.append(incoming ? "Incoming" : "Outgoing")
            parts.append(Dialling.duration(seconds))
        case .missed:
            parts.append("Missed")
        case .declined:
            parts.append("Declined")
        case .notAnswered:
            parts.append("Outgoing")
            parts.append(endText ?? "Not answered")
        }
        if let transferredTo { parts.append("transferred to \(transferredTo)") }
        return parts.joined(separator: " · ")
    }
}

/// Recents, newest first, kept as one JSON file that no backup carries
/// away. The last `limit` calls.
@MainActor
final class CallHistory: ObservableObject {
    @Published private(set) var records: [CallRecord] = []

    let limit: Int
    private let file: URL
    /// Told when the file could not be written; the list on screen stays.
    var saveFailed: ((Error) -> Void)?

    init(file: URL, limit: Int = 500) {
        self.file = file
        self.limit = limit
        if let data = try? Data(contentsOf: file),
           let stored = try? Self.decoder.decode([CallRecord].self, from: data) {
            records = stored
        }
    }

    static func standard() -> CallHistory {
        let base = FileManager.default.urls(for: .applicationSupportDirectory, in: .userDomainMask)[0]
        return CallHistory(file: base.appendingPathComponent("Recents", isDirectory: true).appendingPathComponent("calls.json"))
    }

    func add(_ record: CallRecord) {
        records.insert(record, at: 0)
        if records.count > limit {
            records.removeLast(records.count - limit)
        }
        save()
    }

    func delete(_ id: UUID) {
        records.removeAll { $0.id == id }
        save()
    }

    func deleteAll() {
        records = []
        save()
    }

    /// Calls missed since `date`, for the badge on Recents.
    func missed(since date: Date?) -> Int {
        records.filter { $0.isMissed && $0.startedAt > (date ?? .distantPast) }.count
    }

    private func save() {
        do {
            var directory = file.deletingLastPathComponent()
            try FileManager.default.createDirectory(at: directory, withIntermediateDirectories: true)
            var excluded = URLResourceValues()
            excluded.isExcludedFromBackup = true
            try directory.setResourceValues(excluded)
            try Self.encoder.encode(records).write(to: file, options: [.atomic, .completeFileProtectionUntilFirstUserAuthentication])
        } catch {
            saveFailed?(error)
        }
    }

    private static let encoder: JSONEncoder = {
        let encoder = JSONEncoder()
        encoder.dateEncodingStrategy = .iso8601
        return encoder
    }()

    private static let decoder: JSONDecoder = {
        let decoder = JSONDecoder()
        decoder.dateDecodingStrategy = .iso8601
        return decoder
    }()
}
