// SPDX-License-Identifier: AGPL-3.0-only OR LicenseRef-Sipral-Commercial
// Copyright (c) 2026 Sipral

import XCTest
@testable import SipralPhone

/// Recents as kept on disk and as each row reads.
@MainActor
final class CallHistoryTests: XCTestCase {
    private var directory: URL!

    override func setUpWithError() throws {
        directory = FileManager.default.temporaryDirectory.appendingPathComponent(UUID().uuidString, isDirectory: true)
    }

    override func tearDownWithError() throws {
        try? FileManager.default.removeItem(at: directory)
    }

    private var file: URL { directory.appendingPathComponent("calls.json") }

    private func record(_ number: String, at seconds: TimeInterval, outcome: CallRecord.Outcome = .answered,
                        incoming: Bool = true) -> CallRecord {
        CallRecord(startedAt: Date(timeIntervalSince1970: 1_790_000_000 + seconds), incoming: incoming, number: number,
                   name: nil, outcome: outcome, seconds: outcome == .answered ? 65 : 0)
    }

    func testNewestFirstAndKeptAcrossLaunches() {
        let history = CallHistory(file: file)
        history.add(record("150", at: 0))
        history.add(record("151", at: 10, outcome: .missed))
        XCTAssertEqual(history.records.map(\.number), ["151", "150"])

        let again = CallHistory(file: file)
        XCTAssertEqual(again.records, history.records)
        let excluded = try? directory.resourceValues(forKeys: [.isExcludedFromBackupKey]).isExcludedFromBackup
        XCTAssertEqual(excluded, true, "Recents are not carried away by a backup")
    }

    func testOnlyTheLastCallsAreKept() {
        let history = CallHistory(file: file, limit: 3)
        for index in 0..<5 {
            history.add(record("\(index)", at: TimeInterval(index)))
        }
        XCTAssertEqual(history.records.map(\.number), ["4", "3", "2"])
    }

    func testDeletingOneOrAll() {
        let history = CallHistory(file: file)
        let first = record("150", at: 0)
        history.add(first)
        history.add(record("151", at: 10))
        history.delete(first.id)
        XCTAssertEqual(CallHistory(file: file).records.map(\.number), ["151"])
        history.deleteAll()
        XCTAssertTrue(CallHistory(file: file).records.isEmpty)
    }

    func testMissedCallsSinceRecentsWasLastOpened() {
        let history = CallHistory(file: file)
        history.add(record("150", at: 0, outcome: .missed))
        history.add(record("151", at: 20, outcome: .missed))
        history.add(record("152", at: 30))
        XCTAssertEqual(history.missed(since: nil), 2)
        XCTAssertEqual(history.missed(since: Date(timeIntervalSince1970: 1_790_000_010)), 1)
    }

    func testEachRowSaysHowTheCallWent() {
        XCTAssertEqual(record("150", at: 0).summary, "Incoming · 1:05")
        XCTAssertEqual(record("150", at: 0, outcome: .missed).summary, "Missed")
        XCTAssertEqual(record("150", at: 0, outcome: .declined).summary, "Declined")
        var failed = record("150", at: 0, outcome: .notAnswered, incoming: false)
        failed.endText = "Busy."
        XCTAssertEqual(failed.summary, "Outgoing · Busy.")
        var transferred = record("150", at: 0)
        transferred.transferredTo = "170"
        XCTAssertEqual(transferred.summary, "Incoming · 1:05 · transferred to 170")
        var named = record("150", at: 0)
        XCTAssertEqual(named.title, "150")
        named.name = "Ana"
        XCTAssertEqual(named.title, "Ana")
        XCTAssertEqual(record("150", at: 0, outcome: .missed).symbol, "phone.down.fill")
        XCTAssertEqual(record("150", at: 0, incoming: false).symbol, "phone.arrow.up.right")
    }
}
