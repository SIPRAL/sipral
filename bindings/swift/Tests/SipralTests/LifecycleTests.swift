// SPDX-License-Identifier: AGPL-3.0-only OR LicenseRef-Sipral-Commercial
// Copyright (c) 2026 Sipral

#if canImport(CryptoKit)
import Foundation
import XCTest
@testable import Sipral

/// A snapshot store in memory, standing in for the Keychain.
final class MemorySnapshotStore: SipralSnapshotStore, @unchecked Sendable {
    private let lock = NSLock()
    private var values: [String: [UInt8]] = [:]

    var keys: [String] { lock.withLock { Array(values.keys) } }

    func read(_ key: String) throws -> [UInt8]? { lock.withLock { values[key] } }

    func write(_ value: [UInt8]?, for key: String) throws {
        lock.withLock { values[key] = value }
    }
}

/// A store over a Keychain that is busy until `open()`, and that refuses
/// the first `refusals` writes the way a failed one throws.
final class SlowSnapshotStore: SipralSnapshotStore, @unchecked Sendable {
    private let lock = NSLock()
    private let gate = DispatchSemaphore(value: 0)
    private var opened = false
    private var refusals: Int
    private var values: [String: [UInt8]] = [:]
    private var counts = (writes: 0, reads: 0, arrivals: 0)

    init(refusals: Int = 0) {
        self.refusals = refusals
    }

    var keys: [String] { lock.withLock { Array(values.keys) } }
    var writes: Int { lock.withLock { counts.writes } }
    var reads: Int { lock.withLock { counts.reads } }
    /// Writes that have reached the store, held up or not.
    var arrivals: Int { lock.withLock { counts.arrivals } }

    func open() {
        lock.withLock { opened = true }
        gate.signal()
    }

    private func waitOpen() {
        if lock.withLock({ opened }) { return }
        gate.wait()
        gate.signal()
    }

    func read(_ key: String) throws -> [UInt8]? {
        lock.withLock { counts.reads += 1 }
        waitOpen()
        return lock.withLock { values[key] }
    }

    func write(_ value: [UInt8]?, for key: String) throws {
        lock.withLock { counts.arrivals += 1 }
        waitOpen()
        try lock.withLock {
            if refusals > 0 {
                refusals -= 1
                throw SipralSnapshotStoreError(status: -25308)
            }
            if value != nil { counts.writes += 1 }
            values[key] = value
        }
    }
}

/// What a mobile application calls as it goes to the background and comes
/// back, and the registration it carries into a later process
/// (`docs/15-mobile.md`, "C3").
final class LifecycleTests: XCTestCase {
    private func until(_ seconds: Double = 10, _ what: () throws -> Bool) async throws -> Bool {
        let deadline = Date().addingTimeInterval(seconds)
        while try !what(), Date() < deadline {
            try await Task.sleep(nanoseconds: 20_000_000)
        }
        return try what()
    }

    private func registeredAccount(on stack: SipralStack, registrar: DatagramRegistrar) async throws -> Account {
        let account = try stack.addAccount(
            aor: "sip:alice@example.com", registrarAddress: registrar.address, registrar: "sip:example.com"
        )
        try account.register()
        let registered = try await until { try account.registrationState == .registered }
        XCTAssertTrue(registered, "the account never registered")
        return account
    }

    /// The binding stops being believed on the way into suspend, nothing is
    /// sent then, and the way back proves it with a REGISTER.
    func testSuspendingSendsNothingAndResumingRegistersAgain() async throws {
        let registrar = try DatagramRegistrar()
        defer { registrar.stop() }
        let stack = try SipralStack(audio: .application)
        defer { stack.close() }
        let account = try await registeredAccount(on: stack, registrar: registrar)
        let before = registrar.registers.count

        let suspended = try stack.suspending()
        XCTAssertEqual(suspended.unverified, 1)
        XCTAssertEqual(suspended.subscriptions, 0)
        XCTAssertEqual(suspended.calls, 0)
        try await Task.sleep(nanoseconds: 300_000_000)
        XCTAssertEqual(registrar.registers.count, before, "something was sent on the way into suspend")

        try stack.resumed()
        let proved = try await until { registrar.registers.count > before }
        XCTAssertTrue(proved, "no REGISTER after resuming")
        let again = try await until { try account.registrationState == .registered }
        XCTAssertTrue(again)
    }

    func testResumingWithoutSuspendingAndLosingTheNetworkAreSafe() throws {
        let stack = try SipralStack(audio: .application)
        defer { stack.close() }
        try stack.resumed()
        try stack.suspending()
        try stack.resumed()
        try stack.interfaceLost()
        try stack.nameResolutionLost()
    }

    /// The whole cold start after a push, across two processes: written
    /// down on the way into the background, the first process gone without
    /// unregistering, read back in a new stack that comes up `.restored`,
    /// and the push's refresh continuing the same binding.
    func testARegistrationWrittenDownComesBackRestoredAndThePushRefreshContinuesIt() async throws {
        let registrar = try DatagramRegistrar()
        defer { registrar.stop() }
        let store = MemorySnapshotStore()
        var wallClock: UInt64 = 1_790_000_000_000

        let first = try SipralStack(audio: .application)
        let lifecycle = SipralAppLifecycle(store: store, clock: { [wallClock] in wallClock })
        try lifecycle.launched(first)
        let account = try await registeredAccount(on: first, registrar: registrar)
        lifecycle.keep(account, key: "alice")
        let suspended = try XCTUnwrap(lifecycle.enteredBackground())
        XCTAssertEqual(suspended.unverified, 1)
        XCTAssertTrue(lifecycle.awaitWritten(timeout: 10), "the writer did not finish")
        XCTAssertEqual(store.keys, ["sipral.registration.alice"])
        let callId = FakeRegistrarHeader.header("Call-ID", registrar.registers.last ?? "")
        let sent = registrar.registers.count
        first.close()

        wallClock += 90_000
        let second = try SipralStack(audio: .application)
        defer { second.close() }
        let woken = SipralAppLifecycle(store: store, clock: { [wallClock] in wallClock })
        try woken.launched(second)
        let restored = try second.addAccount(
            aor: "sip:alice@example.com", registrarAddress: registrar.address, registrar: "sip:example.com"
        )
        XCTAssertTrue(woken.restore(restored, key: "alice"))
        XCTAssertEqual(try restored.registrationState, .restored)
        XCTAssertTrue(restored.wantsRegistration)
        XCTAssertNil(try restored.timeToReadyMs(), "ready before any registrar answered")

        try restored.refreshBinding()
        let confirmed = try await until { try restored.registrationState == .registered }
        XCTAssertTrue(confirmed, "the refresh never confirmed the restored binding")
        let refresh = try XCTUnwrap(registrar.registers.dropFirst(sent).first, "no REGISTER from the new process")
        XCTAssertEqual(FakeRegistrarHeader.header("Call-ID", refresh), callId, "a second registration, not the same binding")
        XCTAssertNotNil(try restored.timeToReadyMs())
    }

    /// A process a push started registers and is ended with no move to the
    /// background: what the registrar granted it is written down as it is
    /// granted, so the process after it continues past the sequence number
    /// the registrar holds. Read back from what the first process wrote on
    /// its own way into the background, it would send that number a second
    /// time, which a registrar refuses (RFC 3261 section 10.3).
    func testAProcessEndedWithNoMoveToTheBackgroundLeavesTheSequenceItsRegistrarHolds() async throws {
        let registrar = try DatagramRegistrar()
        defer { registrar.stop() }
        let store = MemorySnapshotStore()
        let added = { (stack: SipralStack) in
            try stack.addAccount(
                aor: "sip:alice@example.com", registrarAddress: registrar.address, registrar: "sip:example.com"
            )
        }

        let first = try SipralStack(audio: .application)
        let lifecycle = SipralAppLifecycle(store: store)
        try lifecycle.launched(first)
        let account = try added(first)
        lifecycle.keep(account, key: "alice")
        try account.register()
        let registered = try await until(10) { try account.registrationState == .registered }
        XCTAssertTrue(registered, "the account never registered")
        XCTAssertNotNil(lifecycle.enteredBackground())
        XCTAssertTrue(lifecycle.awaitWritten(timeout: 10), "the writer did not finish")
        let inTheBackground = try XCTUnwrap(store.read("sipral.registration.alice")).dropFirst(8)
        // back for a moment and away again before the registrar has answered
        lifecycle.enteredForeground()
        XCTAssertNotNil(lifecycle.enteredBackground())
        XCTAssertTrue(lifecycle.awaitWritten(timeout: 10), "the writer did not finish")
        XCTAssertNotNil(try store.read("sipral.registration.alice"), "a look at the screen removed the registration")
        first.close()

        // woken by a push, and ended where it stood
        let second = try SipralStack(audio: .application)
        let woken = SipralAppLifecycle(store: store)
        try woken.launched(second)
        let pushed = try added(second)
        XCTAssertTrue(woken.restore(pushed, key: "alice"))
        try pushed.refreshBinding()
        let granted = try await until(10) {
            try store.read("sipral.registration.alice").map { $0.dropFirst(8) != inTheBackground } ?? false
        }
        XCTAssertTrue(granted, "what the registrar granted the woken process was not written down")
        second.close()

        let third = try SipralStack(audio: .application)
        defer { third.close() }
        let last = SipralAppLifecycle(store: store)
        try last.launched(third)
        let again = try added(third)
        XCTAssertTrue(last.restore(again, key: "alice"))
        try again.refreshBinding()
        let confirmed = try await until(10) { try again.registrationState == .registered }
        XCTAssertTrue(confirmed, "the third process never registered")

        // a retransmission is the same datagram again; a new request is not
        var seen = Set<String>()
        let requests = registrar.registers.filter { seen.insert($0).inserted }
        XCTAssertEqual(
            Set(requests.map { FakeRegistrarHeader.header("Call-ID", $0) }).count, 1,
            "a second registration, not the same binding"
        )
        let sequence = requests.compactMap {
            FakeRegistrarHeader.header("CSeq", $0)?.split(separator: " ").first.flatMap { Int($0) }
        }
        // the first process may have asked once more, on its look at the screen
        XCTAssertTrue((3...4).contains(sequence.count), "one REGISTER from each process: \(sequence)")
        XCTAssertEqual(
            sequence, Set(sequence).sorted(),
            "a sequence number the registrar already holds was sent again: \(sequence)"
        )
    }

    /// A registration the application gives up, or the registrar refuses,
    /// is not left for the next process to read back.
    func testARegistrationGivenUpOrRefusedIsNotLeftWrittenDown() async throws {
        let registrar = try DatagramRegistrar()
        defer { registrar.stop() }
        let store = MemorySnapshotStore()
        let stack = try SipralStack(audio: .application)
        defer { stack.close() }
        let lifecycle = SipralAppLifecycle(store: store)
        try lifecycle.launched(stack)
        let account = try stack.addAccount(
            aor: "sip:alice@example.com", registrarAddress: registrar.address, registrar: "sip:example.com"
        )
        lifecycle.keep(account, key: "alice")

        try account.register()
        let written = try await until(10) { store.keys == ["sipral.registration.alice"] }
        XCTAssertTrue(written, "a granted registration was not written down")

        try account.unregister()
        let givenUp = try await until(10) { store.keys.isEmpty }
        XCTAssertTrue(givenUp, "a registration given up was left written down")

        try account.register()
        let writtenAgain = try await until(10) { store.keys == ["sipral.registration.alice"] }
        XCTAssertTrue(writtenAgain, "registered again, and not written down")

        // back in the foreground the binding is proved again, and refused
        registrar.refusing = "403 Forbidden"
        XCTAssertNotNil(lifecycle.enteredBackground())
        lifecycle.enteredForeground()
        let refused = try await until(10) { try account.registrationState == .failed }
        XCTAssertTrue(refused, "the registrar's refusal never failed the registration")
        let removed = try await until(10) { store.keys.isEmpty }
        XCTAssertTrue(removed, "a registration the registrar refused was left written down")
    }

    /// A snapshot written for another address of record is refused, and
    /// removed so it is not tried again; nothing written is no restore.
    func testAnotherAccountsSnapshotIsRefusedAndForgotten() async throws {
        let registrar = try DatagramRegistrar()
        defer { registrar.stop() }
        let store = MemorySnapshotStore()
        let stack = try SipralStack(audio: .application)
        defer { stack.close() }
        let lifecycle = SipralAppLifecycle(store: store)
        lifecycle.stack = stack
        let account = try await registeredAccount(on: stack, registrar: registrar)
        lifecycle.keep(account, key: "alice")
        XCTAssertNotNil(lifecycle.enteredBackground())
        lifecycle.enteredForeground()

        let bob = try stack.addAccount(
            aor: "sip:bob@example.com", registrarAddress: registrar.address, registrar: "sip:example.com"
        )
        let failures = Written()
        lifecycle.storageFailed = { failures.add("\($0)") }
        XCTAssertFalse(lifecycle.restore(bob, key: "alice"))
        XCTAssertEqual(failures.all.count, 1)
        XCTAssertTrue(lifecycle.awaitWritten(timeout: 10), "the writer did not finish")
        XCTAssertEqual(store.keys, [], "a refused snapshot was kept")
        XCTAssertFalse(lifecycle.restore(bob, key: "nobody"))
    }

    /// An account with nothing worth keeping removes what an earlier
    /// background had written, and freezing it says why.
    func testAnAccountThatNeverRegisteredWritesNothingDown() throws {
        let store = MemorySnapshotStore()
        try store.write([0, 0, 0, 0, 0, 0, 0, 1, 42], for: "sipral.registration.bob")
        let stack = try SipralStack(audio: .application)
        defer { stack.close() }
        let account = try stack.addAccount(aor: "sip:bob@example.com", registrarAddress: "127.0.0.1:9", registrar: "sip:example.com")
        XCTAssertThrowsError(try account.freeze()) {
            XCTAssertEqual(($0 as? SipralError)?.status, .wrongState)
        }
        let lifecycle = SipralAppLifecycle(store: store)
        lifecycle.stack = stack
        lifecycle.keep(account, key: "bob")
        XCTAssertNotNil(lifecycle.enteredBackground())
        XCTAssertTrue(lifecycle.awaitWritten(timeout: 10), "the writer did not finish")
        XCTAssertEqual(store.keys, [])
    }

    /// The store is written off the calling thread: a busy Keychain holds
    /// up neither a burst of records nor the move to the background, the
    /// burst is merged into one write, a record still waiting is what a
    /// restore reads, and a refused write is told and tried again.
    func testABusyStoreHoldsNothingUpAndARefusedWriteIsTriedAgain() async throws {
        let registrar = try DatagramRegistrar()
        defer { registrar.stop() }
        let stack = try SipralStack(audio: .application)
        defer { stack.close() }
        let account = try await registeredAccount(on: stack, registrar: registrar)

        let refusing = SlowSnapshotStore(refusals: 2)
        refusing.open()
        let retrying = SipralAppLifecycle(store: refusing)
        let failures = Written()
        retrying.storageFailed = { failures.add("\($0)") }
        retrying.stack = stack
        retrying.keep(account, key: "alice")
        retrying.writeDown()
        let retried = await Task.detached { retrying.awaitWritten(timeout: 10) }.value
        XCTAssertTrue(retried, "the refused record was not written on a later try")
        XCTAssertEqual(failures.all.count, 2, "each refusal told")
        XCTAssertEqual(refusing.writes, 1)
        XCTAssertEqual(refusing.keys, ["sipral.registration.alice"])

        let busy = SlowSnapshotStore()
        let lifecycle = SipralAppLifecycle(store: busy)
        lifecycle.stack = stack
        lifecycle.keep(account, key: "alice")
        // the first record is with the store before the rest are handed over:
        // a writer that starts late would merge all five into one write
        let first = Date()
        lifecycle.writeDown()
        let firstHeld = Date().timeIntervalSince(first)
        let arrived = try await until(10) { busy.arrivals == 1 }
        XCTAssertTrue(arrived, "the writer never took the first record to the store")
        let start = Date()
        for _ in 0..<4 { lifecycle.writeDown() }
        let other = try SipralStack(audio: .application)
        defer { other.close() }
        let added = try other.addAccount(
            aor: "sip:alice@example.com", registrarAddress: registrar.address, registrar: "sip:example.com"
        )
        XCTAssertTrue(lifecycle.restore(added, key: "alice"), "the record waiting for the writer was not read back")
        XCTAssertEqual(busy.reads, 0, "the store was read while a record waited")
        lifecycle.keep(account, key: "alice")
        XCTAssertNotNil(lifecycle.enteredBackground())
        let held = firstHeld + Date().timeIntervalSince(start)
        XCTAssertLessThan(held, 0.5, "held up \(held) s by a busy store")
        XCTAssertFalse(lifecycle.awaitWritten(timeout: 0.2), "written while the store was busy")
        busy.open()
        let written = await Task.detached { lifecycle.awaitWritten(timeout: 10) }.value
        XCTAssertTrue(written, "the writer did not finish once the store was free")
        XCTAssertEqual(busy.writes, 2, "the first record, then everything after it merged into one")
    }

    func testBytesThatAreNotASnapshotAreRefusedAndTheAccountIsLeftAlone() throws {
        let stack = try SipralStack(audio: .application)
        defer { stack.close() }
        let account = try stack.addAccount(aor: "sip:bob@example.com", registrarAddress: "127.0.0.1:9", registrar: "sip:example.com")
        XCTAssertThrowsError(try account.thaw([1, 2, 3], asleepMs: 0)) {
            XCTAssertEqual(($0 as? SipralError)?.status, .invalidArgument)
        }
        XCTAssertFalse(account.wantsRegistration)
    }

    func testTheRecordKeepsWhenItWasWritten() {
        let record = SipralAppLifecycle.record(writtenAt: 0x0102_0304_0506_0708, snapshot: [9, 10])
        XCTAssertEqual(record, [1, 2, 3, 4, 5, 6, 7, 8, 9, 10])
        let read = SipralAppLifecycle.record(from: record)
        XCTAssertEqual(read?.writtenAt, 0x0102_0304_0506_0708)
        XCTAssertEqual(read?.snapshot, [9, 10])
        XCTAssertNil(SipralAppLifecycle.record(from: [1, 2, 3, 4, 5, 6, 7, 8]))
    }

    /// With a call up the process is not suspended and nothing is written.
    func testNothingIsSuspendedWithACallUp() async throws {
        let alice = try SipralStack(audio: .application)
        let bob = try SipralStack(audio: .application)
        defer { alice.close(); bob.close() }
        let aliceAccount = try alice.addAccount(aor: "sip:alice@sipral.invalid", registrarAddress: bob.bindAddress)
        _ = try bob.addAccount(aor: "sip:bob@sipral.invalid", registrarAddress: alice.bindAddress)
        let bobEvents = Recorder(bob.events())
        let call = try alice.placeCall(account: aliceAccount, target: "sip:bob@\(bob.bindAddress)")
        defer { call.close() }
        let arrived = await bobEvents.first(within: 10) { $0.kind == .incomingCall }
        XCTAssertNotNil(arrived)
        let store = MemorySnapshotStore()
        let lifecycle = SipralAppLifecycle(store: store)
        lifecycle.stack = alice
        XCTAssertNil(lifecycle.enteredBackground(), "suspended with a call ringing")
        try call.hangup()
        let ended = try await until { call.ended }
        XCTAssertTrue(ended)
        XCTAssertNotNil(lifecycle.enteredBackground(), "not suspended once the call had ended")
    }

    /// A busy lamp the notifier accepted, and never notified yet, is ended
    /// there on the way into the background, before the stack is told it
    /// is suspending; only once.
    func testAWatchEndedInTheBackgroundIsClosedAtTheNotifier() async throws {
        let notifier = try UDPSocket(host: "127.0.0.1", port: 0)
        defer { notifier.close() }
        let stack = try SipralStack(audio: .application)
        defer { stack.close() }
        let account = try stack.addAccount(aor: "sip:alice@sipral.invalid", registrarAddress: notifier.localAddress)
        let watched = try account.subscribe(to: "sip:2001@sipral.invalid", package: "dialog")
        let subscribed = await FakePeer.request(on: notifier, "SUBSCRIBE", within: 10)
        let subscribe = try XCTUnwrap(subscribed)
        notifier.send(
            FakePeer.answer(
                subscribe.message, "202 Accepted",
                more: "Expires: 3600\r\nContact: <sip:peer@\(notifier.localAddress)>\r\n"
            ),
            to: subscribe.from
        )
        // a 202 changes no state the application reads: given time to land
        try await Task.sleep(nanoseconds: 300_000_000)

        let lifecycle = SipralAppLifecycle(store: MemorySnapshotStore())
        lifecycle.stack = stack
        lifecycle.endInBackground(watched)
        let suspended = try XCTUnwrap(lifecycle.enteredBackground(), "not suspended with no call up")
        XCTAssertEqual(suspended.calls, 0)
        let ending = await FakePeer.request(on: notifier, "SUBSCRIBE", after: subscribe.message, within: 10)
        let farewell = try XCTUnwrap(ending, "the watch was left open at the notifier")
        XCTAssertEqual(FakePeer.header("Expires", in: farewell.message), "0")
        XCTAssertEqual(FakePeer.header("Call-ID", in: farewell.message), FakePeer.header("Call-ID", in: subscribe.message))
        XCTAssertTrue(FakePeer.header("To", in: farewell.message)?.hasSuffix(";tag=peer") == true, "not in the 202's dialog")

        try stack.resumed()
        XCTAssertNotNil(lifecycle.enteredBackground())
        let again = await FakePeer.request(on: notifier, "SUBSCRIBE", after: farewell.message, within: 1)
        XCTAssertNil(again, "ended a second time")
    }

    /// An application that closes its stack and opens another, on a new
    /// configuration, leaves a watch and an account handed over on the old
    /// one: the next move to the background touches neither, since what
    /// they hold of their stack is gone with it, and works on the new one.
    func testWhatAClosedStackHandedOverIsLeftAloneInTheBackground() throws {
        let store = MemorySnapshotStore()
        let lifecycle = SipralAppLifecycle(store: store)
        do {
            let old = try SipralStack(audio: .application)
            try lifecycle.launched(old)
            let account = try old.addAccount(aor: "sip:alice@sipral.invalid", registrarAddress: "127.0.0.1:9")
            lifecycle.keep(account, key: "alice")
            lifecycle.endInBackground(try account.subscribe(to: "sip:2001@sipral.invalid", package: "dialog"))
            old.close()
        }
        let new = try SipralStack(audio: .application)
        defer { new.close() }
        try lifecycle.launched(new)
        XCTAssertNotNil(lifecycle.enteredBackground(), "the new stack was not suspended")
        XCTAssertTrue(lifecycle.awaitWritten(timeout: 10), "the writer did not finish")
        XCTAssertEqual(store.keys, [], "an account of the closed stack was written down")

        // handed to `stack` rather than `launched(_:)`, the same holds
        let other = try SipralStack(audio: .application)
        defer { other.close() }
        let account = try new.addAccount(aor: "sip:bob@sipral.invalid", registrarAddress: "127.0.0.1:9")
        lifecycle.endInBackground(try account.subscribe(to: "sip:2002@sipral.invalid", package: "dialog"))
        lifecycle.stack = other
        XCTAssertNotNil(lifecycle.enteredBackground())
    }
}
#endif
