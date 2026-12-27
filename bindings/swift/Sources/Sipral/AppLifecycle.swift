// SPDX-License-Identifier: AGPL-3.0-only OR LicenseRef-Sipral-Commercial
// Copyright (c) 2026 Sipral

import Foundation
#if canImport(Security)
import Security
#endif
#if canImport(UIKit) && os(iOS)
import UIKit
#endif

/// Where `SipralAppLifecycle` keeps each account's written-down
/// registration between processes. `KeychainSnapshotStore` on Apple
/// platforms; anything else that keeps bytes private to the application.
public protocol SipralSnapshotStore: AnyObject, Sendable {
    func read(_ key: String) throws -> [UInt8]?
    /// `nil` removes it.
    func write(_ value: [UInt8]?, for key: String) throws
}

/// A store refused to read or write, with the platform's status.
public struct SipralSnapshotStoreError: Error, Sendable, Equatable {
    public let status: Int32
}

#if canImport(Security)
/// Generic passwords under one service in the Keychain, readable after the
/// first unlock (a push may start the process while the phone is locked)
/// and never carried to another device by a backup.
public final class KeychainSnapshotStore: SipralSnapshotStore, @unchecked Sendable {
    private let service: String

    public init(service: String = "org.sipral.registration") {
        self.service = service
    }

    private func query(_ key: String) -> [String: Any] {
        [
            kSecClass as String: kSecClassGenericPassword,
            kSecAttrService as String: service,
            kSecAttrAccount as String: key,
        ]
    }

    public func read(_ key: String) throws -> [UInt8]? {
        var request = query(key)
        request[kSecReturnData as String] = true
        request[kSecMatchLimit as String] = kSecMatchLimitOne
        var found: CFTypeRef?
        let status = SecItemCopyMatching(request as CFDictionary, &found)
        if status == errSecItemNotFound { return nil }
        guard status == errSecSuccess, let data = found as? Data else { throw SipralSnapshotStoreError(status: status) }
        return Array(data)
    }

    public func write(_ value: [UInt8]?, for key: String) throws {
        let removed = SecItemDelete(query(key) as CFDictionary)
        guard removed == errSecSuccess || removed == errSecItemNotFound else {
            throw SipralSnapshotStoreError(status: removed)
        }
        guard let value else { return }
        var item = query(key)
        item[kSecValueData as String] = Data(value)
        #if os(iOS)
        item[kSecAttrAccessible as String] = kSecAttrAccessibleAfterFirstUnlockThisDeviceOnly
        #endif
        let added = SecItemAdd(item as CFDictionary, nil)
        guard added == errSecSuccess else { throw SipralSnapshotStoreError(status: added) }
    }
}
#endif

/// Ties a stack to the application's lifecycle on a device that suspends
/// and ends processes (`docs/15-mobile.md`, "C3", and `docs/16-lifecycle.md`).
///
/// A kept account's registration is written down (`Account.freeze()`) into
/// the store each time its registrar grants it, and removed when the
/// registrar refuses it or the application gives it up: a process a push
/// started is ended with no move to the background, and what it leaves must
/// be the sequence number its registrar last saw, or the next process would
/// send one the registrar already holds and be refused (RFC 3261 section
/// 10.3). So an account is kept (`keep(_:key:)`, `restore(_:key:)`) before
/// it registers.
///
/// Into the background with no call up, every kept account's registration
/// is written down again, **then** the stack is told it is suspending:
/// once told, a binding no longer counts as bound and there would be
/// nothing to write. Subscriptions handed to
/// `endInBackground(_:)` are ended first (`Expires: 0`), while the process
/// can still send, so the notifier does not keep them, and keep notifying a
/// phone that sleeps, until they lapse. With a call up, iOS keeps the
/// process running and nothing is done. Back in the foreground, the stack
/// is told it resumed; the application subscribes again to what it watches.
///
/// A launch, a push's included, calls `launched(_:)` as soon as the stack
/// exists, then adds each account and `restore(_:key:)`s it before deciding
/// to register: a restored account reads `.restored`, continues its
/// registrar's binding with the same `Call-ID` and sequence, and the push's
/// own refresh (`PushKitBridge.handle`) confirms it, with no new
/// registration for the registrar to hold beside the old one.
///
/// The store is written on a queue of its own, never on the thread that
/// called: the Keychain can keep a caller waiting while it is busy, and on
/// the main thread that is a frozen application. A registration is frozen
/// where it is asked for and handed over; records for one key that arrive
/// while the writer is busy are merged into the last of them. A write the
/// store refuses is told to `storageFailed` and tried again after 1, 2, 4,
/// 8, 16 and 32 seconds, and after that with the next record handed over;
/// meanwhile `restore(_:key:)` reads the record still waiting. On iOS the
/// process is held awake a few seconds at most while the writer finishes.
/// `awaitWritten(timeout:)` waits for it, off the main thread.
public final class SipralAppLifecycle: @unchecked Sendable {
    private let store: SipralSnapshotStore
    private let clock: @Sendable () -> UInt64
    private let stateQueue = DispatchQueue(label: "org.sipral.lifecycle.state")
    private let writeQueue = DispatchQueue(label: "org.sipral.lifecycle.store")
    private var kept: [String: Handed<Account>] = [:]
    private var watched: [SipralHandle: Handed<SipralSubscription>] = [:]
    private var _stack: SipralStack?
    /// The reader of the applied stack's events (`follow(_:)`).
    private var following: Task<Void, Never>?
    private var observers: [(center: NotificationCenter, token: NSObjectProtocol)] = []
    /// Records not yet in the store, by store key; `nil` removes it.
    private var pending: [String: [UInt8]?] = [:]
    /// The batch the writer is putting into the store right now: still what
    /// `restore(_:key:)` reads, until the store has it.
    private var writing: [String: [UInt8]?] = [:]
    private var draining = false
    private var retries = 0
    private static let retrySeconds: [Double] = [1, 2, 4, 8, 16, 32]

    /// A snapshot that could not be written (told on the writer's queue),
    /// read or used, or a subscription that could not be ended; the stack
    /// carries on either way.
    public var storageFailed: (@Sendable (Error) -> Void)?

    /// `clock` is the wall clock in Unix milliseconds: how long a snapshot
    /// slept is only measurable by one that runs while the process does not.
    public init(store: SipralSnapshotStore, clock: @escaping @Sendable () -> UInt64 = SipralAppLifecycle.unixMs) {
        self.store = store
        self.clock = clock
    }

    public static let unixMs: @Sendable () -> UInt64 = {
        UInt64(max(0, Date().timeIntervalSince1970 * 1000))
    }

    /// The stack the lifecycle is applied to.
    public var stack: SipralStack? {
        get { stateQueue.sync { _stack } }
        set {
            stateQueue.sync { _stack = newValue }
            follow(newValue)
        }
    }

    /// The process started, a push's launch included: `stack` is applied
    /// to and its cold start declared, the zero of `timeToReadyMs()`. What
    /// was kept or handed to `endInBackground(_:)` on another stack is let
    /// go: it is that stack's, and goes with it.
    public func launched(_ stack: SipralStack) throws {
        stateQueue.sync {
            _stack = stack
            kept = kept.filter { $0.value.on(stack) }
            watched = watched.filter { $0.value.on(stack) }
        }
        follow(stack)
        try stack.coldStart()
    }

    /// Writes `account`'s registration down under `key` each time its
    /// registrar grants it and on every move to the background, and removes
    /// it when it fails or is given up. The key names the account across
    /// processes.
    public func keep(_ account: Account, key: String) {
        stateQueue.sync { kept[key] = Handed(account, on: account.stack) }
    }

    /// Stops keeping `key` and removes what was written: for an account the
    /// user removed or changed.
    public func forget(key: String) {
        stateQueue.sync { _ = kept.removeValue(forKey: key) }
        hand(nil, for: Self.storeKey(key))
    }

    /// Ends `subscription` on the next move to the background with no call
    /// up, before the stack is told it is suspending: a busy lamp or a
    /// presence watch the application subscribes to again in the
    /// foreground. Ended once; a new subscription is handed over anew.
    public func endInBackground(_ subscription: SipralSubscription) {
        stateQueue.sync { watched[subscription.handle] = Handed(subscription, on: subscription.stack) }
    }

    /// Reads back what was written under `key` onto `account`, added and
    /// not yet registered, and keeps it from now on. `false` when nothing
    /// usable was there; the application then calls `register()`. A record
    /// still waiting for the writer is read from memory; otherwise the store
    /// is read on the calling thread.
    @discardableResult
    public func restore(_ account: Account, key: String) -> Bool {
        keep(account, key: key)
        let storeKey = Self.storeKey(key)
        let waiting: [UInt8]?? = stateQueue.sync { pending[storeKey] ?? writing[storeKey] }
        let stored: [UInt8]?
        if let waiting {
            stored = waiting
        } else {
            do {
                stored = try store.read(storeKey)
            } catch {
                storageFailed?(error)
                return false
            }
        }
        guard let (writtenAt, snapshot) = stored.flatMap(Self.record(from:)) else { return false }
        let now = clock()
        do {
            try account.thaw(snapshot, asleepMs: now > writtenAt ? now - writtenAt : 0)
            return true
        } catch {
            storageFailed?(error)
            hand(nil, for: storeKey)
            return false
        }
    }

    /// Waits until every record handed over is in the store, or `timeout`
    /// seconds have passed; `true` when nothing is left waiting. It blocks
    /// the calling thread, so not the main one.
    @discardableResult
    public func awaitWritten(timeout: TimeInterval) -> Bool {
        let deadline = Date().addingTimeInterval(timeout)
        while stateQueue.sync(execute: { !pending.isEmpty || draining }) {
            if Date() >= deadline { return false }
            usleep(10_000)
        }
        return true
    }

    /// The application is entering the background. Returns what the stack
    /// reported, or `nil` when there is no stack or a call is up.
    @discardableResult
    public func enteredBackground() -> SipralSuspended? {
        let (stack, accounts) = stateQueue.sync { (_stack, kept) }
        guard let stack else { return nil }
        if stack.callsUp > 0 {
            return nil
        }
        writeDown(accounts, on: stack)
        let ending = stateQueue.sync { () -> [SipralSubscription] in
            defer { watched = [:] }
            return watched.values.filter { $0.on(stack) }.map(\.value)
        }
        for subscription in ending {
            do {
                try subscription.end()
            } catch let gone as SipralError where gone.status == .invalidHandle {
                // already ended, by the notifier or the application
            } catch {
                storageFailed?(error)
            }
        }
        if !ending.isEmpty {
            // one round of the poll thread sends them before the suspension
            usleep(200_000)
        }
        do {
            return try stack.suspending()
        } catch {
            storageFailed?(error)
            return nil
        }
    }

    /// The application is back in the foreground.
    public func enteredForeground() {
        try? stack?.resumed()
    }

    #if canImport(UIKit) && os(iOS)
    /// Follows `UIApplication`'s background and foreground notifications,
    /// for an application that does not call the two itself.
    public func observeApplication(center: NotificationCenter = .default) {
        let tokens = [
            center.addObserver(forName: UIApplication.didEnterBackgroundNotification, object: nil, queue: nil) {
                [weak self] _ in self?.enteredBackground()
            },
            center.addObserver(forName: UIApplication.willEnterForegroundNotification, object: nil, queue: nil) {
                [weak self] _ in self?.enteredForeground()
            },
        ]
        stateQueue.sync { observers += tokens.map { (center, $0) } }
    }
    #endif

    deinit {
        following?.cancel()
        for observer in observers {
            observer.center.removeObserver(observer.token)
        }
    }

    /// Reads `stack`'s events from now on, in place of the stack read
    /// before; `nil` reads none.
    private func follow(_ stack: SipralStack?) {
        let reader = stack.map { stack in
            let events = stack.events()
            return Task { [weak self, weak stack] in
                for await event in events {
                    guard let self, let stack else { return }
                    self.registrationChanged(event, on: stack)
                }
            }
        }
        let previous = stateQueue.sync { () -> Task<Void, Never>? in
            defer { following = reader }
            return following
        }
        previous?.cancel()
    }

    /// A kept account's registration changed: written down when its
    /// registrar granted it, removed when it failed or was given up.
    ///
    /// An event is read some time after it was raised, and the account may
    /// have moved on since, into the background above all, where it was
    /// written down and then stopped counting as bound. So it is the account
    /// as it stands now that decides, and one found with no binding to write
    /// keeps what is written.
    private func registrationChanged(_ event: SipralEvent, on stack: SipralStack) {
        guard event.kind == .registrationChanged else { return }
        let found = stateQueue.sync { () -> (key: String, account: Account)? in
            guard _stack === stack else { return nil }
            return kept.first { $0.value.on(stack) && $0.value.value.handle == event.account }
                .map { ($0.key, $0.value.value) }
        }
        guard let found else { return }
        switch try? found.account.registrationState {
        case .registered:
            write(key: found.key, account: found.account, now: clock())
        case .failed, .unregistered:
            hand(nil, for: Self.storeKey(found.key))
        default:
            break
        }
    }

    /// Every kept account of the applied stack frozen now and handed to the
    /// writer, the stack told nothing.
    func writeDown() {
        let (stack, accounts) = stateQueue.sync { (_stack, kept) }
        if let stack { writeDown(accounts, on: stack) }
    }

    private func writeDown(_ accounts: [String: Handed<Account>], on stack: SipralStack) {
        // an account or a watch of a stack since closed holds that stack
        // unowned: touching it would read a freed object, so only the
        // applied stack's own are written down and ended
        let now = clock()
        for (key, account) in accounts where account.on(stack) {
            write(key: key, account: account.value, now: now)
        }
    }

    /// `account` frozen and handed to the writer. With no binding to freeze,
    /// what is written goes only when the registration is over: in the
    /// background, and from a resume to the registrar's answer, the stack
    /// counts none as bound and the record is still the one to keep.
    private func write(key: String, account: Account, now: UInt64) {
        let snapshot: [UInt8]
        do {
            snapshot = try account.freeze()
        } catch let refused as SipralError where refused.status == .wrongState {
            switch try? account.registrationState {
            case .failed, .unregistered:
                hand(nil, for: Self.storeKey(key))
            default:
                break
            }
            return
        } catch {
            storageFailed?(error)
            return
        }
        hand(Self.record(writtenAt: now, snapshot: snapshot), for: Self.storeKey(key))
    }

    /// `record` (`nil`: a removal) is what `storeKey` should hold; the writer
    /// takes it, merged with any other still waiting for the same key.
    private func hand(_ record: [UInt8]?, for storeKey: String) {
        let start = stateQueue.sync { () -> Bool in
            pending.updateValue(record, forKey: storeKey)
            guard !draining else { return false }
            draining = true
            retries = 0
            return true
        }
        guard start else { return }
        #if os(iOS)
        // the process may be suspended right after entering the background:
        // held awake, a few seconds at most, while the writer finishes
        ProcessInfo.processInfo.performExpiringActivity(withReason: "org.sipral.lifecycle.store") { [weak self] expired in
            if !expired { self?.awaitWritten(timeout: 5) }
        }
        #endif
        writeQueue.async { [self] in drain() }
    }

    /// On the writer's queue: everything waiting, into the store; what it
    /// refuses waits again, unless a newer record for its key came meanwhile.
    private func drain() {
        while true {
            let batch = stateQueue.sync { () -> [String: [UInt8]?]? in
                if pending.isEmpty {
                    draining = false
                    return nil
                }
                writing = pending
                defer { pending = [:] }
                return pending
            }
            guard let batch else { return }
            var refused: [String: [UInt8]?] = [:]
            for (storeKey, record) in batch {
                do {
                    try store.write(record, for: storeKey)
                } catch {
                    refused.updateValue(record, forKey: storeKey)
                    storageFailed?(error)
                }
            }
            stateQueue.sync { writing = [:] }
            if refused.isEmpty { continue }
            let delay = stateQueue.sync { () -> Double? in
                for (storeKey, record) in refused where pending.index(forKey: storeKey) == nil {
                    pending.updateValue(record, forKey: storeKey)
                }
                guard retries < Self.retrySeconds.count else {
                    // given up for now: the next record handed over tries
                    // everything still waiting again
                    draining = false
                    return nil
                }
                defer { retries += 1 }
                return Self.retrySeconds[retries]
            }
            if let delay {
                writeQueue.asyncAfter(deadline: .now() + delay) { [self] in drain() }
            }
            return
        }
    }

    static func storeKey(_ key: String) -> String { "sipral.registration.\(key)" }

    /// When it was written, eight bytes big-endian of Unix milliseconds,
    /// then the opaque snapshot.
    static func record(writtenAt: UInt64, snapshot: [UInt8]) -> [UInt8] {
        (0..<8).map { UInt8(truncatingIfNeeded: writtenAt >> (56 - 8 * UInt64($0))) } + snapshot
    }

    static func record(from bytes: [UInt8]) -> (writtenAt: UInt64, snapshot: [UInt8])? {
        guard bytes.count > 8 else { return nil }
        let writtenAt = bytes.prefix(8).reduce(UInt64(0)) { $0 << 8 | UInt64($1) }
        return (writtenAt, Array(bytes.dropFirst(8)))
    }
}

/// Something handed to the lifecycle, beside the stack it was handed on,
/// held weakly: the value's own reference to that stack is unowned, so
/// whether the stack is still the one applied has to be asked here.
private struct Handed<Value> {
    let value: Value
    private weak var stack: SipralStack?

    init(_ value: Value, on stack: SipralStack) {
        self.value = value
        self.stack = stack
    }

    /// `true` while that stack is alive and is `current`.
    func on(_ current: SipralStack) -> Bool {
        stack === current
    }
}
