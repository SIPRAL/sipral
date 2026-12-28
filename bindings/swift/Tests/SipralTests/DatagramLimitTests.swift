// SPDX-License-Identifier: AGPL-3.0-only OR LicenseRef-Sipral-Commercial
// Copyright (c) 2026 Sipral

#if canImport(Network)
import Dispatch
import Foundation
import Network
import XCTest
@testable import Sipral

/// A loopback PBX whose 401 nonce pushes the answer past RFC 3261
/// §18.1.1's 1300 bytes; with `tcp`, a TCP listener answers the
/// authenticated INVITE with 486.
final class ChallengingPbx: @unchecked Sendable {
    private let udp: UDPSocket
    private var listener: NWListener?
    private let queue = DispatchQueue(label: "org.sipral.test.pbx")
    private let lock = NSLock()
    private var _overTcp: [String] = []
    private var _answeredOverUdp: [(message: String, bytes: Int)] = []
    private var _connections = 0
    private var _closedByTheStack = 0
    private var stopped = false
    let address: String

    /// `apart`: TCP on a port of its own, as a PBX that takes UDP on 5060 and
    /// TCP on 5160 has it.
    init(tcp: Bool, apart: Bool = false) throws {
        udp = try UDPSocket(host: "127.0.0.1", port: 0)
        address = udp.localAddress
        let port = UDPSocket.parse(address).port
        if tcp {
            let parameters = NWParameters(tls: nil, tcp: NWProtocolTCP.Options())
            parameters.requiredLocalEndpoint = .hostPort(
                host: "127.0.0.1", port: apart ? .any : NWEndpoint.Port(rawValue: port)!
            )
            let listener = try NWListener(using: parameters)
            let ready = DispatchSemaphore(value: 0)
            listener.stateUpdateHandler = { state in
                if case .ready = state { ready.signal() }
            }
            listener.newConnectionHandler = { [weak self] connection in self?.serve(connection) }
            listener.start(queue: queue)
            guard ready.wait(timeout: .now() + 5) == .success else {
                throw XCTSkip("the PBX could not listen on TCP beside its UDP port")
            }
            self.listener = listener
        }
        Thread { [weak self] in self?.serveUdp() }.start()
    }

    /// Where TCP is taken, `nil` without it.
    var tcpAddress: String? { listener?.port.map { "127.0.0.1:\($0.rawValue)" } }
    var overTcp: [String] { lock.withLock { _overTcp } }
    /// Every INVITE carrying credentials that arrived over UDP, and its size.
    var answeredOverUdp: [(message: String, bytes: Int)] { lock.withLock { _answeredOverUdp } }
    var connections: Int { lock.withLock { _connections } }
    /// How many of those connections the stack closed.
    var closedByTheStack: Int { lock.withLock { _closedByTheStack } }

    func stop() {
        lock.withLock { stopped = true }
        listener?.cancel()
    }

    private func serveUdp() {
        let nonce = String(repeating: "n", count: 700)
        while !lock.withLock({ stopped }) {
            guard let (data, from) = udp.receive() else {
                usleep(2_000)
                continue
            }
            let message = String(decoding: data, as: UTF8.self)
            if message.hasPrefix("INVITE "), FakeRegistrarHeader.header("Authorization", message) == nil {
                let challenge = "WWW-Authenticate: Digest realm=\"asterisk\", nonce=\"\(nonce)\", qop=\"auth\"\r\n"
                udp.send(Array(Self.response(message, "401 Unauthorized", challenge).utf8), to: from)
            } else if message.hasPrefix("INVITE ") {
                lock.withLock { _answeredOverUdp.append((message, data.count)) }
                udp.send(Array(Self.response(message, "486 Busy Here").utf8), to: from)
            }
        }
        udp.close()
    }

    private func serve(_ connection: NWConnection) {
        lock.withLock { _connections += 1 }
        connection.start(queue: queue)
        read(connection, held: "")
    }

    private func read(_ connection: NWConnection, held: String) {
        connection.receive(minimumIncompleteLength: 1, maximumLength: 65536) { [weak self] data, _, complete, error in
            guard let self else { return }
            var held = held + (data.map { String(decoding: $0, as: UTF8.self) } ?? "")
            while let end = held.range(of: "\r\n\r\n") {
                let head = String(held[..<end.lowerBound]) + "\r\n"
                let length = Int(FakeRegistrarHeader.header("Content-Length", head) ?? "0") ?? 0
                let body = held[end.upperBound...]
                guard body.utf8.count >= length else { break }
                held = String(body.dropFirst(length))
                self.lock.withLock { self._overTcp.append(head) }
                if head.hasPrefix("INVITE ") {
                    connection.send(content: Data(Self.response(head, "486 Busy Here").utf8), completion: .idempotent)
                }
            }
            if complete || error != nil {
                if complete {
                    self.lock.withLock { self._closedByTheStack += 1 }
                }
                connection.cancel()
                return
            }
            self.read(connection, held: held)
        }
    }

    static func response(_ request: String, _ status: String, _ extra: String = "") -> String {
        var lines = ["SIP/2.0 \(status)"]
        for name in ["Via", "From", "To", "Call-ID", "CSeq"] {
            var value = field(name, request) ?? ""
            if name == "To", !value.contains(";tag=") {
                value += ";tag=pbx"
            }
            lines.append("\(name): \(value)")
        }
        return lines.joined(separator: "\r\n") + "\r\n" + extra + "Content-Length: 0\r\n\r\n"
    }

    /// Compact header names (RFC 3261 §7.3.3): oversize requests are
    /// compacted before being measured.
    private static let compact = ["via": "v", "from": "f", "to": "t", "call-id": "i"]

    /// A field's value under its full name or its compact one.
    static func field(_ name: String, _ message: String) -> String? {
        let names: Set = [name.lowercased(), compact[name.lowercased()] ?? name.lowercased()]
        for line in message.components(separatedBy: "\r\n") {
            guard let colon = line.firstIndex(of: ":") else { continue }
            if names.contains(line[..<colon].trimmingCharacters(in: .whitespaces).lowercased()) {
                return line[line.index(after: colon)...].trimmingCharacters(in: .whitespaces)
            }
        }
        return nil
    }
}

/// RFC 3261 §18.1.1: a challenge answer too large for UDP moves to TCP when
/// the PBX listens, and otherwise (or with `streamFallback: false`) ends the
/// call at once with 513.
final class DatagramLimitTests: XCTestCase {
    private func place(_ stack: SipralStack, _ pbx: ChallengingPbx) throws {
        let account = try stack.addAccount(
            aor: "sip:alice@example.com", registrarAddress: pbx.address,
            authUser: "alice", authPassword: "open sesame",
            security: AccountSecurity(srtp: .offered, srtpSuites: ["AEAD_AES_256_GCM", "AES_CM_128_HMAC_SHA1_80"])
        )
        _ = try stack.placeCall(account: account, target: "sip:bob@example.com")
    }

    /// Every event up to and including the call's end, or a failure after
    /// `seconds`.
    private func untilTheEnd(_ stack: SipralStack, seconds: Double = 8) async throws -> [SipralEvent] {
        let events = stack.events()
        return try await withThrowingTaskGroup(of: [SipralEvent]?.self) { group in
            group.addTask {
                var seen: [SipralEvent] = []
                for await event in events {
                    seen.append(event)
                    if event.kind == .callEnded { return seen }
                }
                return nil
            }
            group.addTask {
                try await Task.sleep(nanoseconds: UInt64(seconds * 1_000_000_000))
                return nil
            }
            let first = try await group.next() ?? nil
            group.cancelAll()
            return try XCTUnwrap(first, "the call never ended")
        }
    }

    func testAPbxListeningOnTcpGetsTheAnswerOverAConnectionTheStackOpened() async throws {
        let pbx = try ChallengingPbx(tcp: true)
        defer { pbx.stop() }
        let stack = try SipralStack(audio: .application)
        defer { stack.close() }
        let ending = Task { try await untilTheEnd(stack) }
        try place(stack, pbx)
        let seen = try await ending.value

        let wanted = seen.compactMap(\.transportWantedData)
        XCTAssertEqual(wanted.count, 1)
        XCTAssertEqual(wanted.first?.destination, pbx.address)
        XCTAssertGreaterThan(wanted.first?.requestBytes ?? 0, 1300)
        XCTAssertEqual(wanted.first?.limitBytes, 1300)

        let ended = try XCTUnwrap(seen.last?.callData)
        XCTAssertEqual(ended.statusCode, 486, "the PBX's own answer, over the connection")
        XCTAssertEqual(ended.endReason, .refused)
        XCTAssertEqual(pbx.connections, 1)
        let invites = pbx.overTcp.filter { $0.hasPrefix("INVITE ") }
        XCTAssertEqual(invites.count, 1)
        XCTAssertNotNil(FakeRegistrarHeader.header("Authorization", invites[0]))
        XCTAssertTrue(FakeRegistrarHeader.header("Via", invites[0])?.hasPrefix("SIP/2.0/TCP ") == true)
        // the dialog carries on over the connection: the 486 is acknowledged
        // on it (RFC 3261 §17.1.1.3)
        for _ in 0..<100 where !pbx.overTcp.contains(where: { $0.hasPrefix("ACK ") }) {
            try await Task.sleep(nanoseconds: 20_000_000)
        }
        XCTAssertTrue(pbx.overTcp.contains { $0.hasPrefix("ACK ") })
    }

    func testAPbxOnUdpAloneEndsTheCallAtOnceWithTheLimitNamed() async throws {
        let pbx = try ChallengingPbx(tcp: false)
        defer { pbx.stop() }
        let stack = try SipralStack(audio: .application)
        defer { stack.close() }
        let started = Date()
        let ending = Task { try await untilTheEnd(stack) }
        try place(stack, pbx)
        let seen = try await ending.value
        XCTAssertLessThan(Date().timeIntervalSince(started), 5, "ended by the refusal, not by the wait")

        let lost = seen.compactMap(\.transportFailedData)
        XCTAssertEqual(lost.first?.error, .connectionRefused)
        // where the connection was going and what became of it, for a log
        let detail = lost.first?.detail ?? ""
        XCTAssertTrue(detail.hasPrefix("TCP to \(pbx.address) refused"), detail)
        let ended = try XCTUnwrap(seen.last?.callData)
        XCTAssertEqual(ended.endReason, .unreachable)
        XCTAssertEqual(ended.statusCode, 513)
        XCTAssertEqual(ended.endCause?.sip, 513)
        XCTAssertTrue(ended.endCause?.text?.contains("1300-byte") == true, ended.endCause?.text ?? "")
        XCTAssertTrue(ended.endCause?.text?.contains("18.1.1") == true)
    }

    /// A first INVITE may be too large already, as with ICE and video: it goes
    /// over the connection opened for it, or the call is refused here when
    /// there is none to open.
    func testAFirstInviteTooLargeWaitsForTheConnectionItAskedFor() throws {
        for tcp in [true, false] {
            let pbx = try ChallengingPbx(tcp: tcp)
            defer { pbx.stop() }
            let stack = try SipralStack(audio: .application)
            defer { stack.close() }
            let account = try stack.addAccount(aor: "sip:alice@example.com", registrarAddress: pbx.address)
            let headers = [SipralHeader(name: "X-Filler", value: String(repeating: "x", count: 1300))]
            func place() throws -> Call {
                try stack.placeCall(
                    account: account, target: "sip:bob@example.com", headers: headers, video: VideoOptions()
                )
            }
            guard tcp else {
                XCTAssertThrowsError(try place()) {
                    XCTAssertEqual(($0 as? SipralError)?.status, .notSent)
                }
                XCTAssertEqual(stack.debugVideoSockets, 0)
                continue
            }
            _ = try place()
            for _ in 0..<500 where pbx.overTcp.isEmpty { usleep(20_000) }
            XCTAssertTrue(pbx.overTcp.first?.hasPrefix("INVITE ") == true)
            XCTAssertTrue(pbx.answeredOverUdp.isEmpty)
        }
    }

    /// A deliberate deviation from §18.1.1: no stream is coming, and the
    /// stack was told the server takes a large request over UDP.
    func testAPbxOnUdpAloneTakesTheRequestOverUdpUpToTheStacksLimit() async throws {
        let pbx = try ChallengingPbx(tcp: false)
        defer { pbx.stop() }
        let stack = try SipralStack(audio: .application, pathMtu: 1500, datagramWithoutStreamBytes: 4000)
        defer { stack.close() }
        let ending = Task { try await untilTheEnd(stack) }
        try place(stack, pbx)
        let seen = try await ending.value
        XCTAssertEqual(seen.last?.callData?.statusCode, 486, "the PBX's own answer, over UDP")
        let answered = pbx.answeredOverUdp
        XCTAssertEqual(answered.count, 1)
        XCTAssertNotNil(FakeRegistrarHeader.header("Authorization", answered.first?.message ?? ""))
        XCTAssertGreaterThan(answered.first?.bytes ?? 0, 1300)
        let diagnostics = try stack.diagnosticsJson()
        XCTAssertTrue(diagnostics.contains("transport.kept.datagram"))
        // written compact first, and still over the line
        XCTAssertTrue(diagnostics.contains("transport.compacted.size"))
    }

    func testALimitPastOneDatagramAndAPathUnderTheIpv4FloorAreRefused() {
        XCTAssertThrowsError(try SipralStack(audio: .application, datagramWithoutStreamBytes: 65508)) {
            XCTAssertEqual(($0 as? SipralError)?.status, .invalidArgument)
        }
        XCTAssertThrowsError(try SipralStack(audio: .application, pathMtu: 575)) {
            XCTAssertEqual(($0 as? SipralError)?.status, .invalidArgument)
        }
    }

    func testAPbxTakingTcpOnAnotherPortIsReachedAtTheStreamServer() async throws {
        let pbx = try ChallengingPbx(tcp: true, apart: true)
        defer { pbx.stop() }
        let stack = try SipralStack(audio: .application, streamServer: pbx.tcpAddress)
        defer { stack.close() }
        let ending = Task { try await untilTheEnd(stack) }
        try place(stack, pbx)
        let seen = try await ending.value
        XCTAssertEqual(seen.last?.callData?.statusCode, 486, "answered over the connection")
        XCTAssertEqual(pbx.connections, 1)
        let invites = pbx.overTcp.filter { $0.hasPrefix("INVITE ") }
        XCTAssertEqual(invites.count, 1)
        XCTAssertNotNil(FakeRegistrarHeader.header("Authorization", invites.first ?? ""))
    }

    func testAStackToldToOpenNoStreamEndsTheCallWithoutTrying() async throws {
        let pbx = try ChallengingPbx(tcp: true)
        defer { pbx.stop() }
        let stack = try SipralStack(audio: .application, streamFallback: false)
        defer { stack.close() }
        let ending = Task { try await untilTheEnd(stack) }
        try place(stack, pbx)
        let seen = try await ending.value
        XCTAssertEqual(seen.last?.callData?.statusCode, 513)
        XCTAssertEqual(pbx.connections, 0, "nothing was opened")
        let detail = seen.compactMap(\.transportFailedData).first?.detail ?? ""
        XCTAssertEqual(detail, "TCP to \(pbx.address) not tried: streamFallback is off")
    }

    /// RFC 5626 §4.4.1: a stream retired for unanswered keep-alives must be
    /// closed here, or it would stand in for the next connection.
    func testAConnectionTheStackLetGoOfIsClosedHereToo() async throws {
        let pbx = try ChallengingPbx(tcp: true)
        defer { pbx.stop() }
        let stack = try SipralStack(audio: .application)
        defer { stack.close() }
        let ending = Task { try await untilTheEnd(stack) }
        try place(stack, pbx)
        _ = try await ending.value
        XCTAssertEqual(pbx.connections, 1)
        XCTAssertEqual(pbx.closedByTheStack, 0, "the connection outlives the call")

        stack.noteStreamLetGo(SipralStack.firstLink)
        for _ in 0..<150 where pbx.closedByTheStack == 0 {
            try await Task.sleep(nanoseconds: 20_000_000)
        }
        XCTAssertEqual(pbx.closedByTheStack, 1, "the connection was let go of")
    }

    /// Recording and oversize-request connections never share a transport
    /// id, however many recordings were made.
    func testARecordingConnectionNeverTakesAnIdAStreamHolds() async throws {
        let pbx = try ChallengingPbx(tcp: true)
        defer { pbx.stop() }
        let stack = try SipralStack(audio: .application)
        defer { stack.close() }
        let ending = Task { try await untilTheEnd(stack) }
        try place(stack, pbx)
        _ = try await ending.value
        XCTAssertEqual(pbx.connections, 1, "the stream is open, under the first id")

        stack.nextLink = SipralStack.firstLink
        let recording = try stack.openRecordingLink(to: pbx.address)
        defer { stack.closeRecordingLink(recording) }
        XCTAssertNotEqual(recording, SipralStack.firstLink, "the stream's id was taken again")
        // the PBX counts a connection when its listener gets to it
        for _ in 0..<150 where pbx.connections < 2 {
            try await Task.sleep(nanoseconds: 20_000_000)
        }
        XCTAssertEqual(pbx.connections, 2)

        // the stream is still the one the stack reaches under its id: the
        // stack letting it go closes that connection, not the recording's
        stack.noteStreamLetGo(SipralStack.firstLink)
        for _ in 0..<150 where pbx.closedByTheStack == 0 {
            try await Task.sleep(nanoseconds: 20_000_000)
        }
        XCTAssertEqual(pbx.closedByTheStack, 1)
    }
}
#endif
