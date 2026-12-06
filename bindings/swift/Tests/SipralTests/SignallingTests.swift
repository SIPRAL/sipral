// SPDX-License-Identifier: AGPL-3.0-only OR LicenseRef-Sipral-Commercial
// Copyright (c) 2026 Sipral

// macOS only: the registrar's certificate is made by running `openssl`,
// and iOS has no `Process` to run it with.
#if os(macOS) && canImport(Network)
import Dispatch
import Foundation
import Network
import CryptoKit
import Security
import XCTest
@testable import Sipral

/// A registrar on a TCP port of this machine's loopback, over TLS when it is
/// given an identity, answering every REGISTER 200 -- or, `plainToTls`, one
/// that answers a TLS client in plain text. Every request is recorded with
/// the connection it came on, counting from one.
final class FakeRegistrar: @unchecked Sendable {
    private let listener: NWListener
    private let queue = DispatchQueue(label: "org.sipral.test.registrar")
    private let lock = NSLock()
    private let plainToTls: Bool
    private var _requests: [(connection: Int, message: String)] = []
    private var open: [NWConnection] = []
    private var connections = 0
    let port: UInt16
    /// The address it listens on: loopback, unless told another of this
    /// machine's.
    let host: String

    /// `chain`, when given, is what the handshake sends: the identity's
    /// certificate first, the intermediates after it.
    init(
        identity: SecIdentity? = nil, chain: [SecCertificate] = [], plainToTls: Bool = false,
        host: String = "127.0.0.1"
    ) throws {
        self.plainToTls = plainToTls
        self.host = host
        let tcp = NWProtocolTCP.Options()
        let parameters: NWParameters
        if let identity {
            let tls = NWProtocolTLS.Options()
            let sent = chain.isEmpty
                ? sec_identity_create(identity)!
                : sec_identity_create_with_certificates(identity, chain as CFArray)!
            sec_protocol_options_set_local_identity(tls.securityProtocolOptions, sent)
            parameters = NWParameters(tls: tls, tcp: tcp)
        } else {
            parameters = NWParameters(tls: nil, tcp: tcp)
        }
        parameters.requiredLocalEndpoint = .hostPort(host: NWEndpoint.Host(host), port: .any)
        listener = try NWListener(using: parameters)
        let ready = DispatchSemaphore(value: 0)
        listener.stateUpdateHandler = { state in
            if case .ready = state { ready.signal() }
        }
        var accepted: (NWConnection) -> Void = { _ in }
        listener.newConnectionHandler = { accepted($0) }
        listener.start(queue: queue)
        guard ready.wait(timeout: .now() + 5) == .success, let bound = listener.port?.rawValue else {
            throw XCTSkip("the fake registrar could not listen")
        }
        port = bound
        accepted = { [weak self] connection in self?.serve(connection) }
    }

    var address: String { "\(host):\(port)" }

    var requests: [(connection: Int, message: String)] { lock.withLock { _requests } }

    var registers: [(connection: Int, message: String)] {
        lock.withLock { _requests.filter { $0.message.hasPrefix("REGISTER ") } }
    }

    /// Close every connection from this end, the way a registrar that
    /// restarted does.
    func drop() {
        let all = lock.withLock { () -> [NWConnection] in
            defer { open = [] }
            return open
        }
        all.forEach { $0.cancel() }
    }

    func stop() {
        drop()
        listener.cancel()
    }

    private func serve(_ connection: NWConnection) {
        let number = lock.withLock { () -> Int in
            connections += 1
            open.append(connection)
            return connections
        }
        connection.start(queue: queue)
        read(connection, number, held: "")
    }

    private func read(_ connection: NWConnection, _ number: Int, held: String) {
        connection.receive(minimumIncompleteLength: 1, maximumLength: 65536) { [weak self] data, _, complete, error in
            guard let self else { return }
            if self.plainToTls {
                connection.send(
                    content: Data("SIP/2.0 400 Bad Request\r\nContent-Length: 0\r\n\r\n".utf8),
                    completion: .contentProcessed { _ in connection.cancel() }
                )
                return
            }
            var held = held + (data.map { String(decoding: $0, as: UTF8.self) } ?? "")
            while let end = held.range(of: "\r\n\r\n") {
                let head = String(held[..<end.lowerBound])
                let length = Int(Self.header("Content-Length", head) ?? "0") ?? 0
                let body = held[end.upperBound...]
                guard body.utf8.count >= length else { break }
                let message = head + "\r\n\r\n" + String(body.prefix(length))
                held = String(body.dropFirst(length))
                self.lock.withLock { self._requests.append((number, message)) }
                if message.hasPrefix("REGISTER ") {
                    connection.send(content: Data(Self.ok(message).utf8), completion: .idempotent)
                }
            }
            if complete || error != nil {
                connection.cancel()
                return
            }
            self.read(connection, number, held: held)
        }
    }

    static func header(_ name: String, _ message: String) -> String? {
        message.components(separatedBy: "\r\n")
            .first { $0.lowercased().hasPrefix(name.lowercased() + ":") }
            .map { String($0.drop(while: { $0 != ":" }).dropFirst()).trimmingCharacters(in: .whitespaces) }
    }

    private static func ok(_ request: String) -> String {
        var lines = ["SIP/2.0 200 OK"]
        for name in ["Via", "From", "To", "Call-ID", "CSeq"] {
            let value = header(name, request) ?? ""
            lines.append(name == "To" ? "To: \(value);tag=registrar" : "\(name): \(value)")
        }
        lines.append("Contact: \(header("Contact", request) ?? "");expires=3600")
        lines.append("Content-Length: 0")
        return lines.joined(separator: "\r\n") + "\r\n\r\n"
    }
}

/// SIP over TCP and TLS: registration over the connection, each TLS refusal
/// reason in `transportFailed`, reconnect and re-register after the server
/// closes, and the voice-agent INVITE limit.
final class SignallingTests: XCTestCase {
    static let serverName = "registrar.sipral.test"

    private func stack(
        _ server: String, _ signalling: SipralTransport = .tls, name: String? = serverName,
        trust: TLSTrust = .platform, rules: SipralDomainRules = .platform
    ) throws -> SipralStack {
        try SipralStack(
            audio: .application, signalling: signalling, signallingServer: server, tlsServerName: name,
            tlsTrust: trust, tlsDomainRules: rules
        )
    }

    private func refusal(_ stack: SipralStack) async throws -> TransportFailedEventData {
        let event = await firstOne(of: stack.events(), within: 10) { $0.kind == .transportFailed }
        let said = try XCTUnwrap(event, "the stack never said why the connection failed")
        XCTAssertFalse(stack.connected)
        let failed = try XCTUnwrap(said.transportFailedData)
        XCTAssertEqual(failed.protocolRaw, SipralTransport.tls.rawValue)
        return failed
    }

    private func registered(_ account: Account) async throws {
        for _ in 0..<100 {
            if try account.registrationState == .registered { return }
            try await Task.sleep(nanoseconds: 50_000_000)
        }
        XCTFail("the account never registered")
    }

    func testARegistrarWhoseAuthorityIsPinnedRegistersTheAccountOverTls() async throws {
        let (identity, der) = try Self.certificate("good")
        let registrar = try FakeRegistrar(identity: identity)
        defer { registrar.stop() }
        let stack = try stack(registrar.address, trust: .onlyAuthority(der))
        defer { stack.close() }
        XCTAssertTrue(stack.connected)
        let account = try stack.addAccount(
            aor: "sip:alice@\(Self.serverName)", registrarAddress: registrar.address,
            registrar: "sip:\(Self.serverName)"
        )
        try account.register()
        try await registered(account)
        XCTAssertEqual(registrar.registers.count, 1)
        let register = try XCTUnwrap(registrar.registers.first)
        XCTAssertEqual(register.connection, 1)
        XCTAssertTrue(FakeRegistrar.header("Via", register.message)?.hasPrefix("SIP/2.0/TLS ") == true)
        XCTAssertTrue(FakeRegistrar.header("Contact", register.message)?.contains(";transport=tls") == true)
        XCTAssertTrue(FakeRegistrar.header("Contact", register.message)?.contains(stack.bindAddress) == true)
    }

    func testThePinnedCertificateIsTrustedWhateverItsNameAndSigner() async throws {
        let (identity, der) = try Self.certificate("good")
        let registrar = try FakeRegistrar(identity: identity)
        defer { registrar.stop() }
        let fingerprint = "SHA256=" + SHA256.hash(data: Data(der)).map { String(format: "%02X", $0) }.joined(separator: ":")
        let stack = try stack(
            registrar.address, name: "a-name-the-certificate-does-not-carry.test", trust: try .pinned(fingerprint)
        )
        defer { stack.close() }
        XCTAssertTrue(stack.connected)
        let account = try stack.addAccount(
            aor: "sip:alice@\(Self.serverName)", registrarAddress: registrar.address,
            registrar: "sip:\(Self.serverName)"
        )
        try account.register()
        try await registered(account)
    }

    func testAnyOtherCertificateIsRefusedAsUntrusted() async throws {
        let (identity, _) = try Self.certificate("good")
        let registrar = try FakeRegistrar(identity: identity)
        defer { registrar.stop() }
        let other = SHA256.hash(data: Data("another certificate".utf8)).map { String(format: "%02x", $0) }.joined()
        let stack = try stack(registrar.address, trust: try .pinned(other))
        defer { stack.close() }
        let failed = try await refusal(stack)
        XCTAssertEqual(failed.tls, .untrusted)
        XCTAssertTrue(failed.detail?.contains("pinned") == true, failed.detail ?? "")
    }

    func testAnAuthorityThatIsNotDerIsRefusedRatherThanLeftOut() async throws {
        let (identity, der) = try Self.certificate("good")
        let registrar = try FakeRegistrar(identity: identity)
        defer { registrar.stop() }
        // the PEM an administrator pastes, where DER is asked for: left out, it left the
        // system's authorities trusted in its place
        let pem = "-----BEGIN CERTIFICATE-----\n" + Data(der).base64EncodedString() + "\n-----END CERTIFICATE-----\n"
        let given: [(String, TLSTrust)] = [
            ("onlyAuthority", .onlyAuthority(Array(pem.utf8))), ("privateAuthority", .privateAuthority(Array(pem.utf8))),
        ]
        for (named, trust) in given {
            let stack = try stack(registrar.address, trust: trust)
            defer { stack.close() }
            let failed = try await refusal(stack)
            XCTAssertEqual(failed.tls, .untrusted, named)
            XCTAssertTrue(failed.detail?.contains("DER") == true, "\(named): \(failed.detail ?? "")")
        }
    }

    /// Every line of `bindings/fixtures/pin-forms.txt`, the list each
    /// layer's parser is held to.
    func testEveryFormAnAdministratorCopiesIsRead(here: String = #filePath) throws {
        let list = URL(fileURLWithPath: here).deletingLastPathComponent()
            .appendingPathComponent("../../../fixtures/pin-forms.txt")
        let lines = try String(contentsOf: list, encoding: .utf8).split(separator: "\n", omittingEmptySubsequences: false)
        var digest: [UInt8] = []
        var checked = 0
        for line in lines where !line.hasPrefix("#") && !line.isEmpty {
            let parts = line.split(separator: "\t", maxSplits: 1, omittingEmptySubsequences: false)
            let verdict = String(parts[0])
            let text = parts.count > 1 ? String(parts[1]) : ""
            switch verdict {
            case "digest":
                digest = stride(from: 0, to: text.count, by: 2).compactMap {
                    UInt8(String(Array(text)[$0...$0 + 1]), radix: 16)
                }
            case "accept":
                XCTAssertEqual(try TLSTrust.pinDigest(text), digest, text)
                checked += 1
            default:
                XCTAssertThrowsError(try TLSTrust.pinDigest(text), text) { error in
                    XCTAssertEqual((error as? SipralError)?.status, .invalidArgument, text)
                }
                checked += 1
            }
        }
        XCTAssertEqual(digest.count, 32)
        XCTAssertGreaterThan(checked, 20)
    }

    func testACertificateNoTrustedAuthoritySignedIsUntrusted() async throws {
        let (identity, _) = try Self.certificate("good")
        let registrar = try FakeRegistrar(identity: identity)
        defer { registrar.stop() }
        let stack = try stack(registrar.address)
        defer { stack.close() }
        let failed = try await refusal(stack)
        XCTAssertEqual(failed.tls, .untrusted)
        XCTAssertFalse(failed.detail?.isEmpty ?? true)
        let account = try stack.addAccount(
            aor: "sip:alice@\(Self.serverName)", registrarAddress: registrar.address,
            registrar: "sip:\(Self.serverName)"
        )
        try account.register()
        XCTAssertTrue(account.wantsRegistration)
        XCTAssertTrue(registrar.registers.isEmpty)
    }

    func testACertificateForAnotherNameIsANameMismatch() async throws {
        let (identity, der) = try Self.certificate("good")
        let registrar = try FakeRegistrar(identity: identity)
        defer { registrar.stop() }
        let stack = try stack(registrar.address, name: "other.sipral.test", trust: .onlyAuthority(der))
        defer { stack.close() }
        let failed = try await refusal(stack)
        XCTAssertEqual(failed.tls, .nameMismatch, failed.detail ?? "")
    }

    /// RFC 5922's own form: the domain named only by a `sip:` URI, which
    /// the platform's check never reads.
    func testACertificateNamingTheDomainOnlyAsASipUriIsTrusted() async throws {
        let (identity, der) = try Self.certificate("uri", names: "URI:sip:\(Self.serverName)")
        let registrar = try FakeRegistrar(identity: identity)
        defer { registrar.stop() }
        for rules in [SipralDomainRules.platform, .rfc5922] {
            let stack = try stack(registrar.address, trust: .onlyAuthority(der), rules: rules)
            defer { stack.close() }
            XCTAssertTrue(stack.connected, "\(rules)")
        }
    }

    /// A `sip:` URI is held to the name constraints of the intermediate
    /// above it, which the platform checks a `dNSName` against and skips
    /// for a URI: one constrained to `corp.test` vouches for
    /// `sip:pbx.corp.test` and never for `sip:registrar.sipral.test`.
    func testASipUriTheIntermediateMayNotNameIsRefused() async throws {
        let outside = try Self.constrainedChain("outside", names: "URI:sip:\(Self.serverName)")
        let registrar = try FakeRegistrar(identity: outside.identity, chain: outside.chain)
        defer { registrar.stop() }
        for rules in [SipralDomainRules.platform, .rfc5922] {
            let stack = try stack(registrar.address, trust: .onlyAuthority(outside.root), rules: rules)
            defer { stack.close() }
            let failed = try await refusal(stack)
            XCTAssertEqual(failed.tls, .nameMismatch, "\(rules): \(failed.detail ?? "")")
        }

        let inside = try Self.constrainedChain("inside", names: "URI:sip:pbx.corp.test")
        let allowed = try FakeRegistrar(identity: inside.identity, chain: inside.chain)
        defer { allowed.stop() }
        for rules in [SipralDomainRules.platform, .rfc5922] {
            let stack = try stack(allowed.address, name: "pbx.corp.test", trust: .onlyAuthority(inside.root), rules: rules)
            defer { stack.close() }
            XCTAssertTrue(stack.connected, "\(rules): a sip: URI inside the constraint names the domain")
        }
    }

    /// A wildcard is the platform's to accept, and RFC 5922 alone refuses it.
    func testAWildcardIsTrustedUnlessRfc5922AloneIsAsked() async throws {
        let (identity, der) = try Self.certificate("wildcard", names: "DNS:*.sipral.test")
        let registrar = try FakeRegistrar(identity: identity)
        defer { registrar.stop() }
        let accepted = try stack(registrar.address, trust: .onlyAuthority(der))
        XCTAssertTrue(accepted.connected)
        accepted.close()
        let strict = try stack(registrar.address, trust: .onlyAuthority(der), rules: .rfc5922)
        defer { strict.close() }
        let failed = try await refusal(strict)
        XCTAssertEqual(failed.tls, .nameMismatch, failed.detail ?? "")
        XCTAssertTrue(failed.detail?.contains("wildcard") == true, failed.detail ?? "")
    }

    func testAnExpiredCertificateIsExpired() async throws {
        let (identity, der) = try Self.certificate(
            "expired", ["-not_before", "20200101000000Z", "-not_after", "20200102000000Z"]
        )
        let registrar = try FakeRegistrar(identity: identity)
        defer { registrar.stop() }
        let stack = try stack(registrar.address, trust: .onlyAuthority(der))
        defer { stack.close() }
        let failed = try await refusal(stack)
        XCTAssertEqual(failed.tls, .expired, failed.detail ?? "")
    }

    func testAServerThatDoesNotSpeakTlsRefusesTheHandshake() async throws {
        let registrar = try FakeRegistrar(plainToTls: true)
        defer { registrar.stop() }
        let stack = try stack(registrar.address)
        defer { stack.close() }
        let failed = try await refusal(stack)
        XCTAssertEqual(failed.tls, .handshakeRefused, failed.detail ?? "")
    }

    func testNobodyListeningIsARefusedConnectionAndNoTlsReason() async throws {
        let nobody = try FakeRegistrar()
        let address = nobody.address
        nobody.stop()
        try await Task.sleep(nanoseconds: 100_000_000)
        let stack = try stack(address)
        defer { stack.close() }
        let failed = try await refusal(stack)
        XCTAssertEqual(failed.error, .connectionRefused, failed.detail ?? "")
        XCTAssertEqual(failed.tls, SipralTlsFailure.none)
    }

    /// A ready connection that names its local end late still yields it,
    /// since the stack and recording connections need it.
    func testALocalAddressThatArrivesAfterTheConnectionIsReadyIsStillTaken() {
        var reads = 0
        let named = SignallingConnection.localAddress(within: 2000) {
            reads += 1
            return reads < 4 ? nil : .hostPort(host: "127.0.0.1", port: 50600)
        }
        XCTAssertEqual(named, "127.0.0.1:50600")
        XCTAssertEqual(reads, 4)
    }

    /// And one whose path never names it is refused, not handed on empty.
    func testALocalAddressThatNeverArrivesIsNoAddress() {
        XCTAssertNil(SignallingConnection.localAddress(within: 20) { nil })
    }

    func testTheAccountRegistersAgainOnTheNewConnection() async throws {
        let registrar = try FakeRegistrar()
        defer { registrar.stop() }
        let stack = try stack(registrar.address, .tcp, name: nil)
        defer { stack.close() }
        let events = stack.events()
        let account = try stack.addAccount(
            aor: "sip:alice@sipral.invalid", registrarAddress: registrar.address, registrar: "sip:sipral.invalid"
        )
        try account.register()
        try await registered(account)
        let first = stack.bindAddress
        registrar.drop()
        let closed = await firstOne(of: events, within: 10) { $0.kind == .transportFailed }
        XCTAssertEqual(closed?.transportFailedData?.error, .closed)
        XCTAssertEqual(closed?.transportFailedData?.protocolRaw, SipralTransport.tcp.rawValue)
        for _ in 0..<200 where !registrar.registers.contains(where: { $0.connection == 2 }) {
            try await Task.sleep(nanoseconds: 50_000_000)
        }
        let again = try XCTUnwrap(registrar.registers.first { $0.connection == 2 }?.message)
        XCTAssertNotEqual(stack.bindAddress, first)
        XCTAssertTrue(FakeRegistrar.header("Contact", again)?.contains(stack.bindAddress) == true)
        XCTAssertTrue(FakeRegistrar.header("Contact", again)?.contains(";transport=tcp") == true)
    }

    /// The stack retires a connection whose keep-alives go unanswered
    /// (RFC 5626 §4.4.1) while the socket is still open here.
    func testAConnectionTheStackLetGoOfIsMadeAgain() async throws {
        let registrar = try FakeRegistrar()
        defer { registrar.stop() }
        let stack = try stack(registrar.address, .tcp, name: nil)
        defer { stack.close() }
        let events = stack.events()
        let account = try stack.addAccount(
            aor: "sip:alice@sipral.invalid", registrarAddress: registrar.address, registrar: "sip:sipral.invalid"
        )
        try account.register()
        try await registered(account)
        let first = stack.bindAddress
        try retryingBusy {
            try Sipral.stackTransportFailed(
                stack: stack.handle, transport: Sipral.transportMain,
                error: SipralTransportError.timedOut.rawValue, nowMs: stack.nowMs()
            )
        }
        let letGo = await firstOne(of: events, within: 10) { $0.kind == .transportFailed }
        XCTAssertEqual(letGo?.transportFailedData?.transport, Sipral.transportMain)
        for _ in 0..<200 where !registrar.registers.contains(where: { $0.connection == 2 }) {
            try await Task.sleep(nanoseconds: 50_000_000)
        }
        let again = try XCTUnwrap(
            registrar.registers.first { $0.connection == 2 }?.message, "no REGISTER on a second connection"
        )
        XCTAssertNotEqual(stack.bindAddress, first)
        XCTAssertTrue(FakeRegistrar.header("Contact", again)?.contains(stack.bindAddress) == true)
    }

    /// Twenty INVITEs from one address at once: how many were answered
    /// 480, each counted once however often its refusal is sent again.
    private func rush(_ limit: InviteLimit?) async throws -> Int {
        let stack = try SipralStack(audio: .application, inviteLimit: limit)
        defer { stack.close() }
        _ = try stack.addAccount(aor: "sip:bob@sipral.invalid", registrarAddress: "127.0.0.1:9")
        let caller = try UDPSocket(host: "127.0.0.1", port: 0)
        defer { caller.close() }
        let here = caller.localAddress
        let target = stack.bindAddress
        for n in 0..<20 {
            let invite = "INVITE sip:bob@\(target) SIP/2.0\r\n"
                + "Via: SIP/2.0/UDP \(here);branch=z9hG4bK-rush-\(n)\r\n"
                + "Max-Forwards: 70\r\n"
                + "From: <sip:trunk@\(here)>;tag=rush\(n)\r\n"
                + "To: <sip:bob@\(target)>\r\n"
                + "Call-ID: rush-\(n)@trunk\r\n"
                + "CSeq: 1 INVITE\r\n"
                + "Contact: <sip:trunk@\(here)>\r\n"
                + "Content-Length: 0\r\n\r\n"
            // paced, or the kernel may drop some of the burst
            while !caller.send(Array(invite.utf8), to: target) {
                usleep(1000)
            }
            usleep(1000)
        }
        var refused = Set<String>()
        let until = Date().addingTimeInterval(2)
        while Date() < until {
            guard let (data, _) = caller.receive() else {
                try await Task.sleep(nanoseconds: 10_000_000)
                continue
            }
            let text = String(decoding: data, as: UTF8.self)
            if text.hasPrefix("SIP/2.0 480 ") {
                refused.insert(FakeRegistrar.header("Call-ID", text) ?? "")
            }
        }
        return refused.count
    }

    func testTheDefaultAnswersARush480AndTheVoiceAgentPresetTakesIt() async throws {
        let standard = try await rush(nil)
        XCTAssertEqual(standard, 10, "ten at once, then one every two seconds")
        let agent = try await rush(.voiceAgent)
        XCTAssertEqual(agent, 0)
        XCTAssertEqual(InviteLimit.standard, InviteLimit(burst: 10, everyMs: 2000))
    }

    /// A key and a certificate for `serverName`, or whatever `names` puts in
    /// its `subjectAltName`, made with the `openssl` command and imported
    /// into memory alone -- never into a keychain.
    static func certificate(
        _ name: String, _ dates: [String] = ["-days", "1"], names: String = "DNS:\(serverName)"
    ) throws -> (SecIdentity, [UInt8]) {
        let directory = FileManager.default.temporaryDirectory
            .appendingPathComponent("sipral-\(name)-\(UInt32.random(in: 0...UInt32.max))")
        try FileManager.default.createDirectory(at: directory, withIntermediateDirectories: true)
        defer { try? FileManager.default.removeItem(at: directory) }
        let key = directory.appendingPathComponent("\(name).key").path
        let pem = directory.appendingPathComponent("\(name).pem").path
        let der = directory.appendingPathComponent("\(name).der").path
        let p12 = directory.appendingPathComponent("\(name).p12").path
        try openssl([
            "req", "-x509", "-newkey", "ec", "-pkeyopt", "ec_paramgen_curve:prime256v1", "-nodes",
            "-subj", "/CN=\(serverName)", "-addext", "subjectAltName=\(names)",
            "-addext", "extendedKeyUsage=serverAuth",
            "-keyout", key, "-out", pem,
        ] + dates)
        try openssl(["x509", "-in", pem, "-outform", "der", "-out", der])
        return (try imported(key: key, certificate: pem, p12: p12), [UInt8](try Data(contentsOf: URL(fileURLWithPath: der))))
    }

    /// A root, an intermediate it signs that may name `corp.test` and the
    /// names under it alone, and the registrar's identity, signed by the
    /// intermediate, whose `subjectAltName` is `names`: the identity, the
    /// chain the registrar sends (its certificate, then the intermediate),
    /// and the root's DER for the stack to trust.
    static func constrainedChain(
        _ name: String, names: String
    ) throws -> (identity: SecIdentity, chain: [SecCertificate], root: [UInt8]) {
        let directory = FileManager.default.temporaryDirectory
            .appendingPathComponent("sipral-\(name)-\(UInt32.random(in: 0...UInt32.max))")
        try FileManager.default.createDirectory(at: directory, withIntermediateDirectories: true)
        defer { try? FileManager.default.removeItem(at: directory) }
        let path = { (file: String) in directory.appendingPathComponent(file).path }
        let extensions = path("extensions.cnf")
        try """
        [authority]
        basicConstraints = critical, CA:TRUE
        keyUsage = critical, keyCertSign, cRLSign
        [constrained]
        basicConstraints = critical, CA:TRUE
        keyUsage = critical, keyCertSign, cRLSign
        nameConstraints = critical, permitted;DNS:corp.test
        [server]
        basicConstraints = critical, CA:FALSE
        keyUsage = critical, digitalSignature
        extendedKeyUsage = serverAuth
        subjectAltName = \(names)

        """.write(toFile: extensions, atomically: true, encoding: .utf8)
        let signed = { (file: String, subject: String, section: String, by: String) in
            try openssl([
                "req", "-new", "-newkey", "ec", "-pkeyopt", "ec_paramgen_curve:prime256v1", "-nodes",
                "-subj", subject, "-keyout", path("\(file).key"), "-out", path("\(file).csr"),
            ])
            let signer = file == by
                ? ["-signkey", path("\(file).key")]
                : ["-CA", path("\(by).pem"), "-CAkey", path("\(by).key")]
            try openssl(["x509", "-req", "-in", path("\(file).csr")] + signer + [
                "-set_serial", "\(UInt32.random(in: 2...UInt32.max))",
                "-extfile", extensions, "-extensions", section, "-days", "1", "-out", path("\(file).pem"),
            ])
        }
        try signed("root", "/CN=Sipral Test Root", "authority", "root")
        try signed("middle", "/CN=Sipral Test Corp", "constrained", "root")
        try signed("server", "/CN=pbx.corp.test", "server", "middle")
        for file in ["root", "middle", "server"] {
            try openssl(["x509", "-in", path("\(file).pem"), "-outform", "der", "-out", path("\(file).der")])
        }
        let der = { (file: String) in try Data(contentsOf: URL(fileURLWithPath: path("\(file).der"))) }
        guard let server = SecCertificateCreateWithData(nil, try der("server") as CFData),
              let middle = SecCertificateCreateWithData(nil, try der("middle") as CFData) else {
            throw XCTSkip("the test chain could not be read")
        }
        let identity = try imported(key: path("server.key"), certificate: path("server.pem"), p12: path("server.p12"))
        return (identity, [server, middle], [UInt8](try der("root")))
    }

    /// The identity of `key` and `certificate`, put through a PKCS #12 file
    /// at `p12` and imported into memory alone -- never into a keychain.
    private static func imported(key: String, certificate: String, p12: String) throws -> SecIdentity {
        try openssl([
            "pkcs12", "-export", "-inkey", key, "-in", certificate, "-passout", "pass:sipral", "-out", p12,
            "-certpbe", "PBE-SHA1-3DES", "-keypbe", "PBE-SHA1-3DES", "-macalg", "sha1",
        ])
        guard #available(macOS 15.0, iOS 18.0, *) else {
            throw XCTSkip("importing an identity into memory alone needs macOS 15")
        }
        var items: CFArray?
        let options: [String: Any] = [
            kSecImportExportPassphrase as String: "sipral",
            kSecImportToMemoryOnly as String: true,
        ]
        let imported = SecPKCS12Import(try Data(contentsOf: URL(fileURLWithPath: p12)) as CFData, options as CFDictionary, &items)
        guard imported == errSecSuccess,
              let first = (items as? [[String: Any]])?.first,
              let identity = first[kSecImportItemIdentity as String] else {
            throw XCTSkip("the test certificate could not be imported: \(imported)")
        }
        return identity as! SecIdentity
    }

    private static func openssl(_ arguments: [String]) throws {
        let candidates = ["/opt/homebrew/bin/openssl", "/usr/local/bin/openssl", "/usr/bin/openssl"]
        guard let path = candidates.first(where: { FileManager.default.isExecutableFile(atPath: $0) }) else {
            throw XCTSkip("no openssl command to make the registrar's certificate with")
        }
        let process = Process()
        process.executableURL = URL(fileURLWithPath: path)
        process.arguments = arguments
        process.standardOutput = FileHandle.nullDevice
        process.standardError = FileHandle.nullDevice
        try process.run()
        process.waitUntilExit()
        guard process.terminationStatus == 0 else {
            throw XCTSkip("openssl \(arguments.first ?? "") failed")
        }
    }
}
#endif
