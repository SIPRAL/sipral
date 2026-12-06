// SPDX-License-Identifier: AGPL-3.0-only OR LicenseRef-Sipral-Commercial
// Copyright (c) 2026 Sipral

#if canImport(Darwin)
import Darwin
#elseif canImport(Glibc)
import Glibc
#endif
import CSipral
import Dispatch
#if canImport(Network)
import CryptoKit
import Foundation
import Network
import Security
#endif

/// What a TLS connection to the SIP server trusts (`docs/22-tls.md`):
/// `.platform` (the system store), `.privateAuthority` (a DER CA beside the
/// system's) or `.onlyAuthority` (that CA alone); a CA that is not DER is
/// refused as untrusted, never left out. The name is always checked. `.pinnedCertificate` trusts one self-signed certificate by its
/// SHA-256 digest alone, ignoring authority, name and dates; `pinned(_:)`
/// parses the text an administrator copies. Apple platforms only.
public enum TLSTrust: Sendable {
    case platform
    case privateAuthority([UInt8])
    case onlyAuthority([UInt8])
    case pinnedCertificate([UInt8])

    /// Pin by SHA-256 fingerprint as OpenSSL or RFC 8122 prints it: 64 hex
    /// digits in either case, colons and spaces ignored, optionally after
    /// `sha-256 `, `SHA256=` or `SHA256 Fingerprint=`. Anything else throws
    /// `.invalidArgument` (forms: `bindings/fixtures/pin-forms.txt`).
    public static func pinned(_ fingerprint: String) throws -> TLSTrust {
        .pinnedCertificate(try pinDigest(fingerprint))
    }

    /// The prefixes a fingerprint may come after, lower case.
    private static let pinPrefixes = ["sha256 fingerprint=", "sha-256 ", "sha256="]

    /// The 32 bytes a fingerprint names, in any form `pinned(_:)` takes.
    public static func pinDigest(_ fingerprint: String) throws -> [UInt8] {
        var text = Substring(fingerprint.trimmingWhitespace())
        let lowered = text.lowercased()
        if let prefix = pinPrefixes.first(where: { lowered.hasPrefix($0) }) {
            text = text.dropFirst(prefix.count)
        }
        let digits = Array(text.unicodeScalars.filter { $0 != ":" && $0 != " " })
        let values = digits.compactMap { $0.properties.isASCIIHexDigit ? UInt8($0.value) : nil }
        guard digits.count == 64, values.count == 64 else {
            throw SipralError(
                status: .invalidArgument,
                message: "a certificate pin is a SHA-256 fingerprint: 64 hexadecimal digits, "
                    + "optionally after sha-256, SHA256= or SHA256 Fingerprint="
            )
        }
        func nibble(_ ascii: UInt8) -> UInt8 {
            switch ascii {
            case UInt8(ascii: "0")...UInt8(ascii: "9"): return ascii - UInt8(ascii: "0")
            case UInt8(ascii: "a")...UInt8(ascii: "f"): return ascii - UInt8(ascii: "a") + 10
            default: return ascii - UInt8(ascii: "A") + 10
            }
        }
        return stride(from: 0, to: 64, by: 2).map { nibble(values[$0]) << 4 | nibble(values[$0 + 1]) }
    }
}

extension String {
    fileprivate func trimmingWhitespace() -> String {
        var view = Substring(self)
        while let first = view.first, first.isWhitespace { view.removeFirst() }
        while let last = view.last, last.isWhitespace { view.removeLast() }
        return String(view)
    }
}

/// How fast one address may ring a stack: `burst` INVITEs at once, then one
/// every `everyMs`; beyond that a call is answered 480
/// (`sipral_stack_invite_limit`). `.standard` is the default; `.voiceAgent`
/// suits a service taking a trunk's calls.
public struct InviteLimit: Sendable, Equatable {
    public let burst: UInt32
    public let everyMs: UInt64

    public init(burst: UInt32, everyMs: UInt64) {
        self.burst = burst
        self.everyMs = everyMs
    }

    /// Ten at once, then one every two seconds.
    public static let standard = InviteLimit(burst: Sipral.inviteLimitBurst, everyMs: Sipral.inviteLimitEveryMs)

    /// A hundred and twenty-eight at once, then one every fifty milliseconds.
    public static let voiceAgent = InviteLimit(
        burst: Sipral.inviteLimitVoiceAgentBurst, everyMs: Sipral.inviteLimitVoiceAgentEveryMs
    )
}

/// A signalling transport failed (`sipral_transport_failed_event_t`); for a
/// TLS refusal, why, with the TLS library's `detail`.
public struct TransportFailedEventData: Sendable {
    public let transport: UInt32
    public let protocolRaw: UInt32
    public let error: SipralTransportError?
    public let tls: SipralTlsFailure?
    public let detail: String?
}

/// What `SipralEventKind.transportWanted` carries: a request too large for
/// a datagram (RFC 3261 §18.1.1), or an account's own connection, with what
/// it is checked against. `SipralStack(streamFallback:)` opens the stream
/// itself, one for each identity asked for at an address.
public struct TransportWantedEventData: Sendable {
    /// What to open, a `SipralTransport` raw value.
    public let protocolRaw: UInt32
    /// Where the request was going, `host:port`.
    public let destination: String
    /// How large the request is.
    public let requestBytes: Int
    /// The largest a datagram may carry here.
    public let limitBytes: UInt32
    /// The name the server's certificate must carry, lowercase: the SIP
    /// domain of the accounts it is for (RFC 5922 §7.3). Empty checks the
    /// address.
    public let serverName: String
    /// The fingerprint of the one certificate trusted, upper case with
    /// colons; empty for none.
    public let tlsPinSha256: String
    /// The tag of the client certificate to present, as the account's
    /// `tlsClientIdentity` gave it; empty for the stack's own, or none.
    public let tlsClientTag: String
}

/// A connection that could not be made, and what the stack is to call it.
struct SignallingRefusal: Error, Sendable {
    let error: SipralTransportError
    let tls: SipralTlsFailure
    let detail: String

    /// One line of at most `SIPRAL_TRANSPORT_DETAIL_BYTES` bytes of UTF-8.
    static func sentence(_ text: String) -> String {
        var line = String(text.map { $0.isNewline || ($0.asciiValue.map { $0 < 0x20 || $0 == 0x7F } ?? false) ? " " : $0 })
        while line.utf8.count > Sipral.transportDetailBytes {
            line.removeLast()
        }
        return line
    }
}

/// The one connection a `SipralStack` signals on over TCP or TLS.
///
/// An `NWConnection` on Apple platforms; elsewhere a plain TCP socket, and
/// TLS is refused up front. `open` blocks until ready or refused; `bytes`
/// gets everything in order on the connection's queue; `lost` fires once
/// (`nil` for an orderly close).
final class SignallingConnection: @unchecked Sendable {
    private let lock = SignallingLock()
    private var finished = false
    private var bytes: (@Sendable ([UInt8]) -> Void)?
    private var lost: (@Sendable (SignallingRefusal?) -> Void)?
    /// How the connection ended before `start` gave it a `lost` to tell:
    /// `.some(nil)` for an orderly close. A TLS 1.3 server refuses a client
    /// certificate just after this end's handshake is over, which can be
    /// before then.
    private var unheardEnd: SignallingRefusal??
    private(set) var local = ""
    private(set) var remote = ""
    #if canImport(Network)
    private let connection: NWConnection
    private let queue: DispatchQueue
    /// The certificate check's refusal, for reporting the failed handshake.
    private let verdict = SignallingVerdict()
    /// Whether a client certificate is offered when the server asks.
    private let presents: Bool
    #else
    private var fd: Int32 = -1
    #endif

    /// Connect from `bindHost` (default: the route toward `server`); throws
    /// the refusal. Over TLS, `identity` is presented when the server asks
    /// for a client certificate, after it is checked usable here, and a
    /// chain `trust` vouches for has its name read by `domainRules`.
    init(
        server: String, bindHost: String?, transport: SipralTransport, serverName: String, trust: TLSTrust,
        domainRules: SipralDomainRules = .platform, identity: ClientIdentity? = nil, patienceMs: Int
    ) throws {
        let (host, port) = UDPSocket.parse(server)
        #if canImport(Network)
        queue = DispatchQueue(label: "org.sipral.signalling.\(server)")
        let tcp = NWProtocolTCP.Options()
        tcp.noDelay = true
        tcp.connectionTimeout = max(1, patienceMs / 1000)
        let parameters: NWParameters
        var presented: sec_identity_t?
        if transport == .tls, let identity {
            switch identity.presentable(at: Date()) {
            case .success(let made): presented = made
            case .failure(let refusal): throw refusal
            }
        }
        presents = presented != nil
        if transport == .tls {
            let tls = NWProtocolTLS.Options()
            let security = tls.securityProtocolOptions
            sec_protocol_options_set_tls_server_name(security, serverName)
            let asked = verdict
            sec_protocol_options_set_challenge_block(security, { [presented] _, complete in
                asked.noteAsked()
                complete(presented)
            }, DispatchQueue(label: "org.sipral.signalling.identity"))
            let anchors: [SecCertificate]
            let only: Bool
            var pin: [UInt8]?
            switch trust {
            case .platform:
                anchors = []
                only = false
            case .pinnedCertificate(let digest):
                anchors = []
                only = false
                pin = digest
            case .privateAuthority(let der):
                anchors = [SecCertificateCreateWithData(nil, Data(der) as CFData)].compactMap { $0 }
                only = false
            case .onlyAuthority(let der):
                anchors = [SecCertificateCreateWithData(nil, Data(der) as CFData)].compactMap { $0 }
                only = true
            }
            // an authority given that is not a certificate, PEM above all, would leave no anchor
            // set and the system's authorities trusted in its place
            let unreadable: Bool
            switch trust {
            case .privateAuthority, .onlyAuthority: unreadable = anchors.isEmpty
            case .platform, .pinnedCertificate: unreadable = false
            }
            let verdict = self.verdict
            sec_protocol_options_set_verify_block(security, { [pin] _, trust, complete in
                if unreadable {
                    verdict.keep(SignallingRefusal(
                        error: .connectionReset, tls: .untrusted,
                        detail: "the authority given to trust is not a DER certificate"
                    ))
                    complete(false)
                    return
                }
                let evaluated = sec_trust_copy_ref(trust).takeRetainedValue()
                if let pin {
                    // the pin replaces the chain, the name and the dates
                    let chain = SecTrustCopyCertificateChain(evaluated) as? [SecCertificate] ?? []
                    let leaf = chain.first.map { [UInt8](SecCertificateCopyData($0) as Data) } ?? []
                    let matches = Self.digestMatches(pin, of: leaf)
                    if !matches {
                        verdict.keep(SignallingRefusal(
                            error: .connectionReset, tls: .untrusted,
                            detail: "the server's certificate is not the pinned one"
                        ))
                    }
                    complete(matches)
                    return
                }
                SecTrustSetPolicies(evaluated, SecPolicyCreateSSL(true, serverName as CFString))
                if !anchors.isEmpty {
                    SecTrustSetAnchorCertificates(evaluated, anchors as CFArray)
                    SecTrustSetAnchorCertificatesOnly(evaluated, only)
                }
                var failure: CFError?
                let trusted = SecTrustEvaluateWithError(evaluated, &failure)
                let nameAlone = failure.map { CFErrorGetCode($0) == Int(errSecHostNameMismatch) } ?? false
                if (trusted && domainRules == .rfc5922) || nameAlone {
                    // the name as RFC 5922 reads it, over a chain trusted without one
                    var chainHeld = trusted
                    if nameAlone {
                        SecTrustSetPolicies(evaluated, SecPolicyCreateSSL(true, nil))
                        chainHeld = SecTrustEvaluateWithError(evaluated, nil)
                    }
                    let chain = SecTrustCopyCertificateChain(evaluated) as? [SecCertificate] ?? []
                    let leaf = chain.first.map { [UInt8](SecCertificateCopyData($0) as Data) } ?? []
                    // every authority of the chain SecTrust built, the anchor included,
                    // whose name constraints a sip: URI is held to
                    let issuers = chain.dropFirst().flatMap { [UInt8](SecCertificateCopyData($0) as Data) }
                    if chainHeld {
                        do {
                            _ = try Sipral.certificateCheckDomainInChain(
                                certificate: leaf, issuers: issuers, domain: serverName,
                                rules: domainRules.rawValue, platformMatched: trusted ? 1 : 0
                            )
                            complete(true)
                        } catch {
                            verdict.keep(SignallingRefusal(
                                error: .connectionReset, tls: .nameMismatch,
                                detail: SignallingRefusal.sentence((error as? SipralError)?.message ?? "\(error)")
                            ))
                            complete(false)
                        }
                        return
                    }
                }
                if !trusted {
                    verdict.keep(Self.refusal(failure))
                }
                complete(trusted)
            }, DispatchQueue(label: "org.sipral.signalling.trust"))
            connection = NWConnection(
                host: NWEndpoint.Host(host), port: NWEndpoint.Port(rawValue: port) ?? 5061,
                using: NWParameters(tls: tls, tcp: tcp)
            )
            parameters = connection.parameters
        } else {
            connection = NWConnection(
                host: NWEndpoint.Host(host), port: NWEndpoint.Port(rawValue: port) ?? 5060,
                using: NWParameters(tls: nil, tcp: tcp)
            )
            parameters = connection.parameters
        }
        if let bindHost {
            parameters.requiredLocalEndpoint = .hostPort(host: NWEndpoint.Host(bindHost), port: 0)
        }
        let settled = DispatchSemaphore(value: 0)
        let outcome = SignallingOutcome()
        let began = DispatchTime.now()
        connection.stateUpdateHandler = { [weak self] state in
            guard let self else { return }
            switch state {
            case .ready:
                let hold = self.verdictWaitMs(since: began)
                guard hold == 0 else {
                    // the server's word on the certificate is due; a failure
                    // meanwhile settles the outcome first
                    self.queue.asyncAfter(deadline: .now() + .milliseconds(hold)) {
                        if outcome.settle(nil) { settled.signal() }
                    }
                    return
                }
                if outcome.settle(nil) {
                    settled.signal()
                } else {
                    return
                }
            case .waiting(let error), .failed(let error):
                var refusal = self.verdict.kept ?? self.classified(error)
                if refusal.error == .connectionReset && refusal.tls == .none && !outcome.isSettled {
                    // a reset before ready means nothing listens: "refused"
                    refusal = SignallingRefusal(error: .connectionRefused, tls: .none, detail: refusal.detail)
                }
                if outcome.settle(refusal) {
                    settled.signal()
                } else {
                    self.finish(refusal)
                }
            case .cancelled:
                if !outcome.settle(SignallingRefusal(error: .other, tls: .none, detail: "the connection was cancelled")) {
                    self.finish(nil)
                } else {
                    settled.signal()
                }
            default:
                break
            }
        }
        connection.start(queue: queue)
        if settled.wait(timeout: .now() + .milliseconds(patienceMs + 1000)) == .timedOut {
            _ = outcome.settle(SignallingRefusal(
                error: .timedOut, tls: .none, detail: "no connection to \(server) in \(patienceMs / 1000) seconds"
            ))
        }
        if let refusal = outcome.refusal {
            lock.withLock { finished = true }
            connection.cancel()
            throw refusal
        }
        let path = { [connection, queue] in queue.sync { connection.currentPath?.localEndpoint } }
        let ended = { [lock] in lock.withLock { self.unheardEnd } }
        let found = Self.localAddress(within: patienceMs, until: { ended() != nil }, reading: path)
        if let end = ended() {
            connection.cancel()
            throw end ?? SignallingRefusal(
                error: .closed, tls: .none, detail: "\(server) closed the connection as it was made"
            )
        }
        guard let named = found else {
            lock.withLock { finished = true }
            connection.cancel()
            throw SignallingRefusal(
                error: .other, tls: .none, detail: "the connection to \(server) never named its local address"
            )
        }
        local = Self.named(named, toward: host)
        if case .hostPort(let remoteHost, let remotePort) = connection.endpoint {
            remote = "\(Self.text(remoteHost)):\(remotePort.rawValue)"
        }
        #else
        guard transport == .tcp else {
            throw SipralError(status: .notSupported, message: "SIP over TLS needs Network.framework, which this platform has not")
        }
        let descriptor = socket(AF_INET, Int32(SOCK_STREAM.rawValue), 0)
        guard descriptor >= 0 else {
            throw SignallingRefusal(error: .other, tls: .none, detail: "no socket")
        }
        var source = sockaddr_in()
        source.sin_family = sa_family_t(AF_INET)
        if let bindHost {
            inet_pton(AF_INET, bindHost, &source.sin_addr)
        }
        var address = sockaddr_in()
        address.sin_family = sa_family_t(AF_INET)
        address.sin_port = port.bigEndian
        guard inet_pton(AF_INET, host, &address.sin_addr) == 1 else {
            _ = SignallingC.close(descriptor)
            throw SignallingRefusal(error: .other, tls: .none, detail: "\(host) is not an IPv4 address")
        }
        let bound = withUnsafePointer(to: &source) {
            $0.withMemoryRebound(to: sockaddr.self, capacity: 1) {
                bind(descriptor, $0, socklen_t(MemoryLayout<sockaddr_in>.size))
            }
        }
        let connected = bound == 0 ? withUnsafePointer(to: &address) {
            $0.withMemoryRebound(to: sockaddr.self, capacity: 1) {
                SignallingC.connect(descriptor, $0, socklen_t(MemoryLayout<sockaddr_in>.size))
            }
        } : -1
        guard connected == 0 else {
            let code = errno
            _ = SignallingC.close(descriptor)
            let error: SipralTransportError = switch code {
            case ECONNREFUSED: .connectionRefused
            case ETIMEDOUT: .timedOut
            case ENETUNREACH, EHOSTUNREACH: .unreachable
            default: .other
            }
            throw SignallingRefusal(error: error, tls: .none, detail: String(cString: strerror(code)))
        }
        var on: Int32 = 1
        setsockopt(descriptor, Int32(IPPROTO_TCP), TCP_NODELAY, &on, socklen_t(MemoryLayout<Int32>.size))
        fd = descriptor
        local = Self.address(descriptor, local: true)
        remote = Self.address(descriptor, local: false)
        #endif
    }

    /// Start delivering what arrives, and how the connection ends.
    func start(bytes: @escaping @Sendable ([UInt8]) -> Void, lost: @escaping @Sendable (SignallingRefusal?) -> Void) {
        let ended = lock.withLock { () -> SignallingRefusal?? in
            self.bytes = bytes
            self.lost = lost
            return unheardEnd
        }
        #if canImport(Network)
        if let ended {
            queue.async { lost(ended) }
            return
        }
        receive()
        #else
        let descriptor = fd
        DispatchQueue.global(qos: .userInitiated).async { [self] in readLoop(descriptor) }
        #endif
    }

    /// Write one message whole, in order; a failure here loses the
    /// connection.
    func send(_ payload: [UInt8]) {
        #if canImport(Network)
        connection.send(content: payload, completion: .contentProcessed { [weak self] error in
            if let error, let self {
                self.finish(self.classified(error))
            }
        })
        #else
        var offset = 0
        while offset < payload.count {
            let written = payload.withUnsafeBytes { raw in
                #if canImport(Darwin)
                Darwin.send(fd, raw.baseAddress! + offset, payload.count - offset, 0)
                #else
                Glibc.send(fd, raw.baseAddress! + offset, payload.count - offset, Int32(MSG_NOSIGNAL))
                #endif
            }
            if written <= 0 {
                finish(SignallingRefusal(error: .connectionReset, tls: .none, detail: String(cString: strerror(errno))))
                return
            }
            offset += written
        }
        #endif
    }

    /// Close it, saying nothing.
    func close() {
        let already = lock.withLock { () -> Bool in
            defer { finished = true }
            return finished
        }
        guard !already else { return }
        #if canImport(Network)
        connection.cancel()
        #else
        shutdown(fd, Int32(SHUT_RDWR))
        _ = SignallingC.close(fd)
        #endif
    }

    private func finish(_ refusal: SignallingRefusal?) {
        let (already, lost) = lock.withLock { () -> (Bool, (@Sendable (SignallingRefusal?) -> Void)?) in
            defer { finished = true }
            if !finished && self.lost == nil {
                unheardEnd = .some(refusal)
            }
            return (finished, self.lost)
        }
        guard !already else { return }
        #if canImport(Network)
        connection.cancel()
        #else
        _ = SignallingC.close(fd)
        #endif
        lost?(refusal)
    }

    #if canImport(Network)
    private func receive() {
        connection.receive(minimumIncompleteLength: 1, maximumLength: 65536) { [weak self] data, _, complete, error in
            guard let self else { return }
            if let data, !data.isEmpty {
                let deliver = self.lock.withLock { self.bytes }
                deliver?([UInt8](data))
            }
            if let error {
                self.finish(self.classified(error))
                return
            }
            if complete {
                self.finish(nil)
                return
            }
            self.receive()
        }
    }

    /// What Security said about a certificate it refused: expired, a name
    /// mismatch, or untrusted.
    private static func refusal(_ failure: CFError?) -> SignallingRefusal {
        let code = failure.map { CFErrorGetCode($0) } ?? 0
        let detail = sentence(failure.map { CFErrorCopyDescription($0) as String } ?? "the certificate was refused")
        let tls: SipralTlsFailure = switch Int32(truncatingIfNeeded: code) {
        case errSecCertificateExpired, errSecCertificateNotValidYet: .expired
        case errSecHostNameMismatch: .nameMismatch
        default: .untrusted
        }
        return SignallingRefusal(error: .connectionReset, tls: tls, detail: detail)
    }

    /// How long a ready connection is held before it is handed over, in
    /// milliseconds: under TLS 1.3 a server that asked for a client
    /// certificate answers it one round trip after this end's handshake is
    /// over, and a REGISTER written before then is lost with the alert
    /// behind it when the server closes on unread data. Twice the time the
    /// handshake took, within 250 ms and 3 s; zero when nothing is due.
    private func verdictWaitMs(since began: DispatchTime) -> Int {
        guard verdict.asked || presents,
              let tls = connection.metadata(definition: NWProtocolTLS.definition) as? NWProtocolTLS.Metadata,
              sec_protocol_metadata_get_negotiated_tls_protocol_version(tls.securityProtocolMetadata) == .TLSv13
        else { return 0 }
        let tookMs = Int((DispatchTime.now().uptimeNanoseconds - began.uptimeNanoseconds) / 1_000_000)
        return min(max(2 * tookMs, 250), 3000)
    }

    /// What the server said about this end's certificate, when the failure
    /// is that; the reading below otherwise. A TLS 1.3 server says it after
    /// this end's handshake is over, so this reads the failures of an open
    /// connection too.
    private func classified(_ error: NWError) -> SignallingRefusal {
        if case .tls(let status) = error,
           let tls = ClientIdentity.refusal(status: status, presented: presents, asked: verdict.asked) {
            return SignallingRefusal(error: .connectionReset, tls: tls, detail: Self.sentence(error.debugDescription))
        }
        return Self.refusal(error)
    }

    /// A TLS failure the certificate check did not explain is a refused
    /// handshake.
    private static func refusal(_ error: NWError) -> SignallingRefusal {
        let detail = sentence(error.debugDescription)
        switch error {
        case .tls:
            return SignallingRefusal(error: .connectionReset, tls: .handshakeRefused, detail: detail)
        case .posix(let code):
            let kind: SipralTransportError = switch code {
            case .ECONNREFUSED: .connectionRefused
            case .ETIMEDOUT: .timedOut
            case .ENETUNREACH, .EHOSTUNREACH, .ENETDOWN, .EHOSTDOWN: .unreachable
            case .ECONNRESET, .EPIPE, .ECONNABORTED: .connectionReset
            default: .other
            }
            return SignallingRefusal(error: kind, tls: .none, detail: detail)
        default:
            return SignallingRefusal(error: .other, tls: .none, detail: detail)
        }
    }

    private static func sentence(_ text: String) -> String { SignallingRefusal.sentence(text) }

    /// Constant-time comparison of SHA-256(`leaf`) with `pin`.
    static func digestMatches(_ pin: [UInt8], of leaf: [UInt8]) -> Bool {
        let digest = Array(SHA256.hash(data: leaf))
        guard digest.count == pin.count else { return false }
        var difference: UInt8 = 0
        for (one, other) in zip(digest, pin) {
            difference |= one ^ other
        }
        return difference == 0
    }

    /// The local `host:port`, or `nil` after `patienceMs`. On a loaded
    /// machine a ready connection may name its local end a moment later, and
    /// the stack needs that address, so this waits for it, unless `gone`
    /// says the connection ended meanwhile.
    static func localAddress(
        within patienceMs: Int, until gone: () -> Bool = { false }, reading read: () -> NWEndpoint?
    ) -> String? {
        let deadline = DispatchTime.now() + .milliseconds(patienceMs)
        while true {
            if case .hostPort(let host, let port)? = read() {
                return "\(text(host)):\(port.rawValue)"
            }
            guard DispatchTime.now() < deadline, !gone() else { return nil }
            usleep(1000)
        }
    }

    /// `local`, the address a connection to `server` was made from, as the
    /// stack should name it: one to an IPv4 server made from IPv6 went
    /// through the network's NAT64, so this machine is `Nat64.hostAddress`
    /// there.
    static func named(_ local: String, toward server: String) -> String {
        var v4 = in_addr()
        guard local.hasPrefix("["), inet_pton(AF_INET, server, &v4) == 1 else { return local }
        return "\(Nat64.hostAddress):\(UDPSocket.parse(local).port)"
    }

    private static func text(_ host: NWEndpoint.Host) -> String {
        switch host {
        case .ipv4(let address): return "\(address)".components(separatedBy: "%")[0]
        case .ipv6(let address):
            let octets = [UInt8](address.rawValue)
            if octets[0..<10].allSatisfy({ $0 == 0 }), octets[10] == 0xff, octets[11] == 0xff {
                return octets[12..<16].map(String.init).joined(separator: ".")
            }
            if let v4 = Nat64.extracted(octets) {
                return v4.map(String.init).joined(separator: ".")
            }
            return "[\(Nat64Prefix.text(of: octets))]"
        case .name(let name, _): return name
        @unknown default: return "\(host)"
        }
    }
    #else
    private func readLoop(_ descriptor: Int32) {
        var buffer = [UInt8](repeating: 0, count: 65536)
        while true {
            let read = buffer.withUnsafeMutableBytes { recv(descriptor, $0.baseAddress, $0.count, 0) }
            if read == 0 {
                finish(nil)
                return
            }
            if read < 0 {
                finish(SignallingRefusal(error: .connectionReset, tls: .none, detail: String(cString: strerror(errno))))
                return
            }
            let deliver = lock.withLock { bytes }
            deliver?(Array(buffer.prefix(read)))
        }
    }

    private static func address(_ descriptor: Int32, local: Bool) -> String {
        var address = sockaddr_in()
        var length = socklen_t(MemoryLayout<sockaddr_in>.size)
        _ = withUnsafeMutablePointer(to: &address) {
            $0.withMemoryRebound(to: sockaddr.self, capacity: 1) {
                local ? getsockname(descriptor, $0, &length) : getpeername(descriptor, $0, &length)
            }
        }
        var text = [CChar](repeating: 0, count: Int(INET_ADDRSTRLEN))
        inet_ntop(AF_INET, &address.sin_addr, &text, socklen_t(text.count))
        return "\(String(cString: text)):\(UInt16(bigEndian: address.sin_port))"
    }
    #endif
}

#if canImport(Network)
/// The certificate check's refusal, written on Security's queue and read on
/// the connection's.
private final class SignallingVerdict: @unchecked Sendable {
    private let lock = SignallingLock()
    private var refusal: SignallingRefusal?
    private var challenged = false

    func keep(_ refusal: SignallingRefusal) {
        lock.withLock { self.refusal = refusal }
    }

    var kept: SignallingRefusal? { lock.withLock { refusal } }

    /// The server asked for a client certificate.
    func noteAsked() {
        lock.withLock { challenged = true }
    }

    var asked: Bool { lock.withLock { challenged } }
}
#endif

/// The first answer a connection gets, kept once: ready, or refused.
private final class SignallingOutcome: @unchecked Sendable {
    private let lock = SignallingLock()
    private var settled = false
    private(set) var refusal: SignallingRefusal?

    /// Whether an answer came already.
    var isSettled: Bool { lock.withLock { settled } }

    /// Whether this was the first answer.
    func settle(_ refusal: SignallingRefusal?) -> Bool {
        lock.withLock {
            guard !settled else { return false }
            settled = true
            self.refusal = refusal
            return true
        }
    }
}

/// A mutex, without Foundation on the Linux build.
private final class SignallingLock: @unchecked Sendable {
    private var mutex = pthread_mutex_t()
    init() { pthread_mutex_init(&mutex, nil) }
    deinit { pthread_mutex_destroy(&mutex) }
    func withLock<T>(_ body: () -> T) -> T {
        pthread_mutex_lock(&mutex)
        defer { pthread_mutex_unlock(&mutex) }
        return body()
    }
}

#if !canImport(Network)
/// The C `close` and `connect`, shadowed by the methods above.
private enum SignallingC {
    static func close(_ descriptor: Int32) -> Int32 {
        #if canImport(Glibc)
        Glibc.close(descriptor)
        #else
        Darwin.close(descriptor)
        #endif
    }

    static func connect(_ descriptor: Int32, _ address: UnsafePointer<sockaddr>, _ length: socklen_t) -> Int32 {
        #if canImport(Glibc)
        Glibc.connect(descriptor, address, length)
        #else
        Darwin.connect(descriptor, address, length)
        #endif
    }
}
#endif
