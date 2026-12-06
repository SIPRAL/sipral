// SPDX-License-Identifier: AGPL-3.0-only OR LicenseRef-Sipral-Commercial
// Copyright (c) 2026 Sipral

import Foundation
import Security

/// How SIP travels to the server.
enum SignallingChoice: String, CaseIterable, Codable, Identifiable {
    case udp, tcp, tls
    var id: String { rawValue }
    var label: String { rawValue.uppercased() }
    /// The port a server written without one listens on.
    var defaultPort: UInt16 { self == .tls ? 5061 : 5060 }
}

/// Whether calls are encrypted (SRTP, RFC 4568 keys in the SDP).
enum SrtpChoice: String, CaseIterable, Codable, Identifiable {
    case off, offered, required
    var id: String { rawValue }

    var label: String {
        switch self {
        case .off: return "Off"
        case .offered: return "When the other side can"
        case .required: return "Always"
        }
    }
}

/// How the in-call keypad sends its tones.
enum DtmfChoice: String, CaseIterable, Codable, Identifiable {
    /// RFC 4733 telephone events in the audio stream.
    case rfc4733
    /// One SIP INFO per key.
    case info
    var id: String { rawValue }

    var label: String {
        switch self {
        case .rfc4733: return "In the audio (RFC 4733)"
        case .info: return "SIP INFO"
        }
    }
}

/// The one account, everything but the password. Kept in `UserDefaults`;
/// the password is the `SecretStore`'s.
struct PhoneSettings: Codable, Equatable {
    /// The server's name or address, without port; also the domain of the
    /// address of record.
    var server = ""
    /// `nil`: the transport's own (5060, 5061 over TLS).
    var port: UInt16?
    var transport: SignallingChoice = .udp
    /// The user part of the address of record, and the user the password
    /// answers for unless `authUser` says otherwise.
    var user = ""
    var authUser = ""
    var displayName = ""
    /// `host` or `host:port` every request goes to first; empty for none.
    var outboundProxy = ""
    /// The registration asked for, in seconds; `nil` for the stack's own.
    var registerSeconds: Int?
    /// How often the connection is kept open, in seconds; `nil` for the
    /// stack's own.
    var keepAliveSeconds: Int?
    var srtp: SrtpChoice = .off
    var dtmf: DtmfChoice = .rfc4733
    var ice = false
    /// `host` or `host:port`, or empty for none.
    var stunServer = ""
    /// The number that reaches the voicemail; empty for none.
    var voicemail = ""
    /// Off only for a peer with no registrar, which the screens never
    /// offer: the debug build's launch script sets it for the lab.
    var registers = true

    init() {}

    /// Every field but the ones that name the account may be missing: an
    /// account saved by an older version reads with the defaults.
    init(from decoder: Decoder) throws {
        let c = try decoder.container(keyedBy: CodingKeys.self)
        server = try c.decodeIfPresent(String.self, forKey: .server) ?? ""
        user = try c.decodeIfPresent(String.self, forKey: .user) ?? ""
        port = try c.decodeIfPresent(UInt16.self, forKey: .port)
        transport = (try? c.decodeIfPresent(SignallingChoice.self, forKey: .transport)) ?? .udp
        authUser = try c.decodeIfPresent(String.self, forKey: .authUser) ?? ""
        displayName = try c.decodeIfPresent(String.self, forKey: .displayName) ?? ""
        outboundProxy = try c.decodeIfPresent(String.self, forKey: .outboundProxy) ?? ""
        registerSeconds = try c.decodeIfPresent(Int.self, forKey: .registerSeconds)
        keepAliveSeconds = try c.decodeIfPresent(Int.self, forKey: .keepAliveSeconds)
        srtp = (try? c.decodeIfPresent(SrtpChoice.self, forKey: .srtp)) ?? .off
        dtmf = (try? c.decodeIfPresent(DtmfChoice.self, forKey: .dtmf)) ?? .rfc4733
        ice = try c.decodeIfPresent(Bool.self, forKey: .ice) ?? false
        stunServer = try c.decodeIfPresent(String.self, forKey: .stunServer) ?? ""
        voicemail = try c.decodeIfPresent(String.self, forKey: .voicemail) ?? ""
        registers = try c.decodeIfPresent(Bool.self, forKey: .registers) ?? true
    }

    static let registerRange = 60...3600
    /// The stack keeps a flow open for at most 120 s.
    static let keepAliveRange = 10...120

    var isComplete: Bool { !server.isEmpty && !user.isEmpty }
    var effectivePort: UInt16 { port ?? transport.defaultPort }
    var aor: String { "sip:\(user)@\(server)" }
    var registrar: String { "sip:\(server)" }
    var effectiveAuthUser: String { authUser.isEmpty ? user : authUser }
    /// `user@server`, as the top bar shows the account.
    var shortName: String { "\(user)@\(server)" }
    /// `server` or `server:port`, as the person wrote it.
    var serverText: String { port.map { "\(server):\($0)" } ?? server }

    /// Where requests go first, as a host and a port: the outbound proxy
    /// when there is one, else the server.
    var firstHop: (host: String, port: UInt16) {
        if let proxy = ServerName.parse(outboundProxy) {
            return (proxy.host, proxy.port ?? transport.defaultPort)
        }
        return (server, effectivePort)
    }

    /// What the keypad typed, as a URI: a number or name is a user at the
    /// account's server, anything with a scheme is taken as it is.
    func target(for typed: String) -> String {
        let trimmed = typed.trimmingCharacters(in: .whitespaces)
        let lower = trimmed.lowercased()
        if lower.hasPrefix("sip:") || lower.hasPrefix("sips:") || lower.hasPrefix("tel:") {
            return trimmed
        }
        if trimmed.contains("@") {
            return "sip:\(trimmed)"
        }
        return "sip:\(Dialling.cleaned(trimmed))@\(server)"
    }
}

/// A server as one text field takes it: `host`, `host:port`, `[v6]:port`,
/// with or without `sip:`.
enum ServerName {
    static func parse(_ typed: String) -> (host: String, port: UInt16?)? {
        var text = typed.trimmingCharacters(in: .whitespacesAndNewlines)
        if text.lowercased().hasPrefix("sip:") { text = String(text.dropFirst(4)) }
        if let semicolon = text.firstIndex(of: ";") {
            text = text[..<semicolon].trimmingCharacters(in: .whitespaces)
        }
        guard !text.isEmpty, !text.contains("@"), !text.contains(" "), !text.contains("/") else { return nil }
        var host = text
        var portText: Substring?
        if text.hasPrefix("[") {
            guard let close = text.firstIndex(of: "]") else { return nil }
            host = String(text[...close])
            let rest = text[text.index(after: close)...]
            if !rest.isEmpty {
                guard rest.hasPrefix(":") else { return nil }
                portText = rest.dropFirst()
            }
        } else if let colon = text.lastIndex(of: ":") {
            guard text.firstIndex(of: ":") == colon else { return nil }
            host = String(text[..<colon])
            portText = text[text.index(after: colon)...]
        }
        guard !host.isEmpty, host.allSatisfy({ $0.isLetter || $0.isNumber || "-.[]:".contains($0) }) else { return nil }
        guard let portText else { return (host.lowercased(), nil) }
        guard let port = UInt16(portText), port != 0 else { return nil }
        return (host.lowercased(), port)
    }
}

/// The account form as it is being typed: every field as text, checked and
/// turned into settings on Connect or Save.
struct AccountDraft: Equatable {
    var server = ""
    var user = ""
    var password = ""
    var displayName = ""
    var authUser = ""
    var transport = SignallingChoice.udp
    var outboundProxy = ""
    var registerSeconds = ""
    var keepAliveSeconds = ""
    var srtp = SrtpChoice.off
    var dtmf = DtmfChoice.rfc4733
    var ice = false
    var stunServer = ""

    init() {}

    /// The form of the account already saved.
    init(_ settings: PhoneSettings, password: String) {
        server = settings.serverText
        user = settings.user
        self.password = password
        displayName = settings.displayName
        authUser = settings.authUser
        transport = settings.transport
        outboundProxy = settings.outboundProxy
        registerSeconds = settings.registerSeconds.map(String.init) ?? ""
        keepAliveSeconds = settings.keepAliveSeconds.map(String.init) ?? ""
        srtp = settings.srtp
        dtmf = settings.dtmf
        ice = settings.ice
        stunServer = settings.stunServer
    }

    struct Problem: Error, Equatable {
        let text: String
    }

    /// The settings the form describes, on top of `base` (which keeps what
    /// the form does not show, such as the voicemail number), or what is
    /// wrong with it in plain words.
    func settings(over base: PhoneSettings = PhoneSettings()) -> Result<PhoneSettings, Problem> {
        guard let parsed = ServerName.parse(server) else {
            return .failure(Problem(text: "Enter the server, for example sip.example.com."))
        }
        let name = user.trimmingCharacters(in: .whitespaces)
        guard !name.isEmpty, !name.contains(" "), !name.contains("@") else {
            return .failure(Problem(text: "Enter the username your provider gave you, without @ and the server."))
        }
        guard !password.isEmpty else {
            return .failure(Problem(text: "Enter the password."))
        }
        let auth = authUser.trimmingCharacters(in: .whitespaces)
        guard !auth.contains(" ") else {
            return .failure(Problem(text: "The authentication username has no spaces."))
        }
        let typedProxy = outboundProxy.trimmingCharacters(in: .whitespaces)
        let proxy = typedProxy.isEmpty ? nil : ServerName.parse(typedProxy)
        if !typedProxy.isEmpty, proxy == nil {
            return .failure(Problem(text: "Write the outbound proxy as a server, for example proxy.example.com:5060."))
        }
        let register = registerSeconds.trimmingCharacters(in: .whitespaces)
        if !register.isEmpty, Int(register).map(PhoneSettings.registerRange.contains) != true {
            return .failure(Problem(text: "The registration interval is from 60 to 3600 seconds, or empty for automatic."))
        }
        let keepAlive = keepAliveSeconds.trimmingCharacters(in: .whitespaces)
        if !keepAlive.isEmpty, Int(keepAlive).map(PhoneSettings.keepAliveRange.contains) != true {
            return .failure(Problem(text: "The keep-alive is from 10 to 120 seconds, or empty for automatic."))
        }
        let typedStun = stunServer.trimmingCharacters(in: .whitespaces)
        let stun = typedStun.isEmpty ? nil : ServerName.parse(typedStun)
        if !typedStun.isEmpty, stun == nil {
            return .failure(Problem(text: "Write the STUN server as a server, for example stun.example.com:3478."))
        }
        var settings = base
        settings.server = parsed.host
        settings.port = parsed.port
        settings.user = name
        settings.authUser = auth == name ? "" : auth
        settings.displayName = displayName.trimmingCharacters(in: .whitespaces)
        settings.transport = transport
        settings.outboundProxy = proxy.map { found in found.port.map { "\(found.host):\($0)" } ?? found.host } ?? ""
        settings.registerSeconds = Int(register)
        settings.keepAliveSeconds = Int(keepAlive)
        settings.srtp = srtp
        settings.dtmf = dtmf
        settings.ice = ice
        settings.stunServer = stun.map { found in "\(found.host):\(found.port ?? 3478)" } ?? ""
        return .success(settings)
    }
}

/// Where the password lives.
protocol SecretStore: AnyObject {
    func read(_ key: String) throws -> String?
    /// `nil` removes it.
    func write(_ value: String?, for key: String) throws
}

struct KeychainError: Error, CustomStringConvertible {
    let status: OSStatus
    var description: String { "keychain status \(status)" }
}

/// Generic passwords under one service, readable after the first unlock and
/// never carried to another device by a backup.
final class KeychainSecretStore: SecretStore {
    private let service: String

    init(service: String) {
        self.service = service
    }

    private func query(_ key: String) -> [String: Any] {
        [
            kSecClass as String: kSecClassGenericPassword,
            kSecAttrService as String: service,
            kSecAttrAccount as String: key,
        ]
    }

    func read(_ key: String) throws -> String? {
        var request = query(key)
        request[kSecReturnData as String] = true
        request[kSecMatchLimit as String] = kSecMatchLimitOne
        var found: CFTypeRef?
        let status = SecItemCopyMatching(request as CFDictionary, &found)
        if status == errSecItemNotFound { return nil }
        guard status == errSecSuccess, let data = found as? Data else { throw KeychainError(status: status) }
        return String(decoding: data, as: UTF8.self)
    }

    func write(_ value: String?, for key: String) throws {
        let removed = SecItemDelete(query(key) as CFDictionary)
        guard removed == errSecSuccess || removed == errSecItemNotFound else { throw KeychainError(status: removed) }
        guard let value, !value.isEmpty else { return }
        var item = query(key)
        item[kSecValueData as String] = Data(value.utf8)
        item[kSecAttrAccessible as String] = kSecAttrAccessibleAfterFirstUnlockThisDeviceOnly
        let added = SecItemAdd(item as CFDictionary, nil)
        guard added == errSecSuccess else { throw KeychainError(status: added) }
    }
}

/// The account as saved: settings as JSON in `UserDefaults`, the password
/// in the `SecretStore` and nowhere else; and the few choices the screens
/// remember.
final class SettingsStore {
    static let settingsKey = "account"
    static let passwordKey = "account.password"
    static let setupDoneKey = "setup.done"
    static let moreFeaturesClosedKey = "more-features.closed"

    private let defaults: UserDefaults
    private let secrets: SecretStore

    init(defaults: UserDefaults, secrets: SecretStore) {
        self.defaults = defaults
        self.secrets = secrets
    }

    func load() -> PhoneSettings {
        guard let data = defaults.data(forKey: Self.settingsKey),
              let settings = try? JSONDecoder().decode(PhoneSettings.self, from: data) else { return PhoneSettings() }
        return settings
    }

    /// The keychain outlives the application, `UserDefaults` does not: a
    /// password with no account saved beside it belongs to an earlier
    /// install, and is forgotten rather than shown in an empty form.
    func password() throws -> String? {
        guard defaults.data(forKey: Self.settingsKey) != nil else {
            try secrets.write(nil, for: Self.passwordKey)
            return nil
        }
        return try secrets.read(Self.passwordKey)
    }

    func save(_ settings: PhoneSettings, password: String?) throws {
        defaults.set(try JSONEncoder().encode(settings), forKey: Self.settingsKey)
        try secrets.write(password, for: Self.passwordKey)
    }

    /// The account, its password and the finished first run go; recents
    /// and the log stay.
    func remove() throws {
        defaults.removeObject(forKey: Self.settingsKey)
        defaults.removeObject(forKey: Self.setupDoneKey)
        try secrets.write(nil, for: Self.passwordKey)
    }

    /// The first run (account, permissions, account test) was finished.
    var setupDone: Bool {
        get { defaults.bool(forKey: Self.setupDoneKey) }
        set { defaults.set(newValue, forKey: Self.setupDoneKey) }
    }

    /// When the "More features" card was last closed.
    var moreFeaturesClosedAt: Date? {
        get { defaults.object(forKey: Self.moreFeaturesClosedKey) as? Date }
        set { defaults.set(newValue, forKey: Self.moreFeaturesClosedKey) }
    }
}
