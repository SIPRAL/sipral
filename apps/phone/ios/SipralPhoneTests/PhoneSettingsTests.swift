// SPDX-License-Identifier: AGPL-3.0-only OR LicenseRef-Sipral-Commercial
// Copyright (c) 2026 Sipral

import XCTest
@testable import SipralPhone

/// A secret store in memory, to see what reaches it and what does not.
final class MemorySecrets: SecretStore {
    var values: [String: String] = [:]

    func read(_ key: String) throws -> String? { values[key] }

    func write(_ value: String?, for key: String) throws {
        values[key] = value?.isEmpty == false ? value : nil
    }
}

/// The account as typed, as checked, as saved and as dialled.
final class PhoneSettingsTests: XCTestCase {
    private var suite: String!
    private var defaults: UserDefaults!

    override func setUp() {
        suite = "org.sipral.phone.tests.\(UUID().uuidString)"
        defaults = UserDefaults(suiteName: suite)
    }

    override func tearDown() {
        defaults.removePersistentDomain(forName: suite)
    }

    private func draft() -> AccountDraft {
        var draft = AccountDraft()
        draft.server = "pbx.example.com"
        draft.user = "152"
        draft.password = "secret"
        return draft
    }

    private func checked(_ draft: AccountDraft) -> PhoneSettings? {
        if case .success(let settings) = draft.settings() { return settings }
        return nil
    }

    private func problem(_ draft: AccountDraft) -> String? {
        if case .failure(let problem) = draft.settings() { return problem.text }
        return nil
    }

    func testAServerUsernameAndPasswordMakeAnAccount() throws {
        let settings = try XCTUnwrap(checked(draft()))
        XCTAssertEqual(settings.aor, "sip:152@pbx.example.com")
        XCTAssertEqual(settings.registrar, "sip:pbx.example.com")
        XCTAssertEqual(settings.effectiveAuthUser, "152")
        XCTAssertEqual(settings.effectivePort, 5060)
        XCTAssertEqual(settings.shortName, "152@pbx.example.com")
        XCTAssertTrue(settings.isComplete)
    }

    func testTheServerFieldTakesAPortAndForgivesTheScheme() throws {
        var typed = draft()
        typed.server = " SIP:PBX.example.com:5080 "
        let settings = try XCTUnwrap(checked(typed))
        XCTAssertEqual(settings.server, "pbx.example.com")
        XCTAssertEqual(settings.port, 5080)
        XCTAssertEqual(settings.serverText, "pbx.example.com:5080")
        typed.server = "[2001:db8::1]:5062"
        XCTAssertEqual(checked(typed)?.server, "[2001:db8::1]")
        XCTAssertEqual(checked(typed)?.port, 5062)
    }

    func testTlsWithoutAPortGoesTo5061() throws {
        var typed = draft()
        typed.transport = .tls
        XCTAssertEqual(try XCTUnwrap(checked(typed)).effectivePort, 5061)
    }

    func testWhatIsWrongIsSaidInPlainWords() {
        var typed = draft()
        typed.server = ""
        XCTAssertEqual(problem(typed), "Enter the server, for example sip.example.com.")
        typed = draft()
        typed.server = "user@pbx.example.com"
        XCTAssertNotNil(problem(typed))
        typed = draft()
        typed.server = "pbx.example.com:99999"
        XCTAssertNotNil(problem(typed))
        typed = draft()
        typed.user = "15 2"
        XCTAssertEqual(problem(typed), "Enter the username your provider gave you, without @ and the server.")
        typed = draft()
        typed.password = ""
        XCTAssertEqual(problem(typed), "Enter the password.")
        typed = draft()
        typed.registerSeconds = "30"
        XCTAssertEqual(problem(typed), "The registration interval is from 60 to 3600 seconds, or empty for automatic.")
        typed = draft()
        typed.keepAliveSeconds = "121"
        XCTAssertEqual(problem(typed), "The keep-alive is from 10 to 120 seconds, or empty for automatic.")
        typed = draft()
        typed.outboundProxy = "proxy example"
        XCTAssertNotNil(problem(typed))
        typed = draft()
        typed.stunServer = "stun:/x"
        XCTAssertNotNil(problem(typed))
    }

    func testAdvancedSettingsAreKeptAndTheFirstHopIsTheProxy() throws {
        var typed = draft()
        typed.outboundProxy = "sip:proxy.example.com:5070"
        typed.authUser = "u152"
        typed.registerSeconds = "600"
        typed.keepAliveSeconds = "25"
        typed.srtp = .required
        typed.dtmf = .info
        typed.ice = true
        typed.stunServer = "stun.example.com"
        let settings = try XCTUnwrap(checked(typed))
        XCTAssertEqual(settings.outboundProxy, "proxy.example.com:5070")
        XCTAssertEqual(settings.firstHop.host, "proxy.example.com")
        XCTAssertEqual(settings.firstHop.port, 5070)
        XCTAssertEqual(settings.effectiveAuthUser, "u152")
        XCTAssertEqual(settings.registerSeconds, 600)
        XCTAssertEqual(settings.keepAliveSeconds, 25)
        XCTAssertEqual(settings.stunServer, "stun.example.com:3478")
        XCTAssertEqual(AccountDraft(settings, password: "secret"), {
            var back = typed
            back.outboundProxy = "proxy.example.com:5070"
            back.stunServer = "stun.example.com:3478"
            return back
        }())
        XCTAssertEqual(try XCTUnwrap(checked(draft())).firstHop.host, "pbx.example.com")
    }

    /// Saving the form keeps what it does not show, the voicemail number.
    func testTheFormKeepsTheVoicemailNumber() throws {
        var base = PhoneSettings()
        base.voicemail = "*97"
        guard case .success(let settings) = draft().settings(over: base) else { return XCTFail("refused") }
        XCTAssertEqual(settings.voicemail, "*97")
    }

    func testWhatIsDialledBecomesAUriAtTheAccountsServer() throws {
        let settings = try XCTUnwrap(checked(draft()))
        XCTAssertEqual(settings.target(for: "170"), "sip:170@pbx.example.com")
        XCTAssertEqual(settings.target(for: " *43 "), "sip:*43@pbx.example.com")
        XCTAssertEqual(settings.target(for: "+40 (21) 123-45.67"), "sip:+40211234567@pbx.example.com")
        XCTAssertEqual(settings.target(for: "bob@example.org"), "sip:bob@example.org")
        XCTAssertEqual(settings.target(for: "sips:bob@example.org"), "sips:bob@example.org")
        XCTAssertEqual(settings.target(for: "tel:+40211234567"), "tel:+40211234567")
    }

    /// The password goes to the secret store and appears nowhere in the
    /// defaults; the rest comes back as it was saved.
    func testThePasswordIsKeptOnlyInTheSecretStore() throws {
        let secrets = MemorySecrets()
        let store = SettingsStore(defaults: defaults, secrets: secrets)
        let password = "correct-horse-battery-staple"
        let settings = try XCTUnwrap(checked(draft()))
        try store.save(settings, password: password)

        XCTAssertEqual(store.load(), settings)
        XCTAssertEqual(try store.password(), password)
        let saved = defaults.persistentDomain(forName: suite) ?? [:]
        for value in saved.values {
            if let data = value as? Data {
                XCTAssertFalse(String(decoding: data, as: UTF8.self).contains(password))
            }
        }
        try store.save(settings, password: "")
        XCTAssertNil(try store.password(), "an emptied password stays behind")
    }

    func testRemovingTheAccountForgetsItAndTheFirstRun() throws {
        let secrets = MemorySecrets()
        let store = SettingsStore(defaults: defaults, secrets: secrets)
        try store.save(try XCTUnwrap(checked(draft())), password: "secret")
        store.setupDone = true
        store.moreFeaturesClosedAt = Date(timeIntervalSince1970: 1_790_000_000)
        try store.remove()
        XCTAssertEqual(store.load(), PhoneSettings())
        XCTAssertNil(try store.password())
        XCTAssertFalse(store.setupDone)
        XCTAssertEqual(store.moreFeaturesClosedAt, Date(timeIntervalSince1970: 1_790_000_000))
    }

    /// Deleting the application empties `UserDefaults` but not the keychain:
    /// the next install must not show the old password in an empty form.
    func testAPasswordLeftByAnEarlierInstallIsForgotten() throws {
        let secrets = MemorySecrets()
        secrets.values[SettingsStore.passwordKey] = "secret"
        let store = SettingsStore(defaults: defaults, secrets: secrets)
        XCTAssertNil(try store.password())
        XCTAssertNil(secrets.values[SettingsStore.passwordKey], "the orphan is still in the keychain")
    }

    /// An account saved before a field existed reads with its default.
    func testAnOlderSavedAccountReadsWithDefaults() throws {
        let json = #"{"server":"pbx.example.com","user":"152","transport":"tcp"}"#
        defaults.set(Data(json.utf8), forKey: SettingsStore.settingsKey)
        let store = SettingsStore(defaults: defaults, secrets: MemorySecrets())
        let settings = store.load()
        XCTAssertEqual(settings.server, "pbx.example.com")
        XCTAssertEqual(settings.transport, .tcp)
        XCTAssertEqual(settings.dtmf, .rfc4733)
        XCTAssertTrue(settings.registers)
        XCTAssertNil(settings.port)
    }

    /// The real keychain, as the application's own process sees it.
    func testTheKeychainKeepsReplacesAndRemovesAPassword() throws {
        let keychain = KeychainSecretStore(service: suite)
        defer { try? keychain.write(nil, for: "p") }
        XCTAssertNil(try keychain.read("p"))
        try keychain.write("first", for: "p")
        XCTAssertEqual(try keychain.read("p"), "first")
        try keychain.write("second", for: "p")
        XCTAssertEqual(try keychain.read("p"), "second")
        try keychain.write(nil, for: "p")
        XCTAssertNil(try keychain.read("p"))
    }

    /// The test hook reads the account from the launch environment.
    func testTheLaunchScriptReadsAnAccount() throws {
        let script = LaunchScript(environment: [
            "SIPRAL_PHONE_SERVER": "pbx.example.com", "SIPRAL_PHONE_USER": "152", "SIPRAL_PHONE_TRANSPORT": "tls",
            "SIPRAL_PHONE_DTMF_MODE": "info", "SIPRAL_PHONE_REGISTER": "0", "SIPRAL_PHONE_CALL": "170",
        ])
        let settings = try XCTUnwrap(script.settings)
        XCTAssertEqual(settings.aor, "sip:152@pbx.example.com")
        XCTAssertEqual(settings.transport, .tls)
        XCTAssertEqual(settings.dtmf, .info)
        XCTAssertFalse(settings.registers)
        XCTAssertEqual(script.call, "170")
        XCTAssertNil(LaunchScript(environment: [:]).settings)
    }
}
