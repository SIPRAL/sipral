// SPDX-License-Identifier: AGPL-3.0-only OR LicenseRef-Sipral-Commercial
// Copyright (c) 2026 Sipral

import SwiftUI

/// The account form: server, username, password and a name, then Connect;
/// everything else under Advanced, with defaults that work. The first run
/// shows it on its own, Settings' Change inside a navigation stack.
struct AccountForm: View {
    @EnvironmentObject private var phone: PhoneModel
    /// The first run's Connect, else Settings' Save.
    let firstRun: Bool
    let done: () -> Void
    @State private var draft: AccountDraft
    @State private var problem: String?
    @Environment(\.dismiss) private var dismiss

    init(firstRun: Bool, draft: AccountDraft, done: @escaping () -> Void) {
        self.firstRun = firstRun
        self.done = done
        _draft = State(initialValue: draft)
    }

    var body: some View {
        Form {
            if firstRun {
                Section {
                    Welcome()
                        .listRowInsets(EdgeInsets())
                        .listRowBackground(Color.clear)
                }
            }
            Section {
                field("Server", text: $draft.server, prompt: "sip.example.com", keyboard: .URL)
                field("Username", text: $draft.user, prompt: "Required", keyboard: .asciiCapable)
                HStack {
                    Text("Password")
                    SecureField("Required", text: $draft.password)
                        .textContentType(.password)
                        .multilineTextAlignment(.trailing)
                }
                HStack {
                    Text("Name")
                    TextField("Optional", text: $draft.displayName)
                        .textContentType(.name)
                        .multilineTextAlignment(.trailing)
                }
            } header: {
                if firstRun {
                    Text("Your SIP account")
                }
            } footer: {
                Text("From your SIP provider or your company's phone system. The password stays in this iPhone's keychain.")
            }
            Section {
                NavigationLink("Advanced") {
                    AdvancedView(draft: $draft)
                }
            }
            if let problem {
                Section {
                    Label(problem, systemImage: "exclamationmark.triangle.fill")
                        .foregroundColor(.red)
                }
            }
            Section {
                Button {
                    save()
                } label: {
                    Text(firstRun ? "Connect" : "Save")
                        .font(.body.weight(.semibold))
                        .frame(maxWidth: .infinity)
                }
            }
        }
        .navigationTitle(firstRun ? "Welcome" : "Account")
        .navigationBarTitleDisplayMode(.inline)
        .navigationBarHidden(firstRun)
    }

    private func field(_ title: String, text: Binding<String>, prompt: String, keyboard: UIKeyboardType) -> some View {
        HStack {
            Text(title)
            TextField(prompt, text: text)
                .keyboardType(keyboard)
                .textInputAutocapitalization(.never)
                .disableAutocorrection(true)
                .multilineTextAlignment(.trailing)
        }
    }

    private func save() {
        switch draft.settings(over: phone.settings) {
        case .failure(let wrong):
            problem = wrong.text
        case .success(let settings):
            problem = nil
            phone.connect(settings, password: draft.password)
            if !firstRun { dismiss() }
            done()
        }
    }
}

/// What a person who knows their provider may need.
struct AdvancedView: View {
    @Binding var draft: AccountDraft

    var body: some View {
        Form {
            Section {
                Picker("Transport", selection: $draft.transport) {
                    ForEach(SignallingChoice.allCases) { Text($0.label).tag($0) }
                }
                .pickerStyle(.segmented)
                text("Outbound proxy", $draft.outboundProxy, prompt: "None", keyboard: .URL)
                text("Auth username", $draft.authUser, prompt: "Same as username", keyboard: .asciiCapable)
                text("Registration interval", $draft.registerSeconds, prompt: "Automatic", keyboard: .numberPad)
                text("Keep-alive", $draft.keepAliveSeconds, prompt: "Automatic", keyboard: .numberPad)
            } header: {
                Text("Connection")
            } footer: {
                Text("A server without a port is reached on 5060, or 5061 over TLS. Intervals are in seconds.")
            }
            Section {
                Picker("Encryption", selection: $draft.srtp) {
                    ForEach(SrtpChoice.allCases) { Text($0.label).tag($0) }
                }
                Picker("Keypad tones", selection: $draft.dtmf) {
                    ForEach(DtmfChoice.allCases) { Text($0.label).tag($0) }
                }
            } header: {
                Text("Calls")
            } footer: {
                Text("Encryption (SRTP) needs the server to support it. Over TLS its keys cannot be read on the way.")
            }
            Section {
                Toggle("ICE", isOn: $draft.ice)
                text("STUN server", $draft.stunServer, prompt: "None", keyboard: .URL)
            } header: {
                Text("Network")
            } footer: {
                Text("Only when your provider asks for them.")
            }
        }
        .navigationTitle("Advanced")
        .navigationBarTitleDisplayMode(.inline)
    }

    private func text(_ title: String, _ value: Binding<String>, prompt: String, keyboard: UIKeyboardType) -> some View {
        HStack {
            Text(title)
            TextField(prompt, text: value)
                .keyboardType(keyboard)
                .textInputAutocapitalization(.never)
                .disableAutocorrection(true)
                .multilineTextAlignment(.trailing)
        }
    }
}
