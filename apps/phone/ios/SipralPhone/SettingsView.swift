// SPDX-License-Identifier: AGPL-3.0-only OR LicenseRef-Sipral-Commercial
// Copyright (c) 2026 Sipral

import SwiftUI
import UIKit

/// Settings, a short list: the account, voicemail and ringtone, help, and
/// about.
struct SettingsView: View {
    @EnvironmentObject private var phone: PhoneModel
    @Environment(\.dismiss) private var dismiss
    @State private var confirmingRemove = false
    @State private var shared: SharedFile?

    var body: some View {
        NavigationView {
            List {
                Section("Account") {
                    ValueRow(title: "Name", value: phone.settings.displayName.isEmpty ? "Not set" : phone.settings.displayName)
                    ValueRow(title: "Username", value: phone.settings.user)
                    ValueRow(title: "Server", value: phone.settings.serverText)
                    NavigationLink("Change") {
                        AccountForm(firstRun: false, draft: AccountDraft(phone.settings, password: phone.password)) {}
                    }
                    NavigationLink("Account test") {
                        AccountTestView(finishing: false)
                    }
                    Button("Remove account", role: .destructive) { confirmingRemove = true }
                }
                Section("Calls") {
                    NavigationLink {
                        VoicemailView { dismiss() }
                    } label: {
                        HStack {
                            Label("Voicemail", systemImage: "recordingtape")
                            Spacer()
                            VoicemailBadge(messages: phone.messages)
                        }
                    }
                    NavigationLink {
                        RingtoneView()
                    } label: {
                        Label("Ringtone", systemImage: "bell")
                    }
                }
                Section("Help") {
                    NavigationLink {
                        ConnectionDetailsView()
                    } label: {
                        Label("Connection details", systemImage: "antenna.radiowaves.left.and.right")
                    }
                    Button {
                        if let url = phone.writeEvidence() {
                            shared = SharedFile(url: url)
                        }
                    } label: {
                        Label("Send log", systemImage: "square.and.arrow.up")
                    }
                }
                if phone.showsMoreFeatures {
                    Section {
                        MoreFeaturesCard { phone.closeMoreFeatures() }
                    }
                }
                Section("About") {
                    ValueRow(title: "Version", value: phone.version)
                    Link("sipral.org", destination: URL(string: "https://sipral.org")!)
                    Link("Privacy", destination: URL(string: "https://sipral.org/privacy")!)
                    MoreFeaturesAboutRow()
                }
            }
            .listStyle(.insetGrouped)
            .navigationTitle("Settings")
            .navigationBarTitleDisplayMode(.inline)
            .toolbar {
                ToolbarItem(placement: .confirmationAction) {
                    Button("Done") { dismiss() }
                }
            }
            .confirmationDialog("Remove this account?", isPresented: $confirmingRemove, titleVisibility: .visible) {
                Button("Remove account", role: .destructive) {
                    dismiss()
                    phone.removeAccount()
                }
            } message: {
                Text("Calls to \(phone.settings.shortName) stop coming to this iPhone. Recents stay.")
            }
            .sheet(item: $shared) { file in
                ShareSheet(items: [file.url])
            }
        }
        .navigationViewStyle(.stack)
    }
}

/// The voicemail box's count, or a dot when the server says only that
/// something waits.
struct VoicemailBadge: View {
    let messages: PhoneModel.Messages?

    var body: some View {
        if let messages, messages.waiting {
            if messages.new > 0 {
                Text("\(messages.new)")
                    .font(.caption.weight(.bold))
                    .foregroundColor(.white)
                    .padding(.horizontal, 7)
                    .padding(.vertical, 2)
                    .background(Capsule().fill(Color.red))
                    .accessibilityLabel("\(messages.new) new messages")
            } else {
                Circle()
                    .fill(Color.red)
                    .frame(width: 10, height: 10)
                    .accessibilityLabel("New messages")
            }
        }
    }
}

/// The voicemail number, what waits there, and a button that calls it.
struct VoicemailView: View {
    @EnvironmentObject private var phone: PhoneModel
    let closeSettings: () -> Void
    @State private var number = ""

    var body: some View {
        Form {
            Section {
                HStack {
                    Text("Voicemail number")
                    TextField(phone.serverVoicemail ?? "None", text: $number)
                        .keyboardType(.phonePad)
                        .multilineTextAlignment(.trailing)
                        .onSubmit { phone.setVoicemail(number) }
                }
            } footer: {
                Text("The number your provider gave for the voicemail box, often *97 or *98.")
            }
            Section {
                HStack {
                    Text("Messages")
                    Spacer()
                    Text(messagesText)
                        .foregroundColor(.secondary)
                    VoicemailBadge(messages: phone.messages)
                }
                Button {
                    phone.setVoicemail(number)
                    closeSettings()
                    phone.callVoicemail()
                } label: {
                    Label("Call voicemail", systemImage: "phone.fill")
                }
                .disabled(number.trimmingCharacters(in: .whitespaces).isEmpty && phone.serverVoicemail == nil)
            } footer: {
                Text("The count shows when your server reports it.")
            }
        }
        .navigationTitle("Voicemail")
        .navigationBarTitleDisplayMode(.inline)
        .onAppear { number = phone.settings.voicemail }
        .onDisappear { phone.setVoicemail(number) }
    }

    private var messagesText: String {
        guard let messages = phone.messages else { return "Not reported" }
        if !messages.waiting { return "None new" }
        if messages.new > 0 { return messages.new == 1 ? "1 new" : "\(messages.new) new" }
        return "New messages"
    }
}

/// Calls ring as the phone's own do: CallKit uses the ringtone and the
/// vibration set in the iPhone's Settings.
struct RingtoneView: View {
    var body: some View {
        Form {
            Section {
                Label("Your iPhone's ringtone", systemImage: "checkmark")
            } footer: {
                Text("Calls ring with the ringtone and vibration set in the iPhone's Settings > Sounds & Haptics, as the phone's own calls do.")
            }
        }
        .navigationTitle("Ringtone")
        .navigationBarTitleDisplayMode(.inline)
    }
}

/// What the connection is doing, as support needs it.
struct ConnectionDetailsView: View {
    @EnvironmentObject private var phone: PhoneModel

    var body: some View {
        List {
            Section("Registration") {
                ValueRow(title: "State", value: phone.registrationText)
                ValueRow(title: "Last answer", value: phone.lastStatus == 0 ? "None yet" : "SIP \(phone.lastStatus)")
                ValueRow(title: "Ready in", value: phone.timeToReadyMs.map { "\($0) ms" } ?? "-")
                ValueRow(title: "Account", value: phone.settings.aor)
            }
            Section("Connection") {
                ValueRow(title: "Server", value: serverText)
                ValueRow(title: "Transport", value: phone.settings.transport.label)
                if !phone.settings.outboundProxy.isEmpty {
                    ValueRow(title: "Outbound proxy", value: phone.settings.outboundProxy)
                }
                ValueRow(title: "Network", value: phone.networkText)
                ValueRow(title: "Local address", value: phone.localAddress)
            }
            Section("Calls") {
                ValueRow(title: "Encryption", value: phone.settings.srtp.label)
                ValueRow(title: "Keypad tones", value: phone.settings.dtmf.label)
                ValueRow(title: "ICE", value: phone.settings.ice ? "On" : "Off")
                ValueRow(title: "STUN", value: phone.settings.stunServer.isEmpty ? "None" : phone.settings.stunServer)
            }
            Section("Software") {
                ValueRow(title: "Sipral Phone", value: phone.version)
                ValueRow(title: "Sipral", value: phone.sipralVersion)
            }
        }
        .listStyle(.insetGrouped)
        .navigationTitle("Connection details")
        .navigationBarTitleDisplayMode(.inline)
        .onAppear { phone.refreshDetails() }
    }

    /// The server as written, and the address it resolved to when that
    /// says something more.
    private var serverText: String {
        let written = phone.settings.serverText
        let reached = phone.serverAddress
        return reached == "-" || reached.hasPrefix(phone.settings.server + ":") ? written : "\(written) (\(reached))"
    }
}

struct SharedFile: Identifiable {
    let url: URL
    var id: URL { url }
}

/// The system's share sheet: the log goes wherever the person sends it,
/// never to a server of ours.
struct ShareSheet: UIViewControllerRepresentable {
    let items: [Any]

    func makeUIViewController(context: Context) -> UIActivityViewController {
        UIActivityViewController(activityItems: items, applicationActivities: nil)
    }

    func updateUIViewController(_ controller: UIActivityViewController, context: Context) {}
}
