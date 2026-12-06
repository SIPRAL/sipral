// SPDX-License-Identifier: AGPL-3.0-only OR LicenseRef-Sipral-Commercial
// Copyright (c) 2026 Sipral

import SwiftUI

/// The three tabs, each with the account's state on top and Settings on
/// the right.
struct HomeView: View {
    @EnvironmentObject private var phone: PhoneModel
    @ObservedObject private var history: CallHistory
    @State private var tab = Tab.keypad
    @State private var showingSettings = false
    @AppStorage("recents.seen") private var recentsSeen = Date.distantPast.timeIntervalSince1970

    enum Tab {
        case keypad, recents, contacts
    }

    init(history: CallHistory) {
        _history = ObservedObject(wrappedValue: history)
    }

    var body: some View {
        TabView(selection: $tab) {
            screen(KeypadView(), title: "Keypad")
                .tabItem { Label("Keypad", systemImage: "circle.grid.3x3.fill") }
                .tag(Tab.keypad)
            screen(RecentsView(), title: "Recents")
                .tabItem { Label("Recents", systemImage: "clock.fill") }
                .badge(missed)
                .tag(Tab.recents)
            screen(ContactsView(), title: "Contacts")
                .tabItem { Label("Contacts", systemImage: "person.crop.circle.fill") }
                .tag(Tab.contacts)
        }
        .sheet(isPresented: $showingSettings) {
            SettingsView()
                .environmentObject(phone)
        }
        .onChange(of: tab) { selected in
            if selected == .recents { recentsSeen = Date().timeIntervalSince1970 }
        }
        // why a call did not start is said on the keypad, wherever it was started from
        .onChange(of: phone.callError) { error in
            if error != nil { tab = .keypad }
        }
    }

    private var missed: Int {
        tab == .recents ? 0 : history.missed(since: Date(timeIntervalSince1970: recentsSeen))
    }

    private func screen<Content: View>(_ content: Content, title: String) -> some View {
        NavigationView {
            content
                .navigationTitle(title)
                .navigationBarTitleDisplayMode(.inline)
                .toolbar {
                    ToolbarItem(placement: .principal) {
                        StatusBadge()
                    }
                    ToolbarItem(placement: .navigationBarTrailing) {
                        Button {
                            showingSettings = true
                        } label: {
                            Image(systemName: "gearshape")
                                .overlay(alignment: .topTrailing) {
                                    if phone.messages?.waiting == true {
                                        Circle()
                                            .fill(Color.red)
                                            .frame(width: 8, height: 8)
                                            .offset(x: 3, y: -2)
                                    }
                                }
                        }
                        .accessibilityLabel(phone.messages?.waiting == true ? "Settings, voicemail waiting" : "Settings")
                    }
                }
        }
        .navigationViewStyle(.stack)
    }
}

/// A dot and `user@server`: green when calls reach this phone, orange
/// while connecting, red when the server refused or cannot be reached. A
/// tap says it in words.
struct StatusBadge: View {
    @EnvironmentObject private var phone: PhoneModel
    @State private var explaining = false

    var body: some View {
        Button {
            explaining = true
        } label: {
            HStack(spacing: 6) {
                Circle()
                    .fill(color)
                    .frame(width: 9, height: 9)
                Text(phone.settings.shortName)
                    .font(.subheadline.weight(.semibold))
                    .lineLimit(1)
                    .truncationMode(.middle)
            }
            .frame(maxWidth: 240)
        }
        .buttonStyle(.plain)
        .accessibilityElement(children: .combine)
        .accessibilityLabel("\(phone.settings.shortName), \(phone.registrationText)")
        .alert(phone.settings.shortName, isPresented: $explaining) {
            Button("OK", role: .cancel) {}
        } message: {
            Text(explanation)
        }
    }

    private var explanation: String {
        switch phone.registration {
        case .registered: return "Connected. " + MoreFeatures.whileOpen
        case .registering: return "Connecting to the server."
        case .off: return "Not connected. " + MoreFeatures.whileOpen
        case .failed(let why): return why
        }
    }

    private var color: Color {
        switch phone.registration {
        case .registered: return .green
        case .registering: return .orange
        case .failed: return .red
        case .off: return .gray
        }
    }
}
