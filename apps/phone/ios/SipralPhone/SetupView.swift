// SPDX-License-Identifier: AGPL-3.0-only OR LicenseRef-Sipral-Commercial
// Copyright (c) 2026 Sipral

import SwiftUI
import UIKit

/// The first run: the SIP account, the microphone with its reason, then
/// the account test.
struct SetupView: View {
    @EnvironmentObject private var phone: PhoneModel
    @State private var step = Step.account

    enum Step {
        case account, microphone, test
    }

    var body: some View {
        NavigationView {
            switch step {
            case .account:
                AccountForm(firstRun: true, draft: AccountDraft(phone.settings, password: phone.password)) {
                    step = phone.microphone == .undetermined ? .microphone : .test
                }
            case .microphone:
                PermissionStep(symbol: "mic.fill", title: "Allow the microphone",
                               reason: "The people you call hear you through it.") {
                    Task {
                        await phone.allowMicrophone()
                        step = .test
                    }
                } later: {
                    step = .test
                }
                .navigationBarHidden(true)
            case .test:
                AccountTestView(finishing: true)
            }
        }
        .navigationViewStyle(.stack)
    }
}

/// The mark, the name and one sentence above the first form.
struct Welcome: View {
    var body: some View {
        VStack(alignment: .leading, spacing: 14) {
            SipralMark()
                .frame(width: 48, height: 48)
            Text("Sipral Phone")
                .font(.largeTitle.bold())
                .foregroundColor(.primary)
            Text("A free SIP phone, built on the Sipral SIP stack. Enter the account from your provider.")
                .font(.subheadline)
                .foregroundColor(.secondary)
                .fixedSize(horizontal: false, vertical: true)
        }
        .frame(maxWidth: .infinity, alignment: .leading)
        .padding(.horizontal, 16)
        .padding(.top, 24)
        .padding(.bottom, 4)
    }
}

/// The Sipral mark of `assets/sipral-mark.svg`: seven of a nine-cell grid,
/// the corner one red; the others take the text colour, so the mark reads
/// in dark mode too.
struct SipralMark: View {
    /// The filled cells, as column and row; the last is the red one.
    private static let cells = [(0, 0), (1, 0), (2, 0), (0, 1), (0, 2), (1, 2), (2, 2)]

    var body: some View {
        Canvas { context, size in
            let side = min(size.width, size.height)
            let cell = side * 34 / 108
            let step = side * 37 / 108
            for (index, (column, row)) in Self.cells.enumerated() {
                let square = CGRect(x: CGFloat(column) * step, y: CGFloat(row) * step, width: cell, height: cell)
                let colour = index == Self.cells.count - 1
                    ? Color(red: 0xec / 255, green: 0x30 / 255, blue: 0x13 / 255) : Color.primary
                context.fill(Path(square), with: .color(colour))
            }
        }
        .aspectRatio(1, contentMode: .fit)
        .accessibilityHidden(true)
    }
}

/// One permission: why in one sentence, Allow, Not now.
struct PermissionStep: View {
    let symbol: String
    let title: String
    let reason: String
    let allow: () -> Void
    let later: () -> Void

    var body: some View {
        VStack(spacing: 20) {
            Spacer()
            Image(systemName: symbol)
                .font(.system(size: 52))
                .foregroundColor(.accentColor)
            Text(title)
                .font(.title2.bold())
                .multilineTextAlignment(.center)
            Text(reason)
                .multilineTextAlignment(.center)
                .foregroundColor(.secondary)
            Spacer()
            Button(action: allow) {
                Text("Allow").frame(maxWidth: .infinity)
            }
            .buttonStyle(.borderedProminent)
            .controlSize(.large)
            Button("Not now", action: later)
        }
        .padding(24)
    }
}

/// The account test: whether the server took the account and how fast,
/// how calls travel, the microphone, and that calls arrive while the app
/// is open.
struct AccountTestView: View {
    @EnvironmentObject private var phone: PhoneModel
    /// The last step of the first run: Done finishes it.
    let finishing: Bool
    @State private var checking = true
    @State private var run = 0
    @Environment(\.dismiss) private var dismiss

    var body: some View {
        List {
            Section {
                VStack(alignment: .leading, spacing: 6) {
                    Text("You are \(phone.settings.user) at \(phone.settings.serverText).")
                        .font(.title3.bold())
                    if checking {
                        HStack(spacing: 8) {
                            ProgressView()
                            Text("Checking your account…")
                        }
                        .foregroundColor(.secondary)
                    } else if phone.registration.isRegistered {
                        Text("Ready for calls.")
                            .foregroundColor(.secondary)
                    } else {
                        Text("Something needs your attention:")
                            .foregroundColor(.secondary)
                    }
                }
                .padding(.vertical, 4)
            }
            if !checking {
                Section {
                    if phone.registration.isRegistered {
                        row(ok: true, "Connected to \(phone.settings.serverText)"
                            + (phone.timeToReadyMs.map { " in \($0) ms" } ?? ""))
                    } else if case .failed(let why) = phone.registration {
                        row(ok: false, why)
                    } else {
                        row(ok: false, PlainWords.registrationProblem(
                            registered: false, failure: phone.registrationFailure, status: phone.lastStatus,
                            answered: phone.registrationAnswered
                        ) ?? "Not connected yet.")
                    }
                    row(ok: true, "Calls travel over \(phone.settings.transport.label) on \(phone.linkText)"
                        + (phone.settings.srtp == .off ? "." : ", encrypted when the other side can."))
                    switch phone.microphone {
                    case .granted:
                        row(ok: true, "Microphone allowed")
                    case .undetermined:
                        Button("Allow the microphone") {
                            Task {
                                await phone.allowMicrophone()
                                run += 1
                            }
                        }
                    case .denied:
                        VStack(alignment: .leading, spacing: 6) {
                            row(ok: false, "The microphone is off: the other side will not hear you.")
                            Button("Open Settings") {
                                if let url = URL(string: UIApplication.openSettingsURLString) { UIApplication.shared.open(url) }
                            }
                            .buttonStyle(.borderless)
                        }
                    }
                } footer: {
                    Text(MoreFeatures.whileOpen)
                }
            }
            Section {
                Button(finishing ? "Done" : "Close") {
                    if finishing {
                        phone.finishSetup()
                    } else {
                        dismiss()
                    }
                }
                .font(.body.weight(.semibold))
                .disabled(checking && finishing)
                Button("Check again") {
                    if !phone.registration.isRegistered { phone.register() }
                    run += 1
                }
                .disabled(checking)
            }
        }
        .listStyle(.insetGrouped)
        .navigationTitle("Account test")
        .navigationBarTitleDisplayMode(.inline)
        .navigationBarBackButtonHidden(finishing)
        .task(id: run) {
            checking = true
            phone.readMicrophone()
            // the server's first answer, at most 20 s
            for _ in 0..<40 where !(phone.registrationAnswered || phone.registration.isRegistered) {
                try? await Task.sleep(nanoseconds: 500_000_000)
            }
            try? await Task.sleep(nanoseconds: 300_000_000)
            checking = false
        }
    }

    private func row(ok: Bool, _ text: String) -> some View {
        Label {
            Text(text)
        } icon: {
            Image(systemName: ok ? "checkmark.circle.fill" : "exclamationmark.triangle.fill")
                .foregroundColor(ok ? .green : .orange)
        }
    }
}
