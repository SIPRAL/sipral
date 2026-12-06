// SPDX-License-Identifier: AGPL-3.0-only OR LicenseRef-Sipral-Commercial
// Copyright (c) 2026 Sipral

import Intents
import SwiftUI
import UIKit

/// Creates the phone before `didFinishLaunching` returns, so CallKit's
/// provider is in place before anything can ring.
@MainActor
final class AppDelegate: NSObject, UIApplicationDelegate {
    let phone = PhoneModel()
    let contacts = ContactBook()

    func application(
        _ application: UIApplication, didFinishLaunchingWithOptions launchOptions: [UIApplication.LaunchOptionsKey: Any]? = nil
    ) -> Bool {
        phone.launch()
        return true
    }
}

@main
struct SipralPhoneApp: App {
    @UIApplicationDelegateAdaptor(AppDelegate.self) private var delegate
    @Environment(\.scenePhase) private var scenePhase

    var body: some Scene {
        WindowGroup {
            RootView()
                .environmentObject(delegate.phone)
                .environmentObject(delegate.contacts)
                .onContinueUserActivity("INStartCallIntent", perform: callBack)
        }
        .onChange(of: scenePhase) { phase in
            switch phase {
            case .background: delegate.phone.scene(active: false)
            case .active: delegate.phone.scene(active: true)
            default: break
            }
        }
    }

    /// A tap on one of this app's calls in the phone's Recents, or Siri's
    /// "call ... with Sipral Phone".
    private func callBack(_ activity: NSUserActivity) {
        let intent = activity.interaction?.intent as? INStartCallIntent
        guard let handle = intent?.contacts?.first?.personHandle?.value, !handle.isEmpty else { return }
        delegate.phone.dial(handle)
    }
}

/// The first run until it is finished, then the tabs; a call covers both.
struct RootView: View {
    @EnvironmentObject private var phone: PhoneModel

    var body: some View {
        Group {
            if phone.setupDone {
                HomeView(history: phone.history)
            } else {
                SetupView()
            }
        }
        .fullScreenCover(isPresented: Binding(get: { phone.session != nil || phone.offer != nil }, set: { _ in })) {
            InCallView()
                .environmentObject(phone)
        }
    }
}
