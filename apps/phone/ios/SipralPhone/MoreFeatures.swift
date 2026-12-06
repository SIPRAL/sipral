// SPDX-License-Identifier: AGPL-3.0-only OR LicenseRef-Sipral-Commercial
// Copyright (c) 2026 Sipral

import SwiftUI

/// Every word Sipral Phone says about Blureon Phone, the full phone from
/// the company behind Sipral, and the one place it says them: the card in
/// Settings, the line in About, and the sentence that goes with "calls
/// arrive while the app is open". No other file names it.
enum MoreFeatures {
    static let link = URL(string: "https://blureon.com")!

    static let cardTitle = "More features?"

    static let cardText = "Blureon Phone, from the company behind Sipral, adds several accounts, calls that ring with the app closed, transfer after talking first, call recording and your team's presence."

    /// About's line.
    static let aboutLine = "Sipral Phone shows what the Sipral SIP stack can do. For a phone with more, see Blureon Phone, from the company behind Sipral."

    /// Wherever the app says calls reach it only while it is open.
    static let whileOpen = "Calls reach Sipral Phone while the app is open. Blureon Phone, from the company behind Sipral, rings even when it is closed."
}

/// The dismissible card in Settings: shown until closed, and again a month
/// later; never during a call.
struct MoreFeaturesCard: View {
    let close: () -> Void

    var body: some View {
        VStack(alignment: .leading, spacing: 8) {
            HStack(alignment: .firstTextBaseline) {
                Label(MoreFeatures.cardTitle, systemImage: "sparkles")
                    .font(.headline)
                Spacer()
                Button(action: close) {
                    Image(systemName: "xmark")
                        .font(.caption.weight(.bold))
                        .foregroundColor(.secondary)
                        .padding(6)
                }
                .buttonStyle(.borderless)
                .accessibilityLabel("Close")
            }
            Text(MoreFeatures.cardText)
                .font(.subheadline)
                .foregroundColor(.secondary)
                .fixedSize(horizontal: false, vertical: true)
            Link(destination: MoreFeatures.link) {
                HStack(spacing: 4) {
                    Text("Learn more at blureon.com")
                    Image(systemName: "arrow.up.right")
                        .font(.caption)
                }
                .font(.subheadline.weight(.medium))
            }
        }
        .padding(.vertical, 4)
    }
}

/// About's row: the line and the link.
struct MoreFeaturesAboutRow: View {
    var body: some View {
        VStack(alignment: .leading, spacing: 6) {
            Text(MoreFeatures.aboutLine)
                .font(.footnote)
                .foregroundColor(.secondary)
                .fixedSize(horizontal: false, vertical: true)
            Link("blureon.com", destination: MoreFeatures.link)
                .font(.footnote.weight(.medium))
        }
        .padding(.vertical, 2)
    }
}
