// SPDX-License-Identifier: AGPL-3.0-only OR LicenseRef-Sipral-Commercial
// Copyright (c) 2026 Sipral

import SwiftUI
import UIKit

/// The keypad. Hold 0 for +; an emergency number goes to the phone's own
/// dialler.
struct KeypadView: View {
    @EnvironmentObject private var phone: PhoneModel
    @State private var typed = ""

    var body: some View {
        VStack(spacing: 18) {
            Spacer(minLength: 8)
            Text(typed.isEmpty ? " " : typed)
                .font(.system(size: 36, weight: .regular, design: .rounded))
                .monospacedDigit()
                .lineLimit(1)
                .minimumScaleFactor(0.5)
                .frame(maxWidth: .infinity)
                .padding(.horizontal)
                .contextMenu {
                    Button {
                        if let text = UIPasteboard.general.string {
                            typed = Dialling.cleaned(text)
                        }
                    } label: {
                        Label("Paste", systemImage: "doc.on.clipboard")
                    }
                }
                .accessibilityLabel(typed.isEmpty ? "No number" : typed)
            Text(phone.callError ?? " ")
                .font(.footnote)
                .foregroundColor(.red)
                .multilineTextAlignment(.center)
                .frame(minHeight: 34, alignment: .top)
                .padding(.horizontal)
            DigitPad { key in
                typed.append(key)
            } onPlus: {
                typed.append("+")
            }
            HStack {
                Spacer().frame(width: 76)
                Spacer()
                Button {
                    phone.dial(typed)
                } label: {
                    Image(systemName: "phone.fill")
                        .font(.title)
                        .foregroundColor(.white)
                        .frame(width: 76, height: 76)
                        .background(Circle().fill(Color.green))
                }
                .accessibilityLabel("Call")
                .disabled(typed.isEmpty)
                Spacer()
                Button {
                    if !typed.isEmpty { typed.removeLast() }
                } label: {
                    Image(systemName: "delete.left")
                        .font(.title2)
                        .foregroundColor(.secondary)
                        .frame(width: 76, height: 76)
                }
                .accessibilityLabel("Delete")
                .opacity(typed.isEmpty ? 0 : 1)
                .simultaneousGesture(LongPressGesture().onEnded { _ in typed = "" })
            }
            .padding(.horizontal, 32)
            Spacer(minLength: 8)
        }
        .onChange(of: typed) { _ in
            phone.callError = nil
        }
    }
}

/// Twelve round keys, SF Rounded digits with the letters under them.
struct DigitPad: View {
    let onKey: (String) -> Void
    var onPlus: (() -> Void)?
    var size: CGFloat = 76

    private let rows: [[(String, String)]] = [
        [("1", ""), ("2", "ABC"), ("3", "DEF")],
        [("4", "GHI"), ("5", "JKL"), ("6", "MNO")],
        [("7", "PQRS"), ("8", "TUV"), ("9", "WXYZ")],
        [("*", ""), ("0", "+"), ("#", "")],
    ]

    var body: some View {
        VStack(spacing: size * 0.18) {
            ForEach(rows, id: \.first!.0) { row in
                HStack(spacing: size * 0.32) {
                    ForEach(row, id: \.0) { key, letters in
                        VStack(spacing: 0) {
                            Text(key)
                                .font(.system(size: size * 0.42, weight: .regular, design: .rounded))
                            Text(letters)
                                .font(.system(size: 10, weight: .semibold, design: .rounded))
                                .foregroundColor(.secondary)
                                .frame(height: 12)
                        }
                        .frame(width: size, height: size)
                        .background(Circle().fill(Color(.secondarySystemBackground)))
                        .contentShape(Circle())
                        // a long press on 0 is +; on any other key it types the key
                        .gesture(LongPressGesture(minimumDuration: 0.5).exclusively(before: TapGesture()).onEnded { press in
                            if case .first = press, key == "0", let onPlus {
                                onPlus()
                            } else {
                                onKey(key)
                            }
                        })
                        .accessibilityElement(children: .ignore)
                        .accessibilityLabel(key)
                        .accessibilityAddTraits(.isButton)
                        .accessibilityAction { onKey(key) }
                    }
                }
            }
        }
    }
}
