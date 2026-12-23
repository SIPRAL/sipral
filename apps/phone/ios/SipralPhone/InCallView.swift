// SPDX-License-Identifier: AGPL-3.0-only OR LicenseRef-Sipral-Commercial
// Copyright (c) 2026 Sipral

import AVKit
import SwiftUI

/// The call on screen: who, how long, and three small pills (on hold, the
/// connection's quality and network, encrypted or not); then Mute, Keypad,
/// Speaker / Hold, Transfer, Audio / Video, End. While video runs the far
/// end's picture takes the screen (`VideoCallScreen`). A call ringing in the
/// application's own screen (the simulator's) has Answer and Decline.
struct InCallView: View {
    @EnvironmentObject private var phone: PhoneModel

    var body: some View {
        Group {
            if let session = phone.session {
                CallScreen(session: session, video: session.video)
            } else if let offer = phone.offer {
                RingingScreen(offer: offer)
            } else {
                Color(.systemBackground)
            }
        }
    }
}

private struct RingingScreen: View {
    @EnvironmentObject private var phone: PhoneModel
    let offer: IncomingOffer

    var body: some View {
        VStack(spacing: 10) {
            Spacer().frame(height: 60)
            Text(offer.title)
                .font(.largeTitle)
                .multilineTextAlignment(.center)
                .lineLimit(2)
                .minimumScaleFactor(0.6)
            if offer.name != nil {
                Text(offer.number)
                    .foregroundColor(.secondary)
            }
            Text(offer.video ? "Incoming video call" : "Incoming call")
                .font(.title3)
                .foregroundColor(.secondary)
            Spacer()
            HStack {
                RoundAction(title: "Decline", symbol: "phone.down.fill", fill: .red) { phone.decline() }
                Spacer()
                RoundAction(title: offer.video ? "Audio only" : "Answer", symbol: "phone.fill", fill: .green) {
                    phone.answer()
                }
                if offer.video {
                    Spacer()
                    RoundAction(title: "Video", symbol: "video.fill", fill: .green) { phone.answer(video: true) }
                }
            }
            .padding(.horizontal, offer.video ? 24 : 48)
            .padding(.bottom, 48)
        }
        .padding(.horizontal)
    }
}

private struct CallScreen: View {
    @EnvironmentObject private var phone: PhoneModel
    @ObservedObject var session: CallSession
    @ObservedObject var video: VideoControl
    @State private var keypad = false
    @State private var transferring = false
    /// The call's own buttons, over the picture put aside.
    @State private var buttons = false

    var body: some View {
        if video.state == .running, !buttons {
            VideoCallScreen(session: session, video: video, showButtons: { buttons = true })
        } else {
            callBody
        }
    }

    private var callBody: some View {
        VStack(spacing: 0) {
            header
                .padding(.top, 40)
            if video.state == .offered {
                VideoOffer(accept: { video.add() }, dismiss: { video.dismissOffer() })
                    .padding(.top, 16)
            }
            Spacer(minLength: 16)
            if keypad {
                VStack(spacing: 16) {
                    Text(session.digits.isEmpty ? " " : session.digits)
                        .font(.system(size: 30, weight: .regular, design: .rounded))
                        .lineLimit(1)
                        .truncationMode(.head)
                        .padding(.horizontal)
                    DigitPad(onKey: { phone.sendDigits($0) }, size: 70)
                }
            } else {
                controls
            }
            Spacer(minLength: 16)
            ZStack {
                RoundAction(title: nil, symbol: "phone.down.fill", fill: .red) { phone.hangUp() }
                    .accessibilityLabel("End call")
                if keypad {
                    HStack {
                        Spacer()
                        Button("Hide") { keypad = false }
                            .font(.body.weight(.medium))
                            .padding(.trailing, 40)
                    }
                } else {
                    HStack(spacing: 0) {
                        ToggleAction(title: videoTitle, symbol: "video.fill", on: videoOn) { phone.toggleVideo() }
                            .disabled(session.phase != .connected)
                        Color.clear.frame(height: 1).frame(maxWidth: .infinity)
                        if video.state == .running {
                            ToggleAction(title: "Picture", symbol: "rectangle.inset.filled.and.person.filled", on: false) {
                                buttons = false
                            }
                        } else {
                            Color.clear.frame(height: 1).frame(maxWidth: .infinity)
                        }
                    }
                }
            }
            .padding(.bottom, 40)
        }
        .padding(.horizontal)
        .sheet(isPresented: $transferring) {
            TransferSheet { number in
                transferring = false
                phone.transfer(to: number)
            }
        }
    }

    private var header: some View {
        VStack(spacing: 8) {
            Text(session.title)
                .font(.largeTitle)
                .multilineTextAlignment(.center)
                .lineLimit(2)
                .minimumScaleFactor(0.6)
            if session.name != nil {
                Text(session.number)
                    .foregroundColor(.secondary)
            }
            TimelineView(.periodic(from: Date(), by: 1)) { context in
                Text(status(at: context.date))
                    .font(.title3.monospacedDigit())
                    .foregroundColor(.secondary)
            }
            HStack(spacing: 6) {
                if session.held {
                    Pill(symbol: "pause.fill", text: "On hold", tint: .orange)
                }
                if let quality = session.quality {
                    Pill(symbol: "waveform", text: "\(quality) · \(phone.linkText)", tint: qualityTint(quality))
                } else if session.phase == .connected {
                    Pill(symbol: "antenna.radiowaves.left.and.right", text: phone.linkText, tint: .secondary)
                }
                if let encrypted = session.encrypted {
                    Pill(symbol: encrypted ? "lock.fill" : "lock.open.fill",
                         text: encrypted ? "Encrypted" : "Not encrypted", tint: encrypted ? .green : .secondary)
                }
            }
            .padding(.top, 4)
            if let text = video.message {
                Text(text)
                    .font(.footnote)
                    .foregroundColor(.secondary)
                    .multilineTextAlignment(.center)
            }
            if let text = session.transferText {
                Text(text)
                    .font(.footnote)
                    .foregroundColor(.secondary)
                    .multilineTextAlignment(.center)
            }
        }
    }

    private var controls: some View {
        VStack(spacing: 28) {
            HStack(spacing: 0) {
                ToggleAction(title: "Mute", symbol: "mic.slash.fill", on: session.muted) { phone.setMuted(!session.muted) }
                ToggleAction(title: "Keypad", symbol: "circle.grid.3x3.fill", on: false) { keypad = true }
                ToggleAction(title: "Speaker", symbol: "speaker.wave.3.fill", on: session.speaker) {
                    phone.setSpeaker(!session.speaker)
                }
            }
            HStack(spacing: 0) {
                ToggleAction(title: "Hold", symbol: "pause.fill", on: session.held) { phone.setHeld(!session.held) }
                    .disabled(session.phase != .connected)
                ToggleAction(title: "Transfer", symbol: "arrow.turn.up.right", on: false) { transferring = true }
                    .disabled(session.phase != .connected)
                AudioOutputAction(route: session.route)
            }
        }
    }

    private var videoOn: Bool { video.state == .running || video.state == .asked }
    private var videoTitle: String { video.state == .asked ? "Asking…" : "Video" }

    private func status(at now: Date) -> String { session.status(at: now) }

    private func qualityTint(_ quality: String) -> Color {
        switch quality {
        case "Good": return .green
        case "Fair": return .orange
        default: return .red
        }
    }
}

/// The far end asks to add video to the call.
private struct VideoOffer: View {
    let accept: () -> Void
    let dismiss: () -> Void

    var body: some View {
        VStack(spacing: 10) {
            Text("The other side wants to add video")
                .font(.subheadline.weight(.medium))
            HStack(spacing: 12) {
                Button("Not now", action: dismiss)
                    .buttonStyle(.bordered)
                Button("Show video", action: accept)
                    .buttonStyle(.borderedProminent)
            }
        }
        .padding(14)
        .background(RoundedRectangle(cornerRadius: 14).fill(Color(.secondarySystemBackground)))
    }
}

/// A small capsule under the call's duration.
private struct Pill: View {
    let symbol: String
    let text: String
    let tint: Color

    var body: some View {
        Label(text, systemImage: symbol)
            .font(.caption.weight(.semibold))
            .foregroundColor(tint)
            .padding(.horizontal, 10)
            .padding(.vertical, 5)
            .background(Capsule().fill(Color(.secondarySystemBackground)))
            .lineLimit(1)
    }
}

/// One of the round buttons: lit while on.
private struct ToggleAction: View {
    let title: String
    let symbol: String
    let on: Bool
    let action: () -> Void
    @Environment(\.isEnabled) private var enabled

    var body: some View {
        Button(action: action) {
            VStack(spacing: 8) {
                Image(systemName: symbol)
                    .font(.system(size: 26))
                    .foregroundColor(on ? Color(.systemBackground) : .primary)
                    .frame(width: 76, height: 76)
                    .background(Circle().fill(on ? Color.primary : Color(.secondarySystemBackground)))
                Text(title)
                    .font(.footnote)
                    .foregroundColor(.primary)
            }
            .opacity(enabled ? 1 : 0.4)
            .frame(maxWidth: .infinity)
        }
        .buttonStyle(.plain)
        .accessibilityLabel(title)
        .accessibilityValue(on ? "on" : "off")
    }
}

/// The system's route picker (earpiece, speaker, a wired or Bluetooth
/// headset, the car) under the same round face as the other buttons.
private struct AudioOutputAction: View {
    let route: String

    var body: some View {
        VStack(spacing: 8) {
            ZStack {
                Circle()
                    .fill(Color(.secondarySystemBackground))
                    .frame(width: 76, height: 76)
                Image(systemName: "airplayaudio")
                    .font(.system(size: 26))
                    .foregroundColor(.primary)
                RoutePicker()
                    .frame(width: 76, height: 76)
            }
            Text("Audio")
                .font(.footnote)
        }
        .frame(maxWidth: .infinity)
        .accessibilityElement(children: .contain)
        .accessibilityLabel("Audio output, \(route)")
    }
}

/// Answer, Decline and End: a filled circle with a white receiver.
struct RoundAction: View {
    let title: String?
    let symbol: String
    let fill: Color
    let action: () -> Void

    var body: some View {
        Button(action: action) {
            VStack(spacing: 8) {
                Image(systemName: symbol)
                    .font(.system(size: 30))
                    .foregroundColor(.white)
                    .frame(width: 76, height: 76)
                    .background(Circle().fill(fill))
                if let title {
                    Text(title)
                        .font(.footnote)
                        .foregroundColor(.primary)
                }
            }
        }
        .buttonStyle(.plain)
        .accessibilityLabel(title ?? "")
    }
}

/// The system's own route picker, its glyph hidden: the round face around
/// it is drawn by `AudioOutputAction`.
private struct RoutePicker: UIViewRepresentable {
    func makeUIView(context: Context) -> AVRoutePickerView {
        let picker = AVRoutePickerView()
        picker.prioritizesVideoDevices = false
        picker.tintColor = .clear
        picker.activeTintColor = .clear
        return picker
    }

    func updateUIView(_ uiView: AVRoutePickerView, context: Context) {}
}

/// A blind transfer: one number, then the other side is sent there and
/// this call ends.
private struct TransferSheet: View {
    let transfer: (String) -> Void
    @State private var number = ""
    @Environment(\.dismiss) private var dismiss

    var body: some View {
        NavigationView {
            Form {
                Section {
                    TextField("Number", text: $number)
                        .keyboardType(.phonePad)
                        .font(.title3)
                } footer: {
                    Text("The other side is put through to this number and your call ends.")
                }
                Section {
                    Button {
                        transfer(number)
                    } label: {
                        Label("Transfer", systemImage: "arrow.turn.up.right")
                    }
                    .disabled(Dialling.cleaned(number).isEmpty)
                }
            }
            .navigationTitle("Transfer")
            .navigationBarTitleDisplayMode(.inline)
            .toolbar {
                ToolbarItem(placement: .cancellationAction) {
                    Button("Cancel") { dismiss() }
                }
            }
        }
        .navigationViewStyle(.stack)
    }
}
