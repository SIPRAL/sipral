// SPDX-License-Identifier: AGPL-3.0-only OR LicenseRef-Sipral-Commercial
// Copyright (c) 2026 Sipral

import AVFoundation
import SwiftUI
import UIKit

/// A call with video: the far end's picture as large as it goes with its own
/// shape, this end's small in a corner, and the buttons a video call needs.
/// `showButtons` goes to the call's other ones (Keypad, Hold, Transfer).
struct VideoCallScreen: View {
    @EnvironmentObject private var phone: PhoneModel
    @ObservedObject var session: CallSession
    @ObservedObject var video: VideoControl
    let showButtons: () -> Void

    var body: some View {
        ZStack {
            Color.black.ignoresSafeArea()
            PictureView(display: video.far)
                .ignoresSafeArea()
                .accessibilityLabel("Picture from \(session.title)")
            if let words = pictureWords {
                Text(words)
                    .multilineTextAlignment(.center)
                    .foregroundColor(.white)
                    .shadow(color: .black, radius: 3)
                    .padding(.horizontal, 40)
            }
            VStack(spacing: 0) {
                HStack(alignment: .top) {
                    header
                    Spacer()
                    if video.sendsPicture {
                        ownPicture
                    }
                }
                Spacer()
                if let words = cameraWords {
                    notice(words)
                        .padding(.bottom, 16)
                }
                controls
            }
            .padding(.horizontal, 16)
            .padding(.top, 12)
            .padding(.bottom, 24)
        }
        .preferredColorScheme(.dark)
    }

    private var header: some View {
        VStack(alignment: .leading, spacing: 4) {
            Text(session.title)
                .font(.headline)
                .lineLimit(1)
            TimelineView(.periodic(from: Date(), by: 1)) { context in
                Text(session.held ? "On hold" : session.status(at: context.date))
                    .font(.subheadline.monospacedDigit())
            }
            if session.encrypted == true, video.encrypted {
                Label("Encrypted", systemImage: "lock.fill")
                    .font(.caption)
            }
        }
        .foregroundColor(.white)
        .shadow(color: .black.opacity(0.8), radius: 3)
    }

    private var ownPicture: some View {
        let shape = RoundedRectangle(cornerRadius: 12)
        let landscape = video.ownSize.width > video.ownSize.height
        let long: CGFloat = 144
        let short = long * min(video.ownSize.width, video.ownSize.height) / max(video.ownSize.width, video.ownSize.height, 1)
        return PictureView(display: video.own)
            // a person expects a mirror; the far end gets the picture as it is
            .scaleEffect(x: video.facesUser ? -1 : 1, y: 1)
            .frame(width: landscape ? long : short, height: landscape ? short : long)
            .clipShape(shape)
            .overlay(shape.stroke(Color.white.opacity(0.4), lineWidth: 1))
            .accessibilityLabel("Your picture")
    }

    /// Why there is no picture of the other side, or not one of now.
    private var pictureWords: String? {
        if video.pathLost { return "The connection for the video was lost. Looking for another way…" }
        if !video.farEndSends { return "The other side's camera is off" }
        if video.farSize == nil { return "Waiting for the picture…" }
        return video.farStands ? "The picture has stopped" : nil
    }

    /// Why the other side does not see the person, when they may not know.
    private var cameraWords: String? {
        if let message = video.message { return message }
        if video.pathLost { return "The other side does not see you now." }
        switch video.access {
        case .refused: return "Sipral Phone may not use the camera, so the other side does not see you."
        case .missing: return "This phone has no camera to use, so the other side does not see you."
        default: return video.cameraOn ? nil : "Your camera is off. The other side does not see you."
        }
    }

    private func notice(_ words: String) -> some View {
        VStack(spacing: 8) {
            Text(words)
                .font(.footnote)
                .multilineTextAlignment(.center)
            if video.access == .refused, let url = URL(string: UIApplication.openSettingsURLString) {
                Button("Open Settings") { UIApplication.shared.open(url) }
                    .font(.footnote.weight(.semibold))
            }
        }
        .foregroundColor(.white)
        .padding(12)
        .background(RoundedRectangle(cornerRadius: 12).fill(Color.black.opacity(0.6)))
    }

    private var controls: some View {
        VStack(spacing: 20) {
            HStack(spacing: 0) {
                VideoAction(title: "Mute", symbol: "mic.slash.fill", on: session.muted) { phone.setMuted(!session.muted) }
                VideoAction(title: video.sendsPicture ? "Camera off" : "Camera on",
                            symbol: video.sendsPicture ? "video.slash.fill" : "video.fill", on: false) {
                    video.setCamera(!video.cameraOn)
                }
                .disabled(video.access == .refused || video.access == .missing)
                VideoAction(title: "Switch", symbol: "arrow.triangle.2.circlepath.camera.fill", on: false) {
                    video.switchCamera()
                }
                .disabled(!video.sendsPicture || !video.canSwitch)
                VideoAction(title: "Speaker", symbol: "speaker.wave.3.fill", on: session.speaker) {
                    phone.setSpeaker(!session.speaker)
                }
            }
            HStack(alignment: .top, spacing: 0) {
                VideoAction(title: "Stop video", symbol: "phone.fill", on: false) { phone.toggleVideo() }
                RoundAction(title: nil, symbol: "phone.down.fill", fill: .red) { phone.hangUp() }
                    .accessibilityLabel("End call")
                VideoAction(title: "More", symbol: "ellipsis", on: false, action: showButtons)
            }
        }
    }
}

/// A round button over the picture: lit while on.
private struct VideoAction: View {
    let title: String
    let symbol: String
    let on: Bool
    let action: () -> Void
    @Environment(\.isEnabled) private var enabled

    var body: some View {
        Button(action: action) {
            VStack(spacing: 6) {
                Image(systemName: symbol)
                    .font(.system(size: 21))
                    .foregroundColor(on ? .black : .white)
                    .frame(width: 58, height: 58)
                    .background(Circle().fill(on ? Color.white : Color.black.opacity(0.5)))
                    .overlay(Circle().stroke(Color.white.opacity(0.25), lineWidth: 1))
                Text(title)
                    .font(.caption)
                    .foregroundColor(.white)
                    .shadow(color: .black, radius: 2)
            }
            .opacity(enabled ? 1 : 0.4)
            .frame(maxWidth: .infinity)
        }
        .buttonStyle(.plain)
        .accessibilityLabel(title)
        .accessibilityValue(on ? "on" : "off")
    }
}

/// A `PictureDisplay`'s layer as a view.
struct PictureView: UIViewRepresentable {
    let display: PictureDisplay

    func makeUIView(context: Context) -> LayerView { LayerView(layer: display.layer) }
    func updateUIView(_ uiView: LayerView, context: Context) {}

    final class LayerView: UIView {
        private let picture: CALayer

        init(layer: CALayer) {
            picture = layer
            super.init(frame: .zero)
            self.layer.addSublayer(layer)
        }

        @available(*, unavailable)
        required init?(coder: NSCoder) { nil }

        override func layoutSubviews() {
            super.layoutSubviews()
            // a later view of the same picture has the layer now
            guard picture.superlayer === layer else { return }
            CATransaction.begin()
            CATransaction.setDisableActions(true)
            picture.frame = bounds
            CATransaction.commit()
        }
    }
}
