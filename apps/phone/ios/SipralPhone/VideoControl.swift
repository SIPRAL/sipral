// SPDX-License-Identifier: AGPL-3.0-only OR LicenseRef-Sipral-Commercial
// Copyright (c) 2026 Sipral

import AVFoundation
import Foundation
import Sipral
import SwiftUI

/// What the video of a call needs of the call.
protocol VideoCall: AnyObject {
    var video: CallVideo? { get }
    func videoEvents() -> AsyncStream<CallVideoEvent>
    func addVideo(_ options: VideoOptions) throws
    func removeVideo() throws
    func setVideoDirection(_ direction: SipralDirection) throws
}

extension Call: VideoCall {}

/// The video of one call, as the person drives it: added and taken away,
/// their camera on or off, the front or the back one. What the far end does
/// and what iOS allows is brought together with that here.
@MainActor
final class VideoControl: ObservableObject {
    enum State: Equatable {
        case none
        /// Offered to the far end, which has not said.
        case asked
        /// The far end wants to add video.
        case offered
        case running
    }

    enum CameraAccess: Equatable {
        case undetermined, allowed, refused, missing
    }

    @Published private(set) var state = State.none
    /// What the person asked for; `sendsPicture` is what comes of it.
    @Published private(set) var cameraOn = true
    @Published private(set) var access: CameraAccess
    @Published private(set) var facesUser = false
    @Published private(set) var canSwitch = false
    /// Whether the far end sends its picture now.
    @Published private(set) var farEndSends = true
    /// The far end says it sends, and nothing new has come for a while.
    @Published private(set) var farStands = false
    /// ICE lost the video's path. The video stays, and carries nothing until
    /// another is found.
    @Published private(set) var pathLost = false
    @Published private(set) var encrypted = false
    /// The far end's picture, once there is one.
    @Published private(set) var farSize: CGSize?
    @Published private(set) var ownSize = CGSize(width: 3, height: 4)
    /// What went otherwise than asked, for a person.
    @Published var message: String?

    let far = PictureDisplay()
    let own = PictureDisplay()

    /// How long an offer the far end refused still takes a video it adds in
    /// turn: one that answers the refusal with an offer of its own.
    var offerStands = 3.0
    /// Takes the far end's offer without asking the person (`LaunchScript`).
    var acceptsOffers = false

    private let call: any VideoCall
    private var note: @Sendable (String) -> Void = { _ in }
    private var source: PictureSource?
    private var drawn = false
    private var capturing = false
    private var line: VideoLine?
    private var visible = true
    /// What the far end was last told, `nil` when that did not go through.
    private var told: SipralDirection?
    private var refusals = 0
    /// Offering waits for the STUN server's answer, off the main thread.
    private let offering = DispatchQueue(label: "org.sipral.phone.video.offering", qos: .userInitiated)
    /// The person changed their mind while the offer was being made.
    private var offerUnwanted = false
    private(set) var offerUnderWay = false
    private var shownBefore = UInt64(0)
    private var secondsStanding = 0
    private var arrivedBeforeLoss = UInt64(0)
    private var asking = false
    private var runningTold = false
    private var events: Task<Void, Never>?
    /// Takes a refused offer back once it has stood long enough.
    private var standing: Task<Void, Never>?
    /// Told when the video starts and when it is over.
    private var runs: (Bool) -> Void = { _ in }

    init(call: any VideoCall) {
        self.call = call
        access = Self.currentAccess()
        far.sizeChanged = { [weak self] in self?.farSize = $0 }
        own.sizeChanged = { [weak self] in self?.ownSize = $0 }
    }

    /// Follows the call's video from now on. `drawn` sends a drawn picture
    /// in the camera's place.
    func begin(drawn: Bool, note: @escaping @Sendable (String) -> Void, runs: @escaping (Bool) -> Void) {
        self.note = note
        self.runs = runs
        self.drawn = drawn
        if drawn { access = .allowed }
        let stream = call.videoEvents()
        events = Task { [weak self] in
            for await event in stream {
                self?.handle(event)
            }
        }
    }

    // MARK: - what the person asks

    /// Whether this end's picture is to go out now.
    var sendsPicture: Bool { cameraOn && access == .allowed && visible }

    private var direction: SipralDirection { sendsPicture ? .sendRecv : .recvOnly }

    /// What a call is placed or answered with. H.264 alone: the phone has no
    /// VP8 encoder.
    static func options(_ direction: SipralDirection) -> VideoOptions {
        VideoOptions(codecs: "H264", direction: direction)
    }

    /// The call was placed or is answered with `options(direction)`; `camera`
    /// says whether the person's camera is to be on once the video runs.
    func offered(_ direction: SipralDirection, camera: Bool = true) {
        cameraOn = camera
        state = .asked
        told = direction
    }

    /// Offer video, or take the far end's.
    func add(camera: Bool = true) {
        guard state == .none || state == .offered, !offerUnderWay else { return }
        message = nil
        cameraOn = camera
        Task {
            if camera { await askForCamera() }
            guard state == .none || state == .offered, !offerUnderWay else { return }
            if standing != nil { takeBack() }
            let before = state
            let direction = direction
            // said before the far end can answer
            told = direction
            state = .asked
            offerUnderWay = true
            offerUnwanted = false
            let refusal = await offer(direction)
            offerUnderWay = false
            if let refusal {
                note("video not offered: \(refusal)")
                guard state == .asked else { return }
                state = before
                told = nil
                message = "Video could not be added to this call."
            } else {
                note("video offered, \(direction)")
                if offerUnwanted { remove() }
            }
        }
    }

    /// `nil` once the offer is on its way, else why it is not. While another
    /// change of the call is unanswered it is tried again for a moment.
    private func offer(_ direction: SipralDirection) async -> Error? {
        await withCheckedContinuation { said in
            offering.async { [call] in
                let deadline = DispatchTime.now() + 3
                while true {
                    do {
                        try call.addVideo(Self.options(direction))
                        return said.resume(returning: nil)
                    } catch {
                        let mayPass = (error as? SipralError)?.status == .wrongState
                        guard mayPass, DispatchTime.now() < deadline else { return said.resume(returning: error) }
                        usleep(300_000)
                    }
                }
            }
        }
    }

    func dismissOffer() {
        if state == .offered { state = .none }
    }

    /// Take the video away; the call goes on.
    func remove() {
        guard state == .running || state == .asked else { return }
        guard !offerUnderWay else {
            offerUnwanted = true
            return
        }
        do {
            try call.removeVideo()
            note("video removed")
        } catch {
            note("video not removed: \(error)")
            // one that failed is gone already, taken out by the library
            guard state == .running, call.video == nil else {
                message = "The video could not be stopped. Try again in a moment."
                return
            }
        }
        over()
    }

    func setCamera(_ on: Bool) {
        cameraOn = on
        refusals = 0
        note("camera turned \(on ? "on" : "off")")
        guard on, access == .undetermined else { return sync() }
        Task {
            await askForCamera()
            sync()
        }
    }

    func switchCamera() {
        source?.switchCamera()
        facesUser = source?.facesUser ?? false
    }

    /// Out of sight the camera stops and the far end is told so; back, both
    /// are as they were.
    func scene(visible: Bool) {
        guard self.visible != visible else { return }
        self.visible = visible
        refusals = 0
        if visible {
            if !drawn { access = Self.currentAccess() }
            line?.resume()
        } else {
            line?.pause()
        }
        sync()
    }

    // MARK: - what the call says

    func handle(_ event: CallVideoEvent) {
        note("video \(event.change)\(event.fault == .none ? "" : " (\(event.fault))")")
        switch event.change {
        case .started:
            standing?.cancel()
            standing = nil
            state = .running
            message = nil
            sync()
        case .changed:
            line?.renegotiated()
            sync()
        case .ended:
            if call.video == nil { over() }
        case .offered:
            guard state != .running else { break }
            state = .offered
            if acceptsOffers { add() }
        case .refused:
            // the far end's own offer may have been taken since
            guard call.video == nil else { break }
            message = "The other side did not take the video."
            let offered = told
            over()
            told = offered
            standing = Task { [weak self, offerStands] in
                try? await Task.sleep(nanoseconds: UInt64(offerStands * 1_000_000_000))
                if !Task.isCancelled { self?.takeBack() }
            }
        case .failed:
            if state == .running {
                guard event.fault != .ice else { return losePath() }
                message = "The video stopped working. The call goes on without it."
            } else {
                message = "The two sides have no video in common."
                takeBack()
            }
            over()
        case .keyframeRequested, .none:
            break
        }
    }

    /// Nothing crosses any more: the last picture leaves the screen, since it
    /// is not what the far end shows now.
    private func losePath() {
        pathLost = true
        arrivedBeforeLoss = (try? line?.video.statistics())?.packetsReceived ?? 0
        farSize = nil
        far.clear()
    }

    /// Nobody says that a path was found: this end is sending again, or, with
    /// nothing to send, the far end's packets come in again.
    private func lookForPath() {
        guard pathLost, let video = line?.video else { return }
        let arrived = (try? video.statistics())?.packetsReceived ?? 0
        guard (try? video.info())?.sending == true || (!sendsPicture && arrived > arrivedBeforeLoss) else { return }
        pathLost = false
        note("the video has a path again")
        try? video.requestKeyframe()
    }

    /// The offer came to nothing: a video the far end adds from now on is
    /// asked about here rather than taken at once.
    private func takeBack() {
        standing?.cancel()
        standing = nil
        guard state != .running, call.video == nil else { return }
        try? call.removeVideo()
    }

    /// The far end refused a change of the call, which may have been the
    /// camera's.
    func changeRefused() {
        guard state == .running, told != nil else { return }
        refusals += 1
        told = nil
        note("the far end did not take the change of the video's direction")
    }

    /// Once a second: what could not be said while the far end owed an
    /// answer is said again, and what the screen says is held against what
    /// arrives.
    func tick() {
        sync()
        lookForPath()
        let shown = far.count
        secondsStanding = shown == shownBefore ? secondsStanding + 1 : 0
        shownBefore = shown
        let stands = farSize != nil && farEndSends && visible && secondsStanding >= 3
        if farStands != stands { farStands = stands }
    }

    /// The line of the video that runs, the far end told whether to expect a
    /// picture, and the camera running if so.
    private func sync() {
        let video = call.video
        if video !== line?.video {
            line?.close()
            line = nil
            if let video {
                let line = VideoLine(video: video, display: far, note: note)
                self.line = line
                if !visible { line.pause() }
                video.setReceiver(line)
                capture(false)
            }
        }
        if line != nil, state != .running { state = .running }
        guard state == .running else { return capture(false) }
        if let info = try? video?.info() {
            farEndSends = info.direction != .sendOnly && info.direction != .inactive
            encrypted = info.encrypted
        }
        if !runningTold {
            runningTold = true
            runs(true)
        }
        if access == .undetermined, cameraOn, visible {
            Task {
                await askForCamera()
                sync()
            }
        }
        if told != direction, refusals < 3 {
            do {
                try call.setVideoDirection(direction)
                told = direction
                note("video told \(direction)")
            } catch let error as SipralError where error.status == .wrongState {
                // another change of the call is still unanswered: at the next tick
            } catch {
                note("video direction not changed: \(error)")
            }
        }
        capture(sendsPicture)
    }

    private func capture(_ on: Bool) {
        guard on != capturing else { return }
        guard on, let line else {
            source?.stop()
            capturing = false
            return
        }
        if source == nil { source = makeSource() }
        guard let source else { return }
        facesUser = source.facesUser
        canSwitch = source.canSwitch
        capturing = true
        note("pictures from: \(source.name)")
        source.start { [own, weak line] picture, time in
            own.show(picture)
            line?.take(picture, at: time)
        }
    }

    private func makeSource() -> PictureSource? {
        if drawn { return SyntheticSource() }
        if let camera = CameraSource(note: note) { return camera }
        #if targetEnvironment(simulator)
        return SyntheticSource()
        #else
        access = .missing
        return nil
        #endif
    }

    private func over() {
        if let line {
            note("video over: \(line.report)")
            line.close()
        }
        line = nil
        capture(false)
        state = .none
        told = nil
        refusals = 0
        farSize = nil
        farStands = false
        pathLost = false
        encrypted = false
        far.clear()
        own.clear()
        if runningTold {
            runningTold = false
            runs(false)
        }
    }

    /// The call is over.
    func finish() {
        events?.cancel()
        events = nil
        standing?.cancel()
        standing = nil
        over()
    }

    /// One line of what the video did so far; `nil` with none running.
    var report: String? { line?.report }

    // MARK: - the camera's permission

    private static func currentAccess() -> CameraAccess {
        #if targetEnvironment(simulator)
        return .allowed
        #else
        switch AVCaptureDevice.authorizationStatus(for: .video) {
        case .authorized: return .allowed
        case .notDetermined: return .undetermined
        default: return .refused
        }
        #endif
    }

    private func askForCamera() async {
        guard access == .undetermined, !drawn, !asking else { return }
        asking = true
        defer { asking = false }
        let granted = await AVCaptureDevice.requestAccess(for: .video)
        access = granted ? .allowed : .refused
        note("camera \(granted ? "allowed" : "refused")")
    }
}
