// SPDX-License-Identifier: AGPL-3.0-only OR LicenseRef-Sipral-Commercial
// Copyright (c) 2026 Sipral

@preconcurrency import AVFoundation
import CoreMedia
import UIKit

/// Where this end's pictures come from: the camera, or a drawn one where
/// there is none to use.
protocol PictureSource: AnyObject, Sendable {
    /// For the log.
    var name: String { get }
    /// Whether the picture is of the person looking at the screen, who
    /// expects a mirror.
    var facesUser: Bool { get }
    /// Whether there is another camera to change to.
    var canSwitch: Bool { get }
    /// Calls `picture` on a queue of the source's own, upright, with the
    /// time each was taken on `CMClockGetHostTimeClock()`.
    func start(_ picture: @escaping @Sendable (CVPixelBuffer, CMTime) -> Void)
    func stop()
    func switchCamera()
}

/// The front or the back camera at 640x480, turned the way the phone is held.
final class CameraSource: NSObject, PictureSource, AVCaptureVideoDataOutputSampleBufferDelegate, @unchecked Sendable {
    private let session = AVCaptureSession()
    private let output = AVCaptureVideoDataOutput()
    private let queue = DispatchQueue(label: "org.sipral.phone.camera", qos: .userInitiated)
    private let note: @Sendable (String) -> Void
    private let cameras: [AVCaptureDevice.Position: AVCaptureDevice]
    private let lock = NSLock()
    private var position: AVCaptureDevice.Position
    // Everything below is used on `queue`.
    private var picture: (@Sendable (CVPixelBuffer, CMTime) -> Void)?
    private var turning: [NSKeyValueObservation] = []
    private var coordinator: AnyObject?
    private var observers: [NSObjectProtocol] = []

    /// `nil` on a device without a camera.
    init?(note: @escaping @Sendable (String) -> Void) {
        var cameras: [AVCaptureDevice.Position: AVCaptureDevice] = [:]
        for position in [AVCaptureDevice.Position.front, .back] {
            cameras[position] = AVCaptureDevice.default(.builtInWideAngleCamera, for: .video, position: position)
        }
        guard let first = cameras[.front] != nil ? AVCaptureDevice.Position.front : cameras.keys.first else { return nil }
        self.cameras = cameras
        position = first
        self.note = note
        super.init()
    }

    private var current: AVCaptureDevice.Position { lock.withLock { position } }

    var name: String { "\(current == .front ? "front" : "back") camera" }
    var facesUser: Bool { current == .front }
    var canSwitch: Bool { cameras.count > 1 }

    func start(_ picture: @escaping @Sendable (CVPixelBuffer, CMTime) -> Void) {
        queue.async { [self] in
            self.picture = picture
            // the call's audio session is the phone's own to set up
            session.automaticallyConfiguresApplicationAudioSession = false
            output.setSampleBufferDelegate(self, queue: queue)
            output.alwaysDiscardsLateVideoFrames = true
            output.videoSettings = [
                kCVPixelBufferPixelFormatTypeKey as String: kCVPixelFormatType_420YpCbCr8BiPlanarFullRange
            ]
            watch()
            use(current)
            session.startRunning()
            note("\(name) started")
        }
    }

    func stop() {
        queue.async { [self] in
            guard picture != nil else { return }
            picture = nil
            session.stopRunning()
            turning = []
            coordinator = nil
            observers.forEach(NotificationCenter.default.removeObserver)
            observers = []
            note("camera stopped")
        }
    }

    func switchCamera() {
        let other: AVCaptureDevice.Position = current == .front ? .back : .front
        guard cameras[other] != nil else { return }
        lock.withLock { position = other }
        queue.async { [self] in
            guard picture != nil else { return }
            use(other)
            note("\(name) in use")
        }
    }

    func captureOutput(
        _ output: AVCaptureOutput, didOutput sampleBuffer: CMSampleBuffer, from connection: AVCaptureConnection
    ) {
        guard let buffer = CMSampleBufferGetImageBuffer(sampleBuffer) else { return }
        let clock: CMClock?
        if #available(iOS 15.4, *) {
            clock = session.synchronizationClock
        } else {
            clock = session.masterClock
        }
        let host = CMClockGetHostTimeClock()
        let time = CMSampleBufferGetPresentationTimeStamp(sampleBuffer)
        picture?(buffer, CMSyncConvertTime(time, from: clock ?? host, to: host))
    }

    // MARK: - on `queue`

    private func use(_ position: AVCaptureDevice.Position) {
        guard let camera = cameras[position] else { return }
        session.beginConfiguration()
        session.inputs.forEach(session.removeInput)
        do {
            let input = try AVCaptureDeviceInput(device: camera)
            if session.canAddInput(input) { session.addInput(input) }
        } catch {
            note("camera not opened: \(error)")
        }
        if session.canSetSessionPreset(.vga640x480) { session.sessionPreset = .vga640x480 }
        if session.outputs.isEmpty, session.canAddOutput(output) { session.addOutput(output) }
        output.connection(with: .video)?.automaticallyAdjustsVideoMirroring = false
        output.connection(with: .video)?.isVideoMirrored = false
        session.commitConfiguration()
        follow(camera)
    }

    /// Turns the pictures upright, now and as the phone is turned.
    private func follow(_ camera: AVCaptureDevice) {
        turning = []
        if #available(iOS 17.0, *) {
            let coordinator = AVCaptureDevice.RotationCoordinator(device: camera, previewLayer: nil)
            self.coordinator = coordinator
            turning = [
                coordinator.observe(\.videoRotationAngleForHorizonLevelCapture, options: [.initial, .new]) {
                    [weak self] coordinator, _ in
                    let angle = coordinator.videoRotationAngleForHorizonLevelCapture
                    self?.queue.async {
                        guard let connection = self?.output.connection(with: .video),
                              connection.isVideoRotationAngleSupported(angle) else { return }
                        connection.videoRotationAngle = angle
                    }
                }
            ]
        } else {
            output.connection(with: .video)?.videoOrientation = .portrait
        }
    }

    private func watch() {
        guard observers.isEmpty else { return }
        let center = NotificationCenter.default
        observers = [
            center.addObserver(forName: .AVCaptureSessionRuntimeError, object: session, queue: nil) { [weak self] news in
                guard let self else { return }
                self.note("camera failed: \(news.userInfo?[AVCaptureSessionErrorKey] ?? "?"), started again")
                self.queue.async {
                    if self.picture != nil { self.session.startRunning() }
                }
            },
            center.addObserver(forName: .AVCaptureSessionWasInterrupted, object: session, queue: nil) { [note] news in
                note("camera interrupted (\(news.userInfo?[AVCaptureSessionInterruptionReasonKey] ?? "?"))")
            },
        ]
    }
}

/// A drawn picture that moves, with the number of each frame in it: for the
/// simulator, which has no camera, and for a run that must tell one frame
/// from another at the far end.
final class SyntheticSource: PictureSource, @unchecked Sendable {
    static let framesPerSecond = 24

    let name = "drawn picture"
    let facesUser = false
    let canSwitch = true

    private let width: Int
    private let height: Int
    private let queue = DispatchQueue(label: "org.sipral.phone.drawing", qos: .userInitiated)
    // Everything below is used on `queue`.
    private var timer: DispatchSourceTimer?
    private var pool: CVPixelBufferPool?
    private var count = 0
    private var back = false

    init(width: Int = 480, height: Int = 640) {
        self.width = width
        self.height = height
    }

    func start(_ picture: @escaping @Sendable (CVPixelBuffer, CMTime) -> Void) {
        queue.async { [self] in
            timer?.cancel()
            pool = PixelBuffers.pool(width: width, height: height, format: kCVPixelFormatType_32BGRA)
            let timer = DispatchSource.makeTimerSource(queue: queue)
            timer.schedule(deadline: .now(), repeating: 1 / Double(Self.framesPerSecond), leeway: .milliseconds(2))
            timer.setEventHandler { [weak self] in
                guard let self, let buffer = self.draw() else { return }
                picture(buffer, CMClockGetTime(CMClockGetHostTimeClock()))
            }
            self.timer = timer
            timer.activate()
        }
    }

    func stop() {
        queue.async { [self] in
            timer?.cancel()
            timer = nil
        }
    }

    func switchCamera() {
        queue.async { self.back.toggle() }
    }

    private func draw() -> CVPixelBuffer? {
        guard let pool, let buffer = PixelBuffers.next(pool) else { return nil }
        count += 1
        CVPixelBufferLockBaseAddress(buffer, [])
        defer { CVPixelBufferUnlockBaseAddress(buffer, []) }
        guard let context = CGContext(
            data: CVPixelBufferGetBaseAddress(buffer), width: width, height: height, bitsPerComponent: 8,
            bytesPerRow: CVPixelBufferGetBytesPerRow(buffer), space: CGColorSpaceCreateDeviceRGB(),
            bitmapInfo: CGImageAlphaInfo.premultipliedFirst.rawValue | CGBitmapInfo.byteOrder32Little.rawValue
        ) else { return nil }
        // the origin at the top, as UIKit draws
        context.translateBy(x: 0, y: CGFloat(height))
        context.scaleBy(x: 1, y: -1)
        let bounds = CGRect(x: 0, y: 0, width: width, height: height)
        let ground = back ? UIColor(red: 0.45, green: 0.2, blue: 0.1, alpha: 1)
            : UIColor(red: 0.08, green: 0.25, blue: 0.45, alpha: 1)
        context.setFillColor(ground.cgColor)
        context.fill(bounds)
        let bars: [UIColor] = [.white, .yellow, .cyan, .green, .magenta, .red, .blue]
        let bar = CGFloat(width) / CGFloat(bars.count)
        for (index, color) in bars.enumerated() {
            context.setFillColor(color.cgColor)
            context.fill(CGRect(x: CGFloat(index) * bar, y: 0, width: bar, height: CGFloat(height) / 5))
        }
        let phase = Double(count) / Double(Self.framesPerSecond)
        let radius = CGFloat(width) / 8
        let center = CGPoint(
            x: CGFloat(width) / 2 + (CGFloat(width) / 2 - radius) * CGFloat(sin(phase * 1.7)),
            y: CGFloat(height) * 0.75 + CGFloat(height) / 10 * CGFloat(cos(phase * 2.3))
        )
        context.setFillColor(UIColor.orange.cgColor)
        context.fillEllipse(in: CGRect(x: center.x - radius, y: center.y - radius, width: radius * 2, height: radius * 2))
        UIGraphicsPushContext(context)
        defer { UIGraphicsPopContext() }
        let text = NSAttributedString(string: "\(count)", attributes: [
            .font: UIFont.monospacedDigitSystemFont(ofSize: CGFloat(width) / 5, weight: .bold),
            .foregroundColor: UIColor.white,
        ])
        let size = text.size()
        text.draw(at: CGPoint(x: (CGFloat(width) - size.width) / 2, y: CGFloat(height) * 0.32))
        return buffer
    }
}
