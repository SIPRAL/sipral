// SPDX-License-Identifier: AGPL-3.0-only OR LicenseRef-Sipral-Commercial
// Copyright (c) 2026 Sipral

import AVFoundation
import CoreMedia
import Foundation
import Sipral

/// Pictures on the screen: the layer to put in a view, and where any queue
/// hands over what it shows next.
final class PictureDisplay: @unchecked Sendable {
    let layer: AVSampleBufferDisplayLayer
    /// Told, on the main queue, of a picture of another shape.
    @MainActor var sizeChanged: ((CGSize) -> Void)?
    private let renderer: AVQueuedSampleBufferRendering
    private let lock = NSLock()
    private var size = CGSize.zero
    private var shown = UInt64(0)

    @MainActor
    init() {
        layer = AVSampleBufferDisplayLayer()
        layer.videoGravity = .resizeAspect
        if #available(iOS 17.0, *) {
            renderer = layer.sampleBufferRenderer
        } else {
            renderer = layer
        }
    }

    /// How many pictures were handed to the screen.
    var count: UInt64 { lock.withLock { shown } }

    func show(_ picture: CVPixelBuffer) {
        var format: CMVideoFormatDescription?
        CMVideoFormatDescriptionCreateForImageBuffer(allocator: nil, imageBuffer: picture, formatDescriptionOut: &format)
        guard let format else { return }
        var timing = CMSampleTimingInfo(
            duration: .invalid, presentationTimeStamp: CMClockGetTime(CMClockGetHostTimeClock()), decodeTimeStamp: .invalid
        )
        var sample: CMSampleBuffer?
        CMSampleBufferCreateReadyWithImageBuffer(
            allocator: nil, imageBuffer: picture, formatDescription: format, sampleTiming: &timing, sampleBufferOut: &sample
        )
        guard let sample else { return }
        let attachments = CMSampleBufferGetSampleAttachmentsArray(sample, createIfNecessary: true) as? [NSMutableDictionary]
        attachments?.first?[kCMSampleAttachmentKey_DisplayImmediately] = true
        let wanted = CGSize(width: CVPixelBufferGetWidth(picture), height: CVPixelBufferGetHeight(picture))
        let changed = lock.withLock { () -> Bool in
            shown += 1
            defer { size = wanted }
            return size != wanted
        }
        renderer.enqueue(sample)
        if changed {
            Task { @MainActor in self.sizeChanged?(wanted) }
        }
    }

    /// Start over: what the layer held did not survive the background.
    func flush() {
        renderer.flush()
    }

    func clear() {
        lock.withLock { size = .zero }
        layer.flushAndRemoveImage()
    }
}

/// One running video of a call: this end's pictures encoded and sent, the far
/// end's decoded and shown.
final class VideoLine: CallVideoReceiver, @unchecked Sendable {
    struct Counters {
        var decoded: UInt64 = 0
        var undecoded: UInt64 = 0
        var skipped: UInt64 = 0
        var keyframesMade: UInt64 = 0
        /// From the camera to Sipral, and from Sipral to the screen, all
        /// frames together.
        var encodingNs: UInt64 = 0
        var decodingNs: UInt64 = 0
    }

    let video: CallVideo
    private let display: PictureDisplay
    private let note: @Sendable (String) -> Void
    private let decoder: VideoDecoder
    private let lock = NSLock()
    private var encoder: VideoEncoder?
    private var counters = Counters()
    private var paused = false
    /// The decoder is to be made again: what it had is gone, or no use.
    private var stale = false
    // Both used on the video's queue alone.
    private var awaitingKeyframe = true
    private var asked: DispatchTime?

    init(video: CallVideo, display: PictureDisplay, note: @escaping @Sendable (String) -> Void) {
        self.video = video
        self.display = display
        self.note = note
        decoder = VideoDecoder(note: note)
        if let sets = try? video.parameterSets(), !sets.isEmpty { decoder.prime(sets) }
        renegotiated()
    }

    /// Reads what the ends agreed, which may have changed since.
    func renegotiated() {
        guard let info = try? video.info() else { return }
        note("video \(info.codec), \(info.direction), \(info.encrypted ? "encrypted" : "not encrypted"), "
            + "far end decodes up to level \(info.h264SendLevel)")
        let limits = PictureLimits(level: info.h264SendLevel)
        let old = lock.withLock { () -> VideoEncoder? in
            guard encoder?.limits != limits else { return nil }
            defer {
                encoder = VideoEncoder(limits: limits, note: note) { [weak self] in self?.send($0) }
            }
            return encoder
        }
        old?.close()
        try? video.setBitRate(limits.bitsPerSecond)
    }

    // MARK: - this end's pictures

    /// Encode and send `picture`, unless the call takes none now.
    func take(_ picture: CVPixelBuffer, at time: CMTime) {
        guard (try? video.info())?.sending == true else { return }
        lock.withLock { encoder }?.encode(picture, at: time)
    }

    private func send(_ frame: VideoEncoder.Frame) {
        let now = DispatchTime.now().uptimeNanoseconds
        do {
            try video.sendFrame(frame.data, capturedUptimeNs: frame.capturedNs)
            lock.withLock {
                counters.keyframesMade += frame.keyframe ? 1 : 0
                counters.encodingNs += now > frame.capturedNs ? now - frame.capturedNs : 0
            }
        } catch {
            // the frames that refer to this one are of no use either
            lock.withLock { encoder }?.forceKeyframe()
        }
    }

    func videoNeedsKeyframe(_ video: CallVideo) {
        lock.withLock { encoder }?.forceKeyframe()
    }

    // MARK: - the far end's

    func video(_ video: CallVideo, received frame: VideoFrame) {
        let (paused, stale) = lock.withLock { () -> (Bool, Bool) in
            defer { self.stale = false }
            return (self.paused, self.stale)
        }
        if stale {
            decoder.reset()
            awaitingKeyframe = true
        }
        guard !paused, frame.keyframe || !awaitingKeyframe else {
            lock.withLock { counters.skipped += 1 }
            if !paused { ask() }
            return
        }
        let began = DispatchTime.now().uptimeNanoseconds
        switch decoder.decode(frame.data, timestamp: frame.timestamp) {
        case .picture(let picture):
            awaitingKeyframe = false
            display.show(picture)
            lock.withLock {
                counters.decoded += 1
                counters.decodingNs += DispatchTime.now().uptimeNanoseconds - began
            }
        case .nothing:
            break
        case .failed(let status):
            lock.withLock { counters.undecoded += 1 }
            note("video frame not decoded (\(status)), keyframe asked for")
            awaitingKeyframe = true
            ask()
        }
    }

    /// Ask for a keyframe, twice a second at most.
    private func ask() {
        let now = DispatchTime.now()
        if let asked, now.uptimeNanoseconds - asked.uptimeNanoseconds < 500_000_000 { return }
        asked = now
        try? video.requestKeyframe()
    }

    /// Out of sight nothing is decoded: iOS takes the decoder away there.
    func pause() {
        lock.withLock { paused = true }
    }

    func resume() {
        lock.withLock {
            paused = false
            stale = true
        }
        display.flush()
        try? video.requestKeyframe()
    }

    func close() {
        video.setReceiver(nil)
        lock.withLock { encoder }?.close()
    }

    /// What was carried so far, for the log.
    var report: String {
        let wire = video.counters
        let here = lock.withLock { counters }
        func each(_ total: UInt64, _ count: UInt64) -> String {
            count == 0 ? "-" : String(format: "%.0f ms", Double(total) / Double(count) / 1_000_000)
        }
        let roundTrip = (try? video.info().roundTripUs).flatMap { $0 }.map { String(format: "%.1f ms", Double($0) / 1000) }
        return "sent \(wire.framesSent) frames (\(here.keyframesMade) key, \(wire.framesRefused) refused), "
            + "received \(wire.framesReceived) (\(wire.keyframesReceived) key), decoded \(here.decoded), "
            + "failed \(here.undecoded), skipped \(here.skipped), shown \(display.count); "
            + "packets \(wire.packetsSent) out, \(wire.packetsReceived) in; "
            + "keyframes asked of us \(wire.keyframesRequested), by us \(wire.keyframesAsked); "
            + "encoding \(each(here.encodingNs, wire.framesSent)), decoding \(each(here.decodingNs, here.decoded)), "
            + "round trip \(roundTrip ?? "-")"
    }
}
