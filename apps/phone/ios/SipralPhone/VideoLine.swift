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

    /// Shows `picture` at once, or at `uptimeNs` on the clock of
    /// `DispatchTime.uptimeNanoseconds` if that is still to come.
    func show(_ picture: CVPixelBuffer, at uptimeNs: UInt64 = 0) {
        var format: CMVideoFormatDescription?
        CMVideoFormatDescriptionCreateForImageBuffer(allocator: nil, imageBuffer: picture, formatDescriptionOut: &format)
        guard let format else { return }
        // the layer reads the times by the same clock (`controlTimebase`)
        let now = DispatchTime.now().uptimeNanoseconds
        let time = CMTime(value: CMTimeValue(max(now, uptimeNs)), timescale: 1_000_000_000)
        var timing = CMSampleTimingInfo(duration: .invalid, presentationTimeStamp: time, decodeTimeStamp: .invalid)
        var sample: CMSampleBuffer?
        CMSampleBufferCreateReadyWithImageBuffer(
            allocator: nil, imageBuffer: picture, formatDescription: format, sampleTiming: &timing, sampleBufferOut: &sample
        )
        guard let sample else { return }
        if uptimeNs <= now {
            let attachments = CMSampleBufferGetSampleAttachmentsArray(sample, createIfNecessary: true)
                as? [NSMutableDictionary]
            attachments?.first?[kCMSampleAttachmentKey_DisplayImmediately] = true
        }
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
        /// Frames of this end's the call took no more of.
        var refused: UInt64 = 0
        /// From the camera to Sipral, and from Sipral to the screen, all
        /// frames together.
        var encodingNs: UInt64 = 0
        var decodingNs: UInt64 = 0
        /// Held back for the sound, and the most frames that waited at once.
        var heldNs: UInt64 = 0
        var mostWaiting = 0
        var bitRate = 0
    }

    let video: CallVideo
    private let display: PictureDisplay
    private let note: @Sendable (String) -> Void
    private let lock = NSLock()
    private var encoder: VideoEncoder?
    private var counters = Counters()
    private var paused = false
    private var waiting = FrameQueue<VideoFrame>()
    private var asked: DispatchTime?

    private let decoding = DispatchQueue(label: "org.sipral.phone.video.decoding", qos: .userInitiated)
    /// Used on `decoding` alone once the video runs.
    private let decoder: VideoDecoder
    /// Goes off when the next frame is due.
    private let alarm: DispatchSourceTimer

    init(video: CallVideo, display: PictureDisplay, note: @escaping @Sendable (String) -> Void) {
        self.video = video
        self.display = display
        self.note = note
        decoder = VideoDecoder(note: note)
        if let sets = try? video.parameterSets(), !sets.isEmpty { decoder.prime(sets) }
        alarm = DispatchSource.makeTimerSource(flags: .strict, queue: decoding)
        alarm.schedule(deadline: .distantFuture)
        alarm.setEventHandler { [weak self] in self?.decodeDue() }
        alarm.activate()
        renegotiated()
    }

    /// Reads what the ends agreed, which may have changed since.
    func renegotiated() {
        guard let info = try? video.info() else { return }
        note("video \(info.codec), \(info.direction), \(info.encrypted ? "encrypted" : "not encrypted"), "
            + "far end decodes up to level \(info.h264SendLevel)")
        let limits = PictureLimits(level: info.h264SendLevel)
        guard lock.withLock({ encoder?.limits != limits }) else { return }
        let fresh = VideoEncoder(limits: limits, note: note) { [weak self] in self?.send($0) }
        let old = lock.withLock { () -> VideoEncoder? in
            defer { encoder = fresh }
            return encoder
        }
        old?.close()
        do {
            try video.adaptBitRate(upTo: limits.bitsPerSecond)
        } catch {
            note("bit rate not adapted: \(error)")
        }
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
                counters.encodingNs += now > frame.capturedNs ? now - frame.capturedNs : 0
            }
        } catch {
            // the frames that refer to this one are of no use either
            let encoder = lock.withLock { () -> VideoEncoder? in
                counters.refused += 1
                return self.encoder
            }
            encoder?.forceKeyframe()
        }
    }

    func video(_ video: CallVideo, bitRate: Int) {
        let encoder = lock.withLock { () -> VideoEncoder? in
            counters.bitRate = bitRate
            return self.encoder
        }
        encoder?.setBitRate(bitRate)
    }

    func videoNeedsKeyframe(_ video: CallVideo) {
        lock.withLock { encoder }?.forceKeyframe()
    }

    // MARK: - the far end's

    func video(_ video: CallVideo, received frame: VideoFrame) {
        let useless = lock.withLock { () -> Bool in
            // H.264 is all this phone offers, and all it decodes
            guard !paused, frame.codec == .h264 else {
                counters.skipped += 1
                return !paused
            }
            let dropped = waiting.add(frame, keyframe: frame.keyframe, showAt: frame.showAtUptimeNs)
            counters.skipped += UInt64(dropped)
            counters.mostWaiting = max(counters.mostWaiting, waiting.count)
            return waiting.awaitsKeyframe
        }
        if useless { ask() }
        decoding.async { [weak self] in self?.decodeDue() }
    }

    /// Decodes the frames whose time has come, and sets the alarm for the
    /// next. Runs on `decoding`.
    private func decodeDue() {
        while let frame = lock.withLock({ waiting.due(at: DispatchTime.now().uptimeNanoseconds) }) {
            decode(frame)
        }
        if let next = lock.withLock({ waiting.nextAt }) {
            alarm.schedule(deadline: DispatchTime(uptimeNanoseconds: next), leeway: .milliseconds(1))
        }
    }

    private func decode(_ frame: VideoFrame) {
        let began = DispatchTime.now().uptimeNanoseconds
        switch decoder.decode(frame.data, timestamp: frame.timestamp) {
        case .picture(let picture):
            let now = DispatchTime.now().uptimeNanoseconds
            display.show(picture, at: frame.showAtUptimeNs)
            lock.withLock {
                counters.decoded += 1
                counters.decodingNs += now - began
                counters.heldNs += frame.showAtUptimeNs - min(frame.arrivedUptimeNs, frame.showAtUptimeNs)
            }
        case .nothing:
            break
        case .failed(let status):
            let useless = lock.withLock { () -> Bool in
                counters.undecoded += 1
                counters.skipped += UInt64(waiting.restart())
                return waiting.awaitsKeyframe && !paused
            }
            note("video frame not decoded (\(status))\(useless ? ", keyframe asked for" : "")")
            if useless { ask() }
        }
    }

    /// Ask for a keyframe, twice a second at most.
    private func ask() {
        let due = lock.withLock { () -> Bool in
            let now = DispatchTime.now()
            if let asked, now.uptimeNanoseconds - asked.uptimeNanoseconds < 500_000_000 { return false }
            asked = now
            return true
        }
        if due { try? video.requestKeyframe() }
    }

    /// Out of sight nothing is decoded: iOS takes the decoder away there.
    func pause() {
        lock.withLock {
            paused = true
            counters.skipped += UInt64(waiting.clear())
        }
    }

    func resume() {
        decoding.async { [self] in
            decoder.reset()
            display.flush()
        }
        lock.withLock { paused = false }
        try? video.requestKeyframe()
    }

    func close() {
        video.setReceiver(nil)
        pause()
        alarm.cancel()
        lock.withLock { encoder }?.close()
    }

    /// What was carried so far, for the log.
    var report: String {
        guard let wire = try? video.statistics() else { return "nothing counted" }
        let here = lock.withLock { counters }
        func each(_ total: UInt64, _ count: UInt64) -> String {
            count == 0 ? "-" : String(format: "%.0f ms", Double(total) / Double(count) / 1_000_000)
        }
        let roundTrip = (try? video.info().roundTripUs).flatMap { $0 }.map { String(format: "%.1f ms", Double($0) / 1000) }
        return "sent \(wire.framesSent) frames (\(wire.keyframesSent) key, \(here.refused) refused), "
            + "received \(wire.framesReceived) (\(wire.framesDropped) given up on), decoded \(here.decoded), "
            + "failed \(here.undecoded), skipped \(here.skipped), shown \(display.count); "
            + "packets \(wire.packetsSent) out (\(wire.farLost.map { "\($0)" } ?? "?") lost), "
            + "\(wire.packetsReceived) in (\(wire.packetsLost) lost), jitter \(wire.jitterUs / 1000) ms; "
            + "keyframes asked of us \(wire.keyframesRequested), by us \(wire.keyframesNeeded); "
            + "encoding \(each(here.encodingNs, wire.framesSent)), decoding \(each(here.decodingNs, here.decoded)), "
            + "held for the sound \(each(here.heldNs, here.decoded)) (\(here.mostWaiting) frames at most), rate \(here.bitRate / 1000) kbit/s, "
            + "round trip \(roundTrip ?? "-")"
    }
}
