// SPDX-License-Identifier: AGPL-3.0-only OR LicenseRef-Sipral-Commercial
// Copyright (c) 2026 Sipral

import CoreImage
import CoreMedia
import CoreVideo
import Foundation
import VideoToolbox

/// The camera's pictures as H.264, constrained baseline, in the order they
/// were taken: nothing here waits for a later picture, so none is late.
///
/// Made again when the picture's size changes, which turning the phone does.
/// A keyframe leaves with its parameter sets in front, first of all, when
/// asked for, and every few seconds for a far end that cannot ask.
final class VideoEncoder: @unchecked Sendable {
    struct Frame {
        let data: [UInt8]
        let keyframe: Bool
        /// When it was taken, on `CMClockGetHostTimeClock()`.
        let capturedNs: UInt64
    }

    let limits: PictureLimits
    private static let keyframeSeconds = 5

    private let queue = DispatchQueue(label: "org.sipral.phone.encoder", qos: .userInitiated)
    private let output: @Sendable (Frame) -> Void
    private let note: @Sendable (String) -> Void
    // Everything below is used on `queue`.
    private var session: VTCompressionSession?
    private var bitsPerSecond: Int
    private var size = (width: Int32(0), height: Int32(0))
    private lazy var scaler = CIContext(options: [.cacheIntermediates: false])
    private var pool: CVPixelBufferPool?
    private var keyframeWanted = true
    private var last: CMTime?
    private var broken = false
    /// Pictures handed over and not yet taken up, so a slow encoder drops
    /// pictures rather than falling behind.
    private let pending = DispatchSemaphore(value: 2)

    /// `output` is called on VideoToolbox's own thread, one frame at a time.
    init(limits: PictureLimits, note: @escaping @Sendable (String) -> Void, output: @escaping @Sendable (Frame) -> Void) {
        self.limits = limits
        bitsPerSecond = limits.bitsPerSecond
        self.note = note
        self.output = output
    }

    /// The next frame will be a keyframe.
    func forceKeyframe() {
        queue.async { self.keyframeWanted = true }
    }

    /// Aim for this many bits a second, from the next frame on.
    func setBitRate(_ bitsPerSecond: Int) {
        queue.async {
            self.bitsPerSecond = bitsPerSecond
            self.applyBitRate()
        }
    }

    func encode(_ picture: CVPixelBuffer, at time: CMTime) {
        guard pending.wait(timeout: .now()) == .success else { return }
        let picture = Picture(buffer: picture)
        queue.async {
            defer { self.pending.signal() }
            self.take(picture.buffer, at: time)
        }
    }

    func close() {
        queue.async { self.end() }
    }

    /// A pixel buffer crosses to `queue`, where nothing else writes it.
    private struct Picture: @unchecked Sendable {
        let buffer: CVPixelBuffer
    }

    // MARK: - on `queue`

    private func take(_ picture: CVPixelBuffer, at time: CMTime) {
        if let last {
            // a camera that gives more than the far end takes
            let least = CMTime(value: 1, timescale: limits.framesPerSecond)
            guard time - last > CMTimeMultiplyByRatio(least, multiplier: 3, divisor: 4) else { return }
        }
        let wanted = limits.size(
            width: Int32(CVPixelBufferGetWidth(picture)), height: Int32(CVPixelBufferGetHeight(picture))
        )
        if session == nil || wanted != size {
            guard !broken || wanted != size else { return }
            start(wanted)
        }
        guard let session, let fitted = fit(picture) else { return }
        last = time
        let key = keyframeWanted
        keyframeWanted = false
        let options = key ? [kVTEncodeFrameOptionKey_ForceKeyFrame: kCFBooleanTrue] as CFDictionary : nil
        let taken = UInt64(max(0, CMTimeGetSeconds(time)) * 1_000_000_000)
        let status = VTCompressionSessionEncodeFrame(
            session, imageBuffer: fitted, presentationTimeStamp: time, duration: .invalid, frameProperties: options,
            infoFlagsOut: nil
        ) { [weak self] status, flags, sample in
            guard let self else { return }
            guard status == noErr, !flags.contains(.frameDropped), let sample, let frame = Self.frame(sample, taken)
            else {
                // a keyframe that was dropped is still owed
                if key { self.forceKeyframe() }
                return
            }
            self.output(frame)
        }
        if status != noErr {
            // the session does not outlive the application's time in the background
            note("video encoder stopped (\(status)), started again with the next picture")
            keyframeWanted = true
            end()
        }
    }

    private func start(_ wanted: (width: Int32, height: Int32)) {
        end()
        size = wanted
        keyframeWanted = true
        // the mode made for calls, where it makes the profile the far end was told of: outside it an iPhone's
        // encoder made a camera's keyframes once a second whatever it was told
        let baseline = kVTProfileLevel_H264_ConstrainedBaseline_AutoLevel
        var (status, made) = Self.session(wanted, forCalls: true)
        if let forCalls = made,
           VTSessionSetProperty(forCalls, key: kVTCompressionPropertyKey_ProfileLevel, value: baseline) != noErr {
            VTCompressionSessionInvalidate(forCalls)
            made = nil
        }
        if made == nil { (status, made) = Self.session(wanted, forCalls: false) }
        guard status == noErr, let made else {
            broken = true
            note("no H.264 encoder for \(wanted.width)x\(wanted.height) (\(status))")
            return
        }
        broken = false
        let settings: [(CFString, CFTypeRef)] = [
            (kVTCompressionPropertyKey_RealTime, kCFBooleanTrue),
            (kVTCompressionPropertyKey_AllowFrameReordering, kCFBooleanFalse),
            (kVTCompressionPropertyKey_ExpectedFrameRate, limits.framesPerSecond as CFNumber),
            (kVTCompressionPropertyKey_MaxKeyFrameIntervalDuration, Self.keyframeSeconds as CFNumber),
        ]
        // the simulator's encoder knows the profile by its older name only
        let profiles = [baseline, kVTProfileLevel_H264_Baseline_AutoLevel]
        let profile = profiles.first {
            VTSessionSetProperty(made, key: kVTCompressionPropertyKey_ProfileLevel, value: $0) == noErr
        }
        for (key, value) in settings {
            let status = VTSessionSetProperty(made, key: key, value: value)
            if status != noErr { note("video encoder does not take \(key) (\(status))") }
        }
        session = made
        applyBitRate()
        VTCompressionSessionPrepareToEncodeFrames(made)
        note("video encoder \(Self.name(of: made)), \(profile.map { $0 as String } ?? "profile of its own choice"), "
            + "\(wanted.width)x\(wanted.height), "
            + "up to \(limits.framesPerSecond) frames and \(limits.bitsPerSecond / 1000) kbit a second")
    }

    private static func session(
        _ size: (width: Int32, height: Int32), forCalls: Bool
    ) -> (OSStatus, VTCompressionSession?) {
        let mode = [kVTVideoEncoderSpecification_EnableLowLatencyRateControl: true] as CFDictionary
        var made: VTCompressionSession?
        let status = VTCompressionSessionCreate(
            allocator: nil, width: size.width, height: size.height, codecType: kCMVideoCodecType_H264,
            encoderSpecification: forCalls ? mode : nil, imageBufferAttributes: nil, compressedDataAllocator: nil,
            outputCallback: nil, refcon: nil, compressionSessionOut: &made
        )
        return (status, made)
    }

    private func applyBitRate() {
        guard let session else { return }
        VTSessionSetProperty(session, key: kVTCompressionPropertyKey_AverageBitRate, value: bitsPerSecond as CFNumber)
        // at most half as much again in any one second
        VTSessionSetProperty(
            session, key: kVTCompressionPropertyKey_DataRateLimits, value: [bitsPerSecond / 8 * 3 / 2, 1] as CFArray
        )
    }

    /// `picture` at the size being encoded.
    private func fit(_ picture: CVPixelBuffer) -> CVPixelBuffer? {
        guard CVPixelBufferGetWidth(picture) != Int(size.width) || CVPixelBufferGetHeight(picture) != Int(size.height)
        else { return picture }
        if pool == nil {
            pool = PixelBuffers.pool(
                width: Int(size.width), height: Int(size.height), format: CVPixelBufferGetPixelFormatType(picture)
            )
        }
        guard let pool, let smaller = PixelBuffers.next(pool) else { return nil }
        let image = CIImage(cvPixelBuffer: picture)
        scaler.render(
            image.transformed(by: CGAffineTransform(
                scaleX: CGFloat(size.width) / image.extent.width, y: CGFloat(size.height) / image.extent.height
            )),
            to: smaller
        )
        return smaller
    }

    private func end() {
        if let session {
            VTCompressionSessionCompleteFrames(session, untilPresentationTimeStamp: .invalid)
            VTCompressionSessionInvalidate(session)
        }
        session = nil
        pool = nil
    }

    private static func name(of session: VTCompressionSession) -> String {
        let id = VideoToolboxProperty.value(kVTCompressionPropertyKey_EncoderID, of: session) as? String ?? "VideoToolbox"
        guard #available(iOS 17.4, *),
              let hardware = VideoToolboxProperty.value(
                  kVTCompressionPropertyKey_UsingHardwareAcceleratedVideoEncoder, of: session
              ) as? Bool
        else { return id }
        return "\(id) (\(hardware ? "hardware" : "software"))"
    }

    /// The bytes to send: units behind their lengths, as they were written,
    /// a keyframe's parameter sets in front in the same form.
    private static func frame(_ sample: CMSampleBuffer, _ capturedNs: UInt64) -> Frame? {
        guard let block = CMSampleBufferGetDataBuffer(sample) else { return nil }
        var data = [UInt8](repeating: 0, count: CMBlockBufferGetDataLength(block))
        guard !data.isEmpty,
              CMBlockBufferCopyDataBytes(block, atOffset: 0, dataLength: data.count, destination: &data) == noErr
        else { return nil }
        let attachments = CMSampleBufferGetSampleAttachmentsArray(sample, createIfNecessary: false) as? [[CFString: Any]]
        let keyframe = attachments?.first?[kCMSampleAttachmentKey_NotSync] as? Bool != true
        if keyframe, let format = CMSampleBufferGetFormatDescription(sample) {
            data = H264.lengthPrefixed(H264.parameterSets(of: format)) + data
        }
        return Frame(data: data, keyframe: keyframe, capturedNs: capturedNs)
    }
}

enum VideoToolboxProperty {
    static func value(_ key: CFString, of session: VTSession) -> CFTypeRef? {
        var value: CFTypeRef?
        let status = withUnsafeMutablePointer(to: &value) {
            VTSessionCopyProperty(session, key: key, allocator: nil, valueOut: $0)
        }
        return status == noErr ? value : nil
    }
}

/// Pixel buffers VideoToolbox, Core Graphics and the screen all read.
enum PixelBuffers {
    static func pool(width: Int, height: Int, format: OSType) -> CVPixelBufferPool? {
        var pool: CVPixelBufferPool?
        let attributes: [CFString: Any] = [
            kCVPixelBufferPixelFormatTypeKey: format, kCVPixelBufferWidthKey: width, kCVPixelBufferHeightKey: height,
            kCVPixelBufferIOSurfacePropertiesKey: [CFString: Any](),
        ]
        CVPixelBufferPoolCreate(nil, nil, attributes as CFDictionary, &pool)
        return pool
    }

    static func next(_ pool: CVPixelBufferPool) -> CVPixelBuffer? {
        var buffer: CVPixelBuffer?
        CVPixelBufferPoolCreatePixelBuffer(nil, pool, &buffer)
        return buffer
    }
}
