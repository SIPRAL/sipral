// SPDX-License-Identifier: AGPL-3.0-only OR LicenseRef-Sipral-Commercial
// Copyright (c) 2026 Sipral

import CoreMedia
import CoreVideo
import Foundation
import VideoToolbox

/// The far end's H.264 as pictures. Used from one queue at a time; a picture
/// comes out before `decode` returns.
///
/// Made again when the parameter sets change, and after a failure, which
/// nothing but a keyframe repairs.
final class VideoDecoder {
    enum Outcome {
        case picture(CVPixelBuffer)
        /// Nothing to show and nothing wrong.
        case nothing
        /// Only a keyframe helps now.
        case failed(OSStatus)
    }

    private let note: (String) -> Void
    private var sps: [UInt8] = []
    private var pps: [UInt8] = []
    private var format: CMVideoFormatDescription?
    private var session: VTDecompressionSession?

    init(note: @escaping (String) -> Void) {
        self.note = note
    }

    deinit { reset() }

    /// Take the parameter sets of `stream`, an Annex B one, for the frames
    /// after it.
    func prime(_ stream: [UInt8]) {
        for unit in H264.units(of: stream) {
            keep(unit)
        }
    }

    /// Start over with the next keyframe.
    func reset() {
        if let session { VTDecompressionSessionInvalidate(session) }
        session = nil
        format = nil
    }

    func decode(_ stream: [UInt8], timestamp: UInt32) -> Outcome {
        var picture: [ArraySlice<UInt8>] = []
        for unit in H264.units(of: stream) {
            if !keep(unit) { picture.append(unit) }
        }
        guard !picture.isEmpty else { return .nothing }
        if session == nil {
            let status = start()
            guard status == noErr else { return .failed(status) }
        }
        guard let session, let format, let sample = Self.sample(H264.lengthPrefixed(picture), format, timestamp) else {
            return .failed(kVTParameterErr)
        }
        var decoded: CVPixelBuffer?
        var outcome = noErr
        let status = VTDecompressionSessionDecodeFrame(session, sampleBuffer: sample, flags: [], infoFlagsOut: nil) {
            status, _, buffer, _, _ in
            outcome = status
            decoded = buffer
        }
        let failure = status == noErr ? outcome : status
        guard failure == noErr else {
            reset()
            return .failed(failure)
        }
        return decoded.map { .picture($0) } ?? .nothing
    }

    /// Whether `unit` was a parameter set, kept for the decoder.
    @discardableResult
    private func keep(_ unit: ArraySlice<UInt8>) -> Bool {
        switch H264.kind(of: unit) {
        case H264.sps:
            if !unit.elementsEqual(sps) {
                sps = Array(unit)
                reset()
            }
        case H264.pps:
            if !unit.elementsEqual(pps) {
                pps = Array(unit)
                reset()
            }
        default:
            return false
        }
        return true
    }

    private func start() -> OSStatus {
        guard let format = H264.format(sps: sps, pps: pps) else { return kVTFormatDescriptionChangeNotSupportedErr }
        let attributes: [CFString: Any] = [
            kCVPixelBufferPixelFormatTypeKey: kCVPixelFormatType_420YpCbCr8BiPlanarFullRange,
            kCVPixelBufferIOSurfacePropertiesKey: [CFString: Any](),
        ]
        var made: VTDecompressionSession?
        let status = VTDecompressionSessionCreate(
            allocator: nil, formatDescription: format, decoderSpecification: nil,
            imageBufferAttributes: attributes as CFDictionary, outputCallback: nil, decompressionSessionOut: &made
        )
        guard status == noErr, let made else { return status == noErr ? kVTAllocationFailedErr : status }
        VTSessionSetProperty(made, key: kVTDecompressionPropertyKey_RealTime, value: kCFBooleanTrue)
        self.format = format
        session = made
        let size = CMVideoFormatDescriptionGetDimensions(format)
        let profile = (H264.parameterSets(of: format).first ?? []).dropFirst().prefix(3)
            .map { String(format: "%02x", $0) }.joined()
        note("video decoder VideoToolbox\(Self.kind(of: made)), H.264 \(profile) \(size.width)x\(size.height)")
        return noErr
    }

    private static func kind(of session: VTDecompressionSession) -> String {
        guard #available(iOS 17.0, *) else { return "" }
        let key = kVTDecompressionPropertyKey_UsingHardwareAcceleratedVideoDecoder
        guard let hardware = VideoToolboxProperty.value(key, of: session) as? Bool else { return "" }
        return hardware ? " (hardware)" : " (software)"
    }

    private static func sample(_ data: [UInt8], _ format: CMFormatDescription, _ timestamp: UInt32) -> CMSampleBuffer? {
        var block: CMBlockBuffer?
        guard CMBlockBufferCreateWithMemoryBlock(
            allocator: nil, memoryBlock: nil, blockLength: data.count, blockAllocator: nil, customBlockSource: nil,
            offsetToData: 0, dataLength: data.count, flags: kCMBlockBufferAssureMemoryNowFlag, blockBufferOut: &block
        ) == noErr, let block,
            CMBlockBufferReplaceDataBytes(with: data, blockBuffer: block, offsetIntoDestination: 0, dataLength: data.count)
                == noErr
        else { return nil }
        var timing = CMSampleTimingInfo(
            duration: .invalid, presentationTimeStamp: CMTime(value: CMTimeValue(timestamp), timescale: 90_000),
            decodeTimeStamp: .invalid
        )
        var size = data.count
        var sample: CMSampleBuffer?
        CMSampleBufferCreateReady(
            allocator: nil, dataBuffer: block, formatDescription: format, sampleCount: 1, sampleTimingEntryCount: 1,
            sampleTimingArray: &timing, sampleSizeEntryCount: 1, sampleSizeArray: &size, sampleBufferOut: &sample
        )
        return sample
    }
}
