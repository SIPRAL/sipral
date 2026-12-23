// SPDX-License-Identifier: AGPL-3.0-only OR LicenseRef-Sipral-Commercial
// Copyright (c) 2026 Sipral

import CoreMedia
import Foundation

/// H.264 between the two forms it comes in: an Annex B stream, NAL units
/// behind start codes, as Sipral delivers it; and units behind their length
/// in four bytes with the parameter sets kept apart, as VideoToolbox reads
/// and writes it.
enum H264 {
    static let sps: UInt8 = 7
    static let pps: UInt8 = 8

    static func kind(of unit: ArraySlice<UInt8>) -> UInt8 { (unit.first ?? 0) & 0x1f }

    /// The NAL units of an Annex B stream, without their start codes.
    static func units(of stream: [UInt8]) -> [ArraySlice<UInt8>] {
        var units: [ArraySlice<UInt8>] = []
        var start: Int?
        var at = 0
        while at + 2 < stream.count {
            guard stream[at + 2] <= 1 else {
                at += 3
                continue
            }
            guard stream[at] == 0, stream[at + 1] == 0, stream[at + 2] == 1 else {
                at += 1
                continue
            }
            if let start { units.append(trimmed(stream[start..<at])) }
            start = at + 3
            at += 3
        }
        if let start { units.append(trimmed(stream[start...])) }
        return units.filter { !$0.isEmpty }
    }

    /// Without the zeros before the next start code: a unit never ends in one
    /// (Annex B, `trailing_zero_8bits`).
    private static func trimmed(_ unit: ArraySlice<UInt8>) -> ArraySlice<UInt8> {
        var unit = unit
        while unit.last == 0 { unit.removeLast() }
        return unit
    }

    /// `units`, each behind its length in four bytes, big-endian.
    static func lengthPrefixed<Unit: Collection>(_ units: [Unit]) -> [UInt8] where Unit.Element == UInt8 {
        var bytes: [UInt8] = []
        bytes.reserveCapacity(units.reduce(0) { $0 + $1.count + 4 })
        for unit in units {
            withUnsafeBytes(of: UInt32(unit.count).bigEndian) { bytes.append(contentsOf: $0) }
            bytes.append(contentsOf: unit)
        }
        return bytes
    }

    /// What a decoder is made with, from one sequence and one picture
    /// parameter set; `nil` when they do not parse.
    static func format(sps: [UInt8], pps: [UInt8]) -> CMVideoFormatDescription? {
        var format: CMFormatDescription?
        let status = sps.withUnsafeBufferPointer { sps in
            pps.withUnsafeBufferPointer { pps -> OSStatus in
                guard let first = sps.baseAddress, let second = pps.baseAddress else { return -1 }
                return CMVideoFormatDescriptionCreateFromH264ParameterSets(
                    allocator: nil, parameterSetCount: 2, parameterSetPointers: [first, second],
                    parameterSetSizes: [sps.count, pps.count], nalUnitHeaderLength: 4, formatDescriptionOut: &format
                )
            }
        }
        return status == noErr ? format : nil
    }

    /// The parameter sets VideoToolbox kept out of the frames it wrote.
    static func parameterSets(of format: CMFormatDescription) -> [[UInt8]] {
        var count = 0
        CMVideoFormatDescriptionGetH264ParameterSetAtIndex(
            format, parameterSetIndex: 0, parameterSetPointerOut: nil, parameterSetSizeOut: nil,
            parameterSetCountOut: &count, nalUnitHeaderLengthOut: nil
        )
        return (0..<count).compactMap { index in
            var bytes: UnsafePointer<UInt8>?
            var size = 0
            let status = CMVideoFormatDescriptionGetH264ParameterSetAtIndex(
                format, parameterSetIndex: index, parameterSetPointerOut: &bytes, parameterSetSizeOut: &size,
                parameterSetCountOut: nil, nalUnitHeaderLengthOut: nil
            )
            guard status == noErr, let bytes else { return nil }
            return Array(UnsafeBufferPointer(start: bytes, count: size))
        }
    }
}

/// What to encode for a far end: no more than the level it named decodes
/// (H.264 table A-1), and no more than a phone's camera is worth in a call.
struct PictureLimits: Equatable {
    /// The longer and the shorter side, in pixels.
    let long: Int32
    let short: Int32
    let framesPerSecond: Int32
    let bitsPerSecond: Int

    /// `level` is `CallVideoInfo.h264SendLevel`: 31 for level 3.1, 9 for 1b.
    init(level: UInt32) {
        switch level {
        case 30...: (long, short, framesPerSecond, bitsPerSecond) = (640, 480, 30, 900_000)
        case 13...: (long, short, framesPerSecond, bitsPerSecond) = (320, 240, 30, 500_000)
        case 12: (long, short, framesPerSecond, bitsPerSecond) = (320, 240, 15, 300_000)
        case 11: (long, short, framesPerSecond, bitsPerSecond) = (320, 240, 10, 160_000)
        default: (long, short, framesPerSecond, bitsPerSecond) = (160, 120, 12, 60_000)
        }
    }

    /// The size to encode a picture of `width` by `height` at: its own when
    /// it fits, else scaled down, on whole macroblock pairs.
    func size(width: Int32, height: Int32) -> (width: Int32, height: Int32) {
        guard width > 0, height > 0 else { return (short, long) }
        let scale = min(
            1, Double(long) / Double(max(width, height)), Double(short) / Double(min(width, height))
        )
        func side(_ value: Int32) -> Int32 { max(16, Int32((Double(value) * scale).rounded(.down)) / 2 * 2) }
        return (side(width), side(height))
    }
}
