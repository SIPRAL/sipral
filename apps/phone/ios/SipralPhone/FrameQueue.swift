// SPDX-License-Identifier: AGPL-3.0-only OR LicenseRef-Sipral-Commercial
// Copyright (c) 2026 Sipral

/// Encoded frames waiting for their time, ahead of the decoder. Waiting there
/// they cost a few kilobytes each; decoded, each would keep one of the few
/// pictures a decoder has.
///
/// A frame refers to the one before it, so what comes out is always a
/// keyframe and the frames after it with none missing. Whenever one had to go,
/// `awaitsKeyframe` says that the far end is to be asked for the next.
struct FrameQueue<Frame> {
    /// Two and a half seconds at 30 a second, the longest Sipral has a picture
    /// wait for the sound: a shorter queue would overflow for as long as the
    /// sound is that late.
    static var most: Int { 75 }
    /// How long before its time a frame goes to the decoder.
    static var leadNs: UInt64 { 40_000_000 }

    private struct Entry {
        let frame: Frame
        let keyframe: Bool
        let showAt: UInt64
    }

    private var waiting: [Entry] = []
    /// Nothing but a keyframe is of any use now.
    private(set) var awaitsKeyframe = true

    var count: Int { waiting.count }

    /// When the next frame goes to the decoder.
    var nextAt: UInt64? {
        waiting.first.map { $0.showAt > Self.leadNs ? $0.showAt - Self.leadNs : 0 }
    }

    /// Takes a frame, and says how many were dropped for it, itself included.
    /// With no room, a keyframe takes the place of all that wait, and any
    /// other is dropped with those after it.
    mutating func add(_ frame: Frame, keyframe: Bool, showAt: UInt64) -> Int {
        var dropped = 0
        if keyframe {
            if waiting.count >= Self.most {
                dropped = waiting.count
                waiting.removeAll()
            }
            awaitsKeyframe = false
        } else if awaitsKeyframe || waiting.count >= Self.most {
            awaitsKeyframe = true
            return 1
        }
        waiting.append(Entry(frame: frame, keyframe: keyframe, showAt: showAt))
        return dropped
    }

    /// The next frame, if it is time to decode it.
    mutating func due(at now: UInt64) -> Frame? {
        guard let nextAt, nextAt <= now else { return nil }
        return waiting.removeFirst().frame
    }

    /// The decoder lost its way: go on from the next keyframe waiting, if
    /// there is one. Says how many frames were dropped.
    mutating func restart() -> Int {
        let keep = waiting.firstIndex(where: \.keyframe)
        let dropped = keep ?? waiting.count
        waiting.removeFirst(dropped)
        if keep == nil { awaitsKeyframe = true }
        return dropped
    }

    /// Drop all that waits. Says how many frames that was.
    mutating func clear() -> Int {
        defer {
            waiting.removeAll()
            awaitsKeyframe = true
        }
        return waiting.count
    }
}
