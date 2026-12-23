// SPDX-License-Identifier: AGPL-3.0-only OR LicenseRef-Sipral-Commercial
// Copyright (c) 2026 Sipral

#if canImport(Darwin)
import Darwin
#elseif canImport(Glibc)
import Glibc
#endif
import Foundation
import XCTest
@testable import Sipral

/// Video between two stacks on 127.0.0.1, with frames that only look like
/// H.264: what an encoder and a decoder would exchange, without either.
final class CallVideoTests: XCTestCase {
    /// What an application's encoder and decoder would see.
    private final class Pictures: CallVideoReceiver, @unchecked Sendable {
        private let lock = NSLock()
        private var _frames: [VideoFrame] = []
        private var _keyframesWanted = 0
        private var _bitRates: [Int] = []

        var frames: [VideoFrame] { lock.withLock { _frames } }
        var keyframesWanted: Int { lock.withLock { _keyframesWanted } }
        var bitRates: [Int] { lock.withLock { _bitRates } }

        func video(_ video: CallVideo, received frame: VideoFrame) {
            lock.withLock { _frames.append(frame) }
        }

        func videoNeedsKeyframe(_ video: CallVideo) {
            lock.withLock { _keyframesWanted += 1 }
        }

        func video(_ video: CallVideo, bitRate: Int) {
            lock.withLock { _bitRates.append(bitRate) }
        }
    }

    private struct Pair {
        let alice: SipralStack
        let bob: SipralStack
        let aliceCall: Call
        let bobCall: Call
        let aliceVideo: Recorder<CallVideoEvent>
        let bobVideo: Recorder<CallVideoEvent>
        let offered: Bool

        func close() {
            aliceCall.close()
            bobCall.close()
            alice.close()
            bob.close()
        }
    }

    /// A call that is up both ways, with video as each end asks for it.
    private func call(alice wanted: VideoOptions?, bob taken: VideoOptions?) async throws -> Pair {
        let alice = try SipralStack(audio: .application, bindHost: "127.0.0.1")
        let bob = try SipralStack(audio: .application, bindHost: "127.0.0.1")
        let account = try alice.addAccount(aor: "sip:alice@sipral.invalid", registrarAddress: bob.bindAddress)
        _ = try bob.addAccount(aor: "sip:bob@sipral.invalid", registrarAddress: alice.bindAddress)

        let bobEvents = Recorder(bob.events())
        let aliceCall = try alice.placeCall(account: account, target: "sip:bob@\(bob.bindAddress)", video: wanted)
        let aliceVideo = Recorder(aliceCall.videoEvents())
        let arrived = await bobEvents.first(within: 10) { $0.kind == .incomingCall }
        let incoming = try XCTUnwrap(arrived, "no incoming call arrived")
        let offered = try bob.offersVideo(incoming)
        let bobCall = try bob.takeIncomingCall(incoming)
        XCTAssertEqual(try bobCall.offersVideo(), offered)
        let bobVideo = Recorder(bobCall.videoEvents())
        try bobCall.answer(video: taken)
        let up = await eventually(within: 10) { aliceCall.media != nil && bobCall.media != nil }
        XCTAssertTrue(up, "the call never came up")
        return Pair(
            alice: alice, bob: bob, aliceCall: aliceCall, bobCall: bobCall, aliceVideo: aliceVideo,
            bobVideo: bobVideo, offered: offered
        )
    }

    private func started(_ call: Call, _ events: Recorder<CallVideoEvent>, after skipped: Int = 0) async throws
        -> CallVideo
    {
        let seen = await events.first(within: 10, after: skipped) { $0.change == .started }
        XCTAssertNotNil(seen, "the video never started: \(events.elements)")
        return try XCTUnwrap(call.video)
    }

    /// A keyframe as VideoToolbox writes one, its parameter sets in front.
    private func keyframe(_ size: Int) -> [UInt8] {
        unit([0x67, 0x42, 0xe0, 0x1f]) + unit([0x68, 0xce, 0x06, 0xe2]) + picture(0x65, size)
    }

    private func picture(_ header: UInt8, _ size: Int) -> [UInt8] {
        unit([header] + (0..<size).map { UInt8($0 % 250 + 3) })
    }

    private func unit(_ bytes: [UInt8]) -> [UInt8] {
        withUnsafeBytes(of: UInt32(bytes.count).bigEndian, Array.init) + bytes
    }

    /// A keyframe of `size` arrives on the other side. The first one of a
    /// stream, or from another address, takes more than a packet: a source is
    /// believed after two in a row (RFC 3550 A.1).
    private func crosses(_ size: Int, from sender: CallVideo, to pictures: Pictures) async throws {
        let before = pictures.frames.count
        try sender.sendFrame(keyframe(size))
        let arrived = await eventually(within: 10) { pictures.frames.count > before }
        XCTAssertTrue(arrived, "no frame arrived: \(sender.counters)")
        let frame = try XCTUnwrap(pictures.frames.last)
        XCTAssertTrue(frame.keyframe)
        XCTAssertEqual(Array(frame.data.prefix(8)), [0, 0, 0, 1, 0x67, 0x42, 0xe0, 0x1f])
        XCTAssertGreaterThan(frame.data.count, size)
    }

    private func isOpen(_ fd: Int32) -> Bool { fcntl(fd, F_GETFD) != -1 }

    func testFramesCrossBothWaysAndKeyframesAreAskedFor() async throws {
        let pair = try await call(alice: VideoOptions(codecs: "H264"), bob: VideoOptions())
        defer { pair.close() }
        XCTAssertTrue(pair.offered)
        let alice = try await started(pair.aliceCall, pair.aliceVideo)
        let bob = try await started(pair.bobCall, pair.bobVideo)
        for video in [alice, bob] {
            let info = try video.info()
            XCTAssertEqual(info.codec, .h264)
            XCTAssertEqual(info.direction, .sendRecv)
            XCTAssertTrue(info.sending)
            XCTAssertFalse(info.encrypted)
            XCTAssertEqual(info.h264SendLevel, 31)
            XCTAssertEqual(try video.parameterSets(), [])
        }

        // bigger than a packet, and than the buffer a frame is first read in
        try alice.setBitRate(4_000_000)
        try bob.setBitRate(4_000_000)
        let atAlice = Pictures()
        let atBob = Pictures()
        alice.setReceiver(atAlice)
        try await crosses(3_000, from: bob, to: atAlice)
        // what came before there was a receiver waited for it
        try alice.sendFrame(keyframe(90_000))
        let held = await eventually(within: 10) { alice.counters.packetsSent > 60 }
        XCTAssertTrue(held, "\(alice.counters)")
        bob.setReceiver(atBob)
        let arrived = await eventually(within: 10) { atBob.frames.contains { $0.data.count > 90_000 } }
        XCTAssertTrue(arrived, "\(alice.counters) \(bob.counters)")
        try alice.sendFrame(picture(0x41, 2_000))
        let next = await eventually(within: 10) { atBob.frames.last?.keyframe == false }
        XCTAssertTrue(next)
        XCTAssertEqual(atBob.frames.last?.afterLoss, false)
        let last = try XCTUnwrap(atBob.frames.last)
        XCTAssertEqual(last.codec, .h264)
        let uptime = DispatchTime.now().uptimeNanoseconds
        XCTAssertTrue(last.arrivedUptimeNs <= uptime && uptime - last.arrivedUptimeNs < 5_000_000_000)
        XCTAssertTrue(last.showAtUptimeNs >= last.arrivedUptimeNs
            && last.showAtUptimeNs - last.arrivedUptimeNs <= 3_000_000_000)

        let wanted = atAlice.keyframesWanted
        try bob.requestKeyframe()
        let asked = await eventually(within: 10) { atAlice.keyframesWanted > wanted }
        XCTAssertTrue(asked)
        XCTAssertEqual(bob.counters.keyframesAsked, 1)
        XCTAssertEqual(bob.counters.framesReceived, UInt64(atBob.frames.count))
        XCTAssertGreaterThan(bob.counters.packetsReceived, 60)
    }

    /// The rate starts low, and a keyframe with nowhere to take its parameter
    /// sets from is refused rather than sent for nothing.
    func testTheBitRateIsSaidAndAKeyframeNeedsItsParameterSets() async throws {
        let pair = try await call(alice: VideoOptions(), bob: VideoOptions())
        defer { pair.close() }
        let alice = try await started(pair.aliceCall, pair.aliceVideo)
        let atAlice = Pictures()
        alice.setReceiver(atAlice)
        let first = await eventually(within: 10) { atAlice.keyframesWanted > 0 }
        XCTAssertTrue(first, "the first keyframe is asked for with no datagram")
        try alice.adaptBitRate(upTo: 900_000)
        let said = await eventually(within: 10) { !atAlice.bitRates.isEmpty }
        XCTAssertTrue(said)
        XCTAssertEqual(atAlice.bitRates.first, 300_000)
        XCTAssertThrowsError(try alice.sendFrame(picture(0x65, 100))) {
            XCTAssertEqual(($0 as? SipralError)?.status, .invalidArgument)
        }
        try alice.sendFrame(keyframe(100))
        try alice.sendFrame(picture(0x65, 100))

        // more than two seconds of the rate: the frame is gone, and a
        // keyframe is wanted in its place
        let wanted = atAlice.keyframesWanted
        var refused: SipralStatus?
        for _ in 0..<40 where refused == nil {
            do { try alice.sendFrame(keyframe(30_000)) } catch { refused = (error as? SipralError)?.status }
        }
        XCTAssertEqual(refused, .exhausted)
        let again = await eventually(within: 10) { atAlice.keyframesWanted > wanted }
        XCTAssertTrue(again)
    }

    /// Seen before it is answered, and answered with the same video.
    func testACallRungWithVideoKeepsIt() async throws {
        let alice = try SipralStack(audio: .application, bindHost: "127.0.0.1")
        let bob = try SipralStack(audio: .application, bindHost: "127.0.0.1")
        defer { alice.close(); bob.close() }
        let account = try alice.addAccount(aor: "sip:alice@sipral.invalid", registrarAddress: bob.bindAddress)
        _ = try bob.addAccount(aor: "sip:bob@sipral.invalid", registrarAddress: alice.bindAddress)
        let bobEvents = Recorder(bob.events())
        let placed = try alice.placeCall(
            account: account, target: "sip:bob@\(bob.bindAddress)", video: VideoOptions()
        )
        defer { placed.close() }
        let placedVideo = Recorder(placed.videoEvents())
        let arrived = await bobEvents.first(within: 10) { $0.kind == .incomingCall }
        let taken = try bob.takeIncomingCall(try XCTUnwrap(arrived))
        defer { taken.close() }
        let takenVideo = Recorder(taken.videoEvents())
        try taken.ringMedia(video: VideoOptions())
        let sender = try await started(taken, takenVideo)
        XCTAssertNotEqual(try taken.state, .confirmed)
        let sockets = bob.debugVideoDescriptors
        try taken.answer(video: VideoOptions())
        let up = await eventually(within: 10) { (try? taken.state) == .confirmed }
        XCTAssertTrue(up)
        XCTAssertEqual(bob.debugVideoDescriptors, sockets, "the answer opened another socket")
        let atAlice = Pictures()
        try await started(placed, placedVideo).setReceiver(atAlice)
        try await crosses(3_000, from: taken.video ?? sender, to: atAlice)
    }

    func testVideoIsRefusedByAnEndThatTakesNone() async throws {
        let pair = try await call(alice: VideoOptions(), bob: nil)
        defer { pair.close() }
        XCTAssertTrue(pair.offered)
        let refused = await pair.aliceVideo.first(within: 10) { $0.change == .refused }
        XCTAssertNotNil(refused, "\(pair.aliceVideo.elements)")
        XCTAssertNil(pair.aliceCall.video)
        XCTAssertNil(pair.bobCall.video)
        XCTAssertEqual(pair.alice.debugVideoSockets, 1, "the offer stands, and its socket with it")
        try pair.aliceCall.removeVideo()
        let closed = await eventually(within: 10) { pair.alice.debugVideoSockets == 0 }
        XCTAssertTrue(closed)
    }

    /// Added by one end, taken by the other, a camera off and on, and gone
    /// again with the audio still up; then once more on a fresh socket.
    func testVideoJoinsACallAndLeavesItTwice() async throws {
        let pair = try await call(alice: nil, bob: nil)
        defer { pair.close() }
        XCTAssertFalse(pair.offered)
        XCTAssertEqual(pair.alice.debugVideoSockets, 0)

        for round in 0..<2 {
            let aliceSeen = pair.aliceVideo.elements.count
            let bobSeen = pair.bobVideo.elements.count
            try pair.aliceCall.addVideo()
            let offered = await pair.bobVideo.first(within: 10, after: bobSeen) { $0.change == .offered }
            XCTAssertNotNil(offered, "round \(round): \(pair.bobVideo.elements)")
            // the first offer is refused until this end offers its own back
            let answered = await eventually(within: 10) { (try? pair.bobCall.addVideo()) != nil }
            XCTAssertTrue(answered, "round \(round)")
            let alice = try await started(pair.aliceCall, pair.aliceVideo, after: aliceSeen)
            let bob = try await started(pair.bobCall, pair.bobVideo, after: bobSeen)
            let atBob = Pictures()
            bob.setReceiver(atBob)
            try await crosses(3_000, from: alice, to: atBob)

            try pair.aliceCall.setVideoDirection(.recvOnly)
            let off = await eventually(within: 10) { (try? alice.info().sending) == false }
            XCTAssertTrue(off)
            XCTAssertThrowsError(try alice.sendFrame(keyframe(10))) {
                XCTAssertEqual(($0 as? SipralError)?.status, .wrongState)
            }
            let seen = await eventually(within: 10) { (try? bob.info().direction) == .sendOnly }
            XCTAssertTrue(seen)
            try pair.aliceCall.setVideoDirection(.sendRecv)
            let on = await eventually(within: 10) { (try? alice.info().sending) == true }
            XCTAssertTrue(on)
            try await crosses(500, from: alice, to: atBob)

            let descriptors = [pair.alice, pair.bob].flatMap(\.debugVideoDescriptors)
            XCTAssertTrue(descriptors.count >= 4 && descriptors.allSatisfy(isOpen))
            try pair.aliceCall.removeVideo()
            for (call, events, skipped) in [
                (pair.aliceCall, pair.aliceVideo, aliceSeen), (pair.bobCall, pair.bobVideo, bobSeen),
            ] {
                let ended = await events.first(within: 10, after: skipped) { $0.change == .ended }
                XCTAssertNotNil(ended, "round \(round): \(events.elements)")
                XCTAssertNil(call.video)
            }
            let closed = await eventually(within: 10) {
                pair.alice.debugVideoSockets == 0 && pair.bob.debugVideoSockets == 0
            }
            XCTAssertTrue(closed, "round \(round)")
            XCTAssertThrowsError(try alice.info())
            XCTAssertThrowsError(try alice.sendFrame(keyframe(10)))
            XCTAssertEqual(try pair.aliceCall.state, .confirmed)
        }
    }

    func testVideoFollowsItsCallToOtherSockets() async throws {
        let pair = try await call(alice: VideoOptions(), bob: VideoOptions())
        defer { pair.close() }
        let alice = try await started(pair.aliceCall, pair.aliceVideo)
        let bob = try await started(pair.bobCall, pair.bobVideo)
        let atAlice = Pictures()
        let atBob = Pictures()
        alice.setReceiver(atAlice)
        bob.setReceiver(atBob)
        try await crosses(3_000, from: alice, to: atBob)

        let before = pair.alice.debugVideoDescriptors
        try pair.aliceCall.moveMedia()
        let moved = await eventually(within: 10) { pair.alice.debugVideoSockets == 1 }
        XCTAssertTrue(moved)
        XCTAssertNotEqual(pair.alice.debugVideoDescriptors, before)
        XCTAssertTrue(pair.aliceCall.video === alice)
        // bob sends to the old address until it has read the re-INVITE
        let arrived = await eventually(within: 10) {
            _ = try? bob.sendFrame(keyframe(3_000))
            try? await Task.sleep(nanoseconds: 50_000_000)
            return !atAlice.frames.isEmpty
        }
        XCTAssertTrue(arrived)
        try await crosses(3_000, from: alice, to: atBob)
    }

    func testAHangUpAndAClosedStackLeaveNoSocketBehind() async throws {
        let pair = try await call(alice: VideoOptions(), bob: VideoOptions())
        let alice = try await started(pair.aliceCall, pair.aliceVideo)
        _ = try await started(pair.bobCall, pair.bobVideo)
        let descriptors = pair.alice.debugVideoDescriptors
        try pair.aliceCall.hangup()
        let over = await pair.bobVideo.finished(within: 10)
        XCTAssertTrue(over)
        XCTAssertNil(pair.bobCall.video)
        pair.aliceCall.close()
        let closed = await eventually(within: 10) { pair.alice.debugVideoSockets == 0 }
        XCTAssertTrue(closed)
        let shut = await eventually(within: 10) { !descriptors.contains(where: isOpen) }
        XCTAssertTrue(shut)
        XCTAssertThrowsError(try alice.requestKeyframe())
        // bob's call was never closed: its stack does it
        let left = pair.bob.debugVideoDescriptors
        XCTAssertEqual(left.count, 2)
        pair.alice.close()
        pair.bob.close()
        let gone = await eventually(within: 10) { !left.contains(where: isOpen) }
        XCTAssertTrue(gone)
    }

    func testAnRtpRangeGivesVideoAnEvenPortAndGetsItBack() async throws {
        let stack = try SipralStack(audio: .application, bindHost: "127.0.0.1", rtpPortMin: 42_610, rtpPortMax: 42_619)
        defer { stack.close() }
        for _ in 0..<12 {
            let pair = try stack.openVideoSockets(host: "127.0.0.1", port: 0)
            let port = UDPSocket.parse(pair.localAddress).port
            XCTAssertTrue((42_610...42_618).contains(port) && port % 2 == 0, "\(port)")
            stack.retireVideoSockets(pair)
        }
    }

    func testOptionsThatNameNoCodecAreRefusedAndLeaveNoSocket() async throws {
        let stack = try SipralStack(audio: .application, bindHost: "127.0.0.1")
        defer { stack.close() }
        let account = try stack.addAccount(aor: "sip:a@sipral.invalid", registrarAddress: "127.0.0.1:9")
        XCTAssertThrowsError(
            try stack.placeCall(account: account, target: "sip:b@127.0.0.1:9", video: VideoOptions(codecs: "MJPEG"))
        ) { XCTAssertEqual(($0 as? SipralError)?.status, .notSupported) }
        XCTAssertEqual(stack.debugVideoSockets, 0)
    }
}
