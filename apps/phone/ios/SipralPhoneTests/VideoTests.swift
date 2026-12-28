// SPDX-License-Identifier: AGPL-3.0-only OR LicenseRef-Sipral-Commercial
// Copyright (c) 2026 Sipral

import CoreMedia
import CoreVideo
import Sipral
import XCTest
@testable import SipralPhone

/// The two forms of H.264, the size encoded for a far end, a picture through
/// the encoder and the decoder, and the video of a call as the person and the
/// far end drive it.
final class VideoTests: XCTestCase {
    func testAStreamIsCutAtItsStartCodes() {
        let stream: [UInt8] = [0, 0, 0, 1, 0x67, 1, 0, 2, 0, 0, 1, 0x68, 3, 0, 0, 0, 1, 0x65, 0, 0, 3, 1, 9, 0, 0]
        XCTAssertEqual(H264.units(of: stream).map(Array.init), [[0x67, 1, 0, 2], [0x68, 3], [0x65, 0, 0, 3, 1, 9]])
        XCTAssertEqual(H264.units(of: stream).map(H264.kind), [7, 8, 5])
        XCTAssertTrue(H264.units(of: []).isEmpty)
        XCTAssertTrue(H264.units(of: [1, 2, 3]).isEmpty)
        XCTAssertTrue(H264.units(of: [0, 0, 1]).isEmpty)
        XCTAssertEqual(H264.lengthPrefixed([[7, 8], [9]] as [[UInt8]]), [0, 0, 0, 2, 7, 8, 0, 0, 0, 1, 9])
        XCTAssertNil(H264.format(sps: [], pps: [0x68, 1]))
        XCTAssertNil(H264.format(sps: [0x67], pps: [0x68]))
    }

    /// Table A-1: macroblocks in a frame and in a second.
    func testNoLevelIsAskedForMoreThanItDecodes() {
        let table: [(level: UInt32, frame: Int32, second: Int32, bits: Int)] = [
            (9, 99, 1_485, 128_000), (10, 99, 1_485, 64_000), (11, 396, 3_000, 192_000), (12, 396, 6_000, 384_000),
            (13, 396, 11_880, 768_000), (20, 396, 11_880, 2_000_000), (21, 792, 19_800, 4_000_000),
            (22, 1_620, 20_250, 4_000_000), (30, 1_620, 40_500, 10_000_000), (31, 3_600, 108_000, 14_000_000),
        ]
        for row in table {
            let limits = PictureLimits(level: row.level)
            for (width, height) in [(Int32(480), Int32(640)), (640, 480), (1920, 1080)] {
                let size = limits.size(width: width, height: height)
                let macroblocks = ((size.width + 15) / 16) * ((size.height + 15) / 16)
                XCTAssertLessThanOrEqual(macroblocks, row.frame, "level \(row.level)")
                XCTAssertLessThanOrEqual(macroblocks * limits.framesPerSecond, row.second, "level \(row.level)")
                XCTAssertTrue(size.width % 2 == 0 && size.height % 2 == 0)
            }
            XCTAssertLessThanOrEqual(limits.bitsPerSecond, row.bits)
        }
        XCTAssertTrue(PictureLimits(level: 31).size(width: 480, height: 640) == (480, 640))
        XCTAssertTrue(PictureLimits(level: 13).size(width: 480, height: 640) == (240, 320))
        XCTAssertTrue(PictureLimits(level: 31).size(width: 100, height: 60) == (100, 60), "nothing is scaled up")
    }

    private final class Frames: @unchecked Sendable {
        private let lock = NSLock()
        private var _frames: [VideoEncoder.Frame] = []
        var all: [VideoEncoder.Frame] { lock.withLock { _frames } }
        func add(_ frame: VideoEncoder.Frame) { lock.withLock { _frames.append(frame) } }
    }

    @MainActor
    private func eventually(_ done: () -> Bool) async -> Bool {
        let deadline = Date().addingTimeInterval(20)
        while !done() {
            if Date() > deadline { return false }
            try? await Task.sleep(nanoseconds: 10_000_000)
        }
        return true
    }

    /// The drawn picture through both codecs, as a far end that echoes would
    /// bring it back: scaled for level 1.3, keyframes when asked, and a
    /// decoder that comes back after a frame it could not read.
    @MainActor
    func testAPictureSurvivesTheEncoderAndTheDecoder() async throws {
        let frames = Frames()
        let encoder = VideoEncoder(limits: PictureLimits(level: 13), note: { _ in }) { frames.add($0) }
        let source = SyntheticSource()
        source.start { encoder.encode($0, at: $1) }
        let some = await eventually { frames.all.count >= 5 }
        XCTAssertTrue(some, "nothing was encoded")
        XCTAssertTrue(frames.all[0].keyframe)
        XCTAssertGreaterThan(frames.all[0].capturedNs, 0)
        let before = frames.all.count
        encoder.forceKeyframe()
        let asked = await eventually { frames.all.dropFirst(before).contains(where: \.keyframe) }
        XCTAssertTrue(asked, "no keyframe came when asked")
        source.stop()
        encoder.close()
        let all = frames.all

        let decoder = VideoDecoder(note: { _ in })
        var decoded = 0
        for frame in all {
            let stream = Self.stream(frame.data)
            if frame.keyframe {
                XCTAssertEqual(H264.units(of: stream).prefix(2).map(H264.kind), [H264.sps, H264.pps])
            }
            guard case .picture(let picture) = decoder.decode(stream, timestamp: 0) else {
                XCTFail("frame \(decoded) not decoded")
                continue
            }
            decoded += 1
            XCTAssertEqual(CVPixelBufferGetWidth(picture), 240)
            XCTAssertEqual(CVPixelBufferGetHeight(picture), 320)
        }
        XCTAssertEqual(decoded, all.count)

        // parameter sets that arrived apart from the frames serve as well
        let units = H264.units(of: Self.stream(try XCTUnwrap(all.first).data))
        func stream(_ units: ArraySlice<ArraySlice<UInt8>>) -> [UInt8] { units.flatMap { [0, 0, 1] + $0 } }
        let apart = VideoDecoder(note: { _ in })
        guard case .failed = apart.decode(stream(units[2...]), timestamp: 0) else {
            return XCTFail("a picture decoded with no parameter sets")
        }
        apart.prime(stream(units[..<2]))
        guard case .picture = apart.decode(stream(units[2...]), timestamp: 0) else {
            return XCTFail("the parameter sets given apart were not used")
        }
    }

    /// What Sipral hands a decoder for what an encoder gave it.
    private static func stream(_ prefixed: [UInt8]) -> [UInt8] {
        var stream: [UInt8] = []
        var at = 0
        while at + 4 <= prefixed.count {
            let length = prefixed[at..<at + 4].reduce(0) { $0 << 8 | Int($1) }
            stream += [0, 0, 0, 1] + prefixed[(at + 4)..<(at + 4 + length)]
            at += 4 + length
        }
        return stream
    }

    // MARK: - encoded frames waiting for their time

    private static let ms = UInt64(1_000_000)

    /// Frames that come in a burst, each to be shown much later: all of them
    /// wait, and each comes out in its turn, shortly before its time.
    func testABurstWaitsEncodedAndComesOutInTime() {
        let ms = Self.ms
        var queue = FrameQueue<Int>()
        for frame in 0..<20 {
            XCTAssertEqual(queue.add(frame, keyframe: frame == 0, showAt: UInt64(700 + frame * 33) * ms), 0)
        }
        XCTAssertFalse(queue.awaitsKeyframe)
        XCTAssertEqual(queue.nextAt, 660 * ms)
        XCTAssertNil(queue.due(at: 659 * ms))
        for frame in 0..<20 {
            XCTAssertEqual(queue.due(at: UInt64(660 + frame * 33) * ms), frame)
            XCTAssertNil(queue.due(at: UInt64(660 + frame * 33) * ms), "one at a time")
        }
        XCTAssertNil(queue.nextAt)

        XCTAssertEqual(queue.add(20, keyframe: false, showAt: 0), 0)
        XCTAssertEqual(queue.due(at: 0), 20, "one with no time of its own goes at once")
    }

    /// Whatever has to be dropped, a frame never comes out without the one it
    /// refers to, and the queue says that a keyframe is needed.
    func testNoFrameIsDroppedWithoutAKeyframeWanted() {
        let far = 60_000 * Self.ms
        var queue = FrameQueue<Int>()
        XCTAssertTrue(queue.awaitsKeyframe)
        XCTAssertEqual(queue.add(-1, keyframe: false, showAt: 0), 1, "nothing to refer to")
        XCTAssertNil(queue.due(at: far))

        let most = FrameQueue<Int>.most
        for frame in 0..<most { XCTAssertEqual(queue.add(frame, keyframe: frame == 0, showAt: far), 0) }
        XCTAssertFalse(queue.awaitsKeyframe)
        XCTAssertEqual(queue.add(most, keyframe: false, showAt: far), 1)
        XCTAssertTrue(queue.awaitsKeyframe)
        XCTAssertEqual(queue.due(at: far), 0)
        XCTAssertEqual(queue.add(most + 1, keyframe: false, showAt: far), 1, "there is room, but a frame is missing")
        XCTAssertEqual(queue.add(100, keyframe: true, showAt: far), 0)
        XCTAssertFalse(queue.awaitsKeyframe)
        XCTAssertEqual(queue.count, most)
        XCTAssertEqual(queue.add(200, keyframe: true, showAt: far), most, "a keyframe needs none of those before it")
        XCTAssertEqual(queue.add(201, keyframe: false, showAt: far), 0)
        XCTAssertEqual([queue.due(at: far), queue.due(at: far), queue.due(at: far)], [200, 201, nil])
    }

    func testAFailedDecoderGoesOnFromTheNextKeyframe() {
        var queue = FrameQueue<Int>()
        for frame in 0..<6 { _ = queue.add(frame, keyframe: frame == 0 || frame == 4, showAt: 0) }
        XCTAssertEqual(queue.due(at: 0), 0)
        XCTAssertEqual(queue.restart(), 3)
        XCTAssertFalse(queue.awaitsKeyframe, "one is waiting already")
        XCTAssertEqual(queue.due(at: 0), 4)
        XCTAssertEqual(queue.restart(), 1)
        XCTAssertTrue(queue.awaitsKeyframe)
        XCTAssertEqual(queue.add(6, keyframe: false, showAt: 0), 1)

        _ = queue.add(7, keyframe: true, showAt: 0)
        XCTAssertEqual(queue.clear(), 1)
        XCTAssertTrue(queue.awaitsKeyframe)
    }

    // MARK: - the video of a call

    private final class FakeCall: VideoCall, @unchecked Sendable {
        var video: CallVideo?
        private let lock = NSLock()
        private var _log: [String] = []
        private var _refusal: SipralError?
        private var _refused = 0

        var log: [String] { lock.withLock { _log } }
        /// How often `refusal` was thrown.
        var refused: Int { lock.withLock { _refused } }
        var refusal: SipralError? {
            get { lock.withLock { _refusal } }
            set { lock.withLock { _refusal = newValue } }
        }

        private func say(_ words: String) throws {
            try lock.withLock {
                if let _refusal {
                    _refused += 1
                    throw _refusal
                }
                _log.append(words)
            }
        }

        func videoEvents() -> AsyncStream<CallVideoEvent> { AsyncStream { $0.finish() } }
        func addVideo(_ options: VideoOptions) throws { try say("add \(options.direction) \(options.codecs ?? "-")") }
        func removeVideo() throws { try say("remove") }
        func setVideoDirection(_ direction: SipralDirection) throws { try say("\(direction)") }
    }

    @MainActor
    private func control(_ call: FakeCall) -> (VideoControl, () -> [Bool]) {
        let control = VideoControl(call: call)
        var runs: [Bool] = []
        control.begin(drawn: true, note: { _ in }) { runs.append($0) }
        return (control, { runs })
    }

    /// `control` offers its video, and the offer has left.
    @MainActor
    private func offer(_ control: VideoControl, on call: FakeCall) async {
        let before = call.log.filter { $0.hasPrefix("add") }.count
        control.add()
        let left = await eventually { call.log.filter { $0.hasPrefix("add") }.count > before && !control.offerUnderWay }
        XCTAssertTrue(left)
        XCTAssertEqual(control.state, .asked)
    }

    /// The path of a running video is lost: nothing old stays on the screen,
    /// nothing is told over, and the video is not offered anew.
    @MainActor
    func testAVideoWhosePathIsLostStaysAndSaysSo() async throws {
        let call = FakeCall()
        let (control, runs) = control(call)
        await offer(control, on: call)
        control.handle(CallVideoEvent(change: .started))
        control.far.sizeChanged?(CGSize(width: 480, height: 640))
        XCTAssertNotNil(control.farSize)
        XCTAssertFalse(control.pathLost)

        control.handle(CallVideoEvent(change: .failed, fault: .ice))
        XCTAssertTrue(control.pathLost)
        XCTAssertEqual(control.state, .running)
        XCTAssertNil(control.farSize)
        XCTAssertNil(control.message)
        XCTAssertEqual(runs(), [true])
        control.tick()
        XCTAssertTrue(control.pathLost, "no word of another path")
        XCTAssertEqual(call.log, ["add sendRecv H264"])

        control.handle(CallVideoEvent(change: .pathFound))
        XCTAssertFalse(control.pathLost)
        XCTAssertEqual(control.state, .running)

        control.handle(CallVideoEvent(change: .failed, fault: .ice))
        control.handle(CallVideoEvent(change: .ended))
        XCTAssertFalse(control.pathLost)
        XCTAssertEqual(runs(), [true, false])
    }

    /// Any other fault ends the video, which the library takes out of the
    /// call itself; it can be offered again once that is answered.
    @MainActor
    func testAFailedVideoIsOverAndCanBeOfferedAgain() async throws {
        let call = FakeCall()
        let (control, runs) = control(call)
        await offer(control, on: call)
        control.handle(CallVideoEvent(change: .started))
        control.handle(CallVideoEvent(change: .failed, fault: .securityPolicy))
        XCTAssertEqual(control.state, .none)
        XCTAssertEqual(control.message, "The video stopped working. The call goes on without it.")
        XCTAssertEqual(runs(), [true, false])
        XCTAssertEqual(call.log, ["add sendRecv H264"], "nothing is left to remove")

        call.refusal = SipralError(status: .wrongState, message: "a change is in progress")
        control.add()
        _ = await eventually { call.refused > 0 }
        XCTAssertEqual(control.state, .asked)
        call.refusal = nil
        let again = await eventually { call.log.count == 2 && !control.offerUnderWay }
        XCTAssertTrue(again)
        XCTAssertNil(control.message)

        // gone before its button was pressed: no error to show
        control.handle(CallVideoEvent(change: .started))
        call.refusal = SipralError(status: .wrongState, message: "no video")
        control.remove()
        XCTAssertEqual(control.state, .none)
        XCTAssertNil(control.message)
    }

    @MainActor
    func testAnOfferTakenBackWhileItIsMadeIsRemoved() async throws {
        let call = FakeCall()
        let (control, _) = control(call)
        call.refusal = SipralError(status: .wrongState, message: "")
        control.add()
        _ = await eventually { call.refused > 0 }
        control.remove()
        call.refusal = nil
        let removed = await eventually { call.log == ["add sendRecv H264", "remove"] }
        XCTAssertTrue(removed, "\(call.log)")
        XCTAssertEqual(control.state, .none)
    }

    func testAnotherPathIsAskedForUntilThereIsOne() {
        let start = Date()
        var path = PathSearch()
        XCTAssertFalse(path.due(at: start))
        path.want(after: 4, now: start)
        XCTAssertFalse(path.due(at: start.addingTimeInterval(3)))
        XCTAssertTrue(path.due(at: start.addingTimeInterval(4)))
        XCTAssertFalse(path.begin(), "a new network has new sockets")
        XCTAssertFalse(path.due(at: start.addingTimeInterval(4)), "one request at a time")
        path.busy(now: start)
        XCTAssertTrue(path.due(at: start), "refused while another change was open: due again")
        _ = path.begin()
        path.want(after: 0, now: start)
        path.done(sent: true)
        XCTAssertTrue(path.due(at: start), "the network changed again while the request was made")
        _ = path.begin()
        path.done(sent: true)
        XCTAssertTrue(path.asked && !path.wanted)

        for _ in 0..<3 {
            XCTAssertTrue(path.settled(refused: true, again: 2, now: start))
            XCTAssertTrue(path.due(at: start.addingTimeInterval(2)))
            XCTAssertFalse(path.settled(refused: true, again: 2, now: start), "not a change of the path's")
            _ = path.begin()
            path.done(sent: true)
        }
        XCTAssertTrue(path.settled(refused: true, again: 2, now: start))
        XCTAssertFalse(path.wanted, "a far end that keeps refusing is left alone")
        path.done(sent: true)
        XCTAssertTrue(path.settled(refused: false, again: 2, now: start))
        path.found()
        XCTAssertFalse(path.asked)

        path.want(after: 0, lost: true, now: start)
        XCTAssertTrue(path.begin(), "a path lost on the same network keeps its sockets")
        path.done(sent: true)
        path.want(after: 10, lost: true, now: start)
        path.found()
        XCTAssertFalse(path.wanted, "found before it was time to ask again")
        path.want(after: 0, now: start)
        path.want(after: 4, lost: true, now: start)
        path.found()
        XCTAssertTrue(path.wanted, "a change of network is followed whatever the path")
    }

    @MainActor
    func testTheCameraAndTheBackgroundTellTheFarEnd() async throws {
        let call = FakeCall()
        let (control, runs) = control(call)
        await offer(control, on: call)
        XCTAssertEqual(call.log, ["add sendRecv H264"])
        control.handle(CallVideoEvent(change: .started))
        XCTAssertEqual(control.state, .running)
        XCTAssertEqual(runs(), [true])
        control.tick()
        XCTAssertEqual(call.log.count, 1, "nothing to say twice")

        control.setCamera(false)
        XCTAssertFalse(control.sendsPicture)
        control.scene(visible: false)
        control.scene(visible: true)
        XCTAssertEqual(call.log.dropFirst(), ["recvOnly"], "a camera that is off stays off")
        control.setCamera(true)
        control.scene(visible: false)
        control.scene(visible: true)
        XCTAssertEqual(call.log.dropFirst(2), ["sendRecv", "recvOnly", "sendRecv"])

        control.remove()
        XCTAssertEqual(call.log.last, "remove")
        XCTAssertEqual(control.state, .none)
        XCTAssertEqual(runs(), [true, false])
    }

    /// While the far end owes an answer nothing can be said; it is said at a
    /// later tick. One that keeps refusing is left alone.
    @MainActor
    func testWhatCouldNotBeSaidIsSaidAgain() async throws {
        let call = FakeCall()
        let (control, _) = control(call)
        control.offered(.sendRecv)
        control.handle(CallVideoEvent(change: .started))
        call.refusal = SipralError(status: .wrongState, message: "")
        control.setCamera(false)
        control.tick()
        XCTAssertEqual(call.log, [])
        call.refusal = nil
        control.tick()
        control.tick()
        XCTAssertEqual(call.log, ["recvOnly"])

        for _ in 0..<10 {
            control.changeRefused()
            control.tick()
        }
        XCTAssertEqual(call.log.count, 3)
    }

    @MainActor
    func testTheFarEndOffersRefusesAndFails() async throws {
        let call = FakeCall()
        let (control, runs) = control(call)
        control.offerStands = 0.05
        control.handle(CallVideoEvent(change: .offered))
        XCTAssertEqual(control.state, .offered)
        control.dismissOffer()
        XCTAssertEqual(control.state, .none)
        control.handle(CallVideoEvent(change: .offered))
        await offer(control, on: call)
        control.handle(CallVideoEvent(change: .refused))
        XCTAssertEqual(control.state, .none)
        XCTAssertEqual(control.message, "The other side did not take the video.")
        let back = await eventually { call.log == ["add sendRecv H264", "remove"] }
        XCTAssertTrue(back, "\(call.log)")

        await offer(control, on: call)
        XCTAssertNil(control.message)
        control.handle(CallVideoEvent(change: .failed))
        XCTAssertEqual(control.message, "The two sides have no video in common.")
        XCTAssertEqual(runs(), [], "a video that never ran is not told over")

        call.refusal = SipralError(status: .wrongState, message: "")
        control.add()
        _ = await eventually { control.message == "Video could not be added to this call." }
        XCTAssertEqual(control.state, .none)
    }

    /// A far end that refuses and offers its own: the person asked for video
    /// a moment ago, and has it.
    @MainActor
    func testARefusalFollowedByTheFarEndsOwnOfferIsVideo() async throws {
        let call = FakeCall()
        let (control, runs) = control(call)
        control.offerStands = 0.05
        await offer(control, on: call)
        control.handle(CallVideoEvent(change: .refused))
        control.handle(CallVideoEvent(change: .started))
        try await Task.sleep(nanoseconds: 200_000_000)
        XCTAssertEqual(control.state, .running)
        XCTAssertNil(control.message)
        XCTAssertEqual(call.log, ["add sendRecv H264"])
        XCTAssertEqual(runs(), [true])

        control.remove()
        control.offerStands = 60
        await offer(control, on: call)
        control.handle(CallVideoEvent(change: .refused))
        await offer(control, on: call)
        XCTAssertEqual(call.log.suffix(3), ["add sendRecv H264", "remove", "add sendRecv H264"],
                       "an offer that still stands is taken back before another")
    }

    func testTheLaunchScriptReadsTheVideo() {
        let script = LaunchScript(environment: [
            "SIPRAL_PHONE_VIDEO": "1", "SIPRAL_PHONE_CAMERA": "drawn", "SIPRAL_PHONE_VIDEO_AFTER": "4",
            "SIPRAL_PHONE_CAMERA_OFF_AFTER": "9", "SIPRAL_PHONE_NETWORK_AFTER": "12", "SIPRAL_PHONE_ICE": "1",
            "SIPRAL_PHONE_PATH_MTU": "9000", "SIPRAL_PHONE_SERVER": "192.0.2.1", "SIPRAL_PHONE_USER": "anna",
        ])
        XCTAssertEqual(script.networkAfter, 12)
        XCTAssertEqual(script.pathMtu, 9000)
        XCTAssertEqual(script.settings?.ice, true)
        XCTAssertEqual(script.video, .calls)
        XCTAssertTrue(script.drawsPicture)
        XCTAssertEqual(script.videoAfter, 4)
        XCTAssertEqual(script.cameraOffAfter, 9)
        XCTAssertNil(script.videoOffAfter)
        XCTAssertEqual(LaunchScript(environment: ["SIPRAL_PHONE_VIDEO": "accept"]).video, .accepted)
        XCTAssertEqual(LaunchScript(environment: [:]).video, .off)
        XCTAssertFalse(LaunchScript(environment: [:]).drawsPicture)
    }
}
