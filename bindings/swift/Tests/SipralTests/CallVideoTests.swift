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

    /// How both stacks are made; the STUN server is asked by both, the TURN
    /// server by alice alone.
    private struct Setup {
        var host = "127.0.0.1"
        var srtp: SipralSrtp?
        var ice: SipralIce?
        var stun: String?
        var turn: TurnServer?
        var pathMtu: UInt32 = 0

        /// ICE leaves loopback addresses out, so on another of this machine.
        /// An offer of two streams with their candidates is over the 1300
        /// bytes of an unknown path, and neither end takes TCP.
        static func ice(srtp: SipralSrtp? = nil) throws -> Setup {
            Setup(host: try hostAddress(), srtp: srtp, ice: .required, pathMtu: 9000)
        }
    }

    /// A call that is up both ways, with video as each end asks for it.
    private func call(
        alice wanted: VideoOptions?, bob taken: VideoOptions?, _ setup: Setup = Setup()
    ) async throws -> Pair {
        let alice = try SipralStack(
            audio: .application, bindHost: setup.host, srtp: setup.srtp, ice: setup.ice, stunServer: setup.stun,
            turn: setup.turn, pathMtu: setup.pathMtu
        )
        let bob = try SipralStack(
            audio: .application, bindHost: setup.host, srtp: setup.srtp, ice: setup.ice, stunServer: setup.stun,
            pathMtu: setup.pathMtu
        )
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
        XCTAssertTrue(arrived, "no frame arrived: \(counted(sender))")
        let frame = try XCTUnwrap(pictures.frames.last)
        XCTAssertTrue(frame.keyframe)
        XCTAssertEqual(Array(frame.data.prefix(8)), [0, 0, 0, 1, 0x67, 0x42, 0xe0, 0x1f])
        XCTAssertGreaterThan(frame.data.count, size)
    }

    private func counted(_ video: CallVideo) -> String { "\(String(describing: try? video.statistics())) " }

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
        let held = await eventually(within: 10) { ((try? alice.statistics())?.packetsSent ?? 0) > 60 }
        XCTAssertTrue(held, counted(alice))
        bob.setReceiver(atBob)
        let arrived = await eventually(within: 10) { atBob.frames.contains { $0.data.count > 90_000 } }
        XCTAssertTrue(arrived, counted(alice) + counted(bob))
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
        let sent = try alice.statistics()
        let received = try bob.statistics()
        XCTAssertEqual(sent.framesSent, 2)
        XCTAssertEqual(sent.keyframesSent, 1)
        XCTAssertGreaterThan(sent.bytesSent, 92_000)
        XCTAssertGreaterThanOrEqual(sent.keyframesRequested, UInt64(atAlice.keyframesWanted))
        XCTAssertEqual(received.framesReceived, UInt64(atBob.frames.count))
        XCTAssertEqual(received.packetsReceived, sent.packetsSent)
        XCTAssertEqual(received.packetsLost, 0)
        XCTAssertEqual(received.framesDropped, 0)
        XCTAssertGreaterThanOrEqual(received.keyframesNeeded, 1)

        // what it counted is still there to be read once the video ended
        try pair.aliceCall.removeVideo()
        let ended = await eventually(within: 10) { pair.aliceCall.video == nil }
        XCTAssertTrue(ended)
        XCTAssertThrowsError(try alice.info())
        XCTAssertEqual(try alice.statistics().framesSent, 2)
    }

    /// Over ICE a video has a path of its own to find, and keys of its own
    /// with DTLS-SRTP; a restart looks for another on the same socket, a call
    /// that moves takes it to new ones, and a stack closed during the call
    /// says so and leaves nothing open.
    func testVideoOverIceFollowsItsCallThroughARestartAMoveAndAClosedStack() async throws {
        for srtp in [nil, SipralSrtp.dtlsRequired] {
            let pair = try await call(alice: VideoOptions(), bob: VideoOptions(), .ice(srtp: srtp))
            defer { pair.close() }
            let alice = try await started(pair.aliceCall, pair.aliceVideo)
            let bob = try await started(pair.bobCall, pair.bobVideo)
            let atAlice = Pictures()
            let atBob = Pictures()
            alice.setReceiver(atAlice)
            bob.setReceiver(atBob)
            let ready = await eventually(within: 10) { atAlice.keyframesWanted > 0 && atBob.keyframesWanted > 0 }
            XCTAssertTrue(ready, "the encoders were never told to start")
            for video in [alice, bob] {
                XCTAssertTrue(try video.info().sending)
                XCTAssertEqual(try video.info().encrypted, srtp != nil)
            }
            try await crosses(3_000, from: alice, to: atBob)
            try await crosses(3_000, from: bob, to: atAlice)

            let first = pair.alice.debugVideoDescriptors
            let events = Recorder(pair.aliceCall.events())
            try pair.aliceCall.restartIce()
            let again = await events.first(within: 10) { $0.kind == .mediaPathChosen }
            XCTAssertNotNil(again, "the restart chose no path")
            XCTAssertEqual(pair.alice.debugVideoDescriptors, first)
            XCTAssertTrue(pair.aliceCall.video === alice)
            try await crosses(3_000, from: alice, to: atBob)
            try await crosses(3_000, from: bob, to: atAlice)

            let port = try XCTUnwrap(first.first.map(boundPort))
            let address = pair.aliceCall.mediaAddress
            let moving = Recorder(pair.aliceCall.events())
            try pair.aliceCall.moveMedia()
            let moved = await moving.first(within: 10) { $0.kind == .mediaPathChosen }
            XCTAssertNotNil(moved, "no path from the new socket")
            XCTAssertNotEqual(pair.aliceCall.mediaAddress, address)
            let left = await eventually(within: 10) { pair.alice.debugVideoSockets == 1 }
            XCTAssertTrue(left, "the video's first sockets stayed open")
            let sockets = pair.alice.debugVideoDescriptors
            XCTAssertNotEqual(sockets.first.map(boundPort), port)
            XCTAssertTrue(pair.aliceCall.video === alice)
            try await crosses(3_000, from: alice, to: atBob)
            try await crosses(3_000, from: bob, to: atAlice)

            pair.alice.close()
            XCTAssertFalse(sockets.contains(where: isOpen))
            let told = await pair.bobVideo.finished(within: 10)
            XCTAssertTrue(told)
            pair.bobCall.close()
            let closed = await eventually(within: 10) { pair.bob.debugVideoSockets == 0 }
            XCTAssertTrue(closed)
        }
    }

    /// Consent lapses thirty seconds after the far end's last answer (RFC
    /// 7675 §5.1): the video stays, sending nothing, until a restart finds the
    /// far end again.
    func testAVideoWhosePathIsLostIsFoundAgainByARestart() async throws {
        let pair = try await call(alice: VideoOptions(codecs: "H264"), bob: VideoOptions(), .ice())
        defer { pair.close() }
        let alice = try await started(pair.aliceCall, pair.aliceVideo)
        let bob = try await started(pair.bobCall, pair.bobVideo)
        let atAlice = Pictures()
        let atBob = Pictures()
        alice.setReceiver(atAlice)
        bob.setReceiver(atBob)
        let ready = await eventually(within: 10) { atAlice.keyframesWanted > 0 }
        XCTAssertTrue(ready)
        try await crosses(3_000, from: alice, to: atBob)

        bob.queue.suspend()
        let lost = await pair.aliceVideo.first(within: 45) { $0.change == .failed }
        bob.queue.resume()
        XCTAssertEqual(lost?.fault, .ice)
        XCTAssertTrue(pair.aliceCall.video === alice)
        XCTAssertFalse(try alice.info().sending)
        XCTAssertEqual(pair.alice.debugVideoSockets, 1)
        XCTAssertThrowsError(try alice.sendFrame(keyframe(10)))

        let wanted = atAlice.keyframesWanted
        try pair.aliceCall.restartIce()
        let found = await pair.aliceVideo.first(within: 15) { $0.change == .pathFound }
        XCTAssertNotNil(found, "nobody said that the path is back")
        XCTAssertTrue(pair.aliceCall.video === alice)
        let asked = await eventually(within: 15) { atAlice.keyframesWanted > wanted }
        XCTAssertTrue(asked, "no keyframe was asked for on the path found")
        XCTAssertTrue(try alice.info().sending)
        try await crosses(3_000, from: alice, to: atBob)
    }

    /// Both sockets are mapped and relayed before the INVITE, and the end of
    /// the video's relay is seen through a nonce the server no longer takes.
    func testAVideosRelayIsOfferedAndGivenBackFromItsOwnSocket() async throws {
        #if !canImport(CryptoKit)
        throw XCTSkip("the fake TURN server signs its answers with CryptoKit")
        #else
        var setup = try Setup.ice()
        let password = "turn-secret-\(UInt32.random(in: 100_000...999_999))"
        let stun = try FakeStunServer(
            host: setup.host, publicHost: setup.host, credential: ("alice-turn", password),
            nextNonce: "fedcba9876543210"
        )
        defer { stun.stop() }
        stun.open = true
        setup.stun = stun.address
        setup.turn = TurnServer(address: stun.address, username: "alice-turn", password: password)
        let pair = try await call(alice: VideoOptions(codecs: "H264"), bob: VideoOptions(), setup)
        defer { pair.close() }
        let alice = try await started(pair.aliceCall, pair.aliceVideo)
        _ = try await started(pair.bobCall, pair.bobVideo)
        let atAlice = Pictures()
        let atBob = Pictures()
        alice.setReceiver(atAlice)
        pair.bobCall.video?.setReceiver(atBob)
        let ready = await eventually(within: 10) { atAlice.keyframesWanted > 0 }
        XCTAssertTrue(ready)
        try await crosses(3_000, from: alice, to: atBob)

        let port = try XCTUnwrap(pair.alice.debugVideoDescriptors.first.map(boundPort))
        let relayed = stun.requests.filter { $0.method == 0x0003 && $0.attributes[0x0006] != nil }
        XCTAssertEqual(relayed.count, 2, "one relay for each socket")
        XCTAssertTrue(relayed.contains { UDPSocket.parse($0.from).port == port })

        let audio = UDPSocket.parse(pair.aliceCall.mediaAddress).port
        let events = Recorder(pair.aliceCall.events())
        try pair.aliceCall.moveMedia()
        let path = await events.first(within: 10) { $0.kind == .mediaPathChosen }
        XCTAssertNotNil(path, "no path from the new sockets")
        let left = await eventually(within: 10) { pair.alice.debugVideoSockets == 1 && stun.releases.count == 4 }
        XCTAssertTrue(left, "the relays left behind: \(stun.releases)")
        XCTAssertEqual(stun.releases.sorted(), [audio, audio, port, port].sorted())
        try await crosses(3_000, from: alice, to: atBob)

        let next = try XCTUnwrap(pair.alice.debugVideoDescriptors.first.map(boundPort))
        try pair.aliceCall.removeVideo()
        let gone = await eventually(within: 10) { pair.alice.debugVideoSockets == 0 }
        XCTAssertTrue(gone)
        XCTAssertEqual(Array(stun.releases.dropFirst(4)), [next, next], "refused once, and asked again under the new nonce")
        #endif
    }

    /// A video under other keys ends and starts in one round: it keeps its
    /// socket.
    func testAVideoThatStartsAgainAtOnceKeepsItsSocket() async throws {
        let pair = try await call(alice: VideoOptions(), bob: VideoOptions())
        defer { pair.close() }
        let before = try await started(pair.aliceCall, pair.aliceVideo)
        let bob = try await started(pair.bobCall, pair.bobVideo)
        let sockets = pair.alice.debugVideoDescriptors
        pair.aliceCall.deliver(CallVideoEvent(change: .ended))
        pair.aliceCall.deliver(CallVideoEvent(change: .started))
        pair.aliceCall.videoSettled()
        let alice = try XCTUnwrap(pair.aliceCall.video)
        XCTAssertFalse(alice === before)
        XCTAssertEqual(pair.alice.debugVideoDescriptors, sockets)
        let atBob = Pictures()
        bob.setReceiver(atBob)
        try await crosses(3_000, from: alice, to: atBob)
    }

    /// Which port a socket is on, from its descriptor.
    private func boundPort(_ fd: Int32) -> UInt16 {
        var name = sockaddr_in()
        var length = socklen_t(MemoryLayout<sockaddr_in>.size)
        _ = withUnsafeMutablePointer(to: &name) {
            $0.withMemoryRebound(to: sockaddr.self, capacity: 1) { getsockname(fd, $0, &length) }
        }
        return UInt16(bigEndian: name.sin_port)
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
