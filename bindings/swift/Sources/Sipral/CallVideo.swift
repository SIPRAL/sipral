// SPDX-License-Identifier: AGPL-3.0-only OR LicenseRef-Sipral-Commercial
// Copyright (c) 2026 Sipral

import CSipral
import Dispatch

/// What a call's video may be, for `SipralStack.placeCall(video:)`,
/// `Call.answer(video:)` and `Call.addVideo(_:)`.
public struct VideoOptions: Sendable, Equatable {
    /// `H264`, `VP8` or both, most preferred first; `nil` for both in that
    /// order. Name only what the application encodes and decodes.
    public var codecs: String?
    /// The H.264 `profile-level-id`; zero for constrained baseline at level
    /// 3.1.
    public var h264ProfileLevelId: UInt32
    /// How the application's encoder writes a frame: `.lengthPrefixed` for
    /// VideoToolbox.
    public var h264Input: SipralH264Input
    /// `.recvOnly` shows the far end's picture with this end's camera off.
    public var direction: SipralDirection
    /// Where the video socket is bound; `nil` for the call's media host.
    public var host: String?
    /// Its port, with RTCP on the one after; zero for any free pair.
    public var port: UInt16

    public init(
        codecs: String? = nil, h264ProfileLevelId: UInt32 = 0, h264Input: SipralH264Input = .lengthPrefixed,
        direction: SipralDirection = .sendRecv, host: String? = nil, port: UInt16 = 0
    ) {
        self.codecs = codecs
        self.h264ProfileLevelId = h264ProfileLevelId
        self.h264Input = h264Input
        self.direction = direction
        self.host = host
        self.port = port
    }

    /// Runs `body` with this as the C struct, for the socket at `address`.
    func withConfig<R>(at address: String, _ body: (sipral_video_config_t) throws -> R) rethrows -> R {
        try CStrings.with([address, codecs]) { parts in
            var config = sipral_video_config_t.sized()
            config.address = parts[0].pointer
            config.address_len = parts[0].count
            config.codecs = parts[1].pointer
            config.codecs_len = parts[1].count
            config.h264_profile_level_id = h264ProfileLevelId
            config.h264_input = h264Input.rawValue
            config.direction = direction.rawValue
            return try body(config)
        }
    }
}

/// What became of a call's video (`Call.videoEvents()`).
public struct CallVideoEvent: Sendable, Equatable {
    public let change: SipralVideoChange
    /// Why, for `.failed`.
    public let fault: SipralMediaFault

    public init(change: SipralVideoChange, fault: SipralMediaFault = .none) {
        self.change = change
        self.fault = fault
    }
}

/// What a call's video runs with now (`CallVideo.info()`).
public struct CallVideoInfo: Sendable, Equatable {
    public let codec: SipralVideoCodec
    /// Which way pictures may flow, as seen from here.
    public let direction: SipralDirection
    /// Whether frames are taken for sending: `false` while the call is held
    /// or this end's camera is off, and until the video has its keys (DTLS)
    /// and its path (ICE). `videoNeedsKeyframe` says when it may start.
    public let sending: Bool
    public let encrypted: Bool
    public let h264ProfileLevelId: UInt32
    /// The highest H.264 level to encode at, as a `level_idc` (31 for level
    /// 3.1, 9 for level 1b); zero for VP8.
    public let h264SendLevel: UInt32
    /// The most VP8 frames a second, and 16x16 macroblocks in one, that the
    /// far end decodes; zero for no limit said.
    public let vp8MaxFrameRate: UInt32
    public let vp8MaxMacroblocks: UInt32
    /// From the far end's last report; `nil` before one.
    public let roundTripUs: UInt64?

    init(_ raw: sipral_video_info_t) {
        codec = SipralVideoCodec(rawValue: raw.codec) ?? .unknown
        direction = SipralDirection(rawValue: raw.direction) ?? .unknown
        sending = raw.sending != 0
        encrypted = raw.encrypted != 0
        h264ProfileLevelId = raw.h264_profile_level_id
        h264SendLevel = raw.h264_send_level
        vp8MaxFrameRate = raw.vp8_max_frame_rate
        vp8MaxMacroblocks = raw.vp8_max_macroblocks
        roundTripUs = raw.has_round_trip != 0 ? raw.round_trip_us : nil
    }
}

/// One encoded frame for the application's decoder. H.264 is an Annex B
/// stream.
public struct VideoFrame: Sendable, Equatable {
    public let data: [UInt8]
    /// What it is encoded with, which may change from one frame to the next
    /// where the ends agreed several.
    public let codec: SipralVideoCodec
    /// Whether it decodes on its own.
    public let keyframe: Bool
    /// Its RTP timestamp, on the 90 kHz clock.
    public let timestamp: UInt32
    /// When its last packet arrived, on the clock of
    /// `DispatchTime.uptimeNanoseconds`, as `CallVideo.sendFrame` has it.
    public let arrivedUptimeNs: UInt64
    /// When to show it for the picture to match the sound, on the same clock;
    /// never before it arrived.
    public let showAtUptimeNs: UInt64
    /// Whether something was lost since the frame before it.
    public let afterLoss: Bool
}

/// What a call's video has counted since it started, whatever holds, moves
/// and changes of format came between (`CallVideo.statistics()`).
public struct CallVideoStatistics: Sendable, Equatable {
    /// RTP packets sent, and their bytes with headers and without what
    /// encryption adds.
    public let packetsSent: UInt64
    public let bytesSent: UInt64
    public let framesSent: UInt64
    public let keyframesSent: UInt64
    /// Times the encoder was asked for a keyframe.
    public let keyframesRequested: UInt64
    public let packetsReceived: UInt64
    /// Packets of the far end's that never came.
    public let packetsLost: UInt64
    /// Frames put together whole, and frames given up on.
    public let framesReceived: UInt64
    public let framesDropped: UInt64
    /// Times this end needed a keyframe of the far end's.
    public let keyframesNeeded: UInt64
    /// The interarrival jitter (RFC 3550 §6.4.1).
    public let jitterUs: UInt64
    /// Packets of this end's the far end counted lost; `nil` before its first
    /// report.
    public let farLost: UInt32?

    init(_ raw: sipral_video_stats_t) {
        packetsSent = raw.packets_sent
        bytesSent = raw.bytes_sent
        framesSent = raw.frames_sent
        keyframesSent = raw.keyframes_sent
        keyframesRequested = raw.keyframes_requested
        packetsReceived = raw.packets_received
        packetsLost = raw.packets_lost
        framesReceived = raw.frames_received
        framesDropped = raw.frames_dropped
        keyframesNeeded = raw.keyframes_needed
        jitterUs = raw.jitter_us
        farLost = raw.has_far_lost != 0 ? raw.far_lost : nil
    }
}

/// Takes what a call's video brings. Both are called on the video's own
/// queue, one at a time and in order; the packets behind them wait while they
/// run.
public protocol CallVideoReceiver: AnyObject, Sendable {
    func video(_ video: CallVideo, received frame: VideoFrame)
    /// The far end cannot go on without a keyframe: the encoder's next frame
    /// is to be one. Asked for at the start and after a hold too, and after a
    /// frame `sendFrame` had no room for.
    func videoNeedsKeyframe(_ video: CallVideo)
    /// The encoder is to aim for `bitRate`, in bits a second, from now on:
    /// what the way to the far end carries (`CallVideo.adaptBitRate`).
    func video(_ video: CallVideo, bitRate: Int)
}

/// A call's video socket and the port after it, for RTCP the ends did not
/// agree to multiplex. The descriptors close once nothing reads them.
final class VideoSockets: @unchecked Sendable {
    private let rtp: UDPSocket
    private let rtcp: UDPSocket
    /// The RTP socket as a STUN server saw it.
    let publicAddress: String?
    private let queue = DispatchQueue(label: "org.sipral.video.sockets")
    private var readers = 0
    private var closed = false

    init(rtp: UDPSocket, rtcp: UDPSocket, publicAddress: String?) {
        self.rtp = rtp
        self.rtcp = rtcp
        self.publicAddress = publicAddress
    }

    /// Where the video is offered, `host:port`.
    var localAddress: String { rtp.localAddress }

    /// The RTP socket, which STUN and the TURN server are spoken to from.
    var media: UDPSocket { rtp }

    var debugDescriptors: [Int32] { [rtp.fd, rtcp.fd] }

    /// A datagram that does not leave costs the far end every picture until
    /// the next keyframe, so a full socket is waited for.
    func send(_ payload: [UInt8], to destination: String, control: Bool) {
        queue.sync {
            guard !closed else { return }
            _ = (control ? rtcp : rtp).send(payload, to: destination, patienceMs: 20)
        }
    }

    /// The next datagram waiting; `gone` when the descriptor is beyond use.
    func receive(control: Bool) -> (datagram: (data: [UInt8], from: String)?, gone: Bool) {
        queue.sync {
            guard !closed else { return (nil, true) }
            let socket = control ? rtcp : rtp
            let datagram = socket.receive(capacity: 2048)
            return (datagram, datagram == nil && socket.failed)
        }
    }

    /// Calls `arrived` on `target` while either socket has something, until
    /// the sources are cancelled.
    func read(on target: DispatchQueue, _ arrived: @escaping (_ control: Bool) -> Void) -> [DispatchSourceRead] {
        queue.sync {
            guard !closed else { return [] }
            return [(rtp, false), (rtcp, true)].map { socket, control in
                readers += 1
                let source = DispatchSource.makeReadSource(fileDescriptor: socket.fd, queue: target)
                source.setEventHandler { arrived(control) }
                source.setCancelHandler { self.readerGone() }
                source.activate()
                return source
            }
        }
    }

    private func readerGone() {
        queue.sync {
            readers -= 1
            if closed { closeIfUnread() }
        }
    }

    func close() {
        queue.sync {
            guard !closed else { return }
            closed = true
            closeIfUnread()
        }
    }

    /// Called on `queue`.
    private func closeIfUnread() {
        guard readers == 0 else { return }
        rtp.close()
        rtcp.close()
    }
}

/// One call's running video: encoded frames in and out, and the datagrams of
/// its socket, on a queue of its own that never takes the stack's lock or the
/// audio's.
///
/// `Call` creates it when the video starts, as `call.video`, and closes it
/// when the video ends. The application owns the camera, the codec and the
/// screen: `sendFrame` takes what its encoder wrote, and `setReceiver(_:)`
/// says who takes what arrives. Every member may be called from any thread.
public final class CallVideo: @unchecked Sendable {
    public let handle: SipralHandle
    private let stack: SipralStack

    /// Guards everything below it but the buffers and the receiver's calls;
    /// `internal` for tests, which suspend it to cut the video's path.
    let queue = DispatchQueue(label: "org.sipral.video.pump", qos: .userInitiated)
    private var sockets: VideoSockets
    private var readers: [DispatchSourceRead] = []
    private let timer: DispatchSourceTimer
    private weak var receiver: CallVideoReceiver?

    private let stateQueue = DispatchQueue(label: "org.sipral.video.state")
    private var closed = false
    private var lastStatistics: (read: CallVideoStatistics, at: DispatchTime)?

    /// Used on `queue` alone.
    private var packetData = [UInt8](repeating: 0, count: CallVideo.packetBytes)
    private var packetDestination = [CChar](repeating: 0, count: Sipral.addressBytes)
    private var frameData = [UInt8](repeating: 0, count: 64 * 1024)
    private static let packetBytes = 1500

    init(stack: SipralStack, callHandle: SipralHandle, sockets: VideoSockets) throws {
        self.stack = stack
        self.sockets = sockets
        handle = try retryingBusy { try Sipral.callVideo(stack: stack.handle, call: callHandle) }
        timer = DispatchSource.makeTimerSource(queue: queue)
        timer.setEventHandler { [weak self] in self?.pump() }
        timer.schedule(deadline: .distantFuture)
        timer.activate()
        queue.async { [self] in
            guard !isClosed else { return }
            read()
            pump()
        }
    }

    // MARK: - reading it

    /// What the video has counted since it started. Once it ended, what it
    /// had counted at most a tenth of a second before.
    public func statistics() throws -> CallVideoStatistics {
        do {
            let read = CallVideoStatistics(try Sipral.videoStatistics(video: handle))
            stateQueue.sync { lastStatistics = (read, .now()) }
            return read
        } catch {
            guard let last = stateQueue.sync(execute: { lastStatistics }) else { throw error }
            return last.read
        }
    }

    private var isClosed: Bool { stateQueue.sync { closed } }

    public func info() throws -> CallVideoInfo {
        CallVideoInfo(try Sipral.videoInfo(video: handle))
    }

    /// The H.264 parameter sets the far end's description carried, as an
    /// Annex B stream for the decoder; empty when it sends them in its
    /// stream.
    public func parameterSets() throws -> [UInt8] {
        var buffer = [UInt8](repeating: 0, count: 1024)
        while true {
            do {
                let count = try Sipral.videoParameterSets(video: handle, buffer: &buffer)
                return Array(buffer.prefix(count))
            } catch let error as SipralError where error.status == .bufferTooSmall {
                buffer = [UInt8](repeating: 0, count: buffer.count * 4)
            }
        }
    }

    // MARK: - driving it

    /// Who takes the frames and the keyframe requests from now on, held
    /// weakly. What came before waits for the first one.
    public func setReceiver(_ receiver: CallVideoReceiver?) {
        queue.async { [self] in
            self.receiver = receiver
            pump()
        }
    }

    /// Send one encoded frame, and how many packets it made.
    ///
    /// `capturedUptimeNs` is when the camera took it, on the clock of
    /// `DispatchTime.uptimeNanoseconds` (and, on Apple platforms, of
    /// `CMClockGetHostTimeClock()`); `nil` for now.
    ///
    /// Throws `.wrongState` while the video is not sending
    /// (`CallVideoInfo.sending`), and `.exhausted` when the encoder writes
    /// faster than its bit rate: that frame is gone, and `videoNeedsKeyframe`
    /// follows. An H.264 keyframe with no parameter sets in it, and none
    /// before it on this video, is `.invalidArgument`: VideoToolbox keeps them
    /// in the format description, so put them in front.
    @discardableResult
    public func sendFrame(_ frame: [UInt8], capturedUptimeNs: UInt64? = nil) throws -> Int {
        guard !isClosed else {
            throw SipralError(status: .wrongState, message: "this video has ended")
        }
        let packets = try Sipral.videoSendFrame(
            video: handle, data: frame, capturedMs: stack.milliseconds(atUptime: capturedUptimeNs)
        )
        queue.async { [weak self] in self?.pump() }
        return Int(packets)
    }

    /// Have the far end's reports settle the encoder's bit rate, up to `most`
    /// bits a second: `video(_:bitRate:)` says what to aim for, now and
    /// whenever it moves. It starts at 300 kbit/s, or at `most` if that is
    /// less. Once for each `CallVideo`, and again for another ceiling.
    public func adaptBitRate(upTo most: Int) throws {
        try Sipral.videoAdaptBitRate(video: handle, most: UInt32(clamping: most), nowMs: stack.nowMs())
        queue.async { [weak self] in self?.pump() }
    }

    /// The bit rate the encoder was set to, which paces the packets, whatever
    /// the way to the far end carries.
    public func setBitRate(_ bitsPerSecond: Int) throws {
        try Sipral.videoSetBitRate(
            video: handle, bitsPerSecond: UInt32(clamping: bitsPerSecond), nowMs: stack.nowMs()
        )
    }

    /// The decoder cannot go on without a keyframe: ask the far end for one.
    public func requestKeyframe() throws {
        try Sipral.videoRequestKeyframe(video: handle, nowMs: stack.nowMs())
        queue.async { [weak self] in self?.pump() }
    }

    /// The stream was agreed again, the far end asked for a keyframe by SIP,
    /// or the TURN server wrote on the socket's connection: each leaves it
    /// something to say or send with no datagram to wake it.
    func changed() {
        queue.async { [weak self] in self?.pump() }
    }

    /// The call's video has other sockets (`Call.moveMedia`).
    func replaceSockets(with fresh: VideoSockets) {
        queue.async { [self] in
            guard !isClosed else { return }
            readers.forEach { $0.cancel() }
            sockets = fresh
            read()
        }
    }

    /// Stops the pump and lets the handle go. The sockets are the call's to
    /// close, since the RTCP goodbye still leaves from them.
    func close() {
        let wasClosed = stateQueue.sync { () -> Bool in
            defer { closed = true }
            return closed
        }
        guard !wasClosed else { return }
        queue.async { [self] in
            readers.forEach { $0.cancel() }
            readers = []
            timer.cancel()
            receiver = nil
            try? Sipral.videoRelease(video: handle)
        }
    }

    // MARK: - the pump, on `queue`

    private func read() {
        readers = sockets.read(on: queue) { [weak self] control in self?.arrived(control: control) }
    }

    private func arrived(control: Bool) {
        while !isClosed {
            let (datagram, gone) = sockets.receive(control: control)
            guard let (data, from) = datagram else {
                if gone {
                    // it would report itself readable for ever
                    readers.forEach { $0.cancel() }
                    readers = []
                }
                break
            }
            _ = try? Sipral.videoReceive(video: handle, data: data, from: from, nowMs: stack.nowMs())
        }
        pump()
    }

    private func pump() {
        while !isClosed, transmit(), tell() {}
        let read = stateQueue.sync { lastStatistics?.at }
        if read.map({ DispatchTime.now() >= $0 + .milliseconds(100) }) ?? true { _ = try? statistics() }
    }

    /// Send what is due, and come back when the next is; whether the stream
    /// has something to say.
    private func transmit() -> Bool {
        var news = false
        while true {
            var packet = sipral_video_packet_t.sized()
            let taken: (payload: [UInt8], destination: String)?
            do {
                taken = try packetData.withUnsafeMutableBufferPointer { data in
                    try packetDestination.withUnsafeMutableBufferPointer { destination in
                        packet.data = data.baseAddress
                        packet.capacity = data.count
                        packet.destination = destination.baseAddress
                        packet.destination_capacity = destination.count
                        try Sipral.videoPollTransmit(video: handle, nowMs: stack.nowMs(), packet: &packet)
                        // `poll_stack` needs nothing here: the stack's own
                        // thread comes round within 50 ms
                        news = packet.has_news != 0
                        guard packet.len > 0 else { return nil }
                        return (
                            Array(data.prefix(packet.len)),
                            String(
                                decoding: destination.prefix(packet.destination_len).map(UInt8.init(bitPattern:)),
                                as: UTF8.self
                            )
                        )
                    }
                }
            } catch {
                // ended: `close()` follows from the call
                timer.schedule(deadline: .distantFuture)
                break
            }
            guard let taken else {
                timer.schedule(
                    deadline: packet.has_deadline == 0
                        ? .distantFuture : .now() + .milliseconds(Int(min(packet.next_poll_in_ms, 60_000))),
                    leeway: .milliseconds(1)
                )
                break
            }
            if SipralStack.overStream(packet.protocol) {
                stack.writeTurn(sockets.localAddress, taken.payload)
            } else {
                sockets.send(taken.payload, to: taken.destination, control: packet.control != 0)
            }
        }
        return news
    }

    /// Hand over what the stream has to say; whether there was anyone to
    /// take it and anything was said, which can leave more to send.
    private func tell() -> Bool {
        var said = false
        while let receiver, !isClosed {
            var frame = sipral_video_frame_t.sized()
            do {
                try frameData.withUnsafeMutableBufferPointer { data in
                    frame.data = data.baseAddress
                    frame.capacity = data.count
                    try Sipral.videoNext(video: handle, frame: &frame)
                }
            } catch let error as SipralError where error.status == .bufferTooSmall {
                frameData = [UInt8](repeating: 0, count: frame.len)
                continue
            } catch {
                return false
            }
            switch SipralVideoNews(rawValue: frame.kind) {
            case .frame:
                receiver.video(self, received: VideoFrame(
                    data: Array(frameData.prefix(frame.len)), codec: SipralVideoCodec(rawValue: frame.codec) ?? .unknown,
                    keyframe: frame.keyframe != 0, timestamp: frame.timestamp,
                    arrivedUptimeNs: stack.uptimeNs(atMs: frame.arrived_ms),
                    showAtUptimeNs: stack.uptimeNs(atMs: frame.show_at_ms), afterLoss: frame.after_loss != 0
                ))
            case .keyframeRequested:
                receiver.videoNeedsKeyframe(self)
            case .bitRate:
                receiver.video(self, bitRate: Int(frame.bit_rate))
            case .none?, nil:
                return said
            }
            said = true
        }
        return false
    }
}

/// The video of a call.
extension Call {
    /// A new reader of what becomes of this call's video. Same rules as
    /// `dtmf()`: take it before the action whose outcome it should see.
    /// `video` is already set when `.started` is read.
    ///
    /// `.ended` followed at once by `.started` is one video replaced by
    /// another, which a call whose encryption changed brings: take `video`
    /// again.
    ///
    /// `.failed` with `.ice` while `video` is set is a path lost, not a video:
    /// it stays, sending nothing, until `restartIce()` finds it another.
    public func videoEvents() -> AsyncStream<CallVideoEvent> {
        videoBroadcast.stream()
    }

    /// Whether the far end's description has video this end has not refused:
    /// for a call that came in, whether `answer(video:)` would show any.
    public func offersVideo() throws -> Bool {
        try retryingBusy { try Sipral.callOffersVideo(stack: stack.handle, call: handle) != 0 }
    }

    /// `sipral_call_add_video`: offer video on a call that has none, or offer
    /// back what `.offered` said the far end added. `.started` or `.refused`
    /// follows. `.wrongState` for a call that has video, or with another
    /// change of it still unanswered. With a `stunServer` it waits for the
    /// servers' answers, as `SipralStack.placeCall` does.
    public func addVideo(_ options: VideoOptions = VideoOptions()) throws {
        try givingVideo(options) { config in
            try stack.asking {
                try Sipral.callAddVideo(stack: stack.handle, call: handle, video: config, nowMs: stack.nowMs())
            }
        }
    }

    /// `sipral_call_remove_video`: `.ended` follows, and the audio goes on.
    ///
    /// On a call whose video the far end refused, nothing is sent: the offer,
    /// which would have taken a video the far end adds later, is taken back
    /// with its socket, and such a video is `.offered` instead. Call it after
    /// `.refused` when the camera is not to come on by itself.
    public func removeVideo() throws {
        try stack.asking {
            try Sipral.callRemoveVideo(stack: stack.handle, call: handle, nowMs: stack.nowMs())
        }
        if video == nil, let unused = exchangeVideoSockets(nil) {
            stack.retireVideoSockets(unused)
        }
    }

    /// `sipral_call_direct_video`: `.recvOnly` is this end's camera off,
    /// `.sendRecv` on again. `.changed` follows once the far end agrees; one
    /// that refuses is `SipralEventKind.sessionChangeFailed`.
    public func setVideoDirection(_ direction: SipralDirection) throws {
        try stack.asking {
            try Sipral.callDirectVideo(
                stack: stack.handle, call: handle, direction: direction.rawValue, nowMs: stack.nowMs()
            )
        }
    }

    /// Runs `body` with a video socket opened for `options`, the call's from
    /// then on unless `body` throws.
    func givingVideo<R>(_ options: VideoOptions, _ body: (sipral_video_config_t) throws -> R) throws -> R {
        let host = options.host ?? UDPSocket.parse(mediaAddress).host
        let fresh = try stack.openVideoSockets(host: host, port: options.port)
        stack.videoSocketsGiven(fresh, to: handle)
        // before the offer leaves: its answer may start the video at once
        let old = exchangeVideoSockets(fresh)
        do {
            let result = try options.withConfig(at: fresh.localAddress, body)
            if let old { stack.retireVideoSockets(old) }
            return result
        } catch {
            _ = exchangeVideoSockets(old)
            stack.retireVideoSockets(fresh)
            throw error
        }
    }
}
