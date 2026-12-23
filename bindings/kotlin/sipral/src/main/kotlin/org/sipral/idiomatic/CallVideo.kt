// SPDX-License-Identifier: AGPL-3.0-only OR LicenseRef-Sipral-Commercial
// Copyright (c) 2026 Sipral

package org.sipral.idiomatic

import java.io.IOException
import java.net.BindException
import java.net.DatagramSocket
import java.net.Inet6Address
import java.net.InetAddress
import java.net.InetSocketAddress
import java.net.SocketAddress
import java.net.StandardProtocolFamily
import java.nio.ByteBuffer
import java.nio.channels.DatagramChannel
import java.nio.channels.SelectionKey
import java.nio.channels.Selector
import java.util.concurrent.atomic.AtomicBoolean
import java.util.concurrent.atomic.AtomicReference
import org.sipral.Sipral
import org.sipral.SipralDirection
import org.sipral.SipralException
import org.sipral.SipralH264Input
import org.sipral.SipralMediaFault
import org.sipral.SipralStatus
import org.sipral.SipralVideoChange
import org.sipral.SipralVideoCodec
import org.sipral.SipralVideoConfig
import org.sipral.SipralVideoInfo
import org.sipral.SipralVideoNews
import org.sipral.SipralVideoStats

private const val DATAGRAM_BYTES = 2048
private const val FIRST_FRAME_BYTES = 64 * 1024
private const val ADDRESS_BYTES = 64

/** How long the pump sleeps with nothing due: a datagram, a frame or
 * [CallVideo.close] wakes it sooner. */
private const val IDLE_MS = 200L

/** What a call offers or answers with for its video
 * (`sipral_video_config_t`). */
data class VideoOptions(
    /** `H264` and `VP8`, most preferred first, comma separated; null for both
     * in that order. */
    val codecs: String? = null,
    /** The H.264 `profile-level-id` this end decodes, as a number; zero for
     * constrained baseline at level 3.1 (`0x42e01f`). */
    val h264ProfileLevelId: Long = 0,
    /** How the application's H.264 encoder writes a frame. */
    val h264Input: SipralH264Input = SipralH264Input.ANNEX_B,
    /** `RECV_ONLY` shows the far end's picture with this end's camera off. */
    val direction: SipralDirection = SipralDirection.SEND_RECV,
    /** Where the video socket is bound; null for the host of the call's audio. */
    val host: String? = null,
    /** Its port, with the one after it for RTCP; zero to have one picked. */
    val port: Int = 0,
) {
    internal fun config(address: String) = SipralVideoConfig(
        address = address,
        codecs = codecs,
        h264ProfileLevelId = h264ProfileLevelId,
        h264Input = h264Input.value.toLong(),
        direction = direction.value.toLong(),
    )
}

/** What became of a call's video ([SipralCall.videoChanges]):
 * `STARTED` with [SipralCall.video] to use, `CHANGED` with its
 * [CallVideo.info] to read again, `ENDED`, `REFUSED` by the far end, which
 * may still take it later unless [SipralCall.removeVideo] takes it back,
 * `OFFERED` by it to a call given none ([SipralCall.addVideo] takes it), or
 * `FAILED` for [fault]. A `FAILED` for `SIPRAL_MEDIA_FAULT_ICE` that leaves
 * [SipralCall.video] in place is a lost path, which [SipralCall.restartIce]
 * looks for again; after any other the video is over. */
data class VideoNews(val change: SipralVideoChange, val fault: SipralMediaFault? = null)

/** One frame from the far end. H.264 comes as Annex B, one access unit. */
class VideoFrame internal constructor(
    /** What it is encoded in: where the ends agreed several codecs, the far
     * end may change from one frame to the next. */
    val codec: SipralVideoCodec,
    /** The frame, from position to limit, in a direct buffer the next frame
     * is written over: valid until [CallVideoListener.onFrame] returns. */
    val data: ByteBuffer,
    /** Whether it decodes on its own. */
    val keyframe: Boolean,
    /** Whether something was lost since the last frame handed over, so that
     * what this one depends on may never have arrived. */
    val afterLoss: Boolean,
    /** Its RTP timestamp, on the 90 kHz clock. */
    val timestamp: Long,
    /** When its last packet arrived, on [SipralClient.nowMs]'s clock. */
    val arrivedMs: Long,
    /** When to show it for the picture to match the sound, on the same clock:
     * [arrivedMs] or later. The sound does not wait for a later one. */
    val showAtMs: Long,
)

/** What a [CallVideo] says, on its own thread: a call that takes long here
 * holds up the pictures both ways. */
interface CallVideoListener {
    /** A frame for the decoder. */
    fun onFrame(video: CallVideo, frame: VideoFrame)

    /** The far end needs a keyframe: the encoder's next frame should be one.
     * Said when frames can go too: once a video starts and has the keys
     * (DTLS-SRTP) and the path (ICE) its call asks for, when a lost path is
     * found again, and after [VideoSent.TOO_FAST]. */
    fun onKeyframeWanted(video: CallVideo)

    /** The encoder is to aim for [bitsPerSecond] from now on: said once
     * [CallVideo.adaptBitRate] was called, then whenever it moves. */
    fun onBitRate(video: CallVideo, bitsPerSecond: Long) = Unit
}

/** What became of a frame given to [CallVideo.sendFrame]. */
enum class VideoSent {
    /** On its way, paced. */
    QUEUED,

    /** Dropped: more waits already than leaves at the encoder's bit rate. The
     * frames that depend on it are of no use, so
     * [CallVideoListener.onKeyframeWanted] asks for one that does not. */
    TOO_FAST,

    /** Dropped: the call is held, its direction does not send, it has no keys
     * or no path yet, or the video is over. */
    NOT_SENDING,
}

/**
 * The video socket and, on the port after it, the one RTCP uses unless the
 * ends agree to share a port.
 */
internal class VideoSockets private constructor(val rtp: DatagramChannel, val rtcp: DatagramChannel) {
    /** `host:port` of the first, the name the stack knows it by. */
    val address: String =
        rtp.socket().let { formatAddress(it.localAddress.hostAddress, it.localPort) }

    val port: Int = rtp.socket().localPort

    /** The first as the STUN server saw it, once asked. */
    @Volatile
    var publicAddress: String? = null

    /** The video that reads them, once there is one. */
    @Volatile
    var running: CallVideo? = null

    /** Whether one of the two is at [local]. */
    fun hold(local: Int): Boolean = local == port || local == port + 1

    /** Send from the one at [from]. A socket with no room is waited for: one
     * datagram lost freezes the picture until the next keyframe. */
    fun send(from: Int, payload: ByteBuffer, to: InetSocketAddress) {
        val socket = if (from == port) rtp else rtcp
        try {
            var tries = ROOM_TRIES
            while (socket.send(payload, to) == 0 && tries > 0) {
                Thread.sleep(1)
                tries -= 1
            }
        } catch (_: IOException) {
            // best effort, like every media datagram
        }
    }

    /** The first alone, blocking as before a video read it. */
    fun handBack(): DatagramSocket {
        rtcp.close()
        try {
            rtp.configureBlocking(true)
        } catch (_: IOException) {
            // closed already
        }
        return rtp.socket()
    }

    fun close() {
        rtp.close()
        rtcp.close()
    }

    companion object {
        /** How many times, a millisecond apart, a full socket is tried again. */
        private const val ROOM_TRIES = 20

        /** A pair at [host]: at [port], from the client's RTP range, or
         * wherever the system has an even port with the next one free. */
        fun open(client: SipralClient, host: String, port: Int): VideoSockets {
            val at = InetAddress.getByName(host)
            if (port != 0) {
                return pair(at, port)
            }
            val range = client.rtpPorts
            val tries = if (range == null) 32 else maxOf(1, (range.second - range.first + 1) / 2)
            var failure: IOException? = null
            repeat(tries) {
                val even = if (range == null) freePort(at) else client.reserveMediaPort()
                try {
                    return pair(at, even)
                } catch (taken: IOException) {
                    client.giveBackPort(even)
                    failure = taken
                }
            }
            throw failure ?: BindException("no two ports in a row are free at $host")
        }

        /** An even port nothing holds just now. */
        private fun freePort(at: InetAddress): Int =
            channel(at, 0).use { it.socket().localPort and 1.inv() }

        private fun pair(at: InetAddress, port: Int): VideoSockets {
            val rtp = channel(at, port)
            val rtcp = try {
                channel(at, port + 1)
            } catch (taken: IOException) {
                rtp.close()
                throw taken
            }
            return VideoSockets(rtp, rtcp)
        }

        private fun channel(at: InetAddress, port: Int): DatagramChannel {
            val family = if (at is Inet6Address) StandardProtocolFamily.INET6 else StandardProtocolFamily.INET
            val made = DatagramChannel.open(family)
            try {
                return made.bind(InetSocketAddress(at, port))
            } catch (taken: IOException) {
                made.close()
                throw taken
            }
        }
    }
}

/**
 * One call's running video: the `sipral_call_video` handle, and a thread that
 * carries its datagrams between the library and the video socket without the
 * stack's lock or the audio's.
 *
 * Not built directly: [SipralCall] makes one on `SIPRAL_VIDEO_CHANGE_STARTED`
 * and exposes it as [SipralCall.video] until the video ends. The camera, the
 * codec and the screen are the application's: encoded frames go in through
 * [sendFrame] and come out through [listener].
 */
class CallVideo internal constructor(
    private val client: SipralClient,
    callHandle: Long,
    @Volatile private var sockets: VideoSockets,
) : AutoCloseable {
    internal val handle: Long = retryBusy { Sipral.callVideo(client.handle, callHandle) }

    /** This video's socket as `host:port`, as [CallMedia.localAddress] is the
     * audio's. */
    val localAddress: String
        get() = sockets.address

    private val selector: Selector = Selector.open()
    private val closed = AtomicBoolean(false)

    /** The sockets a network change brought, for the thread to take up, and
     * what to do once it has let the others go. */
    private val moved = AtomicReference<Pair<VideoSockets, () -> Unit>?>()

    /** The last [statistics], for a video that is over. */
    @Volatile
    private var counted: SipralVideoStats? = null

    /**
     * Who takes the frames. Those that come with none set are dropped, and a
     * keyframe is asked for once one is; a keyframe the far end wanted
     * meanwhile is passed on then, and the bit rate.
     */
    @Volatile
    var listener: CallVideoListener? = null
        set(value) {
            field = value
            selector.wakeup()
        }

    // The thread's own, below as far as [thread]

    /** Whether the far end asked for a keyframe that nobody was told of. */
    private var keyframeOwed = false

    /** Whether a frame arrived with nobody to take it. */
    private var frameMissed = false

    /** The bit rate nobody was told of, or zero. */
    private var rateOwed = 0L

    private val datagram: ByteBuffer = ByteBuffer.allocateDirect(DATAGRAM_BYTES)
    private val destination = ByteArray(ADDRESS_BYTES)
    private val numbers = LongArray(SipralVideoNative.NUMBERS)

    /** The address packets went to last, as text and as an address: it is
     * nearly always the next one too. */
    private var sentTo = ByteArray(0)
    private var sentToAddress = InetSocketAddress(0)

    /** The same for where datagrams come from. */
    private var cameFrom: SocketAddress? = null
    private var cameFromText = ByteArray(0)

    private val thread = Thread(::run, "sipral-video-${callHandle.toString(16)}").apply {
        isDaemon = true
        start()
    }

    /** `sipral_video_info`: the codec, the direction and what the far end
     * takes, read fresh. */
    fun info(): SipralVideoInfo = Sipral.videoInfo(handle)

    /** `sipral_video_statistics`: packets, frames, losses and keyframes both
     * ways since the video started. Once it is over, as they were read last;
     * `WRONG_STATE` if they never were. */
    fun statistics(): SipralVideoStats = try {
        Sipral.videoStatistics(handle).also { counted = it }
    } catch (over: SipralException) {
        if (over.status != SipralStatus.WRONG_STATE && over.status != SipralStatus.STALE_HANDLE) {
            throw over
        }
        counted ?: throw over
    }

    /** The far end's parameter sets out of its description, as Annex B, for a
     * decoder that wants them before the first keyframe; empty when it gave
     * none. */
    fun parameterSets(): ByteArray {
        var buffer = ByteArray(512)
        while (true) {
            try {
                return buffer.copyOf(Sipral.videoParameterSets(handle, buffer).toInt())
            } catch (small: SipralException) {
                if (small.status != SipralStatus.BUFFER_TOO_SMALL || buffer.size > FIRST_FRAME_BYTES) {
                    throw small
                }
                buffer = ByteArray(buffer.size * 4)
            }
        }
    }

    /**
     * `sipral_video_send_frame`: one encoded frame, from [data]'s position to
     * its limit, captured at [capturedMs] on [SipralClient.nowMs]'s clock. A
     * direct buffer is read where it is. Any thread, one frame at a time.
     *
     * The first H.264 keyframe carries its parameter sets, and any keyframe
     * they changed at: one without any before it is `INVALID_ARGUMENT`.
     */
    fun sendFrame(data: ByteBuffer, capturedMs: Long = client.nowMs()): VideoSent {
        val source = if (data.isDirect) {
            data
        } else {
            ByteBuffer.allocateDirect(data.remaining()).put(data.duplicate()).apply { flip() }
        }
        val status = SipralVideoNative.sendFrame(handle, source, source.position(), source.remaining(), capturedMs)
        val sent = when (SipralStatus.of(status)) {
            SipralStatus.OK -> VideoSent.QUEUED
            SipralStatus.EXHAUSTED -> VideoSent.TOO_FAST
            SipralStatus.WRONG_STATE, SipralStatus.STALE_HANDLE -> VideoSent.NOT_SENDING
            else -> throw failed(status)
        }
        if (sent != VideoSent.NOT_SENDING) {
            wake()
        }
        return sent
    }

    /** `sipral_video_adapt_bit_rate`: have the far end's reports settle the
     * encoder's bit rate, up to [most]. [CallVideoListener.onBitRate] says
     * what to aim for, 300 kbit/s to begin with. */
    fun adaptBitRate(most: Long) {
        Sipral.videoAdaptBitRate(handle, most, client.nowMs())
        wake()
    }

    /** `sipral_video_set_bit_rate`: what an encoder that does not follow
     * [adaptBitRate] is set to, so that its frames are paced to match. */
    fun setBitRate(bitsPerSecond: Long) {
        Sipral.videoSetBitRate(handle, bitsPerSecond, client.nowMs())
    }

    /** `sipral_video_request_keyframe`: ask the far end for a keyframe, after
     * a decoder failed or was made anew. */
    fun requestKeyframe() {
        try {
            Sipral.videoRequestKeyframe(handle, client.nowMs())
        } catch (over: SipralException) {
            if (over.status != SipralStatus.WRONG_STATE && over.status != SipralStatus.STALE_HANDLE) {
                throw over
            }
            return
        }
        wake()
    }

    /** Have the thread look at once: something changed that no datagram of
     * the video's says. */
    internal fun wake() {
        selector.wakeup()
    }

    /** Carry the video on [fresh] from now on, and run [left] once nothing
     * here reads the sockets before. */
    internal fun moveTo(fresh: VideoSockets, left: () -> Unit = {}) {
        val before = moved.getAndSet(null)
        moved.set(
            fresh to {
                before?.second?.invoke()
                left()
            },
        )
        selector.wakeup()
        if (!selector.isOpen) {
            moved.getAndSet(null)?.second?.invoke()
        }
    }

    /** Stop the thread and release the handle, once. The sockets are the
     * call's, which still has a goodbye to send from them. */
    override fun close() {
        if (!closed.compareAndSet(false, true)) {
            return
        }
        selector.wakeup()
        if (Thread.currentThread() !== thread) {
            thread.join(5000)
        }
        Sipral.videoRelease(handle)
        selector.close()
        moved.getAndSet(null)?.second?.invoke()
    }

    // The pump

    private fun run() {
        take(sockets)
        var picture = ByteBuffer.allocateDirect(FIRST_FRAME_BYTES)
        while (!closed.get()) {
            moved.getAndSet(null)?.let { (fresh, left) ->
                // what still reaches the others is not read, and must not wake this thread
                selector.keys().forEach { key -> key.cancel() }
                try {
                    selector.selectNow()
                } catch (gone: IOException) {
                    return
                }
                sockets = fresh
                take(fresh)
                left()
            }
            receive(sockets.rtp)
            receive(sockets.rtcp)
            picture = news(picture) ?: return
            val wait = transmit(sockets)
            if (wait < 0) {
                return
            }
            try {
                if (wait == 0L) selector.selectNow() else selector.select(wait)
                selector.selectedKeys().clear()
            } catch (gone: IOException) {
                return
            }
        }
    }

    private fun take(sockets: VideoSockets) {
        sockets.running = this
        try {
            for (channel in listOf(sockets.rtp, sockets.rtcp)) {
                channel.configureBlocking(false)
                channel.register(selector, SelectionKey.OP_READ)
            }
        } catch (_: IOException) {
            // closed with the call while this was starting
        }
    }

    private fun receive(channel: DatagramChannel) {
        while (true) {
            datagram.clear()
            val from = try {
                channel.receive(datagram) ?: return
            } catch (_: IOException) {
                return
            }
            if (from != cameFrom) {
                val address = from as InetSocketAddress
                cameFrom = from
                cameFromText = formatAddress(address.address.hostAddress ?: return, address.port).toByteArray()
            }
            // refused or over: one datagram's worth, and [transmit] finds out
            SipralVideoNative.receive(handle, datagram, datagram.position(), cameFromText, client.nowMs())
        }
    }

    /** Hand over what arrived: the buffer to go on with, larger when a frame
     * needed it, or null once the video is over. */
    private fun news(into: ByteBuffer): ByteBuffer? {
        var picture = into
        if (listener != null) {
            if (rateOwed != 0L) {
                aimFor(rateOwed)
            }
            if (keyframeOwed) {
                wantKeyframe()
            }
            if (frameMissed) {
                frameMissed = false
                requestKeyframe()
            }
        }
        while (true) {
            val status = SipralVideoNative.next(handle, picture, numbers)
            if (status == SipralStatus.BUFFER_TOO_SMALL.value) {
                picture = ByteBuffer.allocateDirect(numbers[0].toInt() * 3 / 2)
                continue
            }
            if (status != SipralStatus.OK.value) {
                return null
            }
            when (SipralVideoNews.of(numbers[1].toInt())) {
                SipralVideoNews.FRAME -> {
                    picture.clear()
                    picture.limit(numbers[0].toInt())
                    deliver(
                        VideoFrame(
                            SipralVideoCodec.of(numbers[7].toInt()) ?: SipralVideoCodec.UNKNOWN,
                            picture,
                            keyframe = numbers[2] != 0L,
                            afterLoss = numbers[5] != 0L,
                            timestamp = numbers[3],
                            arrivedMs = numbers[4],
                            showAtMs = numbers[6],
                        ),
                    )
                }
                SipralVideoNews.BIT_RATE -> aimFor(numbers[8])
                SipralVideoNews.KEYFRAME_REQUESTED -> wantKeyframe()
                SipralVideoNews.NONE -> return picture
                // of a kind a later library has
                null -> {}
            }
        }
    }

    private fun deliver(frame: VideoFrame) {
        val to = listener
        if (to == null) {
            frameMissed = true
        } else {
            to.onFrame(this, frame)
        }
    }

    private fun wantKeyframe() {
        val to = listener
        keyframeOwed = to == null
        to?.onKeyframeWanted(this)
    }

    private fun aimFor(bitsPerSecond: Long) {
        val to = listener
        rateOwed = if (to == null) bitsPerSecond else 0
        to?.onBitRate(this, bitsPerSecond)
    }

    /** Send what is due: milliseconds until more may be, zero with news to
     * read first, or -1 once the video is over. `poll_stack` asks for nothing
     * more: the client polls the stack every 20 ms as it is. */
    private fun transmit(sockets: VideoSockets): Long {
        while (true) {
            datagram.clear()
            val status = SipralVideoNative.pollTransmit(handle, client.nowMs(), datagram, destination, numbers)
            if (status != SipralStatus.OK.value) {
                return -1
            }
            val length = numbers[0].toInt()
            if (length == 0) {
                return when {
                    numbers[5] != 0L -> 0
                    numbers[3] != 0L -> numbers[2].coerceIn(1, IDLE_MS)
                    else -> IDLE_MS
                }
            }
            datagram.limit(length)
            val from = numbers[4].toInt()
            // the stack knows of a move before this thread does
            val own = if (sockets.hold(from)) sockets else client.videoAt(from) ?: continue
            if (overStream(numbers[8])) {
                client.writeTurn(own.address, ByteArray(length).also { datagram.get(it) })
            } else {
                own.send(from, datagram, addressOf(numbers[1].toInt()))
            }
        }
    }

    private fun addressOf(length: Int): InetSocketAddress {
        val same = length == sentTo.size && (0 until length).all { destination[it] == sentTo[it] }
        if (!same) {
            sentTo = destination.copyOf(length)
            sentToAddress = parseAddress(String(sentTo, Charsets.UTF_8))
        }
        return sentToAddress
    }

    private fun failed(status: Int) = SipralException(SipralStatus.of(status), Sipral.lastErrorMessage())
}
