// SPDX-License-Identifier: AGPL-3.0-only OR LicenseRef-Sipral-Commercial
// Copyright (c) 2026 Sipral

package org.sipral.phone

import android.media.MediaCodec
import android.media.MediaCodecInfo
import android.media.MediaFormat
import android.os.Build
import android.os.Bundle
import android.os.Handler
import android.os.HandlerThread
import android.os.Process
import android.view.Surface
import java.nio.ByteBuffer
import java.util.concurrent.atomic.AtomicLong
import org.sipral.SipralVideoCodec
import org.sipral.idiomatic.VideoFrame

/** Without a request for one, a keyframe this often: a net under a far end
 * that lost one and cannot say so. */
private const val KEYFRAME_SECONDS = 10

private const val CLOSE_WAIT_MS = 2_000L

/**
 * The phone's H.264 encoder, fed by whatever draws on [surface]: constrained
 * baseline with no frame waiting on a later one, each keyframe behind its
 * parameter sets. [frame] is called on the encoder's own thread with a buffer
 * that is the codec's again once it returns, and the time the picture was
 * drawn with, in nanoseconds.
 */
class VideoEncoder(
    val plan: EncoderPlan,
    /** What to aim for until [aimFor] says otherwise. */
    private val bitsPerSecond: Int,
    private val frame: (data: ByteBuffer, keyframe: Boolean, drawnNs: Long) -> Unit,
    private val failed: (String) -> Unit,
) {
    private val thread = HandlerThread("video-encoder", Process.THREAD_PRIORITY_VIDEO).apply { start() }
    private val codec: MediaCodec
    val surface: Surface

    /** Guards [codec] against being asked for something once it is let go. */
    private val lock = Any()
    private var open = true
    private var parameterSets = ByteArray(0)
    private var joined: ByteBuffer = ByteBuffer.allocateDirect(0)

    init {
        try {
            codec = MediaCodec.createEncoderByType(MediaFormat.MIMETYPE_VIDEO_AVC)
            codec.setCallback(Output(), Handler(thread.looper))
            configure()
            surface = codec.createInputSurface()
            codec.start()
        } catch (refused: Exception) {
            thread.quitSafely()
            throw refused
        }
    }

    val name: String = codec.name

    /** An encoder that does not know the constrained profile by its own name
     * writes the same stream as plain baseline, or as its default. */
    private fun configure() {
        val profiles = buildList {
            if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.O_MR1) {
                add(MediaCodecInfo.CodecProfileLevel.AVCProfileConstrainedBaseline)
            }
            add(MediaCodecInfo.CodecProfileLevel.AVCProfileBaseline)
        }
        for (profile in profiles) {
            try {
                codec.configure(format(profile), null, null, MediaCodec.CONFIGURE_FLAG_ENCODE)
                return
            } catch (_: IllegalArgumentException) {
                codec.reset()
                codec.setCallback(Output(), Handler(thread.looper))
            }
        }
        codec.configure(format(null), null, null, MediaCodec.CONFIGURE_FLAG_ENCODE)
    }

    private fun format(profile: Int?): MediaFormat =
        MediaFormat.createVideoFormat(MediaFormat.MIMETYPE_VIDEO_AVC, plan.size.width, plan.size.height).apply {
            setInteger(MediaFormat.KEY_COLOR_FORMAT, MediaCodecInfo.CodecCapabilities.COLOR_FormatSurface)
            setInteger(MediaFormat.KEY_BIT_RATE, bitsPerSecond)
            setInteger(MediaFormat.KEY_FRAME_RATE, plan.framesPerSecond)
            setInteger(MediaFormat.KEY_I_FRAME_INTERVAL, KEYFRAME_SECONDS)
            setInteger(MediaFormat.KEY_PRIORITY, 0)
            setInteger(MediaFormat.KEY_LATENCY, 1)
            if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.Q) {
                setInteger(MediaFormat.KEY_MAX_B_FRAMES, 0)
            }
            if (profile != null) {
                setInteger(MediaFormat.KEY_PROFILE, profile)
                setInteger(MediaFormat.KEY_LEVEL, MediaCodecInfo.CodecProfileLevel.AVCLevel31)
                setInteger(MediaFormat.KEY_BITRATE_MODE, MediaCodecInfo.EncoderCapabilities.BITRATE_MODE_CBR)
            }
        }

    /** Make the next frame a keyframe. */
    fun requestKeyframe() = tell(MediaCodec.PARAMETER_KEY_REQUEST_SYNC_FRAME, 0)

    /** Write [bits] a second from now on. */
    fun aimFor(bits: Int) = tell(MediaCodec.PARAMETER_KEY_VIDEO_BITRATE, bits)

    private fun tell(key: String, value: Int) {
        synchronized(lock) {
            if (!open) return
            try {
                codec.setParameters(Bundle().apply { putInt(key, value) })
            } catch (_: IllegalStateException) {
                // failed already, which [failed] was told
            }
        }
    }

    /** Let the codec go. Nothing may draw on [surface] any more, and this is
     * not called from [frame] or [failed]. */
    fun close() {
        // on the encoder's thread, which may be reading one of its buffers
        Handler(thread.looper).post {
            synchronized(lock) {
                open = false
                try {
                    codec.stop()
                } catch (_: IllegalStateException) {
                    // an encoder that failed has nothing to stop
                }
                codec.release()
                surface.release()
            }
        }
        thread.quitSafely()
        thread.join(CLOSE_WAIT_MS)
    }

    private inner class Output : MediaCodec.Callback() {
        override fun onInputBufferAvailable(codec: MediaCodec, index: Int) = Unit

        override fun onOutputFormatChanged(codec: MediaCodec, format: MediaFormat) = Unit

        override fun onOutputBufferAvailable(codec: MediaCodec, index: Int, info: MediaCodec.BufferInfo) {
            try {
                val data = codec.getOutputBuffer(index)
                if (data != null && info.size > 0) {
                    data.position(info.offset)
                    data.limit(info.offset + info.size)
                    hand(data, info)
                }
                codec.releaseOutputBuffer(index, false)
            } catch (_: IllegalStateException) {
                // closed, or failed, while this was on its way
            }
        }

        override fun onError(codec: MediaCodec, error: MediaCodec.CodecException) = failed(error.diagnosticInfo)
    }

    private fun hand(data: ByteBuffer, info: MediaCodec.BufferInfo) {
        if (info.flags and MediaCodec.BUFFER_FLAG_CODEC_CONFIG != 0) {
            parameterSets = ByteArray(data.remaining()).also { data.get(it) }
            return
        }
        val keyframe = info.flags and MediaCodec.BUFFER_FLAG_KEY_FRAME != 0
        frame(if (keyframe && parameterSetsIn(data) == null) behindSets(data) else data, keyframe, info.presentationTimeUs * 1_000)
    }

    /** [data] with the parameter sets in front of it. */
    private fun behindSets(data: ByteBuffer): ByteBuffer {
        val length = parameterSets.size + data.remaining()
        if (joined.capacity() < length) joined = ByteBuffer.allocateDirect(length * 3 / 2)
        joined.clear()
        joined.put(parameterSets).put(data).flip()
        return joined
    }
}

/**
 * The phone's H.264 decoder onto a screen's surface. It starts at a keyframe
 * and again at one whenever the surface, the stream's parameter sets or its
 * own failure asks for a new decoder; [keyframeWanted] is how it asks for one,
 * with the reason. [take] runs on the thread the frames come on. Each is shown
 * when its sound is heard; [nowMs] is the clock that is told on.
 */
class VideoDecoder(
    private val nowMs: () -> Long,
    private val keyframeWanted: (why: String) -> Unit,
    private val started: (name: String, size: PictureSize) -> Unit,
    private val failed: (String) -> Unit,
) {
    private val lock = Any()
    private val thread = HandlerThread("video-decoder", Process.THREAD_PRIORITY_VIDEO).apply { start() }
    private var surface: Surface? = null
    private var codec: MediaCodec? = null

    /** The codec's free input buffers, and the frames that found none: one
     * held for its sound keeps a decoder's output buffer, of which there are
     * few, and the decoder takes nothing in while it has none. */
    private val inputs = ArrayDeque<Int>()
    private val waiting = ArrayDeque<Waiting>()
    private var sets: ParameterSets? = null
    private var closed = false
    private var askedAt = 0L

    /** Whether frames are left out until a keyframe. */
    private var behind = false

    /** When the last frame given in is shown, in microseconds of
     * [System.nanoTime]: a codec tells its frames apart by that. */
    private var lastShownUs = 0L

    @Volatile
    private var broken = false

    /** Frames shown. */
    val decoded = AtomicLong()

    /** How long the last frame waits for its sound. */
    @Volatile
    var heldMs = 0L
        private set

    private class Waiting(val data: ByteBuffer, val shownUs: Long, val keyframe: Boolean)

    /** Show the pictures on [to], or nowhere. Once this returns the surface
     * before is not drawn on. */
    fun show(to: Surface?) {
        synchronized(lock) {
            if (surface === to) return
            drop()
            surface = to
        }
        if (to != null) ask("the picture has a surface again")
    }

    fun take(frame: VideoFrame) {
        synchronized(lock) {
            val screen = surface ?: return
            // nothing else is offered, so nothing else should come
            if (closed || frame.codec != SipralVideoCodec.H264) return
            if (broken) drop()
            if (frame.keyframe) {
                val inside = parameterSetsIn(frame.data)
                if (inside != null && (codec == null || !inside.same(sets))) {
                    drop()
                    start(inside, screen)
                }
            }
            val running = codec ?: return ask("a frame came with nothing to decode it from")
            if (behind && !frame.keyframe) return ask("the decoder fell behind")
            behind = false
            if (waiting.size == MOST_WAITING) {
                // what follows a frame left out leans on it, up to the next keyframe
                waiting.clear()
                behind = !frame.keyframe
                if (behind) return ask("the decoder fell behind")
            }
            heldMs = frame.showAtMs - frame.arrivedMs
            val shownUs = System.nanoTime() / 1_000 + (frame.showAtMs - nowMs()) * 1_000
            lastShownUs = maxOf(shownUs, lastShownUs + 1)
            val index = if (waiting.isEmpty()) inputs.removeFirstOrNull() else null
            if (index != null) {
                feed(running, index, Waiting(frame.data, lastShownUs, frame.keyframe))
            } else {
                val copy = ByteBuffer.allocate(frame.data.remaining()).put(frame.data).apply { flip() }
                waiting.addLast(Waiting(copy, lastShownUs, frame.keyframe))
            }
        }
    }

    private fun feed(to: MediaCodec, index: Int, frame: Waiting) {
        try {
            val room = to.getInputBuffer(index) ?: return
            room.clear()
            val length = frame.data.remaining()
            room.put(frame.data)
            to.queueInputBuffer(index, 0, length, frame.shownUs, if (frame.keyframe) MediaCodec.BUFFER_FLAG_KEY_FRAME else 0)
        } catch (refused: RuntimeException) {
            // a codec that failed, or a frame larger than its buffers
            failed("the decoder took no frame: $refused")
            broken = true
            ask("the decoder failed")
        }
    }

    private fun start(inside: ParameterSets, screen: Surface) {
        val size = inside.size ?: return
        var made: MediaCodec? = null
        try {
            made = MediaCodec.createDecoderByType(MediaFormat.MIMETYPE_VIDEO_AVC)
            made.setCallback(Output(), Handler(thread.looper))
            made.configure(formatOf(made, inside, size), screen, null, 0)
            made.start()
            codec = made
            sets = inside
            started(made.name, size)
        } catch (refused: Exception) {
            made?.release()
            failed("no decoder for $size: $refused")
        }
    }

    private fun formatOf(codec: MediaCodec, inside: ParameterSets, size: PictureSize): MediaFormat =
        MediaFormat.createVideoFormat(MediaFormat.MIMETYPE_VIDEO_AVC, size.width, size.height).apply {
            setByteBuffer("csd-0", ByteBuffer.wrap(inside.sequence))
            setByteBuffer("csd-1", ByteBuffer.wrap(inside.picture))
            setInteger(MediaFormat.KEY_PRIORITY, 0)
            if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.R &&
                codec.codecInfo.getCapabilitiesForType(MediaFormat.MIMETYPE_VIDEO_AVC)
                    .isFeatureSupported(MediaCodecInfo.CodecCapabilities.FEATURE_LowLatency)
            ) {
                setInteger(MediaFormat.KEY_LOW_LATENCY, 1)
            }
        }

    /** Ask for a keyframe, once a second at the most: the one asked for takes
     * a round trip to come. */
    private fun ask(why: String) {
        val now = System.nanoTime() / 1_000_000
        synchronized(lock) {
            if (closed || now - askedAt < ASK_SPACING_MS) return
            askedAt = now
        }
        keyframeWanted(why)
    }

    private fun drop() {
        broken = false
        behind = false
        sets = null
        inputs.clear()
        waiting.clear()
        val gone = codec ?: return
        codec = null
        try {
            gone.stop()
        } catch (_: IllegalStateException) {
            // a decoder that failed has nothing to stop
        }
        gone.release()
    }

    fun close() {
        synchronized(lock) {
            closed = true
            drop()
            surface = null
        }
        thread.quitSafely()
    }

    /** Whether [one] is the decoder in use, and not one let go. */
    private fun uses(one: MediaCodec) = one === codec

    private inner class Output : MediaCodec.Callback() {
        override fun onInputBufferAvailable(codec: MediaCodec, index: Int) {
            synchronized(lock) {
                if (!uses(codec)) return
                val next = waiting.removeFirstOrNull()
                if (next == null) inputs.addLast(index) else feed(codec, index, next)
            }
        }

        override fun onOutputBufferAvailable(codec: MediaCodec, index: Int, info: MediaCodec.BufferInfo) {
            try {
                if (info.size > 0) {
                    codec.releaseOutputBuffer(index, info.presentationTimeUs * 1_000)
                    decoded.incrementAndGet()
                } else {
                    codec.releaseOutputBuffer(index, false)
                }
            } catch (_: IllegalStateException) {
                // let go while this was on its way
            }
        }

        override fun onOutputFormatChanged(codec: MediaCodec, format: MediaFormat) = Unit

        override fun onError(codec: MediaCodec, error: MediaCodec.CodecException) {
            broken = true
            failed(error.diagnosticInfo)
        }
    }

    private companion object {
        /** 2.5 s of pictures, the longest a frame may be held for its sound:
         * further behind than that, start afresh. */
        const val MOST_WAITING = 75
        const val ASK_SPACING_MS = 1_000L
    }
}
