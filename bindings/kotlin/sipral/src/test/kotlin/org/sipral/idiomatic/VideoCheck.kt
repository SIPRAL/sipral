// SPDX-License-Identifier: AGPL-3.0-only OR LicenseRef-Sipral-Commercial
// Copyright (c) 2026 Sipral
//
// Video in a call through org.sipral.idiomatic: offered and answered, the
// frames byte for byte both ways, keyframes asked for, the camera turned off,
// the video taken out, added back by the other end, moved to other sockets,
// and refused. No codec: the frames are H.264 only as far as their first
// octets. Two clients on 127.0.0.1, run by IdiomaticCheck.kt's main under
// -Xcheck:jni.

package org.sipral.idiomatic

import java.nio.ByteBuffer
import java.util.concurrent.LinkedBlockingQueue
import java.util.concurrent.TimeUnit
import java.util.concurrent.atomic.AtomicInteger
import kotlin.test.assertContentEquals
import kotlin.test.assertEquals
import kotlin.test.assertFailsWith
import kotlin.test.assertFalse
import kotlin.test.assertNotEquals
import kotlin.test.assertNotNull
import kotlin.test.assertNull
import kotlin.test.assertTrue
import kotlinx.coroutines.CoroutineScope
import kotlinx.coroutines.CoroutineStart
import kotlinx.coroutines.Job
import kotlinx.coroutines.coroutineScope
import kotlinx.coroutines.delay
import kotlinx.coroutines.launch
import kotlinx.coroutines.withTimeout
import org.sipral.Sipral
import org.sipral.SipralDirection
import org.sipral.SipralEvent
import org.sipral.SipralEventKind
import org.sipral.SipralException
import org.sipral.SipralSrtp
import org.sipral.SipralStatus
import org.sipral.SipralVideoChange
import org.sipral.SipralVideoCodec

private const val WAIT_MS = 15_000L

/** One end of a call: what its video said and brought. */
private class End(val call: SipralCall, scope: CoroutineScope) : CallVideoListener {
    val changes = LinkedBlockingQueue<SipralVideoChange>()
    val frames = LinkedBlockingQueue<ByteArray>()
    val wanted = AtomicInteger()
    val rates = LinkedBlockingQueue<Long>()

    private val watching: Job = scope.launch(start = CoroutineStart.UNDISPATCHED) {
        call.videoChanges.collect {
            if (it.change == SipralVideoChange.STARTED) {
                call.video?.listener = this@End
            }
            changes.add(it.change)
        }
    }

    override fun onFrame(video: CallVideo, frame: VideoFrame) {
        assertEquals(SipralVideoCodec.H264, frame.codec)
        assertTrue(frame.showAtMs >= frame.arrivedMs, "shown at ${frame.showAtMs}, arrived at ${frame.arrivedMs}")
        frames.add(ByteArray(frame.data.remaining()).also { frame.data.get(it) })
    }

    override fun onKeyframeWanted(video: CallVideo) {
        wanted.incrementAndGet()
    }

    override fun onBitRate(video: CallVideo, bitsPerSecond: Long) {
        rates.add(bitsPerSecond)
    }

    val video: CallVideo
        get() = assertNotNull(call.video)

    suspend fun expect(change: SipralVideoChange) {
        val said = withTimeout(WAIT_MS) {
            while (changes.isEmpty()) {
                delay(5)
            }
            changes.poll()
        }
        assertEquals(change, said)
    }

    fun stop() {
        watching.cancel()
        call.close()
    }
}

/** An IDR slice of [length] octets behind its start code. */
private fun slice(length: Int, fill: Int) = ByteArray(length) { fill.toByte() }.also {
    byteArrayOf(0, 0, 0, 1, 0x65).copyInto(it)
}

/** Parameter sets, as far as their first octets. */
private val SETS = byteArrayOf(0, 0, 0, 1, 0x67, 0x42, 0x40, 0x1f, 0x11, 0, 0, 0, 1, 0x68, 0x22, 0x33)

/** The same slice behind its parameter sets. */
private fun picture(length: Int, fill: Int) = SETS + slice(length - SETS.size, fill)

private suspend fun carries(from: End, to: End) {
    to.frames.clear()
    from.video.setBitRate(8_000_000)
    // two packets at least, since a source is believed at its second one (RFC
    // 3550 A.1); the last is more than the buffer the frames are first read into
    val sent = listOf(picture(2_000, 0x81), picture(9_000, 0x82), picture(100_000, 0x83))
    for ((index, frame) in sent.withIndex()) {
        val buffer = if (index == 0) {
            ByteBuffer.wrap(frame)
        } else {
            // read from where the buffer stands, as a codec's output is
            ByteBuffer.allocateDirect(frame.size + 7).apply {
                position(7)
                put(frame)
                position(7)
            }
        }
        assertEquals(VideoSent.QUEUED, from.video.sendFrame(buffer))
        val came = assertNotNull(to.frames.poll(WAIT_MS, TimeUnit.MILLISECONDS), "picture $index did not come")
        assertContentEquals(frame, came)
    }
}

private suspend fun until(what: String, held: () -> Boolean) {
    withTimeout(WAIT_MS) {
        while (!held()) {
            delay(5)
        }
    }
    assertTrue(held(), what)
}

internal suspend fun videoChecks(): String = coroutineScope {
    val alice = SipralClient.open(audio = SipralAudioMode.Application, bindHost = "127.0.0.1")
    // a range small enough to run out if a video kept its ports
    val bob = SipralClient.open(
        audio = SipralAudioMode.Application, bindHost = "127.0.0.1", rtpPortMin = 47_000, rtpPortMax = 47_015,
    )
    val toBob = alice.addAccount(aor = "sip:alice@example.invalid", registrarAddress = bob.bindAddress)
    bob.addAccount(aor = "sip:bob@example.invalid", registrarAddress = alice.bindAddress)

    suspend fun ringing(video: VideoOptions?, srtp: Long = 0): Pair<SipralCall, SipralEvent> =
        bob.events.awaitNext(SipralEventKind.INCOMING_CALL, timeoutMs = WAIT_MS) {
            alice.placeCall(toBob, target = "sip:bob@example.invalid", video = video, srtp = srtp)
        }

    try {
        // answered with video, frames both ways
        run {
            val (placed, incoming) = ringing(VideoOptions())
            val a = End(placed, this@coroutineScope)
            assertTrue(bob.offersVideo(incoming.call))
            val b = End(bob.answerCall(incoming, video = VideoOptions(codecs = "H264")), this@coroutineScope)
            a.expect(SipralVideoChange.STARTED)
            b.expect(SipralVideoChange.STARTED)
            assertEquals(SipralVideoCodec.H264.value.toLong(), a.video.info().codec)
            assertEquals(1L, a.video.info().sending)
            assertEquals(31L, a.video.info().h264SendLevel)
            until("both start with a keyframe") { a.wanted.get() == 1 && b.wanted.get() == 1 }
            val bare = assertFailsWith<SipralException> { a.video.sendFrame(ByteBuffer.wrap(slice(500, 0x90))) }
            assertEquals(SipralStatus.INVALID_ARGUMENT, bare.status)
            carries(a, b)
            carries(b, a)
            assertEquals(3, a.video.counters().framesReceived)
            assertEquals(3, a.video.counters().keyframesReceived)
            assertEquals(3, a.video.counters().framesSent)
            val refused = assertFailsWith<SipralException> { a.video.sendFrame(ByteBuffer.allocateDirect(0)) }
            assertEquals(SipralStatus.INVALID_ARGUMENT, refused.status)

            a.video.requestKeyframe()
            until("the far end is asked for a keyframe") { b.wanted.get() == 2 }

            // the rate the reports settle, and a frame far over it
            b.video.adaptBitRate(1_000_000)
            assertEquals(300_000L, b.rates.poll(WAIT_MS, TimeUnit.MILLISECONDS))
            val asked = b.wanted.get()
            until("more than leaves is dropped") {
                b.video.sendFrame(ByteBuffer.wrap(picture(100_000, 0x84))) == VideoSent.TOO_FAST
            }
            until("a dropped frame is followed by a keyframe") { b.wanted.get() > asked }
            // what did leave is out before the next pictures are counted on
            b.video.setBitRate(8_000_000)
            until("the queue empties") { a.frames.size.toLong() == b.video.counters().framesSent - 3 }

            // the camera off and on again
            a.call.directVideo(SipralDirection.RECV_ONLY)
            a.expect(SipralVideoChange.CHANGED)
            b.expect(SipralVideoChange.CHANGED)
            assertEquals(VideoSent.NOT_SENDING, a.video.sendFrame(ByteBuffer.wrap(picture(500, 0x90))))
            assertEquals(SipralDirection.SEND_ONLY.value.toLong(), b.video.info().direction)
            carries(b, a)
            a.call.directVideo(SipralDirection.SEND_RECV)
            a.expect(SipralVideoChange.CHANGED)
            b.expect(SipralVideoChange.CHANGED)
            carries(a, b)

            // other sockets, audio and video
            a.call.waitConfirmed()
            until("the audio runs") { a.call.media != null }
            val before = a.call.media?.localAddress
            a.call.moveMedia("127.0.0.1")
            assertNotEquals(before, a.call.media?.localAddress)
            a.expect(SipralVideoChange.CHANGED)
            b.expect(SipralVideoChange.CHANGED)
            carries(a, b)
            carries(b, a)

            // taken out here, added back by the other end
            val over = a.video
            a.call.removeVideo()
            a.expect(SipralVideoChange.ENDED)
            b.expect(SipralVideoChange.ENDED)
            assertNull(a.call.video)
            assertEquals(VideoSent.NOT_SENDING, over.sendFrame(ByteBuffer.wrap(picture(500, 0x90))))
            assertEquals(
                SipralStatus.STALE_HANDLE,
                assertFailsWith<SipralException> { Sipral.videoRelease(over.handle) }.status,
            )
            b.call.addVideo()
            a.expect(SipralVideoChange.OFFERED)
            b.expect(SipralVideoChange.REFUSED)
            assertTrue(alice.offersVideo(a.call.handle))
            a.call.addVideo()
            a.expect(SipralVideoChange.STARTED)
            b.expect(SipralVideoChange.STARTED)
            carries(a, b)
            carries(b, a)
            b.call.hangup()
            a.call.waitEnded()
            until("the video ends with its call") {
                a.video.sendFrame(ByteBuffer.wrap(picture(500, 0x90))) == VideoSent.NOT_SENDING
            }
            a.stop()
            b.stop()
            assertNull(a.call.video)
        }

        // refused, then added by the end that refused it: the caller still takes it
        repeat(3) {
            val (placed, incoming) = ringing(VideoOptions())
            val a = End(placed, this@coroutineScope)
            val b = End(bob.answerCall(incoming), this@coroutineScope)
            a.expect(SipralVideoChange.REFUSED)
            assertNull(b.call.video)
            b.call.waitConfirmed()
            b.call.addVideo()
            a.expect(SipralVideoChange.STARTED)
            b.expect(SipralVideoChange.STARTED)
            carries(b, a)
            a.call.hangup()
            b.call.waitEnded()
            a.stop()
            b.stop()
        }

        // refused and taken back: what the other end adds later is an offer
        run {
            val (placed, incoming) = ringing(VideoOptions())
            val a = End(placed, this@coroutineScope)
            val b = End(bob.answerCall(incoming), this@coroutineScope)
            a.expect(SipralVideoChange.REFUSED)
            a.call.removeVideo()
            b.call.waitConfirmed()
            b.call.addVideo()
            a.expect(SipralVideoChange.OFFERED)
            b.expect(SipralVideoChange.REFUSED)
            a.stop()
            b.stop()
        }

        // keyed by DTLS there is none to offer
        run {
            val (placed, incoming) = ringing(VideoOptions(), SipralSrtp.DTLS.value.toLong())
            assertFalse(bob.offersVideo(incoming.call))
            val a = End(placed, this@coroutineScope)
            val b = End(bob.answerCall(incoming, video = VideoOptions()), this@coroutineScope)
            a.call.waitConfirmed()
            val none = assertFailsWith<SipralException> { a.call.addVideo() }
            assertEquals(SipralStatus.WRONG_STATE, none.status)
            a.stop()
            b.stop()
        }
    } finally {
        alice.close()
        bob.close()
    }
    "video both ways, turned, moved, added and taken out"
}
