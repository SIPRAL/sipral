// SPDX-License-Identifier: AGPL-3.0-only OR LicenseRef-Sipral-Commercial
// Copyright (c) 2026 Sipral

package org.sipral.phone

import android.Manifest
import android.app.Application
import android.content.pm.PackageManager
import android.content.res.Configuration
import android.hardware.display.DisplayManager
import android.os.Handler
import android.os.Looper
import android.view.Display
import android.view.Surface
import androidx.compose.runtime.getValue
import androidx.compose.runtime.mutableStateOf
import androidx.compose.runtime.setValue
import java.nio.ByteBuffer
import java.util.concurrent.Executors
import java.util.concurrent.atomic.AtomicLong
import kotlin.random.Random
import kotlinx.coroutines.CoroutineScope
import kotlinx.coroutines.CoroutineStart
import kotlinx.coroutines.Job
import kotlinx.coroutines.SupervisorJob
import kotlinx.coroutines.asCoroutineDispatcher
import kotlinx.coroutines.cancel
import kotlinx.coroutines.delay
import kotlinx.coroutines.launch
import org.sipral.SipralDirection
import org.sipral.SipralException
import org.sipral.SipralLink
import org.sipral.SipralMediaFault
import org.sipral.SipralStatus
import org.sipral.SipralVideoChange
import org.sipral.android.telecom.SipralNetworkMonitor
import org.sipral.idiomatic.CallVideo
import org.sipral.idiomatic.CallVideoListener
import org.sipral.idiomatic.SipralCall
import org.sipral.idiomatic.VideoFrame
import org.sipral.idiomatic.VideoOptions
import org.sipral.idiomatic.VideoSent

/** Where a call's video stands. */
enum class VideoStage {
    /** The call is sound only. */
    NONE,

    /** This end offered video and the far end has not answered. */
    ASKED,

    /** The far end added video and waits to have it taken. */
    OFFERED,

    /** Pictures go at least one way. */
    ON,
}

/**
 * One call's pictures: the far end's onto the screen, and this phone's camera
 * to the far end, for as long as [call] lasts. What the screen shows is in the
 * state below, changed on the main thread; the work is done one thing at a
 * time on a thread of its own.
 *
 * The camera runs only while the call takes its picture, the application is
 * on the screen and the user left it on. Off the screen the far end is told
 * that no picture goes either way: Android stops the camera of an application
 * that is not shown, and one that has no `camera` foreground service has no
 * business with it. [note] is the application's log.
 */
class CallPictures(
    private val app: Application,
    private val id: String,
    private val call: SipralCall,
    given: SipralDirection?,
    onScreen: Boolean,
    private val note: (String) -> Unit,
) {
    var stage by mutableStateOf(if (given == null) VideoStage.NONE else VideoStage.ASKED)
        private set

    /** Whether the user wants to be seen. */
    var cameraOn by mutableStateOf(given != SipralDirection.RECV_ONLY)
        private set

    /** Whether this phone's picture is being taken. */
    var capturing by mutableStateOf(false)
        private set

    /** The far end's picture, once one was decoded. */
    var farSize by mutableStateOf<PictureSize?>(null)
        private set

    /** Whether the far end sends one now: its last frame stays on the surface
     * when it stops. */
    var farSends by mutableStateOf(true)
        private set

    /** Whether the way the pictures took is gone, with another looked for. */
    var pathLost by mutableStateOf(false)
        private set

    /** The shape of this end's own. */
    var ownSize by mutableStateOf(PictureSize(9, 16))
        private set

    /** Whether there is another camera to switch to. */
    var canSwitch by mutableStateOf(false)
        private set

    /** What there is to say about the video, in plain words. */
    var message by mutableStateOf(UNSEEN.takeIf { given == SipralDirection.RECV_ONLY })
        private set

    private val main = Handler(Looper.getMainLooper())
    private val worker = Executors.newSingleThreadExecutor { Thread(it, "video-$id") }.asCoroutineDispatcher()
    private val scope = CoroutineScope(SupervisorJob() + worker)

    // The worker's own

    @Volatile
    private var video: CallVideo? = null

    /** The direction the far end was last asked for. */
    private var asked = given ?: SipralDirection.SEND_RECV
    private var shown = onScreen
    private var wantsCamera = given != SipralDirection.RECV_ONLY
    private var pipe: PicturePipe? = null
    private var camera: CameraSource? = null
    private var lenses: List<Lens> = emptyList()
    private var lens: Lens? = null
    private var running: Running? = null
    private var ownSurface: Pair<Surface, PictureSize>? = null
    private var tally: Job? = null
    private var retry: Job? = null

    /** Until when an offer the far end refused still stands. */
    private var standing: Job? = null

    /** [pathLost], and the looking for another way. */
    @Volatile
    private var lost = false
    private var search: Job? = null

    /** What the camera and the encoder are set to. */
    private data class Running(val plan: EncoderPlan, val lens: Lens?, val quarterTurns: Int)

    @Volatile
    private var encoder: VideoEncoder? = null

    /** What the way to the far end carries, in bits a second. */
    @Volatile
    private var rate = FIRST_RATE
    private val tooFast = AtomicLong()

    private val decoder = VideoDecoder(
        nowMs = call.client::nowMs,
        keyframeWanted = { why ->
            val from = video
            if (from != null) {
                note("video: asked the far end for a keyframe, $why ($id)")
                from.requestKeyframe()
            }
        },
        started = { name, size ->
            note("video: decoder $name, $size ($id)")
            main.post { farSize = size }
        },
        failed = { note("video: $it ($id)") },
    )

    private val frames = object : CallVideoListener {
        override fun onFrame(video: CallVideo, frame: VideoFrame) {
            decoder.take(frame)
            // an end that sends nothing itself is told in no other way that there is a path again
            if (lost) work { if (asked == SipralDirection.RECV_ONLY) found() }
        }

        override fun onKeyframeWanted(video: CallVideo) {
            // with no encoder it is the first moment pictures may go: the keys and the path are there
            encoder?.requestKeyframe() ?: work { settle() }
        }

        override fun onBitRate(video: CallVideo, bitsPerSecond: Long) {
            rate = bitsPerSecond.toInt()
            encoder?.aimFor(rate)
        }
    }

    /** The display turning, which turns the picture with it. */
    private val turned = object : DisplayManager.DisplayListener {
        override fun onDisplayAdded(display: Int) = Unit
        override fun onDisplayRemoved(display: Int) = Unit
        override fun onDisplayChanged(display: Int) {
            if (display == Display.DEFAULT_DISPLAY) work { settle() }
        }
    }

    init {
        app.getSystemService(DisplayManager::class.java).registerDisplayListener(turned, main)
        scope.launch(start = CoroutineStart.UNDISPATCHED) {
            call.videoChanges.collect { said(it.change, it.fault) }
        }
        // what was told before this was listening
        work { if (call.video != null) said(SipralVideoChange.STARTED, null) }
    }

    private fun work(what: () -> Unit) {
        scope.launch {
            try {
                what()
            } catch (failed: Exception) {
                note("video: $failed ($id)")
            }
        }
    }

    // What the screen asks for

    /** Offer video, or take what the far end offered: with this phone's
     * camera, or only to see. */
    fun start(withCamera: Boolean) {
        cameraOn = withCamera
        stage = VideoStage.ASKED
        message = UNSEEN.takeIf { !withCamera }
        scope.launch {
            wantsCamera = withCamera
            asked = if (withCamera) SipralDirection.SEND_RECV else SipralDirection.RECV_ONLY
            // another change of the call may be waiting for its answer
            var tries = OFFER_TRIES
            while (video == null && !offer(last = --tries == 0) && tries > 0) delay(RETRY_MS)
        }
    }

    /** Whether the offer is out, or never will be. */
    private fun offer(last: Boolean): Boolean {
        try {
            call.addVideo(VideoOptions(codecs = CODEC, direction = asked))
            note("video: offered, $asked ($id)")
        } catch (refused: Exception) {
            note("video: not offered: ${refused.message} ($id)")
            if (!last && (refused as? SipralException)?.status == SipralStatus.WRONG_STATE) return false
            show(VideoStage.NONE, "Video could not be turned on.")
        }
        return true
    }

    /** Go on with sound only. */
    fun stop() {
        message = null
        work {
            try {
                call.removeVideo()
                note("video: taking it out ($id)")
            } catch (refused: SipralException) {
                note("video: not taken out: ${refused.message} ($id)")
            }
            // nothing more is said of a video that never ran, or is over already
            if (call.video == null) show(VideoStage.NONE)
        }
    }

    /** The far end's offer is turned down: nothing is sent, the call goes on. */
    fun notNow() {
        stage = VideoStage.NONE
    }

    fun toggleCamera(on: Boolean = !cameraOn) {
        cameraOn = on
        message = null
        work {
            wantsCamera = on
            settle()
        }
    }

    fun switchCamera() = work {
        val now = lens ?: return@work
        lens = lenses.getOrNull((lenses.indexOf(now) + 1) % lenses.size) ?: now
        settle()
    }

    fun say(text: String?) {
        message = text
    }

    fun onScreen(on: Boolean) = work {
        shown = on
        settle()
    }

    /** The surface the far end's picture goes on. */
    fun farOn(surface: Surface?) = decoder.show(surface)

    /** The surface this end's own goes on; null waits until it is let go. */
    fun ownOn(surface: Surface?, size: PictureSize) {
        val drawing = synchronized(this) {
            ownSurface = surface?.let { it to size }
            pipe
        }
        drawing?.previewOn(surface, size)
    }

    fun close() {
        app.getSystemService(DisplayManager::class.java).unregisterDisplayListener(turned)
        work {
            stopCapture()
            endTally()
            decoder.close()
            camera?.close()
            scope.cancel()
            worker.close()
        }
    }

    // The worker's

    private fun said(change: SipralVideoChange, fault: SipralMediaFault?) {
        note("video: ${change.name.lowercase()}${fault?.takeIf { it != SipralMediaFault.NONE }?.let { ", $it" }.orEmpty()} ($id)")
        standing?.cancel()
        when (change) {
            SipralVideoChange.STARTED, SipralVideoChange.CHANGED -> {
                follow()
                video?.let { showOn(it) }
            }
            SipralVideoChange.ENDED -> {
                follow()
                show(VideoStage.NONE)
            }
            SipralVideoChange.REFUSED -> {
                show(VideoStage.NONE, NOT_YET)
                // a phone that asks its user refuses first and adds the video at a yes; later
                // than that, a camera that comes on by itself would be a surprise
                standing = scope.launch {
                    delay(STANDS_MS)
                    takeBack()
                }
            }
            SipralVideoChange.FAILED -> if (fault == SipralMediaFault.ICE && call.video != null) {
                lose()
            } else {
                follow()
                show(VideoStage.NONE, "The video could not go on.")
            }
            SipralVideoChange.OFFERED -> if (VideoTest.answer) {
                main.post { start(withCamera = true) }
            } else {
                show(VideoStage.OFFERED)
            }
            else -> Unit
        }
        settle()
    }

    /** The path is gone and the video is not: look for another until there is
     * one, without the camera meanwhile. Off the screen no picture goes that
     * would tell, so there it is looked for once. */
    private fun lose() {
        lost = true
        main.post { pathLost = true }
        search?.cancel()
        search = scope.launch {
            // the far end may look too: at another moment, so that the two offers do not cross
            delay(Random.nextLong(SEARCH_SPREAD_MS))
            var asks = true
            while (true) {
                if (asks) {
                    try {
                        call.restartIce()
                        note("video: looking for another path ($id)")
                    } catch (busy: SipralException) {
                        note("video: no other path looked for: ${busy.message} ($id)")
                    }
                }
                delay(SEARCH_MS)
                asks = shown
            }
        }
    }

    private fun found() {
        if (!lost) return
        lost = false
        search?.cancel()
        note("video: there is a path again ($id)")
        main.post { pathLost = false }
    }

    private fun showOn(running: CallVideo) {
        val direction = SipralDirection.of(running.info().direction.toInt())
        main.post {
            stage = VideoStage.ON
            farSends = direction == SipralDirection.SEND_RECV || direction == SipralDirection.RECV_ONLY
            if (message == NOT_YET) message = null
        }
    }

    private fun takeBack() {
        if (video != null) return
        try {
            call.removeVideo()
            note("video: the refused offer taken back ($id)")
        } catch (over: SipralException) {
            note("video: the refused offer not taken back: ${over.message} ($id)")
        }
    }

    private fun show(now: VideoStage, text: String? = null) {
        main.post {
            stage = now
            if (text != null) message = text
            if (now != VideoStage.ON) farSize = null
        }
    }

    /** Take up the video the call has now. */
    private fun follow() {
        val now = call.video
        if (now === video) return
        stopCapture()
        endTally()
        lost = false
        search?.cancel()
        main.post { pathLost = false }
        video = now
        if (now != null) {
            rate = FIRST_RATE
            for (count in listOf(tooFast, decoder.decoded)) count.set(0)
            val info = now.info()
            note("video: ${direction(info.direction)}, H.264 level ${info.h264SendLevel} ($id)")
            now.listener = frames
            tally = scope.launch {
                var reads = 0
                while (true) {
                    // read oftener than told: a video that is over has only what was read last
                    delay(READ_MS)
                    val read = readTally(now)
                    if (++reads % READS_TOLD == 0) read?.let { note("${it.text()} ($id)") }
                }
            }
        }
    }

    private fun direction(value: Long) = SipralDirection.of(value.toInt())?.name?.lowercase() ?: "unknown"

    /** Bring the call's direction and the camera to what is wanted now. */
    private fun settle() {
        val on = video ?: return stopCapture()
        val camera = wantsCamera && canCapture()
        val wanted = when {
            !shown -> SipralDirection.INACTIVE
            camera -> SipralDirection.SEND_RECV
            else -> SipralDirection.RECV_ONLY
        }
        if (wanted != asked) {
            try {
                call.directVideo(wanted)
                asked = wanted
                note("video: ${wanted.name.lowercase()} asked for ($id)")
            } catch (busy: SipralException) {
                // another change of the call waits for its answer
                again()
            }
        }
        val sending = try {
            on.info().sending != 0L
        } catch (_: SipralException) {
            false
        }
        if (sending) found()
        if (shown && camera && sending) capture(on) else stopCapture()
    }

    private fun again() {
        if (retry?.isActive == true) return
        retry = scope.launch {
            delay(RETRY_MS)
            settle()
        }
    }

    private fun canCapture(): Boolean = VideoTest.synthetic || VideoTest.WITHOUT_CAMERA && lensList().isEmpty() ||
        app.checkSelfPermission(Manifest.permission.CAMERA) == PackageManager.PERMISSION_GRANTED && lensList().isNotEmpty()

    private fun source(): CameraSource = camera ?: CameraSource(app) { why ->
        note("video: $why ($id)")
        main.post {
            toggleCamera(false)
            say("Your camera is off: $why.")
        }
    }.also { camera = it }

    private fun lensList(): List<Lens> {
        if (lenses.isEmpty()) {
            lenses = source().lenses()
            main.post { canSwitch = lenses.size > 1 && !VideoTest.synthetic }
        }
        return lenses
    }

    private fun capture(on: CallVideo) {
        val using = if (VideoTest.synthetic) null else lens ?: lensList().firstOrNull()
        lens = using
        val turns = app.getSystemService(DisplayManager::class.java).getDisplay(Display.DEFAULT_DISPLAY).rotation
        val portrait = if (using == null) {
            app.resources.configuration.orientation != Configuration.ORIENTATION_LANDSCAPE
        } else {
            (if (turns % 2 == 0) using.upright else using.upright.turned()).aspect < 1f
        }
        val thrifty = SipralNetworkMonitor.current(app).link == SipralLink.CELLULAR
        val wanted = Running(planFor(on.info().h264SendLevel.toInt(), portrait, thrifty), using, turns)
        val now = running
        if (now == wanted) return
        val drawing = pipe ?: PicturePipe { note("video: $it ($id)") }.also { made ->
            val own = synchronized(this) {
                pipe = made
                ownSurface
            }
            own?.let { made.previewOn(it.first, it.second) }
        }
        if (now?.plan != wanted.plan) {
            encode(on, drawing, wanted.plan)
        }
        if (using == null) {
            drawing.test(wanted.plan.size, wanted.plan.framesPerSecond)
        } else {
            if (now?.lens != using) {
                drawing.cameraSurface(using.taken)?.let { source().open(using, it) }
            }
            drawing.fromCamera(using.upright, turns, using.front)
        }
        running = wanted
        note("video: picture from ${using?.let { if (it.front) "the front camera, ${it.taken}" else "camera ${it.id}, ${it.taken}" } ?: "the test card"}, ${if (on.info().encrypted != 0L) "encrypted" else "not encrypted"} ($id)")
        main.post {
            ownSize = wanted.plan.size
            capturing = true
        }
    }

    private fun encode(on: CallVideo, drawing: PicturePipe, plan: EncoderPlan) {
        drawing.encodeOn(null, plan.size, plan.framesPerSecond)
        encoder?.close()
        encoder = null
        val made = VideoEncoder(plan, minOf(rate, plan.bitsPerSecond), { data, _, drawnNs -> send(on, data, drawnNs) }) { why ->
            note("video: the encoder failed: $why ($id)")
            work {
                stopCapture()
                settle()
            }
        }
        encoder = made
        on.adaptBitRate(plan.bitsPerSecond.toLong())
        drawing.encodeOn(made.surface, plan.size, plan.framesPerSecond)
        note("video: encoder ${made.name}, ${plan.size} at ${plan.framesPerSecond} frames and up to ${plan.bitsPerSecond / 1_000} kbit a second ($id)")
    }

    /** On the encoder's thread. */
    private fun send(on: CallVideo, data: ByteBuffer, drawnNs: Long) {
        val behind = (System.nanoTime() - drawnNs) / 1_000_000
        try {
            if (on.sendFrame(data, call.client.nowMs() - behind.coerceIn(0, 1_000)) == VideoSent.TOO_FAST) tooFast.incrementAndGet()
        } catch (refused: SipralException) {
            note("video: a frame was refused: ${refused.message} ($id)")
        }
    }

    private fun stopCapture() {
        if (running == null && pipe == null) return
        running = null
        camera?.stop()
        val drawing = synchronized(this) { pipe.also { pipe = null } }
        drawing?.close()
        encoder?.close()
        encoder = null
        main.post { capturing = false }
    }

    /** What the video has carried, or null for one that ended before it was
     * ever asked. */
    private fun readTally(on: CallVideo): VideoTally? = try {
        val carried = on.statistics()
        VideoTally(
            sent = carried.framesSent, keyframesSent = carried.keyframesSent, tooFast = tooFast.get(),
            received = carried.framesReceived, givenUp = carried.framesDropped, decoded = decoder.decoded.get(),
            askedByFarEnd = carried.keyframesRequested, askedOfFarEnd = carried.keyframesNeeded,
            packetsSent = carried.packetsSent, packetsReceived = carried.packetsReceived,
            lost = carried.packetsLost, farLost = carried.farLost.takeIf { carried.hasFarLost != 0L },
            jitterMs = carried.jitterUs / 1_000, bitsPerSecond = rate, heldMs = decoder.heldMs,
        )
    } catch (_: SipralException) {
        null
    }

    private fun endTally() {
        val gone = tally ?: return
        tally = null
        gone.cancel()
        video?.let { readTally(it) }?.let { note("${it.text()} ($id)") }
    }

    companion object {
        /** The one codec this phone encodes. */
        const val CODEC = "H264"

        /** Said when the camera is not allowed. */
        const val UNSEEN = "Without the camera the other side does not see you, and you still see them."
        private const val NOT_YET = "The other side has not turned on video."
        private const val READ_MS = 1_000L
        private const val READS_TOLD = 5
        private const val RETRY_MS = 700L
        private const val OFFER_TRIES = 8
        private const val STANDS_MS = 30_000L
        private const val SEARCH_SPREAD_MS = 1_500L
        private const val SEARCH_MS = 5_000L

        /** Where the library starts, before the first report. */
        private const val FIRST_RATE = 300_000
    }
}
