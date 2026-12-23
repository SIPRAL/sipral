// SPDX-License-Identifier: AGPL-3.0-only OR LicenseRef-Sipral-Commercial
// Copyright (c) 2026 Sipral

package org.sipral.phone

import android.annotation.SuppressLint
import android.content.Context
import android.graphics.SurfaceTexture
import android.hardware.camera2.CameraAccessException
import android.hardware.camera2.CameraCaptureSession
import android.hardware.camera2.CameraCharacteristics
import android.hardware.camera2.CameraDevice
import android.hardware.camera2.CameraManager
import android.hardware.camera2.CaptureRequest
import android.os.Handler
import android.os.HandlerThread
import android.util.Range
import android.view.Surface

/** One of the phone's cameras, as far as a call cares. */
data class Lens(
    val id: String,
    val front: Boolean,
    /** The size its pictures are taken in, as the sensor lies. */
    val taken: PictureSize,
    /** The same pictures upright on a device held as it is by default. */
    val upright: PictureSize,
    val framesPerSecond: Range<Int>?,
)

/**
 * The phone's cameras, through camera2: which there are, and one of them at a
 * time drawing on a surface. A camera another application takes, or one that
 * fails, is told to [lost] in words for the screen.
 */
class CameraSource(context: Context, private val lost: (String) -> Unit) {
    private val manager = context.getSystemService(CameraManager::class.java)
    private val thread = HandlerThread("video-camera").apply { start() }
    private val handler = Handler(thread.looper)

    // On the camera's thread
    private var wanted: Lens? = null
    private var target: Surface? = null
    private var device: CameraDevice? = null

    /** The cameras a call can use, front ones first. */
    fun lenses(): List<Lens> = try {
        manager.cameraIdList.mapNotNull { describe(it) }.sortedByDescending { it.front }
    } catch (_: CameraAccessException) {
        emptyList()
    }

    private fun describe(id: String): Lens? {
        val about = manager.getCameraCharacteristics(id)
        val sizes = about.get(CameraCharacteristics.SCALER_STREAM_CONFIGURATION_MAP)
            ?.getOutputSizes(SurfaceTexture::class.java)?.map { PictureSize(it.width, it.height) }.orEmpty()
        val taken = closest(sizes) ?: return null
        val turned = (about.get(CameraCharacteristics.SENSOR_ORIENTATION) ?: 0) % 180 != 0
        return Lens(
            id = id,
            front = about.get(CameraCharacteristics.LENS_FACING) == CameraCharacteristics.LENS_FACING_FRONT,
            taken = taken,
            upright = if (turned) taken.turned() else taken,
            framesPerSecond = about.get(CameraCharacteristics.CONTROL_AE_AVAILABLE_TARGET_FPS_RANGES)
                ?.filter { it.upper == FRAMES_PER_SECOND }?.minByOrNull { it.lower },
        )
    }

    /** Take pictures with [lens] on [surface], which this then owns, in place
     * of any taken before. The camera permission is the caller's to have. */
    fun open(lens: Lens, surface: Surface) {
        handler.post {
            shut()
            wanted = lens
            target = surface
            start(lens, surface)
        }
    }

    @SuppressLint("MissingPermission")
    private fun start(lens: Lens, surface: Surface) {
        try {
            manager.openCamera(lens.id, State(lens, surface), handler)
        } catch (refused: CameraAccessException) {
            gone(refused.message ?: "the camera did not open")
        } catch (refused: SecurityException) {
            gone("the camera is not allowed")
        } catch (refused: IllegalArgumentException) {
            gone("the camera is gone")
        }
    }

    fun stop() {
        handler.post { shut() }
    }

    fun close() {
        handler.post { shut() }
        thread.quitSafely()
    }

    private fun shut() {
        wanted = null
        device?.close()
        device = null
        target?.release()
        target = null
    }

    private fun gone(why: String) {
        shut()
        lost(why)
    }

    private inner class State(private val lens: Lens, private val surface: Surface) : CameraDevice.StateCallback() {
        override fun onOpened(camera: CameraDevice) {
            if (wanted !== lens) return camera.close()
            device = camera
            try {
                @Suppress("DEPRECATION")
                camera.createCaptureSession(listOf(surface), Session(camera), handler)
            } catch (refused: CameraAccessException) {
                gone("the camera did not start")
            } catch (refused: IllegalStateException) {
                gone("the camera did not start")
            }
        }

        override fun onDisconnected(camera: CameraDevice) {
            camera.close()
            if (device === camera) gone("another application took the camera")
        }

        override fun onError(camera: CameraDevice, error: Int) {
            camera.close()
            if (wanted === lens) {
                gone(if (error == ERROR_CAMERA_IN_USE) "another application has the camera" else "the camera failed ($error)")
            }
        }

        private inner class Session(private val camera: CameraDevice) : CameraCaptureSession.StateCallback() {
            override fun onConfigured(session: CameraCaptureSession) {
                if (device !== camera) return
                try {
                    val request = camera.createCaptureRequest(CameraDevice.TEMPLATE_RECORD).apply {
                        addTarget(surface)
                        lens.framesPerSecond?.let { set(CaptureRequest.CONTROL_AE_TARGET_FPS_RANGE, it) }
                    }
                    session.setRepeatingRequest(request.build(), null, handler)
                } catch (refused: CameraAccessException) {
                    gone("the camera did not start")
                } catch (refused: IllegalStateException) {
                    // closed while it was being set up
                }
            }

            override fun onConfigureFailed(session: CameraCaptureSession) = gone("the camera did not start")
        }
    }

    private companion object {
        const val FRAMES_PER_SECOND = 30

        /** The size nearest the largest one sent, in its shape if there is one. */
        fun closest(sizes: List<PictureSize>): PictureSize? {
            val best = PictureSize(1280, 720)
            return sizes.minByOrNull {
                val shape = if (it.width * best.height == it.height * best.width) 0 else 1_000_000
                shape + kotlin.math.abs(it.width - best.width) + kotlin.math.abs(it.height - best.height)
            }
        }
    }
}
