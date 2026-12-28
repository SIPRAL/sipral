// SPDX-License-Identifier: AGPL-3.0-only OR LicenseRef-Sipral-Commercial
// Copyright (c) 2026 Sipral

package org.sipral.phone

import android.graphics.Bitmap
import android.graphics.Canvas
import android.graphics.Color
import android.graphics.Paint
import android.graphics.SurfaceTexture
import android.opengl.EGL14
import android.opengl.EGLConfig
import android.opengl.EGLContext
import android.opengl.EGLDisplay
import android.opengl.EGLExt
import android.opengl.EGLSurface
import android.opengl.GLES11Ext
import android.opengl.GLES20
import android.opengl.GLUtils
import android.os.Handler
import android.os.HandlerThread
import android.os.Process
import android.os.SystemClock
import android.view.Surface
import java.nio.ByteBuffer
import java.nio.ByteOrder
import java.nio.FloatBuffer
import java.util.concurrent.CountDownLatch
import java.util.concurrent.TimeUnit

/**
 * Draws this end's picture where it is wanted, the right way up: on the
 * encoder's surface as others see it, and on the small one beside the far
 * end's, mirrored for the front camera as in a mirror. An encoder fed by the
 * camera itself would send the picture as the sensor lies, on its side.
 *
 * One GL context on one thread. The camera draws on [cameraSurface]; without
 * one, [test] makes a moving picture with a frame counter in it.
 */
class PicturePipe(private val failed: (String) -> Unit) {
    private val thread = HandlerThread("video-picture", Process.THREAD_PRIORITY_DISPLAY).apply { start() }
    private val handler = Handler(thread.looper)

    private var display: EGLDisplay = EGL14.EGL_NO_DISPLAY
    private var context: EGLContext = EGL14.EGL_NO_CONTEXT
    private var config: EGLConfig? = null

    /** Something to be current with while no output is. */
    private var idle: EGLSurface = EGL14.EGL_NO_SURFACE

    private class Output(val surface: Surface, val window: EGLSurface, val size: PictureSize)

    private var encoder: Output? = null
    private var preview: Output? = null
    private var pacer = FramePacer(30)

    private var cameraProgram: Program? = null
    private var testProgram: Program? = null
    private var cameraTexture = 0
    private var camera: SurfaceTexture? = null
    private var source: Source? = null
    private val lens = FloatArray(16)

    /** A picture and how it lies: upright on a device held as it is by
     * default it is [size]; the display has turned [quarterTurns] since. */
    private data class Source(val size: PictureSize, val quarterTurns: Int, val mirrored: Boolean, val test: Boolean)

    private var testCard: TestCard? = null

    /** Frames drawn for the encoder. */
    @Volatile
    var drawn = 0L
        private set

    init {
        now {
            open()
            GLES20.glDisable(GLES20.GL_DEPTH_TEST)
        }
    }

    /** Where the camera is to draw pictures of [size], as the sensor gives
     * them. */
    fun cameraSurface(size: PictureSize): Surface? {
        var made: Surface? = null
        now {
            val texture = camera ?: newCameraTexture()
            texture.setDefaultBufferSize(size.width, size.height)
            made = Surface(texture)
        }
        return made
    }

    /** The camera's pictures from here on: [upright] is their size on a
     * device held as it is by default. */
    fun fromCamera(upright: PictureSize, quarterTurns: Int, front: Boolean) {
        handler.post { source = Source(upright, quarterTurns, mirrored = front, test = false) }
    }

    /** The test picture, at [framesPerSecond] and the shape of the screen. */
    fun test(size: PictureSize, framesPerSecond: Int) {
        handler.post {
            source = Source(size, 0, mirrored = false, test = true)
            testCard?.stop()
            testCard = TestCard(PictureSize(size.width / 2, size.height / 2), 1_000L / framesPerSecond).also { it.run() }
        }
    }

    /** Draw nothing until told of a source again. */
    fun pause() {
        now {
            source = null
            testCard?.stop()
            testCard = null
        }
    }

    /** Draw for the encoder on [surface], or stop: when this returns the
     * surface before is let go. */
    fun encodeOn(surface: Surface?, size: PictureSize, framesPerSecond: Int) {
        now {
            encoder = swap(encoder, surface, size)
            pacer = FramePacer(framesPerSecond)
        }
    }

    /** The same for the small picture on the screen. */
    fun previewOn(surface: Surface?, size: PictureSize) {
        now { preview = swap(preview, surface, size) }
    }

    fun close() {
        now {
            testCard?.stop()
            encoder = swap(encoder, null, NOTHING)
            preview = swap(preview, null, NOTHING)
            camera?.release()
            camera = null
            if (display !== EGL14.EGL_NO_DISPLAY) {
                EGL14.eglMakeCurrent(display, EGL14.EGL_NO_SURFACE, EGL14.EGL_NO_SURFACE, EGL14.EGL_NO_CONTEXT)
                EGL14.eglDestroySurface(display, idle)
                EGL14.eglDestroyContext(display, context)
                EGL14.eglReleaseThread()
            }
        }
        thread.quitSafely()
    }

    /** Run [work] on the picture's thread and wait for it. */
    private fun now(work: () -> Unit) {
        val done = CountDownLatch(1)
        val posted = handler.post {
            try {
                work()
            } catch (refused: RuntimeException) {
                failed("the picture could not be drawn: $refused")
            } finally {
                done.countDown()
            }
        }
        // closed already: there is nothing left to do it to
        if (posted) done.await(WAIT_MS, TimeUnit.MILLISECONDS)
    }

    // EGL and GL, on the picture's thread

    private fun open() {
        display = EGL14.eglGetDisplay(EGL14.EGL_DEFAULT_DISPLAY)
        check(EGL14.eglInitialize(display, IntArray(2), 0, IntArray(2), 0)) { "eglInitialize: ${EGL14.eglGetError()}" }
        val found = arrayOfNulls<EGLConfig>(1)
        val wanted = intArrayOf(
            EGL14.EGL_RED_SIZE, 8, EGL14.EGL_GREEN_SIZE, 8, EGL14.EGL_BLUE_SIZE, 8,
            EGL14.EGL_RENDERABLE_TYPE, EGL14.EGL_OPENGL_ES2_BIT,
            EGL14.EGL_SURFACE_TYPE, EGL14.EGL_WINDOW_BIT or EGL14.EGL_PBUFFER_BIT,
            EGL_RECORDABLE_ANDROID, 1, EGL14.EGL_NONE,
        )
        check(EGL14.eglChooseConfig(display, wanted, 0, found, 0, 1, IntArray(1), 0) && found[0] != null) { "no EGL configuration" }
        config = found[0]
        context = EGL14.eglCreateContext(
            display, config, EGL14.EGL_NO_CONTEXT, intArrayOf(EGL14.EGL_CONTEXT_CLIENT_VERSION, 2, EGL14.EGL_NONE), 0,
        )
        idle = EGL14.eglCreatePbufferSurface(display, config, intArrayOf(EGL14.EGL_WIDTH, 1, EGL14.EGL_HEIGHT, 1, EGL14.EGL_NONE), 0)
        check(EGL14.eglMakeCurrent(display, idle, idle, context)) { "eglMakeCurrent: ${EGL14.eglGetError()}" }
    }

    private fun newCameraTexture(): SurfaceTexture {
        val names = IntArray(1)
        GLES20.glGenTextures(1, names, 0)
        cameraTexture = names[0]
        GLES20.glBindTexture(GLES11Ext.GL_TEXTURE_EXTERNAL_OES, cameraTexture)
        smooth(GLES11Ext.GL_TEXTURE_EXTERNAL_OES)
        return SurfaceTexture(cameraTexture).also { texture ->
            texture.setOnFrameAvailableListener({ cameraFrame(it) }, handler)
            camera = texture
        }
    }

    private fun swap(old: Output?, surface: Surface?, size: PictureSize): Output? {
        if (old != null) {
            EGL14.eglMakeCurrent(display, idle, idle, context)
            EGL14.eglDestroySurface(display, old.window)
        }
        if (surface == null || !surface.isValid) return null
        val window = EGL14.eglCreateWindowSurface(display, config, surface, intArrayOf(EGL14.EGL_NONE), 0)
        check(window != null && window !== EGL14.EGL_NO_SURFACE) { "eglCreateWindowSurface: ${EGL14.eglGetError()}" }
        return Output(surface, window, size)
    }

    private fun cameraFrame(texture: SurfaceTexture) {
        if (texture !== camera) return
        EGL14.eglMakeCurrent(display, idle, idle, context)
        texture.updateTexImage()
        texture.getTransformMatrix(lens)
        val from = source?.takeIf { !it.test } ?: return
        val program = cameraProgram ?: Program(GLES11Ext.GL_TEXTURE_EXTERNAL_OES).also { cameraProgram = it }
        draw(from, program, cameraTexture, lens)
    }

    /** Draw for whoever wants it: the encoder at its own pace, the screen
     * every time. */
    private fun draw(from: Source, program: Program, texture: Int, lens: FloatArray) {
        val at = System.nanoTime()
        // what comes from a front camera is a mirror's picture already
        preview?.let { drawOn(it, from, program, texture, lens, mirror = false, at) }
        val to = encoder ?: return
        if (pacer.takes(at)) {
            drawOn(to, from, program, texture, lens, mirror = from.mirrored, at)
            drawn++
        }
    }

    private fun drawOn(to: Output, from: Source, program: Program, texture: Int, lens: FloatArray, mirror: Boolean, atNs: Long) {
        if (!EGL14.eglMakeCurrent(display, to.window, to.window, context)) return
        GLES20.glViewport(0, 0, to.size.width, to.size.height)
        program.draw(texture, lens, pictureMatrix(from.size, from.quarterTurns, mirror, to.size))
        EGLExt.eglPresentationTimeANDROID(display, to.window, atNs)
        EGL14.eglSwapBuffers(display, to.window)
    }

    /** A moving picture that says which frame it is, so that one that comes
     * back can be told from one that stands still. */
    private inner class TestCard(size: PictureSize, private val everyMs: Long) : Runnable {
        private val picture = Bitmap.createBitmap(size.width, size.height, Bitmap.Config.ARGB_8888)
        private val canvas = Canvas(picture)
        private val fill = Paint(Paint.ANTI_ALIAS_FLAG)
        private val words = Paint(Paint.ANTI_ALIAS_FLAG).apply {
            color = Color.WHITE
            textSize = minOf(size.width, size.height) / 6f
            textAlign = Paint.Align.CENTER
        }
        private var texture = 0
        private var frame = 0
        private var due = SystemClock.uptimeMillis()
        private var stopped = false

        fun stop() {
            stopped = true
            handler.removeCallbacks(this)
            if (texture != 0) GLES20.glDeleteTextures(1, intArrayOf(texture), 0)
            texture = 0
        }

        override fun run() {
            if (stopped) return
            due = maxOf(due + everyMs, SystemClock.uptimeMillis())
            handler.postAtTime(this, due)
            paint()
            EGL14.eglMakeCurrent(display, idle, idle, context)
            GLES20.glActiveTexture(GLES20.GL_TEXTURE0)
            if (texture == 0) {
                val names = IntArray(1)
                GLES20.glGenTextures(1, names, 0)
                texture = names[0]
                GLES20.glBindTexture(GLES20.GL_TEXTURE_2D, texture)
                smooth(GLES20.GL_TEXTURE_2D)
            }
            GLES20.glBindTexture(GLES20.GL_TEXTURE_2D, texture)
            GLUtils.texImage2D(GLES20.GL_TEXTURE_2D, 0, picture, 0)
            val from = source?.takeIf { it.test } ?: return
            val program = testProgram ?: Program(GLES20.GL_TEXTURE_2D).also { testProgram = it }
            draw(from, program, texture, UPSIDE_DOWN)
            frame++
        }

        private fun paint() {
            val (wide, high) = picture.width.toFloat() to picture.height.toFloat()
            canvas.drawColor(Color.rgb(24, 60, 92))
            // a corner of each colour, to tell a turned or mirrored picture by
            val corner = minOf(wide, high) / 8
            fill.color = Color.RED
            canvas.drawRect(0f, 0f, corner, corner, fill)
            fill.color = Color.GREEN
            canvas.drawRect(wide - corner, 0f, wide, corner, fill)
            fill.color = Color.YELLOW
            canvas.drawRect(0f, high - corner, corner, high, fill)
            val around = Math.toRadians(frame * 4.0)
            fill.color = Color.rgb(236, 48, 19)
            canvas.drawCircle(
                wide / 2 + (Math.cos(around) * wide / 3).toFloat(),
                high / 2 + (Math.sin(around) * high / 3).toFloat(),
                corner, fill,
            )
            canvas.drawText("Test picture", wide / 2, high / 2 - words.textSize / 2, words)
            canvas.drawText(frame.toString(), wide / 2, high / 2 + words.textSize, words)
        }
    }

    /** A texture of [kind] over the whole output. */
    private class Program(private val kind: Int) {
        private val program = GLES20.glCreateProgram().also { made ->
            GLES20.glAttachShader(made, shader(GLES20.GL_VERTEX_SHADER, VERTEX))
            GLES20.glAttachShader(made, shader(GLES20.GL_FRAGMENT_SHADER, if (kind == GLES20.GL_TEXTURE_2D) PLAIN else CAMERA))
            GLES20.glLinkProgram(made)
            val linked = IntArray(1)
            GLES20.glGetProgramiv(made, GLES20.GL_LINK_STATUS, linked, 0)
            check(linked[0] != 0) { "shaders: ${GLES20.glGetProgramInfoLog(made)}" }
        }
        private val corner = GLES20.glGetAttribLocation(program, "corner")
        private val picture = GLES20.glGetUniformLocation(program, "picture")
        private val lensAt = GLES20.glGetUniformLocation(program, "lens")

        private fun shader(type: Int, text: String): Int = GLES20.glCreateShader(type).also {
            GLES20.glShaderSource(it, text)
            GLES20.glCompileShader(it)
        }

        fun draw(texture: Int, lens: FloatArray, matrix: FloatArray) {
            GLES20.glUseProgram(program)
            GLES20.glActiveTexture(GLES20.GL_TEXTURE0)
            GLES20.glBindTexture(kind, texture)
            GLES20.glUniformMatrix4fv(picture, 1, false, matrix, 0)
            GLES20.glUniformMatrix4fv(lensAt, 1, false, lens, 0)
            GLES20.glEnableVertexAttribArray(corner)
            GLES20.glVertexAttribPointer(corner, 2, GLES20.GL_FLOAT, false, 0, CORNERS)
            GLES20.glDrawArrays(GLES20.GL_TRIANGLE_STRIP, 0, 4)
        }
    }

    private companion object {
        const val WAIT_MS = 2_000L
        const val EGL_RECORDABLE_ANDROID = 0x3142
        val NOTHING = PictureSize(1, 1)

        /** A bitmap's first row is its top, a texture's its bottom. */
        val UPSIDE_DOWN = floatArrayOf(1f, 0f, 0f, 0f, 0f, -1f, 0f, 0f, 0f, 0f, 1f, 0f, 0f, 1f, 0f, 1f)

        val CORNERS: FloatBuffer = ByteBuffer.allocateDirect(32).order(ByteOrder.nativeOrder()).asFloatBuffer().apply {
            put(floatArrayOf(0f, 0f, 1f, 0f, 0f, 1f, 1f, 1f))
            position(0)
        }

        const val VERTEX = """
            attribute vec2 corner;
            uniform mat4 picture;
            uniform mat4 lens;
            varying vec2 at;
            void main() {
                gl_Position = vec4(corner * 2.0 - 1.0, 0.0, 1.0);
                at = (lens * picture * vec4(corner, 0.0, 1.0)).xy;
            }
        """

        const val CAMERA = "#extension GL_OES_EGL_image_external : require\n" + """
            precision mediump float;
            varying vec2 at;
            uniform samplerExternalOES texture;
            void main() { gl_FragColor = texture2D(texture, at); }
        """

        const val PLAIN = """
            precision mediump float;
            varying vec2 at;
            uniform sampler2D texture;
            void main() { gl_FragColor = texture2D(texture, at); }
        """

        fun smooth(kind: Int) {
            GLES20.glTexParameteri(kind, GLES20.GL_TEXTURE_MIN_FILTER, GLES20.GL_LINEAR)
            GLES20.glTexParameteri(kind, GLES20.GL_TEXTURE_MAG_FILTER, GLES20.GL_LINEAR)
            GLES20.glTexParameteri(kind, GLES20.GL_TEXTURE_WRAP_S, GLES20.GL_CLAMP_TO_EDGE)
            GLES20.glTexParameteri(kind, GLES20.GL_TEXTURE_WRAP_T, GLES20.GL_CLAMP_TO_EDGE)
        }
    }
}
