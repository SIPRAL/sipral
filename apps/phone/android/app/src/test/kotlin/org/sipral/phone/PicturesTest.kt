// SPDX-License-Identifier: AGPL-3.0-only OR LicenseRef-Sipral-Commercial
// Copyright (c) 2026 Sipral
//
// The arithmetic of a video call: what a level leaves room for, which corner
// of the camera's picture lands where, how frames are thinned, and what is
// read out of an H.264 stream.

package org.sipral.phone

import java.io.ByteArrayOutputStream
import java.nio.ByteBuffer
import org.testng.Assert.assertEquals
import org.testng.Assert.assertNotNull
import org.testng.Assert.assertNull
import org.testng.Assert.assertTrue
import org.testng.annotations.Test

class PicturesTest {
    @Test
    fun aLevelBoundsTheSizeAndTheRate() {
        assertEquals(planFor(31, portrait = false, thrifty = false), EncoderPlan(PictureSize(1280, 720), 30, 1_500_000))
        assertEquals(planFor(31, portrait = true, thrifty = true), EncoderPlan(PictureSize(360, 640), 30, 600_000))
        // 40500 macroblocks a second over 920 a frame
        assertEquals(planFor(30, portrait = false, thrifty = false).size, PictureSize(640, 360))
        // 640x360 fits level 2.2 at 22 frames a second
        assertEquals(planFor(22, portrait = false, thrifty = false), EncoderPlan(PictureSize(640, 360), 22, 600_000))
        assertEquals(planFor(13, portrait = false, thrifty = false).size, PictureSize(320, 176))
        assertEquals(planFor(10, portrait = false, thrifty = false), EncoderPlan(PictureSize(176, 144), 15, 64_000))
        // a level no table has
        assertEquals(planFor(0, portrait = false, thrifty = false).size, PictureSize(176, 144))
        for (level in listOf(9, 10, 11, 12, 13, 20, 21, 22, 30, 31, 40, 52)) {
            assertTrue(planFor(level, portrait = true, thrifty = false).framesPerSecond >= 15, "level $level")
        }
    }

    /** Where in the picture the corner ([x], [y]) of what is drawn comes from. */
    private fun FloatArray.at(x: Float, y: Float) =
        (this[0] * x + this[4] * y + this[12]) to (this[1] * x + this[5] * y + this[13])

    private fun assertPoint(found: Pair<Float, Float>, x: Float, y: Float) {
        assertEquals(found.first, x, 1e-4f)
        assertEquals(found.second, y, 1e-4f)
    }

    @Test
    fun aPictureIsTurnedMirroredAndCropped() {
        val upright = PictureSize(720, 1280)
        val plain = pictureMatrix(upright, 0, mirror = false, out = PictureSize(360, 640))
        assertPoint(plain.at(0f, 0f), 0f, 0f)
        assertPoint(plain.at(1f, 1f), 1f, 1f)
        val mirrored = pictureMatrix(upright, 0, mirror = true, out = PictureSize(360, 640))
        assertPoint(mirrored.at(0f, 0f), 1f, 0f)
        assertPoint(mirrored.at(1f, 1f), 0f, 1f)
        // a square out of a tall picture keeps its middle
        val square = pictureMatrix(upright, 0, mirror = false, out = PictureSize(500, 500))
        assertPoint(square.at(0f, 0f), 0f, 0.5f - 0.28125f)
        assertPoint(square.at(1f, 1f), 1f, 0.5f + 0.28125f)
    }

    @Test
    fun aTurnedDisplayTurnsThePictureBack() {
        val upright = PictureSize(720, 1280)
        // Rotation 90: the device was turned a quarter counter-clockwise, so
        // the edge that was its right is now on top.
        val once = pictureMatrix(upright, 1, mirror = false, out = PictureSize(1280, 720))
        assertPoint(once.at(0f, 1f), 1f, 1f)
        assertPoint(once.at(1f, 1f), 1f, 0f)
        assertPoint(once.at(0f, 0f), 0f, 1f)
        val twice = pictureMatrix(upright, 2, mirror = false, out = PictureSize(720, 1280))
        assertPoint(twice.at(0f, 0f), 1f, 1f)
        val thrice = pictureMatrix(upright, 3, mirror = false, out = PictureSize(1280, 720))
        assertPoint(thrice.at(0f, 1f), 0f, 0f)
        assertPoint(thrice.at(1f, 1f), 0f, 1f)
    }

    @Test
    fun framesAreThinnedEvenly() {
        val halved = FramePacer(15)
        assertEquals((0 until 60).count { halved.takes(it * 33_333_333L) }, 30)
        // a camera at the rate wanted, a little early and a little late
        val same = FramePacer(30)
        assertEquals((0 until 60).count { same.takes(it * 33_333_333L + if (it % 2 == 0) 4_000_000 else -4_000_000) }, 60)
        // a stop does not leave a burst behind
        val stopped = FramePacer(10)
        assertTrue(stopped.takes(0))
        assertTrue(stopped.takes(5_000_000_000))
        assertTrue(!stopped.takes(5_010_000_000))
    }

    /** Writes a parameter set the way an encoder does. */
    private class Bits {
        private val bits = ArrayList<Int>()

        fun u(count: Int, value: Int) = apply { for (at in count - 1 downTo 0) bits += value shr at and 1 }

        fun ue(value: Int) = apply {
            val length = 32 - Integer.numberOfLeadingZeros(value + 1)
            u(length - 1, 0)
            u(length, value + 1)
        }

        /** Closed by the stop bit, with the emulation bytes put in. */
        fun unit(header: Int): ByteArray {
            u(1, 1)
            while (bits.size % 8 != 0) bits += 0
            val out = ByteArrayOutputStream()
            out.write(byteArrayOf(0, 0, 0, 1, header.toByte()))
            var zeros = 0
            for (octet in bits.chunked(8) { it.fold(0) { value, bit -> value shl 1 or bit } }) {
                if (zeros >= 2 && octet <= 3) {
                    out.write(3)
                    zeros = 0
                }
                out.write(octet)
                zeros = if (octet == 0) zeros + 1 else 0
            }
            return out.toByteArray()
        }
    }

    private fun baseline(across: Int, down: Int, cropBottom: Int): ByteArray =
        Bits().u(8, 66).u(8, 0xc0).u(8, 31).ue(0).ue(0).ue(2).ue(1).u(1, 0).ue(across - 1).ue(down - 1).u(1, 1).u(1, 1)
            .apply { if (cropBottom == 0) u(1, 0) else u(1, 1).ue(0).ue(0).ue(0).ue(cropBottom) }
            .u(1, 0).unit(0x67)

    private val pictureSet = byteArrayOf(0, 0, 0, 1, 0x68, 0x11, 0x22)
    private val slice = byteArrayOf(0, 0, 1, 0x65, 0x33, 0x44)

    @Test
    fun aKeyframeSaysItsSize() {
        val sequence = baseline(80, 45, cropBottom = 0)
        val read = parameterSetsIn(ByteBuffer.wrap(sequence + pictureSet + slice))!!
        assertEquals(read.size, PictureSize(1280, 720))
        assertEquals(read.sequence, sequence)
        assertEquals(read.picture, pictureSet)
        assertTrue(read.same(parameterSetsIn(ByteBuffer.wrap(sequence + pictureSet))))
        // 23 macroblocks down are 368 rows, of which four pairs are cut
        assertEquals(parameterSetsIn(ByteBuffer.wrap(baseline(40, 23, 4) + pictureSet))!!.size, PictureSize(640, 360))
    }

    @Test
    fun aHighProfileSetIsReadPastItsScalingLists() {
        val high = Bits().u(8, 100).u(8, 0).u(8, 31).ue(0)
            .ue(1).ue(0).ue(0).u(1, 0)
            // the first list given, all sixteen (+8, then no change), the other seven left out
            .u(1, 1).u(1, 1).ue(15).apply { repeat(15) { ue(0) } }.apply { repeat(7) { u(1, 0) } }
            .ue(0).ue(0).ue(2).ue(1).u(1, 0).ue(39).ue(29).u(1, 1).u(1, 1).u(1, 0).u(1, 0).unit(0x67)
        assertEquals(parameterSetsIn(ByteBuffer.wrap(high + pictureSet))!!.size, PictureSize(640, 480))
    }

    @Test
    fun aFrameWithoutBothSetsHasNone() {
        assertNull(parameterSetsIn(ByteBuffer.wrap(slice)))
        assertNull(parameterSetsIn(ByteBuffer.wrap(baseline(80, 45, 0) + slice)))
        assertNull(parameterSetsIn(ByteBuffer.allocate(0)))
        // cut short: the sets are there and the size is not to be read
        val short = byteArrayOf(0, 0, 0, 1, 0x67, 66) + pictureSet
        assertNotNull(parameterSetsIn(ByteBuffer.wrap(short)))
        assertNull(parameterSetsIn(ByteBuffer.wrap(short))!!.size)
    }

    @Test
    fun aFrameIsReadBetweenItsPositionAndItsLimit() {
        val frame = ByteBuffer.allocateDirect(200)
        frame.put(ByteArray(7) { 9 }).put(baseline(80, 45, 0)).put(pictureSet).put(slice)
        frame.limit(frame.position()).position(7)
        assertEquals(parameterSetsIn(frame)!!.size, PictureSize(1280, 720))
        assertEquals(frame.position(), 7)
    }
}
