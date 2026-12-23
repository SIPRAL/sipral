// SPDX-License-Identifier: AGPL-3.0-only OR LicenseRef-Sipral-Commercial
// Copyright (c) 2026 Sipral
//
// The arithmetic of a video call, with no Android in it so that the JVM
// tests can hold it: what an H.264 level leaves room for, which way up a
// picture goes, and the little of an H.264 stream a decoder has to be told.

package org.sipral.phone

import java.nio.ByteBuffer

/** A picture's size in pixels, the way it is looked at. */
data class PictureSize(val width: Int, val height: Int) {
    val aspect: Float get() = width.toFloat() / height

    /** The same picture on its side. */
    fun turned() = PictureSize(height, width)

    override fun toString() = "${width}x$height"
}

/** What the encoder is asked for. */
data class EncoderPlan(val size: PictureSize, val framesPerSecond: Int, val bitsPerSecond: Int)

/** What a level allows (H.264 Table A-1): macroblocks a second, macroblocks
 * a frame, and thousands of bits a second. */
private class LevelLimit(val level: Int, val blocksPerSecond: Int, val blocksPerFrame: Int, val kilobits: Int)

private val LEVELS = listOf(
    LevelLimit(9, 1_485, 99, 128),
    LevelLimit(10, 1_485, 99, 64),
    LevelLimit(11, 3_000, 396, 192),
    LevelLimit(12, 6_000, 396, 384),
    LevelLimit(13, 11_880, 396, 768),
    LevelLimit(20, 11_880, 396, 2_000),
    LevelLimit(21, 19_800, 792, 4_000),
    LevelLimit(22, 20_250, 1_620, 4_000),
    LevelLimit(30, 40_500, 1_620, 10_000),
    LevelLimit(31, 108_000, 3_600, 14_000),
)

/** The sizes sent, largest first, with the bit rate each looks right at. */
private val SIZES = listOf(
    EncoderPlan(PictureSize(1280, 720), 30, 1_500_000),
    EncoderPlan(PictureSize(640, 360), 30, 600_000),
    EncoderPlan(PictureSize(480, 272), 30, 400_000),
    EncoderPlan(PictureSize(320, 176), 30, 200_000),
    EncoderPlan(PictureSize(176, 144), 30, 100_000),
)

private const val FEWEST_FRAMES = 15

/**
 * The largest picture the far end decodes at [level], a `level_idc`, at
 * fifteen frames a second or more. [thrifty] leaves out the largest: nothing
 * measures how much a network carries, and mobile data often does not carry
 * that one.
 */
fun planFor(level: Int, portrait: Boolean, thrifty: Boolean): EncoderPlan {
    val limit = LEVELS.lastOrNull { it.level <= level } ?: LEVELS.first()
    val fits = SIZES.drop(if (thrifty) 1 else 0).firstOrNull {
        val blocks = blocksIn(it.size)
        blocks <= limit.blocksPerFrame && limit.blocksPerSecond / blocks >= FEWEST_FRAMES
    } ?: SIZES.last()
    return EncoderPlan(
        size = if (portrait) fits.size.turned() else fits.size,
        framesPerSecond = minOf(fits.framesPerSecond, limit.blocksPerSecond / blocksIn(fits.size)),
        bitsPerSecond = minOf(fits.bitsPerSecond, limit.kilobits * 1_000),
    )
}

private fun blocksIn(size: PictureSize): Int = ((size.width + 15) / 16) * ((size.height + 15) / 16)

/**
 * Where in a camera's picture each corner of what is drawn comes from, as a
 * column-major 4x4 matrix over texture coordinates from 0 to 1, y up.
 *
 * [content] is the picture's size upright on a device held as it is by
 * default; [quarterTurns] how far the display has turned from that, as
 * `Display.getRotation` counts; [mirror] flips it left to right as looked at.
 * The picture fills [out] and loses what does not fit, evenly on both sides.
 */
fun pictureMatrix(content: PictureSize, quarterTurns: Int, mirror: Boolean, out: PictureSize): FloatArray {
    val shown = if (quarterTurns % 2 == 0) content else content.turned()
    val wide = shown.aspect / out.aspect
    // the part of the picture that is seen, on each axis as looked at
    val across = (if (wide > 1f) 1f / wide else 1f) * if (mirror) -1f else 1f
    val up = if (wide < 1f) wide else 1f
    // the display's turn undone: a point looked at is this much clockwise in the picture
    val (cos, sin) = when (quarterTurns % 4) {
        1 -> 0f to -1f
        2 -> -1f to 0f
        3 -> 0f to 1f
        else -> 1f to 0f
    }
    val xx = cos * across
    val yx = sin * across
    val xy = -sin * up
    val yy = cos * up
    return floatArrayOf(
        xx, yx, 0f, 0f,
        xy, yy, 0f, 0f,
        0f, 0f, 1f, 0f,
        0.5f - 0.5f * (xx + xy), 0.5f - 0.5f * (yx + yy), 0f, 1f,
    )
}

/** Lets frames through no faster than [framesPerSecond], evenly: a camera
 * may not have a slower setting. */
class FramePacer(framesPerSecond: Int) {
    private val spacing = 1_000_000_000L / framesPerSecond
    private var due = Long.MIN_VALUE

    fun takes(atNs: Long): Boolean {
        // a camera at this very rate comes a little early as often as late
        if (due != Long.MIN_VALUE && atNs < due - spacing / 4) return false
        due = if (due == Long.MIN_VALUE || atNs > due + spacing) atNs + spacing else due + spacing
        return true
    }
}

/** The parameter sets of an H.264 stream, each behind its start code. */
class ParameterSets(val sequence: ByteArray, val picture: ByteArray) {
    /** The size of its pictures, or null for a set that cannot be read. */
    val size: PictureSize? = try {
        SequenceSet(sequence).size()
    } catch (_: IndexOutOfBoundsException) {
        null
    }

    fun same(other: ParameterSets?): Boolean =
        other != null && sequence.contentEquals(other.sequence) && picture.contentEquals(other.picture)
}

/** The parameter sets in front of a keyframe's slices in [frame], Annex B,
 * from its position to its limit; null when either is missing. */
fun parameterSetsIn(frame: ByteBuffer): ParameterSets? {
    var sequence: ByteArray? = null
    var picture: ByteArray? = null
    var at = startCode(frame, frame.position())
    while (at < frame.limit()) {
        val begin = at + 3
        val next = startCode(frame, begin)
        if (begin >= frame.limit()) break
        // a start code of four bytes begins with a zero that is not the unit's
        var end = next
        while (end > begin && end < frame.limit() && frame.get(end - 1) == 0.toByte()) end--
        when (frame.get(begin).toInt() and 0x1f) {
            SEQUENCE_SET -> sequence = unit(frame, begin, end)
            PICTURE_SET -> picture = unit(frame, begin, end)
            // the slices, which nothing of interest follows
            in 1..5 -> break
        }
        at = next
    }
    return ParameterSets(sequence ?: return null, picture ?: return null)
}

private const val SEQUENCE_SET = 7
private const val PICTURE_SET = 8

/** Where the next three-byte start code from [from] on is, or the limit. */
private fun startCode(frame: ByteBuffer, from: Int): Int {
    var at = from
    while (at + 2 < frame.limit()) {
        if (frame.get(at) == 0.toByte() && frame.get(at + 1) == 0.toByte() && frame.get(at + 2) == 1.toByte()) return at
        at++
    }
    return frame.limit()
}

private fun unit(frame: ByteBuffer, begin: Int, end: Int) = ByteArray(4 + end - begin) { index ->
    if (index < 4) (if (index == 3) 1 else 0).toByte() else frame.get(begin + index - 4)
}

/** Reads a sequence parameter set as far as the size (H.264 7.3.2.1.1),
 * behind its four-byte start code. */
private class SequenceSet(unit: ByteArray) {
    private val octets = withoutEmulation(unit, 5)
    private var bit = 0

    fun size(): PictureSize {
        val profile = bits(8)
        bits(16)
        golomb()
        var chroma = 1
        if (profile in WITH_CHROMA) {
            chroma = golomb()
            if (chroma == 3) bits(1)
            golomb()
            golomb()
            bits(1)
            if (bits(1) == 1) skipScaling(if (chroma == 3) 12 else 8)
        }
        golomb()
        when (golomb()) {
            0 -> golomb()
            1 -> {
                bits(1)
                golomb()
                golomb()
                repeat(golomb()) { golomb() }
            }
        }
        golomb()
        bits(1)
        val across = (golomb() + 1) * 16
        val units = golomb() + 1
        val framesOnly = bits(1)
        if (framesOnly == 0) bits(1)
        val down = units * 16 * (2 - framesOnly)
        bits(1)
        if (bits(1) == 0) return PictureSize(across, down)
        val unitX = if (chroma == 1 || chroma == 2) 2 else 1
        val unitY = (if (chroma == 1) 2 else 1) * (2 - framesOnly)
        val (left, right) = golomb() to golomb()
        val (top, bottom) = golomb() to golomb()
        return PictureSize(across - (left + right) * unitX, down - (top + bottom) * unitY)
    }

    private fun skipScaling(lists: Int) {
        repeat(lists) { list ->
            if (bits(1) == 0) return@repeat
            var last = 8
            var next = 8
            repeat(if (list < 6) 16 else 64) {
                if (next != 0) next = (last + signed(golomb()) + 256) % 256
                if (next != 0) last = next
            }
        }
    }

    private fun signed(code: Int): Int = if (code % 2 == 0) -(code / 2) else (code + 1) / 2

    private fun bits(count: Int): Int {
        var read = 0
        repeat(count) {
            read = read shl 1 or (octets[bit / 8].toInt() shr (7 - bit % 8) and 1)
            bit++
        }
        return read
    }

    private fun golomb(): Int {
        var zeros = 0
        while (bits(1) == 0) zeros++
        return (1 shl zeros) - 1 + bits(zeros)
    }

    private companion object {
        /** The profiles whose sets say how their chroma is kept. */
        val WITH_CHROMA = setOf(100, 110, 122, 244, 44, 83, 86, 118, 128, 138, 139, 134, 135)

        /** Without the bytes that keep a start code from appearing in it. */
        fun withoutEmulation(unit: ByteArray, from: Int): ByteArray {
            val kept = ArrayList<Byte>(unit.size)
            var zeros = 0
            for (at in from until unit.size) {
                if (zeros >= 2 && unit[at] == 3.toByte()) {
                    zeros = 0
                    continue
                }
                zeros = if (unit[at] == 0.toByte()) zeros + 1 else 0
                kept += unit[at]
            }
            return kept.toByteArray()
        }
    }
}
