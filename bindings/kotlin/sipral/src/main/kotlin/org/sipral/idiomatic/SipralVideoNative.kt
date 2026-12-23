// SPDX-License-Identifier: AGPL-3.0-only OR LicenseRef-Sipral-Commercial
// Copyright (c) 2026 Sipral
//
// Hand-written, beside idiomatic_media.c: the video entry points whose
// structs a caller part-fills with buffers, and those a frame or a datagram
// crosses through many times a second. They take direct buffers, so nothing
// is copied on the way into the library or out of it.

package org.sipral.idiomatic

import java.nio.ByteBuffer

/** Internal: [CallVideo] and [SipralClient] are the only callers and own
 * correctly sized buffers. Each returns a `sipral_status_t`. */
internal object SipralVideoNative {
    init {
        System.loadLibrary("sipral_jni")
    }

    /** How many numbers [pollTransmit], [pollFarewell] and [next] hand back. */
    const val NUMBERS = 6

    /** `sipral_video_poll_transmit`; [out] comes back as `[len,
     * destination_len, next_poll_in_ms, has_deadline, control, 0]`. */
    external fun pollTransmit(
        video: Long,
        nowMs: Long,
        outData: ByteBuffer,
        outDestination: ByteArray,
        out: LongArray,
    ): Int

    /** `sipral_stack_poll_video_farewell`, filled like [pollTransmit] with
     * the call it belongs to last. */
    external fun pollFarewell(stack: Long, outData: ByteBuffer, outDestination: ByteArray, out: LongArray): Int

    /** `sipral_video_next`; [out] comes back as `[len, kind, keyframe,
     * timestamp, arrived_ms, after_loss]`. */
    external fun next(video: Long, outData: ByteBuffer, out: LongArray): Int

    /** `sipral_video_send_frame`, of the [length] bytes at [offset]. */
    external fun sendFrame(video: Long, data: ByteBuffer, offset: Int, length: Int, capturedMs: Long): Int

    /** `sipral_video_receive`, of the first [length] bytes; [from] is
     * `host:port`. */
    external fun receive(video: Long, data: ByteBuffer, length: Int, from: ByteArray, nowMs: Long): Int

    /** `sipral_call_move_video`; [publicAddress] is null for a socket seen
     * from outside as it is. */
    external fun moveVideo(stack: Long, call: Long, address: ByteArray, publicAddress: ByteArray?): Int
}
