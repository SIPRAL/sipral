// SPDX-License-Identifier: AGPL-3.0-only OR LicenseRef-Sipral-Commercial
// Copyright (c) 2026 Sipral

package org.sipral.phone

/**
 * When one call is next to ask its far end for another path, and what became
 * of the last time. [outgoing]: the two ends lose a path together, and the one
 * that placed the call asks first. Times are milliseconds of any one clock.
 */
class PathSearch(private val outgoing: Boolean) {
    /** What asking takes. */
    enum class Way {
        /** The network is the one it was, and the sockets are good. */
        SAME_SOCKETS,
        NEW_SOCKETS,
    }

    /** ICE lost the path of the sound. */
    var soundLost = false

    private var at: Long? = null

    /** Wanted because the path was lost, and not for a new network. */
    private var onlyWhileLost = false

    /** The request is being made now. */
    private var asking = false

    /** Asked, and not answered yet. */
    private var open = false

    /** Asked at least once since the path was lost. */
    private var asked = false
    private var refusals = 0

    /** The phone is on another network, and the call is to follow. */
    fun moved(now: Long) = want(now, lost = false)

    /** How to ask, if it is time to: [done] or [busy] is then to follow.
     * [lost]: a path of the call, the sound's or the picture's, is gone. */
    fun next(now: Long, lost: Boolean): Way? {
        if (!lost) {
            asked = false
            if (onlyWhileLost) at = null
        } else if (at == null && !asking) {
            want(now + if (asked) ASK_AGAIN_MS else if (outgoing) 0 else SECOND_MS, lost = true)
        }
        if (asking || now < (at ?: return null)) return null
        at = null
        asking = true
        return if (onlyWhileLost) Way.SAME_SOCKETS else Way.NEW_SOCKETS
    }

    /** Another change of the call is unanswered: asked again a little later. */
    fun busy(now: Long) {
        asking = false
        if (at == null) at = now + BUSY_MS
    }

    /** The request left, or never will. */
    fun done(sent: Boolean) {
        asking = false
        open = sent
        asked = true
    }

    /** The far end took a change of the call, or refused one: whether that was
     * this one. A refusal, which may be two requests that crossed, is answered
     * with another a few times, on new sockets: a refused move has no path. */
    fun settled(refused: Boolean, now: Long): Boolean {
        if (!open) return false
        open = false
        refusals = if (refused) refusals + 1 else 0
        if (refused && refusals <= REFUSALS) want(now + if (outgoing) CROSSED_FIRST_MS else SECOND_MS, lost = false)
        return true
    }

    private fun want(time: Long, lost: Boolean) {
        onlyWhileLost = lost
        at = time
    }

    private companion object {
        const val SECOND_MS = 4_000L
        const val CROSSED_FIRST_MS = 2_000L
        const val ASK_AGAIN_MS = 10_000L
        const val BUSY_MS = 1_000L
        const val REFUSALS = 3
    }
}
