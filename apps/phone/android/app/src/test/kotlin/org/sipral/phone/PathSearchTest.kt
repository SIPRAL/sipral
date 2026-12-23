// SPDX-License-Identifier: AGPL-3.0-only OR LicenseRef-Sipral-Commercial
// Copyright (c) 2026 Sipral
//
// When a call asks its far end for another path: one request at a time, the
// end that placed the call first, the same sockets for a path lost and new
// ones for another network, and not for ever at a far end that refuses.

package org.sipral.phone

import org.sipral.phone.PathSearch.Way
import org.testng.Assert.assertEquals
import org.testng.Assert.assertFalse
import org.testng.Assert.assertNull
import org.testng.Assert.assertTrue
import org.testng.annotations.Test

class PathSearchTest {
    @Test
    fun aCallWithAPathAsksForNothing() {
        val search = PathSearch(outgoing = true)
        assertNull(search.next(0, lost = false))
        assertFalse(search.settled(refused = true, now = 0), "a refused hold is not a refused path")
        assertNull(search.next(60_000, lost = false))
    }

    @Test
    fun theEndThatPlacedTheCallAsksFirst() {
        assertEquals(PathSearch(outgoing = true).next(0, lost = true), Way.SAME_SOCKETS)
        val answered = PathSearch(outgoing = false)
        assertNull(answered.next(0, lost = true))
        assertNull(answered.next(3_999, lost = true))
        assertEquals(answered.next(4_000, lost = true), Way.SAME_SOCKETS)

        val spared = PathSearch(outgoing = false)
        assertNull(spared.next(0, lost = true))
        assertNull(spared.next(2_000, lost = false), "the other end found one")
        assertNull(spared.next(5_000, lost = false))
        assertNull(spared.next(9_000, lost = true), "lost again, and counted from then")
    }

    @Test
    fun aLostPathIsAskedForUntilThereIsOne() {
        val search = PathSearch(outgoing = true)
        assertEquals(search.next(0, lost = true), Way.SAME_SOCKETS)
        assertNull(search.next(20_000, lost = true), "one request at a time")
        search.done(sent = true)
        assertTrue(search.settled(refused = false, now = 20_000))
        assertNull(search.next(20_000, lost = true))
        assertNull(search.next(29_999, lost = true))
        assertEquals(search.next(30_000, lost = true), Way.SAME_SOCKETS)
        search.done(sent = false)
        assertNull(search.next(31_000, lost = false))
        assertEquals(search.next(90_000, lost = true), Way.SAME_SOCKETS, "the next loss is a new one")
    }

    @Test
    fun aCallThatWaitsForAnotherAnswerAsksEachSecond() {
        val search = PathSearch(outgoing = true)
        search.moved(0)
        assertEquals(search.next(0, lost = false), Way.NEW_SOCKETS)
        search.busy(0)
        assertNull(search.next(999, lost = false))
        assertEquals(search.next(1_000, lost = false), Way.NEW_SOCKETS)
        search.done(sent = true)
        assertNull(search.next(60_000, lost = false))

        assertEquals(search.next(70_000, lost = true), Way.SAME_SOCKETS)
        search.busy(70_000)
        assertNull(search.next(71_000, lost = false), "there is a path by now")
    }

    @Test
    fun aNewNetworkIsFollowedWhateverThePath() {
        val lost = PathSearch(outgoing = false)
        assertNull(lost.next(0, lost = true))
        lost.moved(1_000)
        assertEquals(lost.next(1_000, lost = true), Way.NEW_SOCKETS)

        val twice = PathSearch(outgoing = true)
        twice.moved(0)
        assertEquals(twice.next(0, lost = false), Way.NEW_SOCKETS)
        twice.moved(500)
        assertNull(twice.next(500, lost = false))
        twice.done(sent = true)
        assertEquals(twice.next(1_000, lost = false), Way.NEW_SOCKETS, "changed again while the first was asked")
    }

    @Test
    fun aRefusedMoveIsMadeAgainAFewTimes() {
        val search = PathSearch(outgoing = true)
        search.moved(0)
        for (time in listOf(0L, 2_000L, 4_000L)) {
            assertEquals(search.next(time, lost = false), Way.NEW_SOCKETS)
            search.done(sent = true)
            assertTrue(search.settled(refused = true, now = time))
            assertFalse(search.settled(refused = true, now = time), "not a change of the path's")
            assertNull(search.next(time + 1_999, lost = false))
        }
        assertEquals(search.next(6_000, lost = false), Way.NEW_SOCKETS)
        search.done(sent = true)
        assertTrue(search.settled(refused = true, now = 6_000))
        assertNull(search.next(60_000, lost = false), "a far end that keeps refusing is left alone")
    }
}
