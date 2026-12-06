// SPDX-License-Identifier: AGPL-3.0-only OR LicenseRef-Sipral-Commercial
// Copyright (c) 2026 Sipral
//
// Recents on disk: every field read back as written, separators inside a
// field kept, a line from another version skipped, the newest first and no
// more than the limit, and a process started later reading the same list.

package org.sipral.phone

import java.nio.file.Files
import org.testng.Assert.assertEquals
import org.testng.Assert.assertTrue
import org.testng.annotations.Test

class RecentsTest {
    private fun record(number: String, at: Long, outcome: CallRecord.Outcome = CallRecord.Outcome.ANSWERED) =
        CallRecord(startedAt = at, incoming = true, number = number, outcome = outcome, seconds = 72)

    @Test
    fun everyFieldIsReadBackAsWritten() {
        val records = listOf(
            CallRecord(startedAt = 1_700_000_000_000, incoming = false, number = "+40721000000", name = "Ana\tPop\\x\nY",
                outcome = CallRecord.Outcome.NOT_ANSWERED, endText = "Busy"),
            record("100", 1_700_000_100_000, CallRecord.Outcome.MISSED),
            record("200", 1_700_000_200_000, CallRecord.Outcome.BUSY_HERE).copy(name = null),
        )
        assertEquals(RecentsCodec.decode(RecentsCodec.encode(records)), records)
    }

    @Test
    fun aLineThisVersionCannotReadIsSkipped() {
        val good = RecentsCodec.encode(listOf(record("100", 1)))
        val text = "9\tfuture\tline\n" + "1\tbroken\n" + good
        assertEquals(RecentsCodec.decode(text).map { it.number }, listOf("100"))
    }

    @Test
    fun theStoreKeepsTheNewestFirstUpToItsLimitAcrossProcesses() {
        val file = Files.createTempDirectory("recents").resolve("recents.txt").toFile()
        val store = RecentsStore(file, limit = 3)
        var told = 0
        store.changed = { told++ }
        for (i in 1..5) store.add(record("$i", i.toLong()))
        assertEquals(store.records.map { it.number }, listOf("5", "4", "3"))
        assertEquals(told, 5)
        store.delete(store.records[1].id)
        val later = RecentsStore(file, limit = 3)
        assertEquals(later.records.map { it.number }, listOf("5", "3"))
        later.clear()
        assertTrue(RecentsStore(file).records.isEmpty())
    }

    @Test
    fun theRowSaysHowTheCallWent() {
        assertEquals(record("1", 0).summary, "1:12")
        assertEquals(record("1", 0).copy(seconds = 3725).summary, "1:02:05")
        assertEquals(record("1", 0, CallRecord.Outcome.MISSED).summary, "Missed")
        assertTrue(record("1", 0, CallRecord.Outcome.BUSY_HERE).isMissed)
        assertEquals(record("1", 0, CallRecord.Outcome.NOT_ANSWERED).copy(endText = "Busy").summary, "Busy")
        assertEquals(record("1", 0).copy(name = " ").title, "1")
    }
}
