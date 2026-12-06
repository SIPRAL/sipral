// SPDX-License-Identifier: AGPL-3.0-only OR LicenseRef-Sipral-Commercial
// Copyright (c) 2026 Sipral
//
// Recents: one line per call, newest first, kept in one file in the
// application's no-backup storage. The encoding is plain text with no
// Android in it, so the JVM tests read and write it as the phone does.

package org.sipral.phone

import java.io.File
import java.text.DateFormat
import java.util.Date
import java.util.UUID

/** One call in Recents. */
data class CallRecord(
    val id: String = UUID.randomUUID().toString(),
    val startedAt: Long,
    val incoming: Boolean,
    /** What to dial back: the far end's number or address. */
    val number: String,
    val name: String? = null,
    val outcome: Outcome,
    /** Seconds of talk, zero when nobody answered. */
    val seconds: Int = 0,
    /** Why a call of the person's did not connect ([callEndText]). */
    val endText: String? = null,
) {
    enum class Outcome { ANSWERED, MISSED, DECLINED, NOT_ANSWERED, BUSY_HERE }

    val title: String get() = name?.takeIf { it.isNotBlank() } ?: number
    val isMissed: Boolean get() = outcome == Outcome.MISSED || outcome == Outcome.BUSY_HERE

    /** `4:12`, `Missed`, `Busy`, as the row says it. */
    val summary: String
        get() = when (outcome) {
            Outcome.ANSWERED -> if (seconds > 0) duration(seconds) else if (incoming) "Answered" else "Connected"
            Outcome.MISSED -> "Missed"
            Outcome.BUSY_HERE -> "Missed while on another call"
            Outcome.DECLINED -> "Declined"
            Outcome.NOT_ANSWERED -> endText ?: "Not answered"
        }
}

/** `0:07`, `4:12`, `1:02:03`. */
fun duration(seconds: Int): String {
    val h = seconds / 3600
    val m = (seconds % 3600) / 60
    val s = seconds % 60
    return if (h > 0) "%d:%02d:%02d".format(h, m, s) else "%d:%02d".format(m, s)
}

/** The time of a call, the date too when it was not today. */
fun whenText(at: Long, now: Long = System.currentTimeMillis()): String {
    val dateFormat = DateFormat.getDateInstance(DateFormat.SHORT)
    val time = DateFormat.getTimeInstance(DateFormat.SHORT).format(Date(at))
    val day = dateFormat.format(Date(at))
    return if (day == dateFormat.format(Date(now))) time else "$day $time"
}

/**
 * Records as lines of tab-separated fields, a version first: a tab, a line
 * break or a backslash inside a field is written `\t`, `\n`, `\\`, and an
 * absent field is empty. A line this version cannot read is skipped rather
 * than losing the rest.
 */
object RecentsCodec {
    private const val VERSION = "1"

    fun encode(records: List<CallRecord>): String = buildString {
        for (r in records) {
            append(
                listOf(
                    VERSION, r.id, r.startedAt.toString(), if (r.incoming) "in" else "out", r.number,
                    r.name.orEmpty(), r.outcome.name, r.seconds.toString(), r.endText.orEmpty(),
                ).joinToString("\t") { escape(it) },
            )
            append('\n')
        }
    }

    fun decode(text: String): List<CallRecord> = text.split('\n').mapNotNull { line ->
        if (line.isEmpty()) return@mapNotNull null
        val f = line.split('\t').map(::unescape)
        if (f.size < 9 || f[0] != VERSION) return@mapNotNull null
        runCatching {
            CallRecord(
                id = f[1],
                startedAt = f[2].toLong(),
                incoming = f[3] == "in",
                number = f[4],
                name = f[5].ifEmpty { null },
                outcome = CallRecord.Outcome.valueOf(f[6]),
                seconds = f[7].toInt(),
                endText = f[8].ifEmpty { null },
            )
        }.getOrNull()
    }

    private fun escape(field: String): String =
        field.replace("\\", "\\\\").replace("\t", "\\t").replace("\n", "\\n").replace("\r", "")

    private fun unescape(field: String): String {
        if ('\\' !in field) return field
        val out = StringBuilder()
        var i = 0
        while (i < field.length) {
            val c = field[i]
            if (c == '\\' && i + 1 < field.length) {
                when (field[i + 1]) {
                    't' -> out.append('\t')
                    'n' -> out.append('\n')
                    else -> out.append(field[i + 1])
                }
                i += 2
            } else {
                out.append(c)
                i++
            }
        }
        return out.toString()
    }
}

/**
 * Recents, newest first, the last [limit] calls, in [file]. Every change is
 * written at once, through a temporary file, so a process killed halfway
 * leaves the previous list.
 */
class RecentsStore(private val file: File, private val limit: Int = LIMIT) {
    var records: List<CallRecord> = load()
        private set

    /** Told of every change, for the screen. */
    var changed: (List<CallRecord>) -> Unit = {}

    fun add(record: CallRecord) {
        records = (listOf(record) + records).take(limit)
        save()
    }

    fun delete(id: String) {
        records = records.filterNot { it.id == id }
        save()
    }

    fun clear() {
        records = emptyList()
        save()
    }

    private fun load(): List<CallRecord> = runCatching { RecentsCodec.decode(file.readText()) }.getOrDefault(emptyList())

    private fun save() {
        changed(records)
        runCatching {
            file.parentFile?.mkdirs()
            val temporary = File(file.parentFile, file.name + ".tmp")
            temporary.writeText(RecentsCodec.encode(records))
            if (!temporary.renameTo(file)) {
                file.writeText(RecentsCodec.encode(records))
                temporary.delete()
            }
        }
    }

    companion object {
        const val LIMIT = 500
    }
}
