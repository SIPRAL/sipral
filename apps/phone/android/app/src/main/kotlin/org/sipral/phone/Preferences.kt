// SPDX-License-Identifier: AGPL-3.0-only OR LicenseRef-Sipral-Commercial
// Copyright (c) 2026 Sipral
//
// The phone's own settings, apart from the account: the voicemail number,
// the ringtone, whether the first-run steps are done, and when the More
// features card was closed. Read and written through [KeyValues], so the
// JVM tests run the same code over a map.

package org.sipral.phone

import android.content.Context

/** The few typed values the settings need from a store. */
interface KeyValues {
    fun string(key: String): String?
    fun long(key: String): Long?
    fun put(key: String, value: String?)
    fun put(key: String, value: Long?)
}

/** [KeyValues] over SharedPreferences, written in the background. */
class PreferenceValues(context: Context, name: String) : KeyValues {
    private val prefs = context.getSharedPreferences(name, Context.MODE_PRIVATE)

    override fun string(key: String): String? = prefs.getString(key, null)

    override fun long(key: String): Long? = if (prefs.contains(key)) prefs.getLong(key, 0) else null

    override fun put(key: String, value: String?) {
        prefs.edit().apply { if (value == null) remove(key) else putString(key, value) }.apply()
    }

    override fun put(key: String, value: Long?) {
        prefs.edit().apply { if (value == null) remove(key) else putLong(key, value) }.apply()
    }
}

/** [KeyValues] in memory. */
class MemoryValues : KeyValues {
    private val values = HashMap<String, Any>()

    override fun string(key: String): String? = values[key] as? String

    override fun long(key: String): Long? = values[key] as? Long

    override fun put(key: String, value: String?) {
        if (value == null) values.remove(key) else values[key] = value
    }

    override fun put(key: String, value: Long?) {
        if (value == null) values.remove(key) else values[key] = value
    }
}

class PhoneSettings(private val values: KeyValues) {
    /** What "Call voicemail" dials; empty when the operator gave none. */
    var voicemail: String
        get() = values.string(VOICEMAIL).orEmpty()
        set(value) = values.put(VOICEMAIL, value.trim().ifEmpty { null })

    /** The ringtone the person chose (a content URI), null for the phone's
     * own default. */
    var ringtone: String?
        get() = values.string(RINGTONE)
        set(value) {
            values.put(RINGTONE, value)
            // a notification channel's sound cannot change once made, so a
            // new ringtone rings through a new channel
            values.put(RINGTONE_GENERATION, ringtoneGeneration + 1)
        }

    /** Which incoming-call channel carries [ringtone]. */
    val ringtoneGeneration: Long get() = values.long(RINGTONE_GENERATION) ?: 0

    /** The permission steps and the account test were gone through once. */
    var setupDone: Boolean
        get() = values.long(SETUP_DONE) == 1L
        set(value) = values.put(SETUP_DONE, if (value) 1L else null)

    /** When the More features card was last closed, or null. */
    var cardClosedAt: Long?
        get() = values.long(CARD_CLOSED_AT)
        set(value) = values.put(CARD_CLOSED_AT, value)

    /** The More features card shows until it is closed, and comes back at
     * most once a month after that. */
    fun showsCard(now: Long): Boolean = cardShown(cardClosedAt, now)

    private companion object {
        const val VOICEMAIL = "voicemail"
        const val RINGTONE = "ringtone"
        const val RINGTONE_GENERATION = "ringtone_generation"
        const val SETUP_DONE = "setup_done"
        const val CARD_CLOSED_AT = "card_closed_at"
    }
}

/** A month, as the card counts it. */
const val CARD_PAUSE_MS = 30L * 24 * 60 * 60 * 1000

/** Whether the card shows at [now], closed last at [closedAt]. */
fun cardShown(closedAt: Long?, now: Long): Boolean = closedAt == null || now - closedAt >= CARD_PAUSE_MS || now < closedAt
