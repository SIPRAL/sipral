// SPDX-License-Identifier: AGPL-3.0-only OR LicenseRef-Sipral-Commercial
// Copyright (c) 2026 Sipral
//
// The phone's own settings over a store: what is kept, a new ringtone on a
// new notification channel, and the More features card back at most once
// a month after it is closed.

package org.sipral.phone

import org.testng.Assert.assertEquals
import org.testng.Assert.assertFalse
import org.testng.Assert.assertNull
import org.testng.Assert.assertTrue
import org.testng.annotations.Test

class PreferencesTest {
    @Test
    fun settingsAreKeptInTheStore() {
        val values = MemoryValues()
        val settings = PhoneSettings(values)
        assertEquals(settings.voicemail, "")
        assertFalse(settings.setupDone)
        settings.voicemail = " *97 "
        settings.setupDone = true
        val again = PhoneSettings(values)
        assertEquals(again.voicemail, "*97")
        assertTrue(again.setupDone)
        again.voicemail = ""
        assertNull(values.string("voicemail"))
    }

    @Test
    fun eachRingtoneHasItsOwnChannel() {
        val settings = PhoneSettings(MemoryValues())
        assertNull(settings.ringtone)
        assertEquals(settings.ringtoneGeneration, 0L)
        settings.ringtone = "content://media/internal/audio/media/12"
        assertEquals(settings.ringtoneGeneration, 1L)
        settings.ringtone = null
        assertEquals(settings.ringtoneGeneration, 2L)
        assertNull(settings.ringtone)
    }

    @Test
    fun theCardComesBackAMonthAfterItWasClosed() {
        val settings = PhoneSettings(MemoryValues())
        val now = 1_800_000_000_000L
        assertTrue(settings.showsCard(now))
        settings.cardClosedAt = now
        assertFalse(settings.showsCard(now + 1))
        assertFalse(settings.showsCard(now + CARD_PAUSE_MS - 1))
        assertTrue(settings.showsCard(now + CARD_PAUSE_MS))
        // a clock set back does not hide it for good
        assertTrue(settings.showsCard(now - 1))
    }
}
