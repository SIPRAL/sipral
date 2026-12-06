// SPDX-License-Identifier: AGPL-3.0-only OR LicenseRef-Sipral-Commercial
// Copyright (c) 2026 Sipral
//
// The first-run steps and the Account test from what the phone allows: a
// step already done is skipped, a setting the release does not have is not
// asked, and each problem comes with the page that fixes it.

package org.sipral.phone

import org.testng.Assert.assertEquals
import org.testng.Assert.assertTrue
import org.testng.annotations.Test

class ReadinessTest {
    private val allowed = ReadinessFacts(
        sdk = 34,
        microphone = true,
        notifications = true,
        notificationsShown = true,
        fullScreenIntent = true,
        batteryUnrestricted = true,
        backgroundRestricted = false,
    )

    @Test
    fun aPhoneThatAllowsEverythingGoesStraightToTheTest() {
        assertEquals(nextStep(0, allowed), SetupStep.TEST)
    }

    @Test
    fun eachMissingPermissionIsOneStepInOrder() {
        val nothing = allowed.copy(microphone = false, notifications = false, fullScreenIntent = false, batteryUnrestricted = false)
        assertEquals(nextStep(0, nothing), SetupStep.NOTIFICATIONS)
        assertEquals(nextStep(SetupStep.NOTIFICATIONS.ordinal + 1, nothing), SetupStep.MICROPHONE)
        assertEquals(nextStep(SetupStep.MICROPHONE.ordinal + 1, nothing), SetupStep.FULL_SCREEN)
        assertEquals(nextStep(SetupStep.FULL_SCREEN.ordinal + 1, nothing), SetupStep.BATTERY)
        assertEquals(nextStep(SetupStep.BATTERY.ordinal + 1, nothing), SetupStep.TEST)
    }

    @Test
    fun anOldReleaseIsNotAskedWhatItDoesNotHave() {
        val android8 = allowed.copy(sdk = 26, notifications = null, fullScreenIntent = null, backgroundRestricted = null)
        assertEquals(nextStep(0, android8), SetupStep.TEST)
    }

    @Test
    fun aRegisteredAccountOnAnAllowingPhoneIsAllGood() {
        val lines = accountTest(AccountState.Registered("sip.example.com"), allowed)
        assertTrue(lines.all { it.ok }, lines.toString())
        assertEquals(lines.first().text, "Registered with sip.example.com")
    }

    @Test
    fun eachProblemCarriesItsFix() {
        val lines = accountTest(
            AccountState.Failed("The server refused the username or password."),
            allowed.copy(microphone = false, notificationsShown = false, fullScreenIntent = false, batteryUnrestricted = false),
        )
        assertEquals(
            lines.map { it.fix },
            listOf(Fix.ADVANCED, Fix.APP_SETTINGS, Fix.NOTIFICATION_SETTINGS, Fix.FULL_SCREEN_SETTINGS, Fix.BATTERY_SETTINGS),
        )
        assertTrue(lines.none { it.ok })
    }

    @Test
    fun aBackgroundRestrictionIsSaidInsteadOfTheBattery() {
        val lines = accountTest(AccountState.Checking, allowed.copy(backgroundRestricted = true, batteryUnrestricted = false))
        assertEquals(lines.map { it.fix }, listOf(null, Fix.APP_SETTINGS))
    }
}
