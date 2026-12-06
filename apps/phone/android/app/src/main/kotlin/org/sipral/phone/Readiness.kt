// SPDX-License-Identifier: AGPL-3.0-only OR LicenseRef-Sipral-Commercial
// Copyright (c) 2026 Sipral
//
// What the phone allows this application, and what follows from it: the
// first-run permission steps still needed, and the Account test's lines.
// No Android in it; Diagnostics.facts reads the facts from the phone.

package org.sipral.phone

/** What the phone allows, read when a screen needs it. Null where the
 * release has no such setting. */
data class ReadinessFacts(
    val sdk: Int,
    val microphone: Boolean,
    /** POST_NOTIFICATIONS, from Android 13; null before, where it is not a
     * runtime permission. */
    val notifications: Boolean?,
    /** `NotificationManager.areNotificationsEnabled`. */
    val notificationsShown: Boolean,
    /** `NotificationManager.canUseFullScreenIntent`, from Android 14. */
    val fullScreenIntent: Boolean?,
    /** `PowerManager.isIgnoringBatteryOptimizations`. */
    val batteryUnrestricted: Boolean,
    /** `ActivityManager.isBackgroundRestricted`, from Android 9. */
    val backgroundRestricted: Boolean?,
)

/** The first-run steps, in order; each is shown only while it is needed. */
enum class SetupStep { NOTIFICATIONS, MICROPHONE, FULL_SCREEN, BATTERY, TEST }

fun stepNeeded(step: SetupStep, facts: ReadinessFacts): Boolean = when (step) {
    SetupStep.NOTIFICATIONS -> facts.notifications == false
    SetupStep.MICROPHONE -> !facts.microphone
    SetupStep.FULL_SCREEN -> facts.fullScreenIntent == false
    SetupStep.BATTERY -> !facts.batteryUnrestricted
    SetupStep.TEST -> true
}

/** The first step at or after [from] still needed. */
fun nextStep(from: Int, facts: ReadinessFacts): SetupStep =
    SetupStep.entries.drop(from).first { stepNeeded(it, facts) }

/** What a line of the Account test offers to fix. */
enum class Fix { APP_SETTINGS, NOTIFICATION_SETTINGS, FULL_SCREEN_SETTINGS, BATTERY_SETTINGS, ADVANCED }

/** One line of the Account test: whether it is in order, what it means,
 * and the one thing that can be done about it. */
data class TestLine(val ok: Boolean, val text: String, val fix: Fix? = null)

/** Where the account stands, for the Account test. */
sealed class AccountState {
    data object Checking : AccountState()
    data class Registered(val server: String) : AccountState()
    data class Failed(val problem: String) : AccountState()
}

/** The Account test, in the order a person meets the problems. */
fun accountTest(state: AccountState, facts: ReadinessFacts): List<TestLine> = buildList {
    when (state) {
        is AccountState.Registered -> add(TestLine(true, "Registered with ${state.server}"))
        is AccountState.Failed -> add(TestLine(false, state.problem, Fix.ADVANCED))
        AccountState.Checking -> Unit
    }
    add(
        if (facts.microphone) {
            TestLine(true, "Microphone allowed")
        } else {
            TestLine(false, "The microphone is off: the other side will not hear you.", Fix.APP_SETTINGS)
        },
    )
    if (facts.notifications == false || !facts.notificationsShown) {
        add(TestLine(false, "Notifications are off: a call that arrives while the app is in the background shows nothing.", Fix.NOTIFICATION_SETTINGS))
    }
    if (facts.fullScreenIntent == false) {
        add(TestLine(false, "Full-screen calls are off: on a locked phone a call shows only as a notification.", Fix.FULL_SCREEN_SETTINGS))
    }
    if (facts.backgroundRestricted == true) {
        add(TestLine(false, "Sipral Phone is restricted in the background: it loses the network as soon as you leave it.", Fix.APP_SETTINGS))
    } else if (!facts.batteryUnrestricted) {
        add(TestLine(false, "Battery optimisation is on: with the screen off, Android may cut the network and calls do not ring.", Fix.BATTERY_SETTINGS))
    }
}
