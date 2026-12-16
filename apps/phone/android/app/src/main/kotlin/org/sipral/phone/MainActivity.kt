// SPDX-License-Identifier: AGPL-3.0-only OR LicenseRef-Sipral-Commercial
// Copyright (c) 2026 Sipral

package org.sipral.phone

import android.content.Intent
import android.os.Build
import android.os.Bundle
import android.view.WindowManager
import androidx.activity.ComponentActivity
import androidx.activity.compose.setContent
import androidx.activity.enableEdgeToEdge
import androidx.compose.foundation.layout.fillMaxSize
import androidx.compose.material3.Surface
import androidx.compose.runtime.LaunchedEffect
import androidx.compose.ui.Modifier

/**
 * The one screen: the account form while there is no account, the
 * permission steps and the Account test once after it, then the tabs, with
 * the call screen over them while a call is on. Over the lock screen only
 * while a call is on: the rest stays behind the PIN.
 */
class MainActivity : ComponentActivity() {
    private val phone: Phone get() = (application as PhoneApplication).phone

    override fun onCreate(savedInstanceState: Bundle?) {
        enableEdgeToEdge()
        super.onCreate(savedInstanceState)
        if (savedInstanceState == null) {
            answerFrom(intent)
        }
        setContent {
            SipralPhoneTheme {
                Surface(Modifier.fillMaxSize()) {
                    val call = phone.current
                    // over the lock screen only while there is a call: the tabs, the contacts and
                    // the settings stay behind the PIN
                    val calling = call != null
                    LaunchedEffect(calling) { overLockScreen(calling) }
                    when {
                        phone.account == null -> Welcome(phone)
                        call != null -> InCall(phone, call)
                        !phone.setupDone -> Setup(phone, phone::finishSetup)
                        else -> Home(phone)
                    }
                }
            }
        }
    }

    override fun onStart() {
        super.onStart()
        phone.cameToFront()
    }

    override fun onStop() {
        super.onStop()
        // a rotation or a theme change stops the screen only to start it again
        if (!isChangingConfigurations) phone.leftScreen()
    }

    override fun onNewIntent(intent: Intent) {
        super.onNewIntent(intent)
        answerFrom(intent)
    }

    /** Show this screen over the lock screen, and wake the display for it, or stop. */
    private fun overLockScreen(on: Boolean) {
        if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.O_MR1) {
            setShowWhenLocked(on)
            setTurnScreenOn(on)
        } else {
            @Suppress("DEPRECATION")
            val flags = WindowManager.LayoutParams.FLAG_SHOW_WHEN_LOCKED or
                WindowManager.LayoutParams.FLAG_TURN_SCREEN_ON
            if (on) window.addFlags(flags) else window.clearFlags(flags)
        }
    }

    /** The incoming-call notification's Answer, which opened this screen. */
    private fun answerFrom(intent: Intent?) {
        if (intent?.action == Phone.ACTION_ANSWER) {
            intent.getStringExtra(Phone.EXTRA_CALL)?.let { phone.answer(it) }
        }
    }
}
