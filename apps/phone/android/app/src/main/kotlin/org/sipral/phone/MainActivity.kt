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
import org.sipral.telecom.TelecomDirection
import org.sipral.telecom.TelecomPhase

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
                    // awake only for a call that rings here: asked for a whole call, some phones
                    // turn the screen back on each time the user turns it off
                    val ringing = call?.direction == TelecomDirection.INCOMING &&
                        call.phase == TelecomPhase.RINGING
                    LaunchedEffect(calling, ringing) { overLockScreen(calling, ringing) }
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

    /** Show this screen over the lock screen while [shown], and turn the display on for it while [waking]. */
    private fun overLockScreen(shown: Boolean, waking: Boolean) {
        if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.O_MR1) {
            setShowWhenLocked(shown)
            setTurnScreenOn(waking)
        } else {
            @Suppress("DEPRECATION")
            windowFlag(WindowManager.LayoutParams.FLAG_SHOW_WHEN_LOCKED, shown)
            @Suppress("DEPRECATION")
            windowFlag(WindowManager.LayoutParams.FLAG_TURN_SCREEN_ON, waking)
        }
    }

    private fun windowFlag(flag: Int, on: Boolean) {
        if (on) window.addFlags(flag) else window.clearFlags(flag)
    }

    /** The incoming-call notification's Answer, which opened this screen. */
    private fun answerFrom(intent: Intent?) {
        if (intent?.action == Phone.ACTION_ANSWER) {
            intent.getStringExtra(Phone.EXTRA_CALL)?.let { phone.answer(it) }
        }
    }
}
