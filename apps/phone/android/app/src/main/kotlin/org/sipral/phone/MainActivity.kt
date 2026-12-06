// SPDX-License-Identifier: AGPL-3.0-only OR LicenseRef-Sipral-Commercial
// Copyright (c) 2026 Sipral

package org.sipral.phone

import android.content.Intent
import android.os.Bundle
import androidx.activity.ComponentActivity
import androidx.activity.compose.setContent
import androidx.activity.enableEdgeToEdge
import androidx.compose.foundation.layout.fillMaxSize
import androidx.compose.material3.Surface
import androidx.compose.ui.Modifier

/**
 * The one screen: the account form while there is no account, the
 * permission steps and the Account test once after it, then the tabs, with
 * the call screen over them while a call is on (it opens over the lock
 * screen too when a call rings).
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

    /** The incoming-call notification's Answer, which opened this screen. */
    private fun answerFrom(intent: Intent?) {
        if (intent?.action == Phone.ACTION_ANSWER) {
            intent.getStringExtra(Phone.EXTRA_CALL)?.let { phone.answer(it) }
        }
    }
}
