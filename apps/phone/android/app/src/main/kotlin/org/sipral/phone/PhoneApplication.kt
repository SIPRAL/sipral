// SPDX-License-Identifier: AGPL-3.0-only OR LicenseRef-Sipral-Commercial
// Copyright (c) 2026 Sipral

package org.sipral.phone

import android.app.Application
import org.sipral.android.telecom.SipralAppLifecycle

/**
 * Holds the [Phone] for the life of the process, which a call keeps running
 * with no screen. With no push to wake it, nothing is suspended in the
 * background: with no call the account is unregistered and the stack
 * closed when the screen goes ([Phone.leftScreen]), and opened again when
 * it returns; a call up keeps both until it ends.
 */
class PhoneApplication : Application() {
    lateinit var phone: Phone
        private set

    override fun onCreate() {
        super.onCreate()
        phone = Phone(this)
        SipralAppLifecycle(this, phone.lifecycle, suspendInBackground = false)
    }
}
