// SPDX-License-Identifier: AGPL-3.0-only OR LicenseRef-Sipral-Commercial
// Copyright (c) 2026 Sipral

package org.sipral.phone

import android.content.Context

/** The release build takes its account from the screen only; the debug
 * build's `AccountImport` also reads one handed over by a test run. */
object AccountImport {
    @Suppress("UNUSED_PARAMETER")
    fun take(context: Context): Pair<SipAccount, String?>? = null
}
