// SPDX-License-Identifier: AGPL-3.0-only OR LicenseRef-Sipral-Commercial
// Copyright (c) 2026 Sipral

package org.sipral.phone

import android.content.Context

/** The release build does video as its user says and sends no test picture;
 * the debug build's `VideoTest` takes a test run's wishes from a file. */
object VideoTest {
    const val WITHOUT_CAMERA = false
    const val place = false
    const val answer = false
    const val synthetic = false
    const val webrtc = false

    @Suppress("UNUSED_PARAMETER")
    fun read(context: Context) = Unit
}
