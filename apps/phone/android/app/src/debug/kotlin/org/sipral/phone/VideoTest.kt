// SPDX-License-Identifier: AGPL-3.0-only OR LicenseRef-Sipral-Commercial
// Copyright (c) 2026 Sipral

package org.sipral.phone

import android.content.Context
import java.io.File
import java.util.Properties

/**
 * Debug builds only: how a test run wants video done, from a file written
 * with `run-as` as `AccountImport`'s is:
 *
 * ```sh
 * adb shell run-as org.sipral.phone sh -c 'cat > files/video-test.properties' < video-test.properties
 * ```
 *
 * with the keys `place` and `answer` (`video`: calls go out with it, and
 * calls that come with it are answered with it as soon as they ring; video
 * the far end adds is taken), `source` (`synthetic`: a moving test picture
 * with a frame counter in place of the camera) and `line` (`webrtc`: the
 * account's calls are ICE and DTLS-SRTP only). Read each time the process
 * starts, and kept until it is deleted. A phone with no camera sends the test
 * picture too.
 */
object VideoTest {
    /** A device without a camera sends the test picture rather than none. */
    const val WITHOUT_CAMERA = true

    var place = false
        private set
    var answer = false
        private set
    var synthetic = false
        private set
    var webrtc = false
        private set

    fun read(context: Context) {
        val file = File(context.filesDir, "video-test.properties")
        val read = Properties()
        if (file.exists()) file.inputStream().use { read.load(it) }
        place = read.getProperty("place") == "video"
        answer = read.getProperty("answer") == "video"
        synthetic = read.getProperty("source") == "synthetic"
        webrtc = read.getProperty("line") == "webrtc"
    }
}
