// SPDX-License-Identifier: AGPL-3.0-only OR LicenseRef-Sipral-Commercial
// Copyright (c) 2026 Sipral

package org.sipral.phone

import androidx.compose.ui.graphics.Color
import androidx.compose.ui.graphics.SolidColor
import androidx.compose.ui.graphics.StrokeCap
import androidx.compose.ui.graphics.StrokeJoin
import androidx.compose.ui.graphics.vector.ImageVector
import androidx.compose.ui.graphics.vector.PathParser
import androidx.compose.ui.unit.dp

/**
 * The application's icons: line drawings on a 24-unit grid with a 2-unit
 * stroke, so the application needs no icon library. Tinted by the `Icon`
 * that shows them.
 */
object Glyphs {
    val phone = line("phone", "M22 16.9v3a2 2 0 0 1-2.2 2 19.8 19.8 0 0 1-8.6-3.1 19.5 19.5 0 0 1-6-6A19.8 19.8 0 0 1 2.1 4.2 2 2 0 0 1 4.1 2h3a2 2 0 0 1 2 1.7c.1.9.4 1.8.7 2.7a2 2 0 0 1-.5 2.1L8.1 9.8a16 16 0 0 0 6 6l1.3-1.3a2 2 0 0 1 2.1-.4c.9.3 1.8.6 2.7.7a2 2 0 0 1 1.8 2z")
    val hangUp = line("hang-up", "M10.7 13.3a16 16 0 0 0 3.4 2.6l1.3-1.3a2 2 0 0 1 2.1-.4c.9.3 1.8.6 2.7.7a2 2 0 0 1 1.8 2v3a2 2 0 0 1-2.2 2A19.8 19.8 0 0 1 3.1 5.2 2 2 0 0 1 5.1 3h3a2 2 0 0 1 2 1.7M22 2L2 22")
    val micOff = line("mic-off", "M9 9v3a3 3 0 0 0 5.1 2.1M15 9.3V5a3 3 0 0 0-5.9-.6M19 10v2a7 7 0 0 1-.6 2.9M5 10v2a7 7 0 0 0 12 4.9M12 19v3M3 3l18 18")
    val mic = line("mic", "M12 2a3 3 0 0 0-3 3v7a3 3 0 0 0 6 0V5a3 3 0 0 0-3-3zM19 10v2a7 7 0 0 1-14 0v-2M12 19v3")
    val keypad = dots("keypad", listOf(6f to 5f, 12f to 5f, 18f to 5f, 6f to 11f, 12f to 11f, 18f to 11f, 6f to 17f, 12f to 17f, 18f to 17f))
    val speaker = line("speaker", "M11 5L6 9H2v6h4l5 4zM15.5 8.5a5 5 0 0 1 0 7M19 5a10 10 0 0 1 0 14")
    val pause = line("pause", "M9 5v14M15 5v14")
    val play = line("play", "M7 4l13 8-13 8z")
    val transfer = line("transfer", "M4 8h13l-3-3M20 16H7l3 3")
    val clock = line("clock", "M12 3a9 9 0 1 0 0 18a9 9 0 1 0 0-18zM12 7v5l3 2")
    val person = line("person", "M12 4a4 4 0 1 0 0 8a4 4 0 1 0 0-8zM4 21a8 8 0 0 1 16 0")
    val settings = line("settings", "M20 7h-9M14 17H5M7 4a3 3 0 1 0 0 6a3 3 0 1 0 0-6zM17 14a3 3 0 1 0 0 6a3 3 0 1 0 0-6z")
    val backspace = line("backspace", "M21 4H8l-7 8 7 8h13a2 2 0 0 0 2-2V6a2 2 0 0 0-2-2zM18 9l-6 6M12 9l6 6")
    val back = line("back", "M19 12H5M11 6l-6 6 6 6")
    val incoming = line("incoming", "M17 7L7 17M17 17H7V7")
    val outgoing = line("outgoing", "M7 17L17 7M7 7h10v10")
    val missed = line("missed", "M3 7l6 6 4-4 7 7M20 11v5h-5")
    val voicemail = line("voicemail", "M6 8.5a3.5 3.5 0 1 0 0 7a3.5 3.5 0 1 0 0-7zM18 8.5a3.5 3.5 0 1 0 0 7a3.5 3.5 0 1 0 0-7zM6 15.5h12")
    val close = line("close", "M18 6L6 18M6 6l12 12")
    val lockOpen = line("lock-open", "M5 11h14v10H5zM8 11V7a4 4 0 0 1 7.8-1.2")
    val copy = line("copy", "M9 9h11v11H9zM5 15H4V4h11v1")
    val addPerson = line("add-person", "M10 4a4 4 0 1 0 0 8a4 4 0 1 0 0-8zM2 21a8 8 0 0 1 13.3-6M19 15v6M16 18h6")
    val chevron = line("chevron", "M9 6l6 6-6 6")
    val check = line("check", "M5 12l5 5L20 7")

    // drawn for this application on the same grid
    val lock = line("lock", "M5 11h14v10H5zM8 11V7a4 4 0 0 1 8 0v4")
    val headset = line("headset", "M3 18v-6a9 9 0 0 1 18 0v6M21 19a2 2 0 0 1-2 2h-1v-6h3zM3 19a2 2 0 0 0 2 2h1v-6H3z")
    val video = line("video", "M4 6h9a2 2 0 0 1 2 2v8a2 2 0 0 1-2 2H4a2 2 0 0 1-2-2V8a2 2 0 0 1 2-2zM15 11l7-4v10l-7-4")
    val videoOff = line("video-off", "M10 6h3a2 2 0 0 1 2 2v3l7-4v10l-4-2.3M15 15.5v.5a2 2 0 0 1-2 2H4a2 2 0 0 1-2-2V8a2 2 0 0 1 1.5-1.9M2 2l20 20")
    val switchCamera = line("switch-camera", "M4 11a8 8 0 0 1 14.5-3.5M19 3v5h-5M20 13a8 8 0 0 1-14.5 3.5M5 21v-5h5")
    val more = dots("more", listOf(5f to 12f, 12f to 12f, 19f to 12f))
    val trash = line("trash", "M4 7h16M10 11v6M14 11v6M6 7l1 13h10l1-13M9 7V4h6v3")
    val share = line("share", "M12 3v12M7 8l5-5 5 5M5 14v6h14v-6")

    private fun line(name: String, path: String): ImageVector = ImageVector.Builder(name, 24.dp, 24.dp, 24f, 24f)
        .addPath(
            pathData = PathParser().parsePathString(path).toNodes(),
            fill = null,
            stroke = SolidColor(Color.Black),
            strokeLineWidth = 2f,
            strokeLineCap = StrokeCap.Round,
            strokeLineJoin = StrokeJoin.Round,
        )
        .build()

    private fun dots(name: String, centres: List<Pair<Float, Float>>): ImageVector {
        val path = centres.joinToString("") { (x, y) -> "M${x - 2} ${y}a2 2 0 1 0 4 0a2 2 0 1 0 -4 0z" }
        return ImageVector.Builder(name, 24.dp, 24.dp, 24f, 24f)
            .addPath(pathData = PathParser().parsePathString(path).toNodes(), fill = SolidColor(Color.Black))
            .build()
    }
}
