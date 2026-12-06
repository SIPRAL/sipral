// SPDX-License-Identifier: AGPL-3.0-only OR LicenseRef-Sipral-Commercial
// Copyright (c) 2026 Sipral

package org.sipral.phone

import androidx.compose.foundation.Canvas
import androidx.compose.foundation.isSystemInDarkTheme
import androidx.compose.foundation.layout.size
import androidx.compose.material3.MaterialTheme
import androidx.compose.material3.darkColorScheme
import androidx.compose.material3.lightColorScheme
import androidx.compose.runtime.Composable
import androidx.compose.ui.Modifier
import androidx.compose.ui.geometry.Offset
import androidx.compose.ui.geometry.Size
import androidx.compose.ui.graphics.Color
import androidx.compose.ui.unit.Dp
import androidx.compose.ui.unit.dp

/** Sipral's colours (assets/BRAND.md): ink, ground, and the one red cell. */
object Brand {
    val ink = Color(0xFF201E1D)
    val ground = Color(0xFFF3F2F2)
    val red = Color(0xFFEC3013)

    /** The call buttons, as every phone colours them. */
    val callGreen = Color(0xFF16A34A)
    val endRed = Color(0xFFDC2626)

    /** The status dot: registered, connecting, not registered. */
    val registered = Color(0xFF16A34A)
    val connecting = Color(0xFFF59E0B)
    val offline = Color(0xFFDC2626)
}

/**
 * Material 3 over Sipral's neutrals: ink on ground by day, ground on near
 * black by night, no hue of its own. The red stays in the mark; colour on a
 * screen means something (a call, a fault).
 */
@Composable
fun SipralPhoneTheme(content: @Composable () -> Unit) {
    val scheme = if (isSystemInDarkTheme()) {
        darkColorScheme(
            primary = Brand.ground,
            onPrimary = Brand.ink,
            primaryContainer = Color(0xFF3A3735),
            onPrimaryContainer = Brand.ground,
            secondary = Color(0xFFCAC6C3),
            onSecondary = Brand.ink,
            secondaryContainer = Color(0xFF3A3735),
            onSecondaryContainer = Brand.ground,
            background = Color(0xFF121110),
            onBackground = Brand.ground,
            surface = Color(0xFF121110),
            onSurface = Brand.ground,
            surfaceVariant = Color(0xFF2A2827),
            onSurfaceVariant = Color(0xFFB9B5B2),
            surfaceContainerLowest = Color(0xFF0D0C0B),
            surfaceContainerLow = Color(0xFF1A1918),
            surfaceContainer = Color(0xFF1E1C1B),
            surfaceContainerHigh = Color(0xFF2A2827),
            surfaceContainerHighest = Color(0xFF353231),
            outline = Color(0xFF8A8684),
            outlineVariant = Color(0xFF3A3735),
        )
    } else {
        lightColorScheme(
            primary = Brand.ink,
            onPrimary = Brand.ground,
            primaryContainer = Color(0xFFE3E1E0),
            onPrimaryContainer = Brand.ink,
            secondary = Color(0xFF5D5A58),
            onSecondary = Color.White,
            secondaryContainer = Color(0xFFE3E1E0),
            onSecondaryContainer = Brand.ink,
            background = Color(0xFFFAF9F9),
            onBackground = Brand.ink,
            surface = Color(0xFFFAF9F9),
            onSurface = Brand.ink,
            surfaceVariant = Color(0xFFEBE9E8),
            onSurfaceVariant = Color(0xFF5D5A58),
            surfaceContainerLowest = Color.White,
            surfaceContainerLow = Brand.ground,
            surfaceContainer = Color(0xFFEFEDEC),
            surfaceContainerHigh = Color(0xFFE8E6E5),
            surfaceContainerHighest = Color(0xFFE1DFDE),
            outline = Color(0xFF8A8684),
            outlineVariant = Color(0xFFD6D3D1),
        )
    }
    MaterialTheme(colorScheme = scheme, content = content)
}

/**
 * The Sipral mark as assets/sipral-mark.svg draws it: nine cells on a
 * 108-unit square, seven filled, the bottom right one red, two open. In
 * [ink] (the ground's opposite) so it reads on either theme.
 */
@Composable
fun SipralMark(size: Dp = 64.dp, ink: Color = MaterialTheme.colorScheme.onBackground) {
    Canvas(Modifier.size(size)) {
        val unit = this.size.width / 108f
        for ((x, y) in MARK_CELLS) {
            drawRect(ink, Offset(x * 37f * unit, y * 37f * unit), Size(34f * unit, 34f * unit))
        }
        drawRect(Brand.red, Offset(74f * unit, 74f * unit), Size(34f * unit, 34f * unit))
    }
}

/** The filled ink cells, by column and row. */
private val MARK_CELLS = listOf(0 to 0, 1 to 0, 2 to 0, 0 to 1, 0 to 2, 1 to 2)
