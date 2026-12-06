// SPDX-License-Identifier: AGPL-3.0-only OR LicenseRef-Sipral-Commercial
// Copyright (c) 2026 Sipral
//
// The one file that names the full phone from the company behind Sipral:
// the More features card in Settings, the line in About, and the sentence
// said where this application explains that calls reach it only while it
// is open. No advertising, no pop-up, never during a call.

package org.sipral.phone

import android.content.Context
import android.content.Intent
import android.net.Uri
import androidx.compose.foundation.background
import androidx.compose.foundation.clickable
import androidx.compose.foundation.layout.Column
import androidx.compose.foundation.layout.Row
import androidx.compose.foundation.layout.fillMaxWidth
import androidx.compose.foundation.layout.padding
import androidx.compose.foundation.layout.size
import androidx.compose.foundation.shape.RoundedCornerShape
import androidx.compose.material3.Icon
import androidx.compose.material3.IconButton
import androidx.compose.material3.MaterialTheme
import androidx.compose.material3.Text
import androidx.compose.material3.TextButton
import androidx.compose.runtime.Composable
import androidx.compose.ui.Alignment
import androidx.compose.ui.Modifier
import androidx.compose.ui.draw.clip
import androidx.compose.ui.platform.LocalContext
import androidx.compose.ui.unit.dp

object MoreFeatures {
    const val NAME = "Blureon Phone"
    const val LINK = "https://blureon.com"

    const val CARD_TITLE = "More features?"
    const val CARD_TEXT = "$NAME, from the company behind Sipral, adds several accounts, calls that ring with the " +
        "app closed, transfer after talking first, call recording and your team's presence."

    /** Said wherever the application explains it rings only while open. */
    const val WHILE_OPEN = "Sipral Phone receives calls while it is open. $NAME, from the company behind Sipral, " +
        "rings even when the app is closed."

    const val ABOUT_LINE = "Need more? $NAME, from the company behind Sipral."

    fun open(context: Context) {
        context.startActivity(Intent(Intent.ACTION_VIEW, Uri.parse(LINK)).addFlags(Intent.FLAG_ACTIVITY_NEW_TASK))
    }
}

/** The card at the end of Settings: closed with its ×, back at most once a
 * month ([PhoneSettings.showsCard]). */
@Composable
fun MoreFeaturesCard(shown: Boolean, close: () -> Unit) {
    if (!shown) return
    val context = LocalContext.current
    Column(
        Modifier.fillMaxWidth().padding(horizontal = 16.dp, vertical = 12.dp).clip(RoundedCornerShape(16.dp))
            .background(MaterialTheme.colorScheme.surfaceContainer).clickable { MoreFeatures.open(context) }
            .padding(start = 16.dp, end = 4.dp, top = 4.dp, bottom = 12.dp),
    ) {
        Row(verticalAlignment = Alignment.CenterVertically) {
            Text(MoreFeatures.CARD_TITLE, style = MaterialTheme.typography.titleMedium, modifier = Modifier.weight(1f))
            IconButton(onClick = close) { Icon(Glyphs.close, contentDescription = "Close", modifier = Modifier.size(18.dp)) }
        }
        Text(
            MoreFeatures.CARD_TEXT,
            style = MaterialTheme.typography.bodyMedium,
            color = MaterialTheme.colorScheme.onSurfaceVariant,
            modifier = Modifier.padding(end = 12.dp),
        )
        TextButton(onClick = { MoreFeatures.open(context) }) { Text("Learn more at blureon.com") }
    }
}

/** About's line about the full phone. */
@Composable
fun MoreFeaturesAboutLine() {
    val context = LocalContext.current
    TextButton(onClick = { MoreFeatures.open(context) }) { Text(MoreFeatures.ABOUT_LINE) }
}
