// SPDX-License-Identifier: AGPL-3.0-only OR LicenseRef-Sipral-Commercial
// Copyright (c) 2026 Sipral
//
// Settings, a short list: the account, voicemail, the ringtone, help and
// About, and the More features card at the end.

package org.sipral.phone

import android.app.Activity
import android.content.Context
import android.content.Intent
import android.media.RingtoneManager
import android.net.Uri
import androidx.activity.compose.rememberLauncherForActivityResult
import androidx.activity.result.contract.ActivityResultContracts
import androidx.compose.foundation.layout.Arrangement
import androidx.compose.foundation.layout.Column
import androidx.compose.foundation.layout.fillMaxWidth
import androidx.compose.foundation.layout.padding
import androidx.compose.material3.AlertDialog
import androidx.compose.material3.Button
import androidx.compose.material3.HorizontalDivider
import androidx.compose.material3.MaterialTheme
import androidx.compose.material3.Text
import androidx.compose.material3.TextButton
import androidx.compose.runtime.Composable
import androidx.compose.runtime.getValue
import androidx.compose.runtime.mutableStateOf
import androidx.compose.runtime.remember
import androidx.compose.runtime.rememberCoroutineScope
import androidx.compose.runtime.setValue
import androidx.compose.ui.Alignment
import androidx.compose.ui.Modifier
import androidx.compose.ui.platform.LocalContext
import androidx.compose.ui.text.input.KeyboardType
import androidx.compose.ui.unit.dp
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.launch
import kotlinx.coroutines.withContext

private const val ACCOUNT_PAGE = "settings/account"
private const val TEST_PAGE = "settings/test"
private const val CONNECTION_PAGE = "settings/connection"
private const val ABOUT_PAGE = "settings/about"

/** Settings and the pages under it, by [page]. */
@Composable
fun SettingsPages(phone: Phone, page: String, open: (String) -> Unit, close: () -> Unit) {
    when (page) {
        ACCOUNT_PAGE -> AccountForm(phone, close)
        TEST_PAGE -> AccountTest(phone, inSetup = false, openAccount = { open(ACCOUNT_PAGE) }, close = close)
        VOICEMAIL_PAGE -> VoicemailPage(phone, close)
        CONNECTION_PAGE -> ConnectionDetails(phone, close)
        ABOUT_PAGE -> About(close)
        else -> Settings(phone, open, close)
    }
}

@Composable
private fun Settings(phone: Phone, open: (String) -> Unit, close: () -> Unit) {
    val context = LocalContext.current
    val scope = rememberCoroutineScope()
    var removing by remember { mutableStateOf(false) }
    var ringtone by remember { mutableStateOf(ringtoneName(context, phone.settings.ringtone)) }
    var cardShown by remember { mutableStateOf(phone.settings.showsCard(System.currentTimeMillis())) }
    var sending by remember { mutableStateOf(false) }
    val pick = rememberLauncherForActivityResult(ActivityResultContracts.StartActivityForResult()) { result ->
        if (result.resultCode != Activity.RESULT_OK) return@rememberLauncherForActivityResult
        @Suppress("DEPRECATION")
        val picked = result.data?.getParcelableExtra<Uri>(RingtoneManager.EXTRA_RINGTONE_PICKED_URI)
        phone.settings.ringtone = picked?.toString()
        ringtone = ringtoneName(context, phone.settings.ringtone)
    }
    Page("Settings", close) {
        val account = phone.account
        Heading("Account")
        account?.let {
            Line("Name", it.displayName.ifEmpty { it.username })
            Line("Username", it.username)
            Line("Server", it.serverText)
        }
        Note(
            when (phone.registration) {
                Registration.REGISTERED -> "Registered. " + MoreFeatures.WHILE_OPEN
                Registration.CONNECTING -> "Connecting..."
                else -> phone.problem ?: "Not registered."
            },
            color = if (phone.registration == Registration.REGISTERED) MaterialTheme.colorScheme.onSurfaceVariant else MaterialTheme.colorScheme.error,
        )
        Entry("Change", "Server, username, password and Advanced") { open(ACCOUNT_PAGE) }
        Entry("Account test", "Whether calls reach this phone, and what to fix") { open(TEST_PAGE) }
        Entry("Remove account", color = MaterialTheme.colorScheme.error) { removing = true }
        HorizontalDivider(Modifier.padding(top = 8.dp))
        Heading("Calls")
        Entry("Voicemail", voicemailText(phone)) { open(VOICEMAIL_PAGE) }
        Entry("Ringtone", ringtone) {
            pick.launch(
                Intent(RingtoneManager.ACTION_RINGTONE_PICKER)
                    .putExtra(RingtoneManager.EXTRA_RINGTONE_TYPE, RingtoneManager.TYPE_RINGTONE)
                    .putExtra(RingtoneManager.EXTRA_RINGTONE_SHOW_DEFAULT, true)
                    .putExtra(RingtoneManager.EXTRA_RINGTONE_SHOW_SILENT, false)
                    .putExtra(
                        RingtoneManager.EXTRA_RINGTONE_EXISTING_URI,
                        phone.settings.ringtone?.let(Uri::parse) ?: android.provider.Settings.System.DEFAULT_RINGTONE_URI,
                    ),
            )
        }
        HorizontalDivider(Modifier.padding(top = 8.dp))
        Heading("Help")
        Entry("Connection details", "Registration, server, network, versions") { open(CONNECTION_PAGE) }
        Entry("Send log", if (sending) "Preparing..." else "Through any app you choose; nothing is sent by Sipral Phone itself") {
            if (sending) return@Entry
            sending = true
            scope.launch {
                val file = withContext(Dispatchers.IO) { Diagnostics.bundle(context, phone) }
                sending = false
                Diagnostics.share(context, file)
            }
        }
        Entry("About") { open(ABOUT_PAGE) }
        MoreFeaturesCard(cardShown) {
            phone.settings.cardClosedAt = System.currentTimeMillis()
            cardShown = false
        }
    }
    if (removing) {
        AlertDialog(
            onDismissRequest = { removing = false },
            title = { Text("Remove the account?") },
            text = { Text("Sipral Phone unregisters and forgets the account and its password. Recents stay.") },
            confirmButton = {
                TextButton(onClick = {
                    removing = false
                    close()
                    phone.removeAccount()
                }) { Text("Remove", color = MaterialTheme.colorScheme.error) }
            },
            dismissButton = { TextButton(onClick = { removing = false }) { Text("Cancel") } },
        )
    }
}

private fun voicemailText(phone: Phone): String {
    val box = phone.mailbox
    val waiting = when {
        box == null -> null
        box.newMessages > 0 -> "${box.newMessages} new"
        box.waiting -> "New messages"
        else -> "No new messages"
    }
    val number = phone.settings.voicemail.ifEmpty { "No number set" }
    return listOfNotNull(number, waiting).joinToString(" · ")
}

/** The voicemail number, what the server says of the box, and a button that
 * calls it. */
@Composable
private fun VoicemailPage(phone: Phone, close: () -> Unit) {
    var number by remember { mutableStateOf(phone.settings.voicemail) }
    Page("Voicemail", close) {
        val box = phone.mailbox
        Heading("Messages")
        Text(
            when {
                box == null -> "The server has not reported this account's voicemail. Many do only when there is a message."
                box.newMessages > 0 || box.oldMessages > 0 -> "${box.newMessages} new, ${box.oldMessages} old"
                box.waiting -> "New messages are waiting."
                else -> "No new messages."
            },
            style = MaterialTheme.typography.bodyLarge,
            modifier = Modifier.padding(horizontal = 16.dp, vertical = 8.dp),
        )
        Heading("Number")
        Field(number, { number = it; phone.settings.voicemail = it }, "Voicemail number", placeholder = "For example *97", keyboard = KeyboardType.Phone)
        Note("The number or code your operator or phone system gives for voicemail.")
        Button(
            onClick = { close(); phone.callVoicemail() },
            enabled = number.isNotBlank() && phone.registration == Registration.REGISTERED,
            modifier = Modifier.fillMaxWidth().padding(horizontal = 16.dp, vertical = 12.dp),
        ) { Text("Call voicemail") }
    }
}

/** The registration, the server, the network and the versions, as support
 * needs them. */
@Composable
private fun ConnectionDetails(phone: Phone, close: () -> Unit) {
    val context = LocalContext.current
    Page("Connection details", close) {
        val account = phone.account
        Line("Status", phone.statusText)
        Line("Account", account?.aor ?: "-")
        Line("Server", account?.connectTo ?: "-")
        Line("Transport", account?.transport?.label ?: "-")
        Line("Last answer", phone.lastAnswer.ifEmpty { "-" })
        Line("This phone", phone.boundAddress.ifEmpty { "-" })
        Line("Network", networkName(context))
        Line("Encryption", account?.encryption?.label ?: "-")
        Line("Keypad tones", account?.keypadTones?.label ?: "-")
        Line("Application", Diagnostics.version(context))
        Line("Android", "${android.os.Build.VERSION.RELEASE} (API ${android.os.Build.VERSION.SDK_INT})")
        Button(onClick = { phone.registerAgain() }, modifier = Modifier.fillMaxWidth().padding(16.dp)) { Text("Register again") }
    }
}

private fun networkName(context: Context): String =
    when (org.sipral.android.telecom.SipralNetworkMonitor.current(context).link) {
        org.sipral.SipralLink.WIFI -> "Wi-Fi"
        org.sipral.SipralLink.CELLULAR -> "Mobile data"
        org.sipral.SipralLink.WIRED -> "Wired"
        org.sipral.SipralLink.TUNNEL -> "VPN"
        else -> "None"
    }

/** The version, the links, the licence, and the line about the full
 * phone. */
@Composable
private fun About(close: () -> Unit) {
    val context = LocalContext.current
    val browse = { url: String -> context.startActivity(Intent(Intent.ACTION_VIEW, Uri.parse(url)).addFlags(Intent.FLAG_ACTIVITY_NEW_TASK)) }
    Page("About", close) {
        Column(
            Modifier.fillMaxWidth().padding(16.dp),
            horizontalAlignment = Alignment.CenterHorizontally,
            verticalArrangement = Arrangement.spacedBy(8.dp),
        ) {
            SipralMark(64.dp)
            Text("Sipral Phone", style = MaterialTheme.typography.titleLarge)
            Text("Version ${Diagnostics.version(context)}", color = MaterialTheme.colorScheme.onSurfaceVariant)
            Text(
                "A SIP phone built on Sipral, the SIP stack written in Rust, to show what it does on a phone.",
                style = MaterialTheme.typography.bodyMedium,
                color = MaterialTheme.colorScheme.onSurfaceVariant,
            )
            TextButton(onClick = { browse("https://sipral.org") }) { Text("sipral.org") }
            TextButton(onClick = { browse("https://sipral.org/privacy") }) { Text("Privacy policy") }
            Text(
                "No accounts with us, no tracking, no telemetry: the only log that leaves this phone is one you send.",
                style = MaterialTheme.typography.bodySmall,
                color = MaterialTheme.colorScheme.onSurfaceVariant,
            )
            MoreFeaturesAboutLine()
            Text(
                "Free software under the GNU AGPL 3.0. Published by Blureon SRL.",
                style = MaterialTheme.typography.bodySmall,
                color = MaterialTheme.colorScheme.onSurfaceVariant,
            )
        }
    }
}

/** The ringtone's own title, or the phone's default. */
private fun ringtoneName(context: Context, stored: String?): String {
    if (stored == null) return "The phone's ringtone"
    return runCatching { RingtoneManager.getRingtone(context, Uri.parse(stored))?.getTitle(context) }.getOrNull()
        ?: "The phone's ringtone"
}
