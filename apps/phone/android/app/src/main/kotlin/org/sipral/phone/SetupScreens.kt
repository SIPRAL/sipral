// SPDX-License-Identifier: AGPL-3.0-only OR LicenseRef-Sipral-Commercial
// Copyright (c) 2026 Sipral
//
// The first run: the SIP account typed by hand, the permission steps, and
// the Account test, which Settings opens again.

package org.sipral.phone

import android.Manifest
import androidx.activity.compose.BackHandler
import androidx.activity.compose.rememberLauncherForActivityResult
import androidx.activity.result.contract.ActivityResultContracts
import androidx.compose.foundation.clickable
import androidx.compose.foundation.layout.Arrangement
import androidx.compose.foundation.layout.Column
import androidx.compose.foundation.layout.Row
import androidx.compose.foundation.layout.Spacer
import androidx.compose.foundation.layout.fillMaxSize
import androidx.compose.foundation.layout.fillMaxWidth
import androidx.compose.foundation.layout.height
import androidx.compose.foundation.layout.padding
import androidx.compose.foundation.layout.safeDrawingPadding
import androidx.compose.foundation.layout.size
import androidx.compose.foundation.layout.width
import androidx.compose.foundation.rememberScrollState
import androidx.compose.foundation.verticalScroll
import androidx.compose.material3.Button
import androidx.compose.material3.CircularProgressIndicator
import androidx.compose.material3.HorizontalDivider
import androidx.compose.material3.MaterialTheme
import androidx.compose.material3.OutlinedButton
import androidx.compose.material3.Text
import androidx.compose.material3.TextButton
import androidx.compose.runtime.Composable
import androidx.compose.runtime.LaunchedEffect
import androidx.compose.runtime.getValue
import androidx.compose.runtime.mutableIntStateOf
import androidx.compose.runtime.mutableLongStateOf
import androidx.compose.runtime.mutableStateOf
import androidx.compose.runtime.remember
import androidx.compose.runtime.saveable.Saver
import androidx.compose.runtime.saveable.rememberSaveable
import androidx.compose.runtime.setValue
import androidx.compose.ui.Alignment
import androidx.compose.ui.Modifier
import androidx.compose.ui.platform.LocalContext
import androidx.compose.ui.text.input.KeyboardType
import androidx.compose.ui.text.style.TextAlign
import androidx.compose.ui.unit.dp
import androidx.lifecycle.compose.LifecycleResumeEffect
import kotlinx.coroutines.delay

/** The first screen: the mark, one sentence, and the account form. */
@Composable
fun Welcome(phone: Phone) {
    var draft by rememberSaveable(stateSaver = DRAFT_SAVER) { mutableStateOf(AccountDraft()) }
    var password by remember { mutableStateOf("") }
    var advanced by rememberSaveable { mutableStateOf(false) }
    if (advanced) {
        BackHandler { advanced = false }
        AdvancedForm(draft, { draft = it }) { advanced = false }
        return
    }
    Column(
        Modifier.fillMaxSize().safeDrawingPadding().verticalScroll(rememberScrollState()).padding(vertical = 24.dp),
        horizontalAlignment = Alignment.CenterHorizontally,
    ) {
        Spacer(Modifier.height(16.dp))
        SipralMark(56.dp)
        Spacer(Modifier.height(16.dp))
        Text("Sipral Phone", style = MaterialTheme.typography.headlineSmall)
        Text(
            "A SIP phone built on Sipral. Enter the account your operator or phone system gave you.",
            textAlign = TextAlign.Center,
            color = MaterialTheme.colorScheme.onSurfaceVariant,
            modifier = Modifier.padding(horizontal = 32.dp, vertical = 8.dp),
        )
        AccountFields(draft, { draft = it }, password, { password = it })
        Entry("Advanced", "Transport, proxy, encryption, keypad tones, NAT") { advanced = true }
        Spacer(Modifier.height(8.dp))
        SaveButton("Connect", draft.copy(password = password)) { phone.saveAccount(it) }
    }
}

/** Settings > Account > Change: the same form over the account kept. */
@Composable
fun AccountForm(phone: Phone, close: () -> Unit) {
    val kept = phone.account ?: return close()
    var draft by rememberSaveable(stateSaver = DRAFT_SAVER) { mutableStateOf(AccountDraft.of(kept).copy(password = "")) }
    var password by remember { mutableStateOf(kept.password) }
    var advanced by rememberSaveable { mutableStateOf(false) }
    if (advanced) {
        BackHandler { advanced = false }
        AdvancedForm(draft, { draft = it }) { advanced = false }
        return
    }
    Page("Account", close) {
        AccountFields(draft, { draft = it }, password, { password = it })
        Entry("Advanced", "Transport, proxy, encryption, keypad tones, NAT") { advanced = true }
        SaveButton("Save", draft.copy(password = password)) {
            phone.saveAccount(it)
            close()
        }
    }
}

@Composable
private fun AccountFields(draft: AccountDraft, change: (AccountDraft) -> Unit, password: String, changePassword: (String) -> Unit) {
    Field(draft.server, { change(draft.copy(server = it)) }, "Server", placeholder = "sip.example.com", keyboard = KeyboardType.Uri)
    Field(draft.username, { change(draft.copy(username = it)) }, "Username")
    Field(password, changePassword, "Password", secret = true)
    Field(draft.displayName, { change(draft.copy(displayName = it)) }, "Name", placeholder = "Optional", keyboard = KeyboardType.Text, capitalise = true)
    Note("The password is kept encrypted, with a key the Android Keystore holds.")
}

@Composable
private fun SaveButton(label: String, draft: AccountDraft, save: (SipAccount) -> Unit) {
    var error by remember { mutableStateOf<String?>(null) }
    error?.let { Note(it, MaterialTheme.colorScheme.error) }
    Button(
        onClick = {
            when (val checked = draft.check()) {
                is AccountDraft.Checked.Wrong -> error = checked.text
                is AccountDraft.Checked.Ready -> {
                    error = null
                    save(checked.account)
                }
            }
        },
        modifier = Modifier.fillMaxWidth().padding(horizontal = 16.dp, vertical = 8.dp),
    ) { Text(label) }
}

/** Advanced: what a person who knows their operator may need, each with a
 * default that works. */
@Composable
private fun AdvancedForm(draft: AccountDraft, change: (AccountDraft) -> Unit, close: () -> Unit) {
    Page("Advanced", close) {
        Heading("Connection")
        Choice("Transport", Transport.entries.map { it to it.label }, draft.transport) { change(draft.copy(transport = it)) }
        Field(draft.outboundProxy, { change(draft.copy(outboundProxy = it)) }, "Outbound proxy", placeholder = "None", keyboard = KeyboardType.Uri)
        Field(draft.authUser, { change(draft.copy(authUser = it)) }, "Auth username", placeholder = "Same as the username")
        Field(draft.registerSeconds, { change(draft.copy(registerSeconds = it)) }, "Registration interval (seconds)", placeholder = "Automatic", keyboard = KeyboardType.Number)
        Field(draft.keepAliveSeconds, { change(draft.copy(keepAliveSeconds = it)) }, "Keep-alive (seconds)", placeholder = "25", keyboard = KeyboardType.Number)
        HorizontalDivider(Modifier.padding(top = 12.dp))
        Heading("Audio and security")
        Choice("Encrypted audio (SRTP)", Encryption.entries.map { it to it.label }, draft.encryption) { change(draft.copy(encryption = it)) }
        if (draft.encryption != Encryption.OFF && draft.transport != Transport.TLS) {
            Note("Without TLS the audio's keys travel readable with the call's setup; use TLS when the operator offers it.")
        }
        Choice("Keypad tones", KeypadTones.entries.map { it to it.label }, draft.keypadTones) { change(draft.copy(keypadTones = it)) }
        HorizontalDivider(Modifier.padding(top = 12.dp))
        Heading("Network")
        Field(draft.stunServer, { change(draft.copy(stunServer = it)) }, "STUN server", placeholder = "None", keyboard = KeyboardType.Uri)
        Toggle("ICE", draft.ice) { change(draft.copy(ice = it)) }
        Note("STUN lets the operator reach this phone behind a router; ICE also tries every path to the other side. Leave both empty unless the operator asks for them.")
    }
}

/** The form across a turn of the screen, without the password, which the
 * system may write to disk with the rest of the saved state. */
private val DRAFT_SAVER: Saver<AccountDraft, Any> = Saver(
    save = {
        arrayListOf(
            it.server, it.username, it.displayName, it.authUser, it.transport.stored, it.outboundProxy,
            it.registerSeconds, it.keepAliveSeconds, it.encryption.stored, it.keypadTones.stored, it.ice.toString(), it.stunServer,
        )
    },
    restore = { saved ->
        @Suppress("UNCHECKED_CAST")
        val f = saved as List<String>
        AccountDraft(
            server = f[0], username = f[1], displayName = f[2], authUser = f[3], transport = Transport.of(f[4]),
            outboundProxy = f[5], registerSeconds = f[6], keepAliveSeconds = f[7], encryption = Encryption.of(f[8]),
            keypadTones = KeypadTones.of(f[9]), ice = f[10] == "true", stunServer = f[11],
        )
    },
)

/**
 * The steps after the account: one permission per screen with its reason,
 * the battery page, then the Account test. A step already done is skipped,
 * Not now moves on, and a page of the system's settings is read again when
 * the person comes back from it.
 */
@Composable
fun Setup(phone: Phone, done: () -> Unit) {
    val context = LocalContext.current
    var from by rememberSaveable { mutableIntStateOf(0) }
    var checked by remember { mutableIntStateOf(0) }
    LifecycleResumeEffect(Unit) {
        checked++
        onPauseOrDispose {}
    }
    val step = remember(from, checked) { nextStep(from, Diagnostics.facts(context)) }
    val next = { from = step.ordinal + 1 }
    val ask = rememberLauncherForActivityResult(ActivityResultContracts.RequestPermission()) { next() }
    var editing by rememberSaveable { mutableStateOf(false) }
    if (editing) {
        BackHandler { editing = false }
        AccountForm(phone) { editing = false }
        return
    }
    if (step == SetupStep.TEST) {
        AccountTest(phone, inSetup = true, openAccount = { editing = true }, close = done)
        return
    }
    val (title, reason) = when (step) {
        SetupStep.NOTIFICATIONS -> "Allow notifications" to "So a call that arrives while you are in another app rings and shows who is calling."
        SetupStep.MICROPHONE -> "Allow the microphone" to "The people you call hear you through it."
        SetupStep.FULL_SCREEN -> "Show calls over the lock screen" to "So an incoming call fills the screen, like a call from your operator."
        else -> "Keep the network while the screen is off" to
            "Android saves battery by cutting the network of apps in the background. Turn off battery optimisation for Sipral Phone so calls still ring while it is open behind the lock screen."
    }
    Column(
        Modifier.fillMaxSize().safeDrawingPadding().verticalScroll(rememberScrollState()).padding(24.dp),
        verticalArrangement = Arrangement.spacedBy(16.dp),
    ) {
        Spacer(Modifier.height(32.dp))
        Text(title, style = MaterialTheme.typography.headlineSmall)
        Text(reason, style = MaterialTheme.typography.bodyLarge)
        if (step == SetupStep.BATTERY) {
            Text(
                "Open the list, choose All apps, then Sipral Phone, then Don't optimise.",
                color = MaterialTheme.colorScheme.onSurfaceVariant,
            )
        }
        Spacer(Modifier.height(8.dp))
        Button(
            onClick = {
                when (step) {
                    SetupStep.NOTIFICATIONS -> ask.launch(Manifest.permission.POST_NOTIFICATIONS)
                    SetupStep.MICROPHONE -> ask.launch(Manifest.permission.RECORD_AUDIO)
                    SetupStep.FULL_SCREEN -> Diagnostics.open(context, Fix.FULL_SCREEN_SETTINGS)
                    else -> Diagnostics.open(context, Fix.BATTERY_SETTINGS)
                }
            },
            modifier = Modifier.fillMaxWidth(),
        ) {
            Text(if (step == SetupStep.NOTIFICATIONS || step == SetupStep.MICROPHONE) "Allow" else "Open settings")
        }
        TextButton(onClick = next, modifier = Modifier.fillMaxWidth()) { Text("Not now") }
    }
}

/**
 * The Account test: waits for the registration's answer, then says in plain
 * words whether calls find this phone, and what to do when they do not.
 */
@Composable
fun AccountTest(phone: Phone, inSetup: Boolean, openAccount: () -> Unit = {}, close: () -> Unit) {
    val context = LocalContext.current
    var started by remember { mutableLongStateOf(System.currentTimeMillis()) }
    var now by remember { mutableLongStateOf(System.currentTimeMillis()) }
    var checked by remember { mutableIntStateOf(0) }
    LifecycleResumeEffect(Unit) {
        checked++
        onPauseOrDispose {}
    }
    LaunchedEffect(started) {
        while (System.currentTimeMillis() - started < TEST_WAIT_MS) {
            now = System.currentTimeMillis()
            delay(500)
        }
        now = System.currentTimeMillis()
    }
    val account = phone.account
    val state = when {
        phone.registration == Registration.REGISTERED -> AccountState.Registered(account?.serverText.orEmpty())
        phone.registration != Registration.FAILED && now - started < TEST_WAIT_MS -> AccountState.Checking
        else -> AccountState.Failed(phone.problem ?: registrationProblem(0))
    }
    val lines = remember(state, checked) { accountTest(state, Diagnostics.facts(context)) }
    val good = lines.all { it.ok }
    Column(
        Modifier.fillMaxSize().safeDrawingPadding().verticalScroll(rememberScrollState()).padding(24.dp),
        verticalArrangement = Arrangement.spacedBy(14.dp),
    ) {
        if (!inSetup) {
            TextButton(onClick = close, modifier = Modifier.padding(start = 0.dp)) { Text("Back") }
        } else {
            Spacer(Modifier.height(16.dp))
        }
        Text("Account test", style = MaterialTheme.typography.headlineSmall)
        account?.let { Text("You are ${it.shortName}.", style = MaterialTheme.typography.titleMedium) }
        if (state == AccountState.Checking) {
            Row(verticalAlignment = Alignment.CenterVertically) {
                CircularProgressIndicator(Modifier.size(20.dp), strokeWidth = 2.dp)
                Spacer(Modifier.width(12.dp))
                Text("Checking your account...")
            }
        } else {
            Text(
                if (good) "All good: calls reach this phone while Sipral Phone is open." else "Some things below need your attention.",
                color = if (good) Brand.registered else MaterialTheme.colorScheme.onSurfaceVariant,
            )
        }
        lines.forEach { line ->
            Row(verticalAlignment = Alignment.Top) {
                Text(
                    if (line.ok) "✓" else "!",
                    color = if (line.ok) Brand.registered else Brand.connecting,
                    style = MaterialTheme.typography.titleMedium,
                    modifier = Modifier.width(28.dp),
                )
                Column(Modifier.weight(1f)) {
                    Text(line.text)
                    line.fix?.let { fix ->
                        TextButton(onClick = { if (fix == Fix.ADVANCED) openAccount() else Diagnostics.open(context, fix) }) {
                            Text(if (fix == Fix.ADVANCED) "Check the account" else "Open settings")
                        }
                    }
                }
            }
        }
        Text(MoreFeatures.WHILE_OPEN, style = MaterialTheme.typography.bodySmall, color = MaterialTheme.colorScheme.onSurfaceVariant)
        Spacer(Modifier.height(8.dp))
        Button(onClick = close, enabled = !inSetup || state != AccountState.Checking, modifier = Modifier.fillMaxWidth()) {
            Text("Done")
        }
        OutlinedButton(
            onClick = {
                if (phone.registration != Registration.REGISTERED) phone.registerAgain()
                started = System.currentTimeMillis()
                now = started
                checked++
            },
            enabled = state != AccountState.Checking,
            modifier = Modifier.fillMaxWidth(),
        ) { Text("Check again") }
    }
}

private const val TEST_WAIT_MS = 20_000L

/** A clickable line used for the voicemail and ringtone rows. */
@Composable
fun ValueRow(label: String, value: String, onClick: () -> Unit) {
    Column(Modifier.fillMaxWidth().clickable(onClick = onClick).padding(horizontal = 16.dp, vertical = 12.dp)) {
        Text(label, style = MaterialTheme.typography.bodyLarge)
        Text(value, style = MaterialTheme.typography.bodySmall, color = MaterialTheme.colorScheme.onSurfaceVariant)
    }
}
