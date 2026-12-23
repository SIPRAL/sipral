// SPDX-License-Identifier: AGPL-3.0-only OR LicenseRef-Sipral-Commercial
// Copyright (c) 2026 Sipral
//
// The call screen, grown from the Android sample's call card: who and how
// long on top with the call's state as small pills, six buttons, and End.
// Answer and Decline while a call rings with the application open.

package org.sipral.phone

import android.os.SystemClock
import androidx.compose.foundation.background
import androidx.compose.foundation.clickable
import androidx.compose.foundation.layout.Arrangement
import androidx.compose.foundation.layout.Box
import androidx.compose.foundation.layout.Column
import androidx.compose.foundation.layout.FlowRow
import androidx.compose.foundation.layout.Row
import androidx.compose.foundation.layout.Spacer
import androidx.compose.foundation.layout.fillMaxSize
import androidx.compose.foundation.layout.fillMaxWidth
import androidx.compose.foundation.layout.height
import androidx.compose.foundation.layout.padding
import androidx.compose.foundation.layout.safeDrawingPadding
import androidx.compose.foundation.layout.size
import androidx.compose.foundation.layout.width
import androidx.compose.foundation.shape.CircleShape
import androidx.compose.foundation.shape.RoundedCornerShape
import androidx.compose.material3.AlertDialog
import androidx.compose.material3.Icon
import androidx.compose.material3.MaterialTheme
import androidx.compose.material3.OutlinedTextField
import androidx.compose.material3.Text
import androidx.compose.material3.TextButton
import androidx.compose.runtime.Composable
import androidx.compose.runtime.LaunchedEffect
import androidx.compose.runtime.getValue
import androidx.compose.runtime.mutableLongStateOf
import androidx.compose.runtime.mutableStateOf
import androidx.compose.runtime.remember
import androidx.compose.runtime.saveable.rememberSaveable
import androidx.compose.runtime.setValue
import androidx.compose.ui.Alignment
import androidx.compose.ui.Modifier
import androidx.compose.ui.draw.clip
import androidx.compose.ui.graphics.Color
import androidx.compose.ui.graphics.vector.ImageVector
import androidx.compose.ui.semantics.Role
import androidx.compose.ui.semantics.contentDescription
import androidx.compose.ui.semantics.role
import androidx.compose.ui.semantics.selected
import androidx.compose.ui.semantics.semantics
import androidx.compose.ui.text.style.TextAlign
import androidx.compose.ui.text.style.TextOverflow
import androidx.compose.ui.unit.dp
import androidx.compose.ui.unit.sp
import androidx.compose.foundation.text.KeyboardOptions
import androidx.compose.ui.text.input.KeyboardType
import androidx.lifecycle.compose.collectAsStateWithLifecycle
import kotlinx.coroutines.delay
import kotlinx.coroutines.flow.MutableStateFlow
import org.sipral.SipralLink
import org.sipral.android.telecom.SipralTelecom
import org.sipral.telecom.AudioRoute
import org.sipral.telecom.TelecomCall
import org.sipral.telecom.TelecomDirection
import org.sipral.telecom.TelecomPhase

@Composable
fun InCall(phone: Phone, call: TelecomCall) {
    var keypad by rememberSaveable(call.id) { mutableStateOf(false) }
    var sent by rememberSaveable(call.id) { mutableStateOf("") }
    var transferring by remember(call.id) { mutableStateOf(false) }
    var choosingRoute by remember(call.id) { mutableStateOf(false) }
    var now by remember { mutableLongStateOf(SystemClock.elapsedRealtime()) }
    LaunchedEffect(call.id) {
        while (true) {
            now = SystemClock.elapsedRealtime()
            delay(1_000)
        }
    }
    val ringing = call.direction == TelecomDirection.INCOMING && call.phase == TelecomPhase.RINGING
    val number = shownNumber(call.caller)
    val name = call.displayName?.takeIf { it.isNotBlank() && it != number }
    val status = when (call.phase) {
        TelecomPhase.RINGING -> when {
            call.direction != TelecomDirection.INCOMING -> "Ringing"
            call.id in phone.videoOffered -> "Incoming video call"
            else -> "Incoming call"
        }
        TelecomPhase.REQUESTED, TelecomPhase.DIALING -> "Calling..."
        TelecomPhase.ACTIVE, TelecomPhase.HELD -> phone.answeredAt[call.id]?.let { duration(((now - it) / 1000).toInt()) } ?: "Connected"
        TelecomPhase.ENDED -> "Call ended"
    }
    val pictures = phone.pictures[call.id]
    var ordinary by rememberSaveable(call.id) { mutableStateOf(false) }
    LaunchedEffect(pictures?.stage) {
        // a video that starts is shown, whatever the last one was left at
        if (pictures != null && pictures.stage != VideoStage.ON) ordinary = false
    }
    if (pictures?.stage == VideoStage.ON && !ordinary) {
        VideoCall(phone, call, pictures, status, more = { ordinary = true })
        return
    }
    Column(
        Modifier.fillMaxSize().background(MaterialTheme.colorScheme.background).safeDrawingPadding().padding(horizontal = 24.dp),
        horizontalAlignment = Alignment.CenterHorizontally,
    ) {
        Spacer(Modifier.height(40.dp))
        Text(
            name ?: number,
            style = MaterialTheme.typography.headlineMedium,
            textAlign = TextAlign.Center,
            maxLines = 2,
            overflow = TextOverflow.Ellipsis,
        )
        if (name != null) {
            Text(number, color = MaterialTheme.colorScheme.onSurfaceVariant, maxLines = 1, overflow = TextOverflow.Ellipsis)
        }
        Spacer(Modifier.height(6.dp))
        Text(status, style = MaterialTheme.typography.titleMedium, color = MaterialTheme.colorScheme.onSurfaceVariant)
        Spacer(Modifier.height(12.dp))
        Pills(phone, call)
        phone.transferError?.let {
            Text(it, color = MaterialTheme.colorScheme.error, textAlign = TextAlign.Center, modifier = Modifier.padding(top = 8.dp))
        }
        pictures?.let { VideoMessage(phone, it, MaterialTheme.colorScheme.onSurfaceVariant) }
        if (pictures?.stage == VideoStage.ON) {
            TextButton(onClick = { ordinary = false }) { Text("Back to the video") }
        }
        Spacer(Modifier.weight(1f))
        if (ringing) {
            // refused the camera, the caller's picture is still worth answering for
            val withVideo = askingForCamera(phone) { phone.answer(call.id, video = true) }
            Row(Modifier.fillMaxWidth(), horizontalArrangement = Arrangement.SpaceEvenly) {
                Labelled("Decline") { RoundAction(Glyphs.hangUp, "Decline", Brand.endRed) { phone.decline(call.id) } }
                if (call.id in phone.videoOffered) {
                    Labelled("Sound only") { RoundAction(Glyphs.phone, "Answer with sound only", Brand.callGreen) { phone.answer(call.id) } }
                    Labelled("Video") { RoundAction(Glyphs.video, "Answer with video", Brand.callGreen, onClick = withVideo) }
                } else {
                    Labelled("Answer") { RoundAction(Glyphs.phone, "Answer", Brand.callGreen) { phone.answer(call.id) } }
                }
            }
        } else if (keypad) {
            Text(sent.ifEmpty { " " }, fontSize = 28.sp, maxLines = 1, overflow = TextOverflow.StartEllipsis)
            Spacer(Modifier.height(12.dp))
            DigitPad(onDigit = { digit ->
                sent += digit
                phone.dtmf(call.id, digit.first())
            }, keySize = 64)
            TextButton(onClick = { keypad = false }, modifier = Modifier.padding(top = 8.dp)) { Text("Hide keypad") }
        } else {
            CallButtons(phone, call, pictures, openKeypad = { keypad = true }, transfer = { transferring = true }, chooseRoute = { choosingRoute = true })
        }
        Spacer(Modifier.height(28.dp))
        if (!ringing) {
            RoundAction(Glyphs.hangUp, "End call", Brand.endRed) { phone.hangup(call.id) }
        }
        Spacer(Modifier.height(36.dp))
    }
    if (transferring) TransferDialog(close = { transferring = false }) { target ->
        transferring = false
        phone.transfer(call.id, target)
    }
    if (choosingRoute) RouteDialog(phone, call.id) { choosingRoute = false }
    if (pictures?.stage == VideoStage.OFFERED) {
        val take = startingVideo(phone, pictures)
        AlertDialog(
            onDismissRequest = pictures::notNow,
            title = { Text("Turn on video?") },
            text = { Text("The other side wants to go on with video.") },
            confirmButton = { TextButton(onClick = take) { Text("Video") } },
            dismissButton = { TextButton(onClick = pictures::notNow) { Text("Not now") } },
        )
    }
}

/** On hold, the network and the audio's quality, and whether it is
 * encrypted: what the call is doing, in a few words each. */
@Composable
private fun Pills(phone: Phone, call: TelecomCall) {
    val q = phone.quality[call.id]
    FlowRow(horizontalArrangement = Arrangement.spacedBy(6.dp, Alignment.CenterHorizontally), verticalArrangement = Arrangement.spacedBy(6.dp)) {
        if (call.phase == TelecomPhase.HELD) Pill("On hold", Brand.connecting)
        if (call.remoteHold) Pill("Held by the other side", Brand.connecting)
        if (call.id in phone.transferring) Pill("Transferring...", null)
        if (phone.pictures[call.id]?.stage == VideoStage.ASKED) Pill("Asking for video...", null)
        if (q != null) {
            val network = when (q.network) {
                SipralLink.WIFI -> "Wi-Fi"
                SipralLink.CELLULAR -> "Mobile data"
                SipralLink.WIRED -> "Wired"
                SipralLink.TUNNEL -> "VPN"
                else -> null
            }
            val quality = q.score?.let { score ->
                when {
                    score >= 80f -> "Good"
                    score >= 50f -> "Fair"
                    else -> "Poor"
                }
            }
            listOfNotNull(quality, network).takeIf { it.isNotEmpty() }?.let { parts ->
                Pill(parts.joinToString(" · "), if (quality == "Poor") Brand.offline else null)
            }
            Pill(if (q.encrypted) "Encrypted" else "Not encrypted", null, if (q.encrypted) Glyphs.lock else Glyphs.lockOpen)
        }
    }
}

@Composable
private fun Pill(text: String, colour: Color?, glyph: ImageVector? = null) {
    Row(
        Modifier.clip(RoundedCornerShape(50)).background(colour?.copy(alpha = 0.16f) ?: MaterialTheme.colorScheme.surfaceContainerHigh)
            .padding(horizontal = 10.dp, vertical = 4.dp),
        verticalAlignment = Alignment.CenterVertically,
    ) {
        glyph?.let {
            Icon(it, contentDescription = null, modifier = Modifier.size(14.dp))
            Spacer(Modifier.width(4.dp))
        }
        Text(text, style = MaterialTheme.typography.labelMedium, color = colour ?: MaterialTheme.colorScheme.onSurface)
    }
}

/** Mute, Keypad, Speaker / Hold, Transfer, Audio / Video. */
@Composable
private fun CallButtons(
    phone: Phone,
    call: TelecomCall,
    pictures: CallPictures?,
    openKeypad: () -> Unit,
    transfer: () -> Unit,
    chooseRoute: () -> Unit,
) {
    val up = call.phase == TelecomPhase.ACTIVE || call.phase == TelecomPhase.HELD
    val (_, route) = routesState(call.id)
    val speaker = route?.kind == AudioRoute.Kind.SPEAKER
    Column(verticalArrangement = Arrangement.spacedBy(16.dp)) {
        Row(horizontalArrangement = Arrangement.spacedBy(28.dp)) {
            CallButton(if (call.id in phone.muted) Glyphs.micOff else Glyphs.mic, "Mute", on = call.id in phone.muted) { phone.toggleMute(call.id) }
            CallButton(Glyphs.keypad, "Keypad", enabled = up, onClick = openKeypad)
            CallButton(Glyphs.speaker, "Speaker", on = speaker) { phone.toggleSpeaker(call.id) }
        }
        Row(horizontalArrangement = Arrangement.spacedBy(28.dp)) {
            CallButton(
                if (call.phase == TelecomPhase.HELD) Glyphs.play else Glyphs.pause,
                if (call.phase == TelecomPhase.HELD) "Resume" else "Hold",
                on = call.phase == TelecomPhase.HELD,
                enabled = up,
            ) { phone.toggleHold(call) }
            CallButton(Glyphs.transfer, "Transfer", enabled = up && call.id !in phone.transferring, onClick = transfer)
            CallButton(Glyphs.headset, "Audio", onClick = chooseRoute)
        }
        if (pictures != null) {
            val start = startingVideo(phone, pictures)
            val on = pictures.stage == VideoStage.ON
            CallButton(
                if (on) Glyphs.videoOff else Glyphs.video,
                if (on) "Stop video" else "Video",
                on = on,
                enabled = call.phase == TelecomPhase.ACTIVE && pictures.stage != VideoStage.ASKED,
            ) { if (on) pictures.stop() else start() }
        }
    }
}

/** A round toggle with its word under it; [on] fills it. */
@Composable
private fun CallButton(glyph: ImageVector, label: String, on: Boolean = false, enabled: Boolean = true, onClick: () -> Unit) {
    val fill = if (on) MaterialTheme.colorScheme.onSurface else MaterialTheme.colorScheme.surfaceContainerHigh
    val ink = if (on) MaterialTheme.colorScheme.surface else MaterialTheme.colorScheme.onSurface
    Column(horizontalAlignment = Alignment.CenterHorizontally, modifier = Modifier.width(72.dp)) {
        Box(
            Modifier.size(64.dp).clip(CircleShape).background(if (enabled) fill else fill.copy(alpha = 0.4f))
                .clickable(enabled = enabled, role = Role.Button, onClick = onClick)
                .semantics {
                    contentDescription = label
                    role = Role.Button
                    selected = on
                },
            contentAlignment = Alignment.Center,
        ) {
            Icon(glyph, contentDescription = null, tint = if (enabled) ink else ink.copy(alpha = 0.4f), modifier = Modifier.size(26.dp))
        }
        Text(
            label,
            style = MaterialTheme.typography.labelMedium,
            color = if (enabled) MaterialTheme.colorScheme.onSurface else MaterialTheme.colorScheme.onSurfaceVariant,
            modifier = Modifier.padding(top = 6.dp),
        )
    }
}

@Composable
private fun Labelled(label: String, content: @Composable () -> Unit) {
    Column(horizontalAlignment = Alignment.CenterHorizontally) {
        content()
        Text(label, style = MaterialTheme.typography.labelLarge, modifier = Modifier.padding(top = 8.dp))
    }
}

/** Blind transfer: the number the far end is to call instead of this
 * phone. */
@Composable
private fun TransferDialog(close: () -> Unit, transfer: (String) -> Unit) {
    var target by remember { mutableStateOf("") }
    AlertDialog(
        onDismissRequest = close,
        title = { Text("Transfer to") },
        text = {
            Column {
                OutlinedTextField(
                    target,
                    { target = it },
                    label = { Text("Number") },
                    singleLine = true,
                    keyboardOptions = KeyboardOptions(keyboardType = KeyboardType.Phone),
                )
                Text(
                    "The other side is put through to this number, and this call ends.",
                    style = MaterialTheme.typography.bodySmall,
                    color = MaterialTheme.colorScheme.onSurfaceVariant,
                    modifier = Modifier.padding(top = 8.dp),
                )
            }
        },
        confirmButton = { TextButton(onClick = { transfer(target) }, enabled = target.isNotBlank()) { Text("Transfer") } },
        dismissButton = { TextButton(onClick = close) { Text("Cancel") } },
    )
}

/** Where the call's sound goes: earpiece, speaker, Bluetooth or a wired
 * headset, as the platform offers them. */
@Composable
private fun RouteDialog(phone: Phone, id: String, close: () -> Unit) {
    val (routes, current) = routesState(id)
    AlertDialog(
        onDismissRequest = close,
        title = { Text("Audio") },
        text = {
            Column {
                if (routes.isEmpty()) {
                    Text("The phone offers no other output for this call.")
                }
                routes.forEach { route ->
                    Row(
                        Modifier.fillMaxWidth().clickable { phone.selectRoute(id, route); close() }.padding(vertical = 12.dp),
                        verticalAlignment = Alignment.CenterVertically,
                    ) {
                        Text(routeName(route), Modifier.weight(1f), style = MaterialTheme.typography.bodyLarge)
                        if (route.id == current?.id) Icon(Glyphs.check, contentDescription = "In use")
                    }
                }
            }
        },
        confirmButton = { TextButton(onClick = close) { Text("Done") } },
    )
}

/** The routes the platform offers for call [id] and the one in use, as
 * state the screen follows. */
@Composable
fun routesState(id: String): Pair<List<AudioRoute>, AudioRoute?> {
    val all by SipralTelecom.callRoutes.collectAsStateWithLifecycle()
    val routed = all[id]
    val routes by remember(routed) { routed?.routes ?: MutableStateFlow(emptyList()) }.collectAsStateWithLifecycle()
    val route by remember(routed) { routed?.route ?: MutableStateFlow<AudioRoute?>(null) }.collectAsStateWithLifecycle()
    return routes to route
}

private fun routeName(route: AudioRoute): String = when (route.kind) {
    AudioRoute.Kind.EARPIECE -> "Phone"
    AudioRoute.Kind.SPEAKER -> "Speaker"
    AudioRoute.Kind.WIRED_HEADSET -> "Wired headset"
    AudioRoute.Kind.BLUETOOTH -> route.name.ifBlank { "Bluetooth" }
    AudioRoute.Kind.STREAMING -> route.name.ifBlank { "Streaming" }
    AudioRoute.Kind.OTHER -> route.name
}
