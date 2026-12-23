// SPDX-License-Identifier: AGPL-3.0-only OR LicenseRef-Sipral-Commercial
// Copyright (c) 2026 Sipral
//
// The call screen while pictures go: the far end's over all of it in its own
// shape, this phone's small in a corner, and the few buttons a video call
// wants on top. More brings the ordinary ones.

package org.sipral.phone

import android.Manifest
import android.app.Activity
import android.content.Intent
import android.net.Uri
import android.provider.Settings
import android.view.Surface
import android.view.SurfaceHolder
import android.view.SurfaceView
import androidx.activity.compose.LocalActivity
import androidx.activity.compose.rememberLauncherForActivityResult
import androidx.activity.result.contract.ActivityResultContracts
import androidx.compose.foundation.background
import androidx.compose.foundation.border
import androidx.compose.foundation.clickable
import androidx.compose.foundation.layout.Arrangement
import androidx.compose.foundation.layout.Box
import androidx.compose.foundation.layout.Column
import androidx.compose.foundation.layout.Row
import androidx.compose.foundation.layout.aspectRatio
import androidx.compose.foundation.layout.fillMaxSize
import androidx.compose.foundation.layout.fillMaxWidth
import androidx.compose.foundation.layout.padding
import androidx.compose.foundation.layout.safeDrawingPadding
import androidx.compose.foundation.layout.size
import androidx.compose.foundation.layout.width
import androidx.compose.foundation.layout.widthIn
import androidx.compose.foundation.shape.CircleShape
import androidx.compose.foundation.shape.RoundedCornerShape
import androidx.compose.material3.Icon
import androidx.compose.material3.MaterialTheme
import androidx.compose.material3.Text
import androidx.compose.material3.TextButton
import androidx.compose.runtime.Composable
import androidx.compose.runtime.LaunchedEffect
import androidx.compose.runtime.key
import androidx.compose.ui.Alignment
import androidx.compose.ui.Modifier
import androidx.compose.ui.draw.clip
import androidx.compose.ui.graphics.Color
import androidx.compose.ui.graphics.vector.ImageVector
import androidx.compose.ui.platform.LocalContext
import androidx.compose.ui.semantics.Role
import androidx.compose.ui.semantics.contentDescription
import androidx.compose.ui.semantics.role
import androidx.compose.ui.semantics.selected
import androidx.compose.ui.semantics.semantics
import androidx.compose.ui.text.style.TextAlign
import androidx.compose.ui.text.style.TextOverflow
import androidx.compose.ui.unit.dp
import androidx.compose.ui.viewinterop.AndroidView
import org.sipral.telecom.AudioRoute
import org.sipral.telecom.TelecomCall
import org.sipral.telecom.TelecomPhase

private val SCRIM = Color.Black.copy(alpha = 0.45f)

/**
 * Ask for the camera if it is not allowed yet, then go on with whether it is.
 * Once Android stops asking, [VideoMessage]'s button leads to its settings.
 */
@Composable
fun askingForCamera(phone: Phone, then: (allowed: Boolean) -> Unit): () -> Unit {
    val ask = rememberLauncherForActivityResult(ActivityResultContracts.RequestPermission(), then)
    return { if (phone.mayFilm) then(true) else ask.launch(Manifest.permission.CAMERA) }
}

/** What there is to say about the video, with a way to the settings when it
 * is that the camera is not allowed. */
@Composable
fun VideoMessage(phone: Phone, pictures: CallPictures, ink: Color) {
    val text = pictures.message ?: return
    val context = LocalContext.current
    Column(horizontalAlignment = Alignment.CenterHorizontally) {
        Text(text, color = ink, textAlign = TextAlign.Center, style = MaterialTheme.typography.bodyMedium)
        val activity: Activity? = LocalActivity.current
        if (text == CallPictures.UNSEEN && !phone.mayFilm && activity?.shouldShowRequestPermissionRationale(Manifest.permission.CAMERA) == false) {
            TextButton(onClick = {
                context.startActivity(Intent(Settings.ACTION_APPLICATION_DETAILS_SETTINGS, Uri.fromParts("package", context.packageName, null)))
            }) { Text("Allow it in Android's settings") }
        }
    }
}

/** Start video in a call that has none, or take what the far end offers. */
@Composable
fun startingVideo(phone: Phone, pictures: CallPictures): () -> Unit = askingForCamera(phone) { allowed ->
    pictures.start(withCamera = allowed)
}

@Composable
fun VideoCall(phone: Phone, call: TelecomCall, pictures: CallPictures, status: String, more: () -> Unit) {
    LaunchedEffect(call.id) { phone.speakerForVideo(call.id) }
    Box(Modifier.fillMaxSize().background(Color.Black)) {
        val far = pictures.farSize
        // placed before its first frame too: that frame needs somewhere to go
        Picture(
            Modifier.align(Alignment.Center).then(if (far == null) Modifier.fillMaxSize() else Modifier.aspectRatio(far.aspect)),
            overlay = false,
            description = "The other side's picture",
        ) { surface, _ -> pictures.farOn(surface) }
        if (far == null || !pictures.farSends || pictures.pathLost) {
            // over the last frame, which stays where it was drawn
            Box(Modifier.fillMaxSize().background(Color.Black), contentAlignment = Alignment.Center) {
                Text(
                    when {
                        call.phase == TelecomPhase.HELD || call.remoteHold -> "On hold"
                        pictures.pathLost -> "The connection for the picture was lost. Looking for another way."
                        pictures.farSends -> "Waiting for the other side's picture"
                        else -> "No picture from the other side"
                    },
                    Modifier.padding(horizontal = 32.dp),
                    color = Color.White,
                    textAlign = TextAlign.Center,
                )
            }
        }
        Column(Modifier.fillMaxSize().safeDrawingPadding().padding(12.dp)) {
            Row(Modifier.fillMaxWidth(), horizontalArrangement = Arrangement.SpaceBetween) {
                Column(Modifier.clip(RoundedCornerShape(12.dp)).background(SCRIM).padding(horizontal = 12.dp, vertical = 8.dp).widthIn(max = 200.dp)) {
                    Text(
                        call.displayName?.takeIf { it.isNotBlank() } ?: shownNumber(call.caller),
                        color = Color.White, maxLines = 1, overflow = TextOverflow.Ellipsis, style = MaterialTheme.typography.titleMedium,
                    )
                    Text(status, color = Color.White, style = MaterialTheme.typography.bodyMedium)
                }
                if (pictures.capturing) {
                    val own = pictures.ownSize
                    key(own) {
                        Picture(
                            Modifier.width(if (own.aspect < 1f) 104.dp else 168.dp).aspectRatio(own.aspect)
                                .border(1.dp, Color.White.copy(alpha = 0.6f)),
                            overlay = true,
                            description = "Your picture",
                        ) { surface, size -> pictures.ownOn(surface, size) }
                    }
                }
            }
            Box(Modifier.weight(1f))
            pictures.message?.let {
                Box(Modifier.align(Alignment.CenterHorizontally).clip(RoundedCornerShape(12.dp)).background(SCRIM).padding(12.dp)) {
                    VideoMessage(phone, pictures, Color.White)
                }
            }
            VideoButtons(phone, call, pictures, more)
        }
    }
}

/** Mute, Camera, Switch, Speaker, More, and End. */
@Composable
private fun VideoButtons(phone: Phone, call: TelecomCall, pictures: CallPictures, more: () -> Unit) {
    val film = askingForCamera(phone) { allowed ->
        pictures.toggleCamera(allowed)
        if (!allowed) pictures.say(CallPictures.UNSEEN)
    }
    val (_, route) = routesState(call.id)
    Column(
        Modifier.fillMaxWidth().padding(top = 12.dp),
        horizontalAlignment = Alignment.CenterHorizontally,
        verticalArrangement = Arrangement.spacedBy(16.dp),
    ) {
        Row(horizontalArrangement = Arrangement.spacedBy(10.dp)) {
            OverButton(if (call.id in phone.muted) Glyphs.micOff else Glyphs.mic, "Mute", on = call.id in phone.muted) { phone.toggleMute(call.id) }
            OverButton(if (pictures.cameraOn) Glyphs.video else Glyphs.videoOff, "Camera off", on = !pictures.cameraOn) {
                if (pictures.cameraOn) pictures.toggleCamera(false) else film()
            }
            if (pictures.canSwitch && pictures.cameraOn) OverButton(Glyphs.switchCamera, "Switch camera") { pictures.switchCamera() }
            OverButton(Glyphs.speaker, "Speaker", on = route?.kind == AudioRoute.Kind.SPEAKER) { phone.toggleSpeaker(call.id) }
            OverButton(Glyphs.more, "More", onClick = more)
        }
        RoundAction(Glyphs.hangUp, "End call", Brand.endRed, size = 64) { phone.hangup(call.id) }
    }
}

/** A round button over a picture, white when [on]. */
@Composable
private fun OverButton(glyph: ImageVector, label: String, on: Boolean = false, onClick: () -> Unit) {
    Box(
        Modifier.size(56.dp).clip(CircleShape).background(if (on) Color.White else SCRIM)
            .clickable(role = Role.Button, onClick = onClick)
            .semantics {
                contentDescription = label
                role = Role.Button
                selected = on
            },
        contentAlignment = Alignment.Center,
    ) {
        Icon(glyph, contentDescription = null, tint = if (on) Color.Black else Color.White, modifier = Modifier.size(24.dp))
    }
}

/** A surface something else draws on. [draw] has let go of it by the time it
 * returns from being given null. */
@Composable
private fun Picture(modifier: Modifier, overlay: Boolean, description: String, draw: (Surface?, PictureSize) -> Unit) {
    AndroidView(
        modifier = modifier.semantics { contentDescription = description },
        factory = { context ->
            SurfaceView(context).apply {
                keepScreenOn = true
                setZOrderMediaOverlay(overlay)
                holder.addCallback(object : SurfaceHolder.Callback {
                    override fun surfaceCreated(holder: SurfaceHolder) = Unit
                    override fun surfaceChanged(holder: SurfaceHolder, format: Int, width: Int, height: Int) =
                        draw(holder.surface, PictureSize(width, height))
                    override fun surfaceDestroyed(holder: SurfaceHolder) = draw(null, PictureSize(1, 1))
                })
            }
        },
    )
}
