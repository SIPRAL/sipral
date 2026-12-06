// SPDX-License-Identifier: AGPL-3.0-only OR LicenseRef-Sipral-Commercial
// Copyright (c) 2026 Sipral

package org.sipral.phone

import android.Manifest
import android.app.ActivityManager
import android.app.NotificationManager
import android.content.ActivityNotFoundException
import android.content.Context
import android.content.Intent
import android.content.pm.PackageManager
import android.net.Uri
import android.os.Build
import android.os.PowerManager
import android.provider.Settings
import androidx.core.content.FileProvider
import androidx.core.content.pm.PackageInfoCompat
import java.io.File

/** What the phone allows, the log Send log shares, and the system settings
 * pages the Account test points to: the Android half of [Readiness.kt] and
 * [Evidence.kt]. */
object Diagnostics {
    fun facts(context: Context): ReadinessFacts {
        val sdk = Build.VERSION.SDK_INT
        fun granted(permission: String) =
            context.checkSelfPermission(permission) == PackageManager.PERMISSION_GRANTED
        val notifications = context.getSystemService(NotificationManager::class.java)
        return ReadinessFacts(
            sdk = sdk,
            microphone = granted(Manifest.permission.RECORD_AUDIO),
            notifications = if (sdk >= Build.VERSION_CODES.TIRAMISU) granted(Manifest.permission.POST_NOTIFICATIONS) else null,
            notificationsShown = notifications.areNotificationsEnabled(),
            fullScreenIntent = if (sdk >= Build.VERSION_CODES.UPSIDE_DOWN_CAKE) notifications.canUseFullScreenIntent() else null,
            batteryUnrestricted = context.getSystemService(PowerManager::class.java)
                .isIgnoringBatteryOptimizations(context.packageName),
            backgroundRestricted = if (sdk >= Build.VERSION_CODES.P) {
                context.getSystemService(ActivityManager::class.java).isBackgroundRestricted
            } else {
                null
            },
        )
    }

    /** This application's version name and code. */
    fun version(context: Context): String {
        val info = if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.TIRAMISU) {
            context.packageManager.getPackageInfo(context.packageName, PackageManager.PackageInfoFlags.of(0))
        } else {
            @Suppress("DEPRECATION")
            context.packageManager.getPackageInfo(context.packageName, 0)
        }
        return "${info.versionName} (${PackageInfoCompat.getLongVersionCode(info)})"
    }

    /** Everything a report needs, in one zip under the cache: written
     * through [EvidenceBundle], so the account's password is not in it. */
    fun bundle(context: Context, phone: Phone): File {
        val now = System.currentTimeMillis()
        val facts = facts(context)
        val account = phone.account
        val evidence = EvidenceBundle(listOfNotNull(account?.password))
        val readme = buildString {
            append("Sipral Phone log\n")
            append("written ${stamp(now)}\n")
            append("application ${version(context)}, ${context.packageName}\n")
            append("device ${Build.MANUFACTURER} ${Build.MODEL}, Android ${Build.VERSION.RELEASE} (API ${Build.VERSION.SDK_INT}), ")
            append("ABIs ${Build.SUPPORTED_ABIS.joinToString()}\n")
            append("process started ${stamp(phone.processStartedAt)}\n")
            append("status ${phone.statusText}\n")
            account?.let { append("account ${it.shortName} via ${it.connectTo} over ${it.transport.label}\n") }
            append("last answer ${phone.lastAnswer.ifEmpty { "none" }}\n\n")
            append("readiness\n")
            for (line in accountTest(AccountState.Checking, facts)) {
                append("  ${if (line.ok) "ok  " else "NOT "} ${line.text}\n")
            }
            append("\nfiles\n")
            append("  events.txt        the application's own log: registration, calls, network, audio, media gaps\n")
            append("  stack-log.txt     the stack's log, redacted by the stack\n")
            append("  diagnostics.json  the decision record of every call the stack holds\n")
            append("  state.txt         the stack's state snapshot, redacted by the stack\n")
            append("  logcat.txt        this application's logcat\n")
            append("\nEvery line is stamped with the phone's wall clock, offset included. The account's password\n")
            append("and every Authorization header are removed.\n")
        }
        evidence.add("README.txt", readme)
        evidence.add("events.txt", phone.events.text())
        evidence.add("stack-log.txt", phone.stackLog.text())
        evidence.add("diagnostics.json", phone.diagnostics() ?: "{}")
        evidence.add("state.txt", phone.state() ?: "no stack is open\n")
        evidence.add("logcat.txt", logcat())
        val directory = File(context.cacheDir, "diagnostics").apply { mkdirs() }
        directory.listFiles()?.forEach { it.delete() }
        val name = "sipral-phone-log-${stamp(now).replace(':', '-')}.zip"
        val file = File(directory, name)
        file.outputStream().use { evidence.write(it) }
        phone.note("log written: $name, ${file.length()} bytes")
        return file
    }

    /** The system share sheet, with the zip: mail, a chat, a drive, as the
     * person chooses. Nothing is sent anywhere by this application. */
    fun share(context: Context, file: File) {
        val uri = FileProvider.getUriForFile(context, "${context.packageName}.diagnostics", file)
        val send = Intent(Intent.ACTION_SEND)
            .setType("application/zip")
            .putExtra(Intent.EXTRA_STREAM, uri)
            .putExtra(Intent.EXTRA_SUBJECT, "Sipral Phone log")
            .addFlags(Intent.FLAG_GRANT_READ_URI_PERMISSION)
        context.startActivity(Intent.createChooser(send, "Send log").addFlags(Intent.FLAG_ACTIVITY_NEW_TASK))
    }

    /** This application's logcat: Android shows an application only its
     * own lines. */
    private fun logcat(): String = try {
        val process = ProcessBuilder("logcat", "-d", "-v", "threadtime", "-v", "year", "-v", "zone", "-t", "20000")
            .redirectErrorStream(true)
            .start()
        process.inputStream.bufferedReader().use { it.readText() }.also { process.waitFor() }
    } catch (failed: Exception) {
        "logcat could not be read: $failed\n"
    }

    private fun packageUri(context: Context): Uri = Uri.fromParts("package", context.packageName, null)

    /** The system page that fixes [fix]; the application's own page where a
     * release has no closer one. */
    fun open(context: Context, fix: Fix) {
        val intent = when (fix) {
            Fix.NOTIFICATION_SETTINGS -> Intent(Settings.ACTION_APP_NOTIFICATION_SETTINGS)
                .putExtra(Settings.EXTRA_APP_PACKAGE, context.packageName)
            Fix.FULL_SCREEN_SETTINGS -> if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.UPSIDE_DOWN_CAKE) {
                Intent(Settings.ACTION_MANAGE_APP_USE_FULL_SCREEN_INTENT, packageUri(context))
            } else {
                Intent(Settings.ACTION_APPLICATION_DETAILS_SETTINGS, packageUri(context))
            }
            // the list of applications, never the request to be exempted:
            // Google Play keeps that for applications Doze breaks outright
            Fix.BATTERY_SETTINGS -> Intent(Settings.ACTION_IGNORE_BATTERY_OPTIMIZATION_SETTINGS)
            Fix.APP_SETTINGS, Fix.ADVANCED -> Intent(Settings.ACTION_APPLICATION_DETAILS_SETTINGS, packageUri(context))
        }
        try {
            context.startActivity(intent.addFlags(Intent.FLAG_ACTIVITY_NEW_TASK))
        } catch (_: ActivityNotFoundException) {
            context.startActivity(
                Intent(Settings.ACTION_APPLICATION_DETAILS_SETTINGS, packageUri(context)).addFlags(Intent.FLAG_ACTIVITY_NEW_TASK),
            )
        }
    }
}
