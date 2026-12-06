// SPDX-License-Identifier: AGPL-3.0-only OR LicenseRef-Sipral-Commercial
// Copyright (c) 2026 Sipral

package org.sipral.phone

import android.content.Context
import org.sipral.android.telecom.SipralKeystoreBox

/**
 * The account, kept between runs. The password is sealed by a
 * [SipralKeystoreBox], under an AES-256-GCM key the Android Keystore holds
 * and never lets out: the preferences file has only its ciphertext. The
 * rest is plain: a server name and a username are not secrets. Backups are
 * turned off in the manifest, so none of it leaves the device that way.
 */
class AccountStore(context: Context) {
    private val prefs = context.getSharedPreferences("account", Context.MODE_PRIVATE)
    private val box = SipralKeystoreBox("sipral-phone-account")

    fun load(): SipAccount? {
        val host = prefs.getString("host", null) ?: return null
        val username = prefs.getString("username", null) ?: return null
        return SipAccount(
            host = host,
            port = prefs.getInt("port", 0).takeIf { it > 0 },
            username = username,
            password = box.openText(prefs.getString("password", null)),
            displayName = prefs.getString("display_name", "").orEmpty(),
            authUser = prefs.getString("auth_user", "").orEmpty(),
            transport = Transport.of(prefs.getString("transport", null)),
            outboundProxy = prefs.getString("outbound_proxy", "").orEmpty(),
            registerSeconds = prefs.getInt("register_seconds", 0).takeIf { it > 0 },
            keepAliveSeconds = prefs.getInt("keep_alive_seconds", 0).takeIf { it > 0 },
            encryption = Encryption.of(prefs.getString("encryption", null)),
            keypadTones = KeypadTones.of(prefs.getString("keypad_tones", null)),
            ice = prefs.getBoolean("ice", false),
            stunServer = prefs.getString("stun", "").orEmpty(),
        )
    }

    fun save(account: SipAccount) {
        prefs.edit()
            .putString("host", account.host)
            .putInt("port", account.port ?: 0)
            .putString("username", account.username)
            .putString("password", box.sealText(account.password))
            .putString("display_name", account.displayName)
            .putString("auth_user", account.authUser)
            .putString("transport", account.transport.stored)
            .putString("outbound_proxy", account.outboundProxy)
            .putInt("register_seconds", account.registerSeconds ?: 0)
            .putInt("keep_alive_seconds", account.keepAliveSeconds ?: 0)
            .putString("encryption", account.encryption.stored)
            .putString("keypad_tones", account.keypadTones.stored)
            .putBoolean("ice", account.ice)
            .putString("stun", account.stunServer)
            .apply()
    }

    fun remove() {
        prefs.edit().clear().apply()
    }
}
