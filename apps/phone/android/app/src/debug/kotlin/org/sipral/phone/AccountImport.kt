// SPDX-License-Identifier: AGPL-3.0-only OR LicenseRef-Sipral-Commercial
// Copyright (c) 2026 Sipral

package org.sipral.phone

import android.content.Context
import java.io.File
import java.util.Properties

/**
 * Debug builds only: an account handed over by a file rather than typed,
 * so that a test run never types a password through adb (where a keystroke
 * that misses the field lands in whatever has the focus). The file is
 * written into the application's own files with `run-as`, which only a
 * debuggable build allows:
 *
 * ```sh
 * adb shell run-as org.sipral.phone sh -c 'cat > files/account-import.properties' < account.properties
 * ```
 *
 * with the keys `server` (`host` or `host:port`), `username`, `password`,
 * and optionally `name`, `auth_user`, `transport` (`udp`, `tcp`, `tls`),
 * `encryption` (`off`, `preferred`, `required`), `outbound_proxy`, `stun`
 * and `voicemail`. It is read once, when the
 * process starts, and deleted; the account then lives in [AccountStore],
 * its password sealed by the Keystore, and the first-run steps are still
 * shown. The release build's `AccountImport` reads nothing.
 */
object AccountImport {
    /** The account and the voicemail number, or null with no file. */
    fun take(context: Context): Pair<SipAccount, String?>? {
        val file = File(context.filesDir, "account-import.properties")
        if (!file.exists()) {
            return null
        }
        val read = Properties()
        try {
            file.inputStream().use { read.load(it) }
        } finally {
            file.delete()
        }
        val draft = AccountDraft(
            server = read.getProperty("server", ""),
            username = read.getProperty("username", ""),
            password = read.getProperty("password", ""),
            displayName = read.getProperty("name", ""),
            authUser = read.getProperty("auth_user", ""),
            transport = Transport.of(read.getProperty("transport")),
            encryption = Encryption.of(read.getProperty("encryption")),
            outboundProxy = read.getProperty("outbound_proxy", ""),
            stunServer = read.getProperty("stun", ""),
        )
        val checked = draft.check() as? AccountDraft.Checked.Ready ?: return null
        return checked.account to read.getProperty("voicemail")
    }
}
