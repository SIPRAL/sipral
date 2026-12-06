// SPDX-License-Identifier: AGPL-3.0-only OR LicenseRef-Sipral-Commercial
// Copyright (c) 2026 Sipral
//
// The one SIP account, as the person typed it: what the form holds, how it
// is checked, and what the stack is given. No Android in it, so the JVM
// tests hold it to what it promises.

package org.sipral.phone

/** How the account's signalling travels. */
enum class Transport(val stored: String, val label: String) {
    UDP("udp", "UDP"),
    TCP("tcp", "TCP"),
    TLS("tls", "TLS"),
    ;

    /** The port a server written without one listens on. */
    val defaultPort: Int get() = if (this == TLS) 5061 else 5060

    companion object {
        fun of(stored: String?): Transport = entries.firstOrNull { it.stored == stored } ?: UDP
    }
}

/** Encrypted audio (SRTP): not offered, offered, or no call without it. */
enum class Encryption(val stored: String, val label: String) {
    OFF("off", "Off"),
    PREFERRED("preferred", "When the other side can"),
    REQUIRED("required", "Always"),
    ;

    companion object {
        fun of(stored: String?): Encryption = entries.firstOrNull { it.stored == stored } ?: OFF
    }
}

/** How keypad digits reach the far end during a call. */
enum class KeypadTones(val stored: String, val label: String) {
    RFC4733("rfc4733", "In the audio (RFC 4733)"),
    SIP_INFO("info", "SIP INFO"),
    ;

    companion object {
        fun of(stored: String?): KeypadTones = entries.firstOrNull { it.stored == stored } ?: RFC4733
    }
}

/**
 * The account as kept: [host] and [port] are the server's (a null port is
 * the transport's own), everything under Advanced has a default that works
 * with most operators.
 */
data class SipAccount(
    val host: String,
    val port: Int? = null,
    val username: String,
    val password: String,
    val displayName: String = "",
    val authUser: String = "",
    val transport: Transport = Transport.UDP,
    /** `host[:port]` every request goes through first; empty for none. */
    val outboundProxy: String = "",
    /** Null asks for the server's own. */
    val registerSeconds: Int? = null,
    /** Null keeps the default, 25 seconds. */
    val keepAliveSeconds: Int? = null,
    val encryption: Encryption = Encryption.OFF,
    val keypadTones: KeypadTones = KeypadTones.RFC4733,
    val ice: Boolean = false,
    /** `host[:port]`, empty for none. */
    val stunServer: String = "",
) {
    /** `host` or `host:port`, as the person sees it. */
    val serverText: String get() = port?.let { "$host:$it" } ?: host

    /** What the top bar shows. */
    val shortName: String get() = "$username@$host"

    val aor: String get() = "sip:$username@$host"

    private val transportParameter: String get() = if (transport == Transport.UDP) "" else ";transport=${transport.stored}"

    /** The REGISTER's Request-URI. */
    val registrarUri: String get() = "sip:$serverText$transportParameter"

    /** Where the stack sends everything, `host:port`: the outbound proxy when
     * there is one, the server otherwise, each with the transport's port
     * when it was written without one. */
    val connectTo: String
        get() {
            val proxy = outboundProxy.trim()
            if (proxy.isNotEmpty()) {
                val (proxyHost, proxyPort) = serverOf(proxy) ?: return proxy
                return "$proxyHost:${proxyPort ?: transport.defaultPort}"
            }
            return "$host:${port ?: transport.defaultPort}"
        }

    /** The user the server checks the password against. */
    val effectiveAuthUser: String get() = authUser.trim().ifEmpty { username }

    /** The keep-alive, in the milliseconds the stack takes. */
    val keepAliveMs: Long get() = (keepAliveSeconds ?: DEFAULT_KEEP_ALIVE_SECONDS) * 1000L

    companion object {
        /** A NAT forgets a quiet flow; a double CRLF every 25 s keeps it. */
        const val DEFAULT_KEEP_ALIVE_SECONDS = 25
        val REGISTER_RANGE = 60..3600
        val KEEP_ALIVE_RANGE = 10..120
    }
}

/**
 * `host`, `host:port` or `[v6]:port`, with or without `sip:`, as one field
 * takes it: the host in lower case and the port, or null when it is no
 * server.
 */
fun serverOf(typed: String): Pair<String, Int?>? {
    var text = typed.trim()
    if (text.lowercase().startsWith("sip:")) text = text.drop(4)
    text = text.substringBefore(';').trim()
    if (text.isEmpty() || '@' in text || ' ' in text || '/' in text) return null
    var host = text
    var portText: String? = null
    if (text.startsWith("[")) {
        val close = text.indexOf(']')
        if (close < 0) return null
        host = text.substring(0, close + 1)
        val rest = text.substring(close + 1)
        if (rest.isNotEmpty()) {
            if (!rest.startsWith(":")) return null
            portText = rest.drop(1)
        }
    } else {
        val colon = text.lastIndexOf(':')
        if (colon >= 0) {
            if (text.indexOf(':') != colon) return null
            host = text.substring(0, colon)
            portText = text.substring(colon + 1)
        }
    }
    if (host.isEmpty() || !host.all { it.isLetterOrDigit() || it in "-.[]:" }) return null
    if (portText == null) return host.lowercase() to null
    val port = portText.toIntOrNull()?.takeIf { it in 1..65535 } ?: return null
    return host.lowercase() to port
}

/**
 * The account form as typed: every field a string, checked and turned into
 * a [SipAccount] by [check].
 */
data class AccountDraft(
    val server: String = "",
    val username: String = "",
    val password: String = "",
    val displayName: String = "",
    val authUser: String = "",
    val transport: Transport = Transport.UDP,
    val outboundProxy: String = "",
    val registerSeconds: String = "",
    val keepAliveSeconds: String = "",
    val encryption: Encryption = Encryption.OFF,
    val keypadTones: KeypadTones = KeypadTones.RFC4733,
    val ice: Boolean = false,
    val stunServer: String = "",
) {
    /** The account the form describes, or what is wrong with it. */
    sealed class Checked {
        data class Ready(val account: SipAccount) : Checked()
        data class Wrong(val text: String) : Checked()
    }

    fun check(): Checked {
        val (host, port) = serverOf(server) ?: return Checked.Wrong("Enter the server, for example sip.example.com.")
        val user = username.trim()
        if (user.isEmpty() || ' ' in user || '@' in user) {
            return Checked.Wrong("Enter the username your operator gave you, without @ and the server.")
        }
        if (password.isEmpty()) return Checked.Wrong("Enter the password.")
        val register = registerSeconds.trim()
        if (register.isNotEmpty() && register.toIntOrNull()?.let { it in SipAccount.REGISTER_RANGE } != true) {
            return Checked.Wrong("The registration interval is from 60 to 3600 seconds, or empty for automatic.")
        }
        val keepAlive = keepAliveSeconds.trim()
        if (keepAlive.isNotEmpty() && keepAlive.toIntOrNull()?.let { it in SipAccount.KEEP_ALIVE_RANGE } != true) {
            return Checked.Wrong("The keep-alive is from 10 to 120 seconds, or empty for automatic.")
        }
        val typedProxy = outboundProxy.trim()
        val proxy = if (typedProxy.isEmpty()) {
            ""
        } else {
            val (proxyHost, proxyPort) = serverOf(typedProxy)
                ?: return Checked.Wrong("Write the outbound proxy as a server, for example proxy.example.com:5060.")
            proxyPort?.let { "$proxyHost:$it" } ?: proxyHost
        }
        val typedStun = stunServer.trim()
        val stun = if (typedStun.isEmpty()) {
            ""
        } else {
            val (stunHost, stunPort) = serverOf(typedStun.removePrefix("stun:"))
                ?: return Checked.Wrong("Write the STUN server as a server, for example stun.example.com:3478.")
            "$stunHost:${stunPort ?: STUN_PORT}"
        }
        if (ice && stun.isEmpty()) {
            return Checked.Wrong("ICE needs a STUN server to find this phone's public address.")
        }
        return Checked.Ready(
            SipAccount(
                host = host,
                port = port,
                username = user,
                password = password,
                displayName = displayName.trim(),
                authUser = authUser.trim().takeIf { it != user }.orEmpty(),
                transport = transport,
                outboundProxy = proxy,
                registerSeconds = register.toIntOrNull(),
                keepAliveSeconds = keepAlive.toIntOrNull(),
                encryption = encryption,
                keypadTones = keypadTones,
                ice = ice,
                stunServer = stun,
            ),
        )
    }

    companion object {
        const val STUN_PORT = 3478

        /** The form of an account already on the phone. */
        fun of(account: SipAccount): AccountDraft = AccountDraft(
            server = account.serverText,
            username = account.username,
            password = account.password,
            displayName = account.displayName,
            authUser = account.authUser,
            transport = account.transport,
            outboundProxy = account.outboundProxy,
            registerSeconds = account.registerSeconds?.toString().orEmpty(),
            keepAliveSeconds = account.keepAliveSeconds?.toString().orEmpty(),
            encryption = account.encryption,
            keypadTones = account.keypadTones,
            ice = account.ice,
            stunServer = account.stunServer,
        )
    }
}
