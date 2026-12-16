// SPDX-License-Identifier: AGPL-3.0-only OR LicenseRef-Sipral-Commercial
// Copyright (c) 2026 Sipral
//
// What the keypad, Recents and Contacts hand the stack, and what the screens
// show of a SIP address. No Android in it.

package org.sipral.phone

import java.net.Inet4Address
import java.net.Inet6Address
import java.net.InetAddress
import java.net.UnknownHostException

/**
 * What was dialled, as a URI: a `sip:`, `sips:` or `tel:` URI as typed,
 * `user@host` as `sip:user@host`, and a number or name (`100`, `*43`,
 * `+40 721 000 000`) as a user at the account's domain, the spaces, dashes,
 * dots and brackets an address book writes taken out of a number.
 */
fun dialTarget(typed: String, aor: String): String {
    val trimmed = typed.trim()
    if (SCHEMES.any { trimmed.startsWith(it, ignoreCase = true) }) {
        return trimmed
    }
    if ('@' in trimmed) {
        return "sip:$trimmed"
    }
    val user = if (looksLikeNumber(trimmed)) cleaned(trimmed) else trimmed
    return "sip:$user@${domainOf(aor)}"
}

/** The host part of an address of record, with its port if it has one. */
internal fun domainOf(aor: String): String {
    var uri = aor.trim().removePrefix("<").substringBefore('>')
    SCHEMES.firstOrNull { uri.startsWith(it, ignoreCase = true) }?.let { uri = uri.substring(it.length) }
    return uri.substringAfter('@').substringBefore(';').substringBefore('?')
}

private val SCHEMES = listOf("sip:", "sips:", "tel:")

/** A number as an address book or a person writes it: digits, `+`, `*`,
 * `#`, and the separators [cleaned] removes. */
fun looksLikeNumber(text: String): Boolean =
    text.isNotEmpty() && text.any { it.isDigit() } && text.all { it.isDigit() || it in "+*# -.()/" }

/** The number without the separators people write in it. */
fun cleaned(number: String): String = number.filter { it.isDigit() || it in "+*#" }

/**
 * The numbers that go to the phone's own dialler instead of the account:
 * those every GSM network routes to the emergency services, and the two
 * other common ones. A SIP operator may not route them, or not to the
 * right place.
 */
fun isEmergency(typed: String): Boolean = cleaned(typed) in EMERGENCY

private val EMERGENCY = setOf("112", "911", "999", "000")

/** What a screen shows of a SIP address: the user part of `sip:100@pbx`, a
 * `tel:` number, or the address itself when it has no user. */
fun shownNumber(uri: String): String {
    var text = uri.trim().removePrefix("<").substringBefore('>')
    SCHEMES.firstOrNull { text.startsWith(it, ignoreCase = true) }?.let { text = text.substring(it.length) }
    text = text.substringBefore(';').substringBefore('?')
    return if ('@' in text) text.substringBefore('@').ifEmpty { text.substringAfter('@') } else text
}

/** The `From` of an INVITE as the person reads it: the display name when
 * there is one, else the number ([shownNumber]); null when the message has
 * no `From`. */
fun callerOfInvite(message: String): String? =
    fromOfInvite(message)?.let { (display, number) -> display ?: number }

/** The `From` of an INVITE in two parts: its display name, null when it has
 * none, and the number to call back ([shownNumber]); null when the message
 * has no `From`. */
fun fromOfInvite(message: String): Pair<String?, String>? {
    val head = message.substringBefore("\r\n\r\n")
    for (line in head.split("\r\n").drop(1)) {
        val colon = line.indexOf(':')
        if (colon <= 0) continue
        val name = line.substring(0, colon).trim()
        if (!name.equals("From", ignoreCase = true) && !name.equals("f", ignoreCase = true)) continue
        val value = line.substring(colon + 1).trim()
        val open = value.indexOf('<')
        if (open >= 0) {
            val display = value.substring(0, open).trim().removeSurrounding("\"").trim()
            val close = value.indexOf('>', open)
            val uri = if (close > open) value.substring(open + 1, close) else value.substring(open + 1)
            return display.ifEmpty { null } to shownNumber(uri)
        }
        return null to shownNumber(value.substringBefore(';'))
    }
    return null
}

/** A `host:port` field split into host and port: a host being a name or an
 * IPv4 address, or `[IPv6]:port`. Null when it is neither. */
fun hostPortOf(text: String): Pair<String, Int>? {
    val trimmed = text.trim()
    val (host, port) = if (trimmed.startsWith("[")) {
        val close = trimmed.indexOf(']')
        if (close < 0 || !trimmed.startsWith("]:", close)) {
            return null
        }
        trimmed.substring(1, close) to trimmed.substring(close + 2)
    } else {
        val colon = trimmed.indexOf(':')
        if (colon < 0 || colon != trimmed.lastIndexOf(':')) {
            return null
        }
        trimmed.substring(0, colon) to trimmed.substring(colon + 1)
    }
    val number = port.toIntOrNull()?.takeIf { it in 1..65_535 } ?: return null
    return if (host.isEmpty()) null else host to number
}

/**
 * `host:port` as the address the stack's `registrarAddress` takes: a host
 * name looked up by [lookup] (A and AAAA, the platform's resolver), an IPv4
 * address preferred since the phone binds on one, and an address given as
 * it is. Blocks on the lookup, so it runs off the main thread. Throws
 * `IllegalArgumentException` for a field that is not `host:port` and
 * `UnknownHostException` for a name that does not resolve.
 */
fun addressOf(text: String, lookup: (String) -> Array<InetAddress> = InetAddress::getAllByName): String {
    val (host, port) = hostPortOf(text)
        ?: throw IllegalArgumentException("\"${text.trim()}\" is not host:port")
    val found = lookup(host)
    val chosen = found.firstOrNull { it is Inet4Address } ?: found.firstOrNull() ?: throw UnknownHostException(host)
    return if (chosen is Inet6Address) "[${chosen.hostAddress}]:$port" else "${chosen.hostAddress}:$port"
}
