// SPDX-License-Identifier: AGPL-3.0-only OR LicenseRef-Sipral-Commercial
// Copyright (c) 2026 Sipral
//
// What went wrong, in words a person can act on: why the account is not
// registered, and why a call ended without being answered. The SIP code is
// kept in brackets where it helps the operator's support, never alone.

package org.sipral.phone

import java.net.UnknownHostException

/** Why a registration did not succeed, from its final answer: [status] is
 * the SIP status (0 when nothing answered). */
fun registrationProblem(status: Int): String = when {
    status == 401 || status == 403 || status == 407 ->
        "The server refused the username or password."
    status == 404 ->
        "The server does not know this username."
    status in 300..399 ->
        "The server sends this account to another server (SIP $status). Ask your operator for the right server name."
    status == 0 || status == 408 || status >= 500 ->
        "The server does not answer. Check the server name and the port, and the internet connection."
    status == 423 ->
        "The server wants a longer registration interval. Leave it empty under Advanced."
    else ->
        "The server refused the account (SIP $status). It may need another transport or port, under Advanced."
}

/** Why the stack could not start at all, from what it threw. */
fun startProblem(failure: Throwable): String = when {
    failure is UnknownHostException -> "The server name was not found. Check it for typing mistakes."
    failure.message?.contains("no network", ignoreCase = true) == true -> "No internet connection."
    failure.message?.contains("not host:port") == true -> "Check the server name and the port."
    else -> "Could not connect: ${failure.message ?: failure.javaClass.simpleName}."
}

/** Why a call the person tried to answer ended instead: [status] is what
 * this phone answered with, [encryptionRequired] the account's setting. */
fun answerFailedText(status: Int, encryptionRequired: Boolean): String = when {
    status == 488 && encryptionRequired ->
        "The call could not be answered: it was not encrypted, and this account takes encrypted calls only. " +
            "Choose \"When the other side can\" under Settings, Account, Advanced."
    status == 488 -> "The call could not be answered: the other side offered no audio this phone can play."
    status > 0 -> "The call could not be answered (SIP $status)."
    else -> "The call ended before it could be answered."
}

/**
 * Why a call ended without being answered, from the final SIP status the
 * far end or the operator gave; null when there is nothing to say (an
 * answered call, or one this phone ended).
 */
fun callEndText(status: Int): String? = when (status) {
    0 -> null
    in 200..299 -> null
    486, 600 -> "Busy"
    480 -> "Not available right now"
    404, 604 -> "Number not found"
    484 -> "Incomplete number"
    603 -> "Declined"
    487 -> null
    408 -> "No answer"
    401, 407 -> "The server refused the account's password"
    403 -> "The server did not allow this call"
    488, 606 -> "The other side cannot take this call's audio"
    410 -> "This number is no longer in use"
    in 500..599 -> "The server could not place the call (SIP $status)"
    else -> "The call did not go through (SIP $status)"
}
