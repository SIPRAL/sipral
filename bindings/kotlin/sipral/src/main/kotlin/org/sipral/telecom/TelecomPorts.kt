// SPDX-License-Identifier: AGPL-3.0-only OR LicenseRef-Sipral-Commercial
// Copyright (c) 2026 Sipral
//
// The three seams TelecomBridge talks through: the telecom framework, one
// call it shows, and the SIP side. Each is small enough to fake on a plain
// JVM, where docs/15-mobile.md's "C2" sequence is tested. The Android
// adapters in bindings/kotlin/android/telecom implement the first two;
// IdiomaticSipCalls the third.

package org.sipral.telecom

import org.sipral.SipralException
import org.sipral.SipralHeader
import org.sipral.SipralIce
import org.sipral.SipralIceTrickle
import org.sipral.SipralStatus
import org.sipral.idiomatic.SipralAnnounced
import org.sipral.idiomatic.SipralPrivacy
import org.sipral.idiomatic.VideoOptions

/**
 * What [TelecomBridge] asks of the telecom framework.
 *
 * On Android: `TelecomManager.addNewIncomingCall` and `placeCall` for a
 * self-managed `PhoneAccount`. Both answer later, by creating a connection
 * for [id] (passed to [TelecomBridge.connectionCreated]) or refusing
 * ([TelecomBridge.connectionFailed]).
 */
interface TelecomPlatform {
    /** A call is ringing, or a push says one is about to. Must be called
     * before the push handler that triggered it returns. */
    fun reportIncomingCall(id: String, caller: String, displayName: String?)

    /** The application wants to place a call; the framework decides
     * whether it may. */
    fun placeOutgoingCall(id: String, target: String)
}

/**
 * What [TelecomBridge] tells one call the framework is showing. On Android,
 * a self-managed `android.telecom.Connection`.
 */
interface TelecomConnection {
    fun setRinging()
    fun setDialing()
    fun setActive()
    fun setOnHold()

    /** The far end put this call on hold, or took it off. Android has a
     * connection event for each (`EVENT_CALL_REMOTELY_HELD`,
     * `EVENT_CALL_REMOTELY_UNHELD`) and no state. */
    fun setRemoteHold(held: Boolean)

    /** The call is over as far as the framework is concerned; the
     * connection is destroyed after this and told nothing more. */
    fun setDisconnected(cause: TelecomDisconnect)

    /** [setDisconnected] with why, in words: the library's refusal of a
     * call it was asked to place. Kept by the framework as the disconnect's
     * reason, which `dumpsys telecom` shows; a framework with nowhere to keep
     * it is told the cause alone. */
    fun setDisconnected(cause: TelecomDisconnect, reason: String) = setDisconnected(cause)

    /** Who is calling, for a call a push raised without naming them: the
     * INVITE's `From` URI and, when known, its name. Nothing, for a
     * framework that cannot change a call it already shows. */
    fun setCaller(caller: String, displayName: String?) = Unit
}

/** Why a call left the framework. One for each `DisconnectCause` code a
 * self-managed connection has a use for. */
enum class TelecomDisconnect {
    /** This end hung up. */
    LOCAL,

    /** The far end hung up. */
    REMOTE,

    /** This end declined a call that was ringing. */
    REJECTED,

    /** A call that rang and was not answered: the caller gave up, or a
     * push announced a call whose INVITE never came. */
    MISSED,

    /** The far end was busy (486, 600). */
    BUSY,

    /** Withdrawn before it was ever a call: a duplicate screen for a call
     * that already had one. */
    CANCELED,

    /** Announced by a push and answered on another phone before its INVITE
     * came here ([TelecomBridge.endAnnounced]). */
    ANSWERED_ELSEWHERE,

    /** Anything else: a failure response, or a step that threw. */
    ERROR,
}

/**
 * What an outgoing call chose for itself, each in place of the client's or
 * the account's when set ([org.sipral.idiomatic.SipralClient.placeCall]):
 * [headers] on its INVITE as written, its [ice] and [iceTrickle], the
 * [caller] URI its `From` names, its [privacy] (an empty set shows the
 * number from an account that withholds it), and the [video] it offers beside
 * its audio. The defaults choose nothing.
 */
data class SipCallChoices(
    val headers: List<SipralHeader> = emptyList(),
    val ice: SipralIce? = null,
    val iceTrickle: SipralIceTrickle? = null,
    val caller: String? = null,
    val privacy: Set<SipralPrivacy>? = null,
    val video: VideoOptions? = null,
)

/**
 * The SIP half, by handle. [IdiomaticSipCalls] implements it over
 * [org.sipral.idiomatic.SipralClient]; a test implements it with a
 * recorder.
 */
interface SipCalls {
    /** `sipral_account_announce`, or `sipral_account_announce_call` with the
     * push's [callId]; `sipral_account_announce_any` when [caller] is null. */
    fun announce(account: Long, caller: String?, callId: String? = null): SipralAnnounced

    /** `sipral_stack_announce`: [announce] on every account, or on those
     * whose address of record is [target]. A SIP side with one account at a
     * time refuses with `NOT_SUPPORTED`. */
    fun announceOnEveryAccount(target: String?, caller: String?, callId: String? = null): SipralAnnounced =
        throw SipralException(SipralStatus.NOT_SUPPORTED, "this SIP side announces on one account at a time")

    /** The accounts whose address of record is [target], as
     * [announceOnEveryAccount] reads it; null when this SIP side cannot
     * tell. Null, or none, leaves the call expected on every account. */
    fun accountsAddressedAs(target: String): Set<Long>? = null

    /** `sipral_announcement_forget`. Throws `SipralException` with
     * `WRONG_STATE` when the announcement was already fulfilled or had
     * expired. */
    fun forgetAnnouncement(announcement: Long)

    /** `sipral_call_ring`: 180 Ringing for an incoming call the framework
     * is showing. */
    fun ring(call: Long)
    fun answer(call: Long)

    /** [answer], taking the video the far end offers or adds later as [video]
     * says; null refuses it. A SIP side that carries none refuses with
     * `NOT_SUPPORTED`. */
    fun answer(call: Long, video: VideoOptions?): Unit =
        if (video == null) {
            answer(call)
        } else {
            throw SipralException(SipralStatus.NOT_SUPPORTED, "this SIP side carries no video")
        }

    fun reject(call: Long, code: Long)

    /** `sipral_call_place`; the new call's handle. */
    fun place(account: Long, target: String): Long

    /** [place], with [headers] on the INVITE as written
     * (`sipral_call_config_t::headers`). A SIP side that cannot add them
     * refuses with `NOT_SUPPORTED`. */
    fun place(account: Long, target: String, headers: List<SipralHeader>): Long =
        if (headers.isEmpty()) {
            place(account, target)
        } else {
            throw SipralException(SipralStatus.NOT_SUPPORTED, "this SIP side does not add headers to an INVITE")
        }

    /** [place], with what the call chose for itself ([SipCallChoices]). A
     * SIP side that cannot honour a choice refuses with `NOT_SUPPORTED`;
     * headers alone go to the [place] above. */
    fun place(account: Long, target: String, choices: SipCallChoices): Long =
        if (choices.copy(headers = emptyList()) == SipCallChoices()) {
            place(account, target, choices.headers)
        } else {
            throw SipralException(SipralStatus.NOT_SUPPORTED, "this SIP side does not choose ICE, identity or video per call")
        }

    /** The consultation leg of an attended transfer from [call]: a call to
     * [target] on [account], which [call] is on; the new call's handle. A
     * SIP side with nothing more to it places an ordinary call. */
    fun consult(call: Long, account: Long, target: String): Long = place(account, target)

    /** [consult], with the consultation's [choices] as [place] takes them
     * (no headers: they were the first call's). */
    fun consult(call: Long, account: Long, target: String, choices: SipCallChoices): Long =
        if (choices == SipCallChoices()) {
            consult(call, account, target)
        } else {
            throw SipralException(SipralStatus.NOT_SUPPORTED, "this SIP side does not choose ICE or identity per call")
        }

    /** `sipral_call_transfer_to`: [call]'s far end is asked to take over
     * [other] (RFC 3891). Progress arrives as `TRANSFER_PROGRESS` and
     * `TRANSFER_DONE` naming [call]. A SIP side that cannot transfer
     * refuses with `NOT_SUPPORTED`. */
    fun transferTo(call: Long, other: Long): Unit =
        throw SipralException(SipralStatus.NOT_SUPPORTED, "this SIP side does not transfer calls")
    fun hangup(call: Long)
    fun hold(call: Long)
    fun resume(call: Long)
    fun sendDtmf(call: Long, digits: String)

    /** `sipral_call_hold_state`: (this end holding, the far end holding). */
    fun holdState(call: Long): Pair<Boolean, Boolean>

    /** The call has ended: let go of whatever was kept for it. */
    fun release(call: Long)
}
