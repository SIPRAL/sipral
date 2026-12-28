// SPDX-License-Identifier: AGPL-3.0-only OR LicenseRef-Sipral-Commercial
// Copyright (c) 2026 Sipral
//
// The Android ConnectionService helper's logic, with no Android in it: the
// telecom framework behind TelecomPlatform/TelecomConnection, SIP behind
// SipCalls, and between them the sequence docs/15-mobile.md ("C2") asks for:
//
//   push -> report to the framework -> announce -> match the INVITE -> answer
//
// plus the framework's answer/reject/hold/DTMF/disconnect carried onto the
// call. Audio routing is left to the platform; the call's audio device
// follows the phase published here, through CallAudio.follow.

package org.sipral.telecom

import java.util.UUID
import kotlinx.coroutines.CoroutineScope
import kotlinx.coroutines.CoroutineStart
import kotlinx.coroutines.Job
import kotlinx.coroutines.flow.Flow
import kotlinx.coroutines.flow.MutableStateFlow
import kotlinx.coroutines.flow.StateFlow
import kotlinx.coroutines.launch
import org.sipral.SipralEvent
import org.sipral.SipralEventKind
import org.sipral.SipralHeader
import org.sipral.SipralException
import org.sipral.SipralIce
import org.sipral.SipralIceTrickle
import org.sipral.idiomatic.SipralPrivacy
import org.sipral.SipralStatus
import org.sipral.idiomatic.SipralAnnounced
import org.sipral.idiomatic.VideoOptions

/** Which way a call goes. */
enum class TelecomDirection { INCOMING, OUTGOING }

/** Where a call stands, from the framework's side. */
enum class TelecomPhase {
    /** Incoming and ringing, including a pushed call whose INVITE has not
     * arrived yet. */
    RINGING,

    /** Outgoing, and waiting for the framework to allow it. */
    REQUESTED,

    /** Outgoing, and sent. */
    DIALING,
    ACTIVE,
    HELD,
    ENDED,
}

/** One call as [TelecomBridge.calls] shows it. [call] is the SIP handle,
 * zero while a push-announced call's INVITE has not arrived; [caller] is
 * empty while a push that named nobody waits for it. [consulting] is, for
 * the consultation leg of an attended transfer ([TelecomBridge.consult]),
 * the id of the call it holds. */
data class TelecomCall(
    val id: String,
    val direction: TelecomDirection,
    val account: Long,
    val caller: String,
    val displayName: String?,
    val phase: TelecomPhase,
    val call: Long,
    val remoteHold: Boolean,
    val announced: Boolean,
    val consulting: String? = null,
)

/** An outgoing call the framework allowed and the library refused to
 * place: [id] as [TelecomBridge.placeCall] returned it, the [target] it was
 * given, and [error], the refusal, whose text is [reason]. */
data class TelecomPlaceFailure(
    val id: String,
    val account: Long,
    val target: String,
    val reason: String,
    val error: Exception,
)

/**
 * The ConnectionService helper's logic: every call the telecom framework
 * knows, keyed by an id minted here and carried in the framework's
 * extras, tied to the SIP call handle once there is one.
 *
 * Feed it events with [collect] (or [onEvent]), the framework's callbacks
 * with [connectionCreated], [connectionFailed], [answer], [reject],
 * [disconnect], [hold], [unhold] and [playDtmf], and pushes with
 * [pushArrived]. Call [endAll] before closing the client.
 *
 * An incoming call is rung, 180 Ringing, once the framework has created its
 * connection and its INVITE is here, unless the user answered it first.
 *
 * An attended transfer is [consult], which holds a call and shows a second
 * one to the party to hand it to, then [transfer], which joins the two;
 * ending the consultation instead takes the first call off hold.
 *
 * Every entry point is thread-safe and holds one monitor for its whole
 * length, calls out included. Deliberate: events and framework callbacks
 * come on different threads, and an INVITE handled between `announce`
 * returning and its result being recorded would show as a second call.
 * Nothing waits long under the monitor (ABI calls retry at most half a
 * second), and nothing called out calls back in from another thread.
 */
class TelecomBridge(
    private val platform: TelecomPlatform,
    private val sip: SipCalls,
    private val newId: () -> String = { UUID.randomUUID().toString() },
) {
    private class Entry(
        val id: String,
        val direction: TelecomDirection,
        var account: Long,
        var caller: String,
        var displayName: String?,
        var phase: TelecomPhase,
    ) {
        var call: Long = 0

        /** Announced on every account: [account] is zero until the INVITE
         * names the one it came to. */
        var everyAccount = false
        var connection: TelecomConnection? = null

        /** What an outgoing call chose for its INVITE. */
        var choices = SipCallChoices()

        /** The push named nobody and the INVITE since has: the connection is
         * told who is calling, now or once it is created. */
        var callerLearned = false

        /** The framework has been told this call is over, and is told
         * nothing more about it. */
        var closedForTelecom = false

        /** Why, once [closedForTelecom]. */
        var closedWith: TelecomDisconnect? = null

        /** The framework was asked for a connection and has neither
         * created one nor refused to yet. */
        var awaitingConnection = false

        /** The held INVITE's `Call-ID` the push carried, if it carried one. */
        var callId: String? = null

        /** The announcement still waiting for its INVITE, or zero. */
        var announcement: Long = 0
        var announcedAt: Long = 0
        var announced = false
        var answered = false
        var answeredWith: VideoOptions? = null

        /** 180 Ringing has gone out for this incoming call. */
        var rung = false

        /** The user declined before the INVITE came and the announcement could
         * no longer be forgotten: refuse the INVITE with this on arrival. */
        var refuseWith: Long = 0
        var endedLocally = false
        var confirmed = false
        var remoteHold = false

        /** Hold or unhold asked through [hold]/[unhold] and not yet agreed by
         * the dialog; null once it is. */
        var holdWanted: Boolean? = null

        /** For a consultation, the id of the call it holds. */
        var consultFor: String? = null

        /** For a held call, the id of its consultation while that lasts. */
        var consultation: String? = null

        /** A transfer asked through [transfer] is under way, or succeeded and
         * has yet to hang this call up: its consultation ending takes it off
         * hold no more. */
        var transferring = false
    }

    private val lock = Any()
    private val entries = LinkedHashMap<String, Entry>()
    private val byCall = HashMap<Long, Entry>()

    /** Each call the library matched to an announcement, and which one,
     * until that call's `INCOMING_CALL`. */
    private val announcedCalls = HashMap<Long, Long>()

    /** Calls that ended while the framework was still creating their
     * connection, and why. The framework answers each request exactly once,
     * so the late connection is told this and the entry removed. */
    private val endedBeforeConnection = HashMap<String, TelecomDisconnect>()
    private var sequence = 0L

    private val callsFlow = MutableStateFlow<List<TelecomCall>>(emptyList())

    /** Every call the framework is showing, in the order they started. */
    val calls: StateFlow<List<TelecomCall>> = callsFlow

    /**
     * Hears each outgoing call the library refused to place once the
     * framework had created its connection: a target that is not a SIP
     * URI, an account gone, a message too large to send. By then the call
     * has left [calls], and the framework has been told
     * [TelecomDisconnect.ERROR] with the refusal's text as the reason.
     * Called outside the bridge's monitor, on the thread that delivered
     * [connectionCreated].
     */
    @Volatile
    var placeFailed: (TelecomPlaceFailure) -> Unit = {}

    /** The SIP call handle behind [id], or zero. */
    fun callHandleOf(id: String): Long = synchronized(lock) { entries[id]?.call ?: 0L }

    /** Subscribe to [events] and hand each to [onEvent]. Started undispatched,
     * so no event emitted after this returns is missed. */
    fun collect(scope: CoroutineScope, events: Flow<SipralEvent>): Job =
        scope.launch(start = CoroutineStart.UNDISPATCHED) {
            events.collect { onEvent(it) }
        }

    // A push

    /**
     * A push said [caller] is calling on [account]. Returns the id the
     * framework knows the call by.
     *
     * The framework is told first: the platform requires a ringing call to be
     * presented before the network session exists. Then the call is announced,
     * which refreshes the binding. A call from the same caller already ringing
     * on this account (its INVITE beat the push) is not reported again; its id
     * is returned. [callId] is the held INVITE's `Call-ID` when the push
     * carries one, matched before the caller.
     *
     * A null [caller] is a push that named nobody (RFC 8599 asks for no
     * payload, §13, and a sealed one may not open): the framework is shown a
     * caller with no address, the call is expected on the account alone, and
     * once its INVITE is matched the connection is told who is calling
     * ([TelecomConnection.setCaller]). The oldest call already ringing on the
     * account unannounced is taken as this one.
     */
    fun pushArrived(account: Long, caller: String?, displayName: String? = null, callId: String? = null): String =
        arrived(account, null, caller, displayName, callId)

    /**
     * [pushArrived] for a push to a token several accounts share
     * ([SipCalls.announceOnEveryAccount]): the call is expected on every
     * account, or on the one whose address of record is [target], the `To`
     * of the INVITE the proxy holds, when the push carried it and an account
     * has it. Each account it is expected on has its binding refreshed. The
     * call's [TelecomCall.account] is zero until its INVITE arrives, and then
     * the account it came to; a call already ringing unannounced on an
     * account it is expected on is taken as this one, as [pushArrived] takes
     * one on its account ([SipCalls.accountsAddressedAs]).
     */
    fun pushArrivedOnEveryAccount(
        caller: String?,
        displayName: String? = null,
        callId: String? = null,
        target: String? = null,
    ): String = arrived(null, target, caller, displayName, callId)

    /** [pushArrived] on [account], or, when it is null, on every account. */
    private fun arrived(account: Long?, target: String?, caller: String?, displayName: String?, callId: String?): String = settle {
        val announce = {
            if (account == null) sip.announceOnEveryAccount(target, caller, callId) else sip.announce(account, caller, callId)
        }
        // the accounts the call is expected on, as the library picks them: the one named, those
        // the push's target addresses, or every one when it addresses none or this side cannot tell
        val expectedOn: Set<Long>? = when {
            account != null -> setOf(account)
            target == null -> null
            else -> sip.accountsAddressedAs(target)?.takeIf { it.isNotEmpty() }
        }
        val existing = entries.values.firstOrNull {
            it.direction == TelecomDirection.INCOMING && (expectedOn == null || it.account in expectedOn) && it.call != 0L &&
                !it.announced && !it.closedForTelecom && it.phase == TelecomPhase.RINGING &&
                (caller == null || sameCaller(caller, it.caller))
        }
        if (existing != null) {
            existing.announced = true
            // announced anyway, so the library's pairing record is complete. It
            // answers Arrived only while the call is within the announce window;
            // past it the answer is an announcement no screen waits for, which
            // would catch a redial or run out as some other push's "missing"
            val answer = try {
                announce()
            } catch (_: SipralException) {
                null
            }
            if (answer is SipralAnnounced.Waiting) {
                quietly { sip.forgetAnnouncement(answer.announcement) }
            }
            return@settle existing.id
        }

        val entry = Entry(newId(), TelecomDirection.INCOMING, account ?: 0L, caller ?: "", displayName, TelecomPhase.RINGING)
        entry.everyAccount = account == null
        entry.announced = true
        entry.callId = callId
        entries[entry.id] = entry
        entry.awaitingConnection = true
        try {
            platform.reportIncomingCall(entry.id, entry.caller, displayName)
        } catch (refused: RuntimeException) {
            // no screen, so nothing to announce: the push handler hears why, and an
            // INVITE that comes is an ordinary call
            entry.awaitingConnection = false
            forget(entry)
            throw refused
        }

        val answer = try {
            announce()
        } catch (_: Exception) {
            end(entry, TelecomDisconnect.ERROR)
            return@settle entry.id
        }
        when (answer) {
            is SipralAnnounced.Waiting -> {
                entry.announcement = answer.announcement
                entry.announcedAt = ++sequence
            }
            is SipralAnnounced.Arrived -> {
                val other = byCall[answer.call]
                if (other != null) {
                    // already reported, as an unannounced INVITE matched by another path:
                    // that screen is the call, and this one a duplicate
                    other.announced = true
                    end(entry, TelecomDisconnect.CANCELED)
                    return@settle other.id
                }
                bind(entry, answer.call)
            }
        }
        entry.id
    }

    // An outgoing call

    /** Ask the framework for a call to [target] on [account]; the INVITE
     * goes out once it has created the connection, with [headers] on it as
     * written, and [ice], [iceTrickle], [caller] and [privacy] in place of
     * the client's or the account's when given ([SipCallChoices],
     * [SipCalls.place]). A consultation from this call ([consult]) takes the
     * same, but not the headers nor the [video], which offers pictures beside
     * the audio. */
    fun placeCall(
        account: Long,
        target: String,
        headers: List<SipralHeader> = emptyList(),
        ice: SipralIce? = null,
        iceTrickle: SipralIceTrickle? = null,
        caller: String? = null,
        privacy: Set<SipralPrivacy>? = null,
        video: VideoOptions? = null,
    ): String = settle {
        val entry = Entry(newId(), TelecomDirection.OUTGOING, account, target, null, TelecomPhase.REQUESTED)
        entry.choices = SipCallChoices(headers, ice, iceTrickle, caller, privacy, video)
        entries[entry.id] = entry
        entry.awaitingConnection = true
        try {
            platform.placeOutgoingCall(entry.id, target)
        } catch (refused: RuntimeException) {
            entry.awaitingConnection = false
            forget(entry)
            throw refused
        }
        entry.id
    }

    // An attended transfer

    /**
     * The consultation leg of an attended transfer: [id], a call that is up,
     * is held as [hold] holds it, and the framework is asked for a second
     * call, to [target] on the same account, as [placeCall] asks. Its INVITE
     * goes once the framework has created the connection
     * ([SipCalls.consult]). Returns the consultation's id, which
     * [TelecomCall.consulting] ties to [id].
     *
     * [transfer] then joins the two. Ending the consultation without one, or
     * a transfer that fails once the consultation has ended, takes [id] off
     * hold as [unhold] does. One consultation per call, and none from a
     * consultation: `IllegalStateException`, as for a call that is not up. A
     * framework that refuses the second call takes [id] off hold before its
     * refusal is rethrown.
     */
    fun consult(id: String, target: String): String = settle {
        val held = liveEntry(id)
        check(held != null && held.confirmed && held.consultation == null && held.consultFor == null) {
            "call $id cannot consult: it is not up, or is part of a consultation already"
        }
        holdEntry(held)
        val entry = Entry(newId(), TelecomDirection.OUTGOING, held.account, target, null, TelecomPhase.REQUESTED)
        entry.consultFor = held.id
        entry.choices = held.choices.copy(headers = emptyList(), video = null)
        held.consultation = entry.id
        entries[entry.id] = entry
        entry.awaitingConnection = true
        try {
            platform.placeOutgoingCall(entry.id, target)
        } catch (refused: RuntimeException) {
            entry.awaitingConnection = false
            forget(entry)
            throw refused
        }
        entry.id
    }

    /**
     * Join an attended transfer's two calls, named by either id: the held
     * call's far end is asked to call the consultation's far end in its
     * place ([SipCalls.transferTo], RFC 3891). When that succeeds the stack
     * hangs the held call up and the party consulted hangs up the
     * consultation it swapped, and each leaves the framework as its call
     * ends. A failure the far end reports (`TRANSFER_DONE`) leaves both calls
     * as they were, and takes the held one off hold if the consultation has
     * ended meanwhile; one to send the request is thrown, with nothing
     * changed. `IllegalStateException` for an id that is neither leg of a
     * consultation that is up.
     */
    fun transfer(id: String): Unit = settle {
        val entry = entries[id]
        val held = entry?.consultFor?.let { entries[it] } ?: entry
        val consultation = held?.consultation?.let { entries[it] }
        check(
            held != null && consultation != null && held.call != 0L && consultation.call != 0L &&
                !held.closedForTelecom && !consultation.closedForTelecom,
        ) { "call $id has no consultation to transfer to" }
        sip.transferTo(held.call, consultation.call)
        held.transferring = true
    }

    /**
     * End every call, before the client is closed: afterwards no event will
     * end them, and a connection nobody ends stays in the framework and the
     * system's call screens for the life of the process.
     *
     * Each connection is disconnected as ended locally. On the SIP side a
     * ringing call is refused busy, any other hung up, and each is released at
     * once; a waiting announcement is forgotten. A connection the framework
     * creates afterwards for one of these calls is disconnected immediately.
     */
    fun endAll(): Unit = settle {
        for (entry in entries.values.toList()) {
            entry.endedLocally = true
            tellClosed(entry, TelecomDisconnect.LOCAL)
            val call = entry.call
            when {
                call != 0L -> {
                    try {
                        if (entry.direction == TelecomDirection.INCOMING && !entry.answered) {
                            sip.reject(call, 486)
                        } else {
                            sip.hangup(call)
                        }
                    } catch (_: Exception) {
                        // ended already, or never got this far: only releasing it is left
                    }
                    try {
                        sip.release(call)
                    } catch (_: Exception) {
                        // nothing more to do for this call; the others still have to end
                    }
                }
                entry.announcement != 0L -> {
                    try {
                        sip.forgetAnnouncement(entry.announcement)
                    } catch (_: Exception) {
                        // already matched or expired; the INVITE goes with the client
                    }
                }
            }
            forget(entry)
        }
        announcedCalls.clear()
    }

    // The framework's side

    /** The framework created the connection for [id]. It is brought up to the
     * call's current state; for an outgoing call, the INVITE goes now, and a
     * refusal to send it reaches [placeFailed]. */
    fun connectionCreated(id: String, connection: TelecomConnection) {
        val refused = settle { created(id, connection) }
        if (refused != null) {
            placeFailed(refused)
        }
    }

    private fun created(id: String, connection: TelecomConnection): TelecomPlaceFailure? {
        val entry = entries[id]
        val endedAlready = endedBeforeConnection.remove(id)
        if (entry == null || entry.closedForTelecom) {
            // the call ended while the connection was being created: tell it why.
            // An id never asked for is an error.
            connection.setDisconnected(entry?.closedWith ?: endedAlready ?: TelecomDisconnect.ERROR)
            entry?.awaitingConnection = false
            return null
        }
        entry.awaitingConnection = false
        entry.connection = connection
        if (entry.callerLearned) {
            connection.setCaller(entry.caller, entry.displayName)
        }
        if (entry.direction == TelecomDirection.OUTGOING && entry.phase == TelecomPhase.REQUESTED) {
            // a consultation whose held call is still there leaves from it
            val held = entry.consultFor?.let { entries[it] }?.takeIf { it.call != 0L && !it.closedForTelecom }
            val handle = try {
                if (held != null) {
                    sip.consult(held.call, entry.account, entry.caller, entry.choices)
                } else {
                    sip.place(entry.account, entry.caller, entry.choices)
                }
            } catch (refused: Exception) {
                val reason = refused.message ?: refused.toString()
                end(entry, TelecomDisconnect.ERROR, reason)
                return TelecomPlaceFailure(entry.id, entry.account, entry.caller, reason, refused)
            }
            entry.phase = TelecomPhase.DIALING
            bind(entry, handle)
        }
        ringIfShown(entry)
        render(entry)
        return null
    }

    /** The framework refused to create the connection for [id]. */
    fun connectionFailed(id: String): Unit = settle {
        endedBeforeConnection.remove(id)
        val entry = entries[id] ?: return@settle
        entry.awaitingConnection = false
        if (entry.closedForTelecom) {
            // ended already, and its ending is under way
            return@settle
        }
        entry.closedForTelecom = true
        entry.closedWith = TelecomDisconnect.ERROR
        entry.phase = TelecomPhase.ENDED
        entry.endedLocally = true
        when {
            entry.call != 0L && entry.direction == TelecomDirection.INCOMING -> quietly { sip.reject(entry.call, 486) }
            entry.call != 0L -> quietly { sip.hangup(entry.call) }
            entry.announcement != 0L -> withdraw(entry, 486)
            else -> forget(entry)
        }
    }

    /** The user answered, with [video] when they took that too; the framework's
     * own answer button takes the call without. Before the INVITE has come,
     * the answer is kept and given when it arrives. */
    fun answer(id: String, video: VideoOptions? = null): Unit = settle {
        val entry = entries[id] ?: return@settle
        if (entry.closedForTelecom || entry.direction != TelecomDirection.INCOMING || entry.answered) {
            return@settle
        }
        entry.answered = true
        entry.answeredWith = video
        if (entry.call != 0L) {
            answerNow(entry)
        }
    }

    /**
     * The user declined a ringing call: 603 Decline by default (RFC 3261
     * §21.6.2), or the final status [code] names, such as 486 Busy Here for
     * do-not-disturb or a call past the ones this phone takes, which a PBX
     * routes as busy (voicemail, another member). A call whose INVITE has not
     * come yet is refused with [code] when it does.
     */
    fun reject(id: String, code: Int = 603) {
        require(code in 400..699) { "a refusal is a 4xx, 5xx or 6xx final status, not $code" }
        settle {
            val entry = entries[id] ?: return@settle
            decline(entry, code.toLong())
        }
    }

    /** The user hung up (app screen, headset, watch). A ringing call is
     * declined instead. */
    fun disconnect(id: String): Unit = settle {
        val entry = entries[id] ?: return@settle
        if (entry.direction == TelecomDirection.INCOMING && !entry.answered) {
            decline(entry)
            return@settle
        }
        entry.endedLocally = true
        tellClosed(entry, TelecomDisconnect.LOCAL)
        when {
            entry.call != 0L -> quietly { sip.hangup(entry.call) }
            entry.announcement != 0L -> withdraw(entry, 486)
            else -> forget(entry)
        }
    }

    /**
     * A call a push announced ended somewhere else before its INVITE came
     * here, as a push server tells the phone: taken off the screen at once
     * as [cause], [TelecomDisconnect.ANSWERED_ELSEWHERE] for a call another
     * phone answered or [TelecomDisconnect.MISSED] for one the caller gave
     * up on or that never reached this phone. Found by [id], the one
     * [pushArrived] returned, or else by [callId], the `Call-ID` the push
     * carried. Nothing is declined: no 603, and the call does not show as
     * refused. Should its INVITE be on the way all the same, it is refused
     * with 480 Temporarily Unavailable when it comes.
     *
     * A call whose INVITE is already here is left alone: the PBX ends it
     * with a CANCEL, and the call ends as that says. Returns whether a call
     * was taken off the screen.
     */
    fun endAnnounced(id: String? = null, callId: String? = null, cause: TelecomDisconnect): Boolean {
        require(cause == TelecomDisconnect.ANSWERED_ELSEWHERE || cause == TelecomDisconnect.MISSED) {
            "an announced call ends elsewhere as ANSWERED_ELSEWHERE or MISSED, not $cause"
        }
        return settle {
            val entry = (id?.let { entries[it] } ?: callId?.let { wanted -> entries.values.firstOrNull { it.callId == wanted } })
                ?.takeIf { it.direction == TelecomDirection.INCOMING && it.call == 0L && !it.closedForTelecom }
                ?: return@settle false
            tellClosed(entry, cause)
            if (entry.announcement != 0L) withdraw(entry, 480) else forget(entry)
            true
        }
    }

    /**
     * The framework asked for hold: a cellular or other app's call was
     * answered, or hold was pressed somewhere.
     *
     * A live call reports held at once, before the far end answers the
     * re-INVITE: `Connection.onHold` requires `setOnHold`, and a connection not
     * `STATE_HOLDING` within two seconds is disconnected. It stays held until
     * [unhold] whatever the far end says, since the framework has given the
     * audio to someone else.
     */
    fun hold(id: String): Unit = settle {
        liveEntry(id)?.let { holdEntry(it) }
    }

    /** The framework asked to unhold. Active at once, as `ConnectionService`'s
     * guide requires for `onUnhold()`, with the resuming re-INVITE after. */
    fun unhold(id: String): Unit = settle {
        liveEntry(id)?.let { unholdEntry(it) }
    }

    private fun holdEntry(entry: Entry) {
        if (entry.confirmed) {
            entry.holdWanted = true
            entry.phase = TelecomPhase.HELD
            render(entry)
        }
        quietly { sip.hold(entry.call) }
    }

    private fun unholdEntry(entry: Entry) {
        if (entry.confirmed) {
            entry.holdWanted = false
            entry.phase = TelecomPhase.ACTIVE
            render(entry)
        }
        quietly { sip.resume(entry.call) }
    }

    fun playDtmf(id: String, digit: Char): Unit = settle {
        val call = callOf(id) ?: return@settle
        quietly { sip.sendDtmf(call, digit.toString()) }
    }

    // The SIP side

    /** One event off the client's stream. Events for calls this bridge does
     * not know are ignored. */
    fun onEvent(event: SipralEvent): Unit = settle {
        when (event.kind) {
            SipralEventKind.CALL_ANNOUNCED.value.toLong() -> {
                announcedCalls[event.call] = event.payload.announce.announcement
            }
            SipralEventKind.INCOMING_CALL.value.toLong() -> incoming(event)
            SipralEventKind.ANNOUNCED_CALL_MISSING.value.toLong() -> missing(event.payload.announce.announcement)
            SipralEventKind.CALL_CONFIRMED.value.toLong() -> confirmed(event.call)
            SipralEventKind.SESSION_CHANGED.value.toLong(),
            SipralEventKind.SESSION_CHANGE_FAILED.value.toLong(),
            -> sessionChanged(event.call)
            SipralEventKind.TRANSFER_DONE.value.toLong() -> transferDone(event.call, event.payload.transfer.statusCode)
            SipralEventKind.CALL_ENDED.value.toLong() -> {
                byCall[event.call]?.let { end(it, causeOf(it, statusOf(event.message))) }
            }
            else -> Unit
        }
    }

    /** The transfer [call] asked for through [transfer] is over. A failed one
     * is no longer under way, and takes the call off hold if its
     * consultation has ended already; a successful one stays marked until
     * the stack hangs the call up, an end the user's transfer caused. */
    private fun transferDone(call: Long, status: Long) {
        val entry = byCall[call] ?: return
        if (!entry.transferring) {
            return
        }
        if (status in 200L..299L) {
            entry.endedLocally = true
            return
        }
        entry.transferring = false
        if (entry.consultation == null && !entry.closedForTelecom) {
            unholdEntry(entry)
        }
    }

    private fun incoming(event: SipralEvent) {
        val who = callerOf(event.message)
        val caller = who.uri ?: ""
        val announcement = announcedCalls.remove(event.call)
        val known = byCall[event.call]
        if (known != null) {
            // bound already, by an announce that answered Arrived
            arrivedOn(known, event.account)
            learn(known, caller, who.displayName)
            return
        }
        if (announcement != null) {
            val waiting = entries.values
                .filter { it.announcement != 0L && (it.everyAccount || it.account == event.account) }
                .sortedBy { it.announcedAt }
            // an announcement the event names is the library's pairing, and one no
            // screen holds was not this bridge's: its call is shown as a call of its
            // own. Only an event that names none falls back to the bridge's rule
            val entry = if (announcement != 0L) {
                waiting.firstOrNull { it.announcement == announcement }
            } else {
                waiting.firstOrNull { it.caller.isNotEmpty() && sameCaller(it.caller, caller) }
                    ?: waiting.firstOrNull()
            }
            if (entry != null) {
                entry.announcement = 0L
                arrivedOn(entry, event.account)
                learn(entry, caller, who.displayName)
                bind(entry, event.call)
                return
            }
        }
        val entry = Entry(newId(), TelecomDirection.INCOMING, event.account, caller, who.displayName, TelecomPhase.RINGING)
        entries[entry.id] = entry
        entry.call = event.call
        byCall[event.call] = entry
        entry.awaitingConnection = true
        try {
            platform.reportIncomingCall(entry.id, caller, who.displayName)
        } catch (_: RuntimeException) {
            // the framework refused the call (on Android, a SecurityException for an
            // unknown account); nobody can see it ring, so refuse it rather than
            // throw, which would end the event stream
            entry.awaitingConnection = false
            entry.closedForTelecom = true
            entry.closedWith = TelecomDisconnect.ERROR
            entry.endedLocally = true
            entry.phase = TelecomPhase.ENDED
            quietly { sip.reject(event.call, 486) }
        }
    }

    /** A call announced on every account came to [account]. */
    private fun arrivedOn(entry: Entry, account: Long) {
        if (entry.everyAccount) {
            entry.account = account
            entry.everyAccount = false
        }
    }

    /** The screen waiting for the [announcement] that ran out, if one still
     * is; one no screen holds ends nothing. An event that names none takes
     * the oldest still waiting: announcements expire in creation order (one
     * window for the whole stack). */
    private fun missing(announcement: Long) {
        val waiting = entries.values.filter { it.announcement != 0L }
        val ranOut = if (announcement != 0L) {
            waiting.firstOrNull { it.announcement == announcement }
        } else {
            waiting.minByOrNull { it.announcedAt }
        }
        val entry = ranOut ?: return
        entry.announcement = 0L
        end(entry, TelecomDisconnect.MISSED)
    }

    private fun confirmed(call: Long) {
        val entry = byCall[call] ?: return
        entry.confirmed = true
        if (entry.closedForTelecom) {
            // hung up here while the confirmation was in flight; the framework knows
            return
        }
        entry.phase = TelecomPhase.ACTIVE
        render(entry)
    }

    private fun sessionChanged(call: Long) {
        val entry = byCall[call] ?: return
        if (!entry.confirmed || entry.closedForTelecom) {
            return
        }
        val (here, there) = try {
            sip.holdState(call)
        } catch (_: SipralException) {
            return
        }
        // the framework's request stands until the dialog agrees; after that, a
        // hold made on the call directly is followed too
        if (entry.holdWanted == here) {
            entry.holdWanted = null
        }
        entry.phase = if (entry.holdWanted ?: here) TelecomPhase.HELD else TelecomPhase.ACTIVE
        render(entry)
        if (entry.remoteHold != there) {
            entry.remoteHold = there
            entry.connection?.setRemoteHold(there)
        }
    }

    // The pieces

    /** What the INVITE says that the push did not: the caller's name, and
     * for a push that named nobody the caller, told to the connection. */
    private fun learn(entry: Entry, caller: String, displayName: String?) {
        if (entry.displayName == null) {
            entry.displayName = displayName
        }
        if (entry.caller.isEmpty() && caller.isNotEmpty()) {
            entry.caller = caller
            entry.callerLearned = true
            entry.connection?.setCaller(caller, entry.displayName)
        }
    }

    private fun decline(entry: Entry, code: Long = 603) {
        entry.endedLocally = true
        tellClosed(entry, TelecomDisconnect.REJECTED)
        when {
            entry.call != 0L -> quietly { sip.reject(entry.call, code) }
            entry.announcement != 0L -> withdraw(entry, code)
            else -> forget(entry)
        }
    }

    private fun bind(entry: Entry, call: Long) {
        entry.call = call
        byCall[call] = entry
        when {
            entry.refuseWith != 0L -> quietly { sip.reject(call, entry.refuseWith) }
            entry.answered -> answerNow(entry)
            else -> ringIfShown(entry)
        }
    }

    /**
     * An incoming call rings (180, RFC 3261 §13.3.1.1) once the framework
     * shows it, its connection created, and its INVITE is here, whichever
     * comes last: the caller hears ringback while the person sees the call.
     * Once only, and not for a call answered or closed before then: a pushed
     * call answered before its INVITE gets its 200 OK and nothing before it.
     */
    private fun ringIfShown(entry: Entry) {
        if (entry.direction != TelecomDirection.INCOMING || entry.rung || entry.answered ||
            entry.closedForTelecom || entry.call == 0L || entry.connection == null
        ) {
            return
        }
        entry.rung = true
        quietly { sip.ring(entry.call) }
    }

    private fun answerNow(entry: Entry) {
        try {
            sip.answer(entry.call, entry.answeredWith)
        } catch (_: Exception) {
            entry.endedLocally = true
            quietly { sip.hangup(entry.call) }
            end(entry, TelecomDisconnect.ERROR)
        }
    }

    /** Forget an unmatched announcement. If the library says it was already
     * fulfilled or expired, the INVITE or "missing" is in flight: keep the
     * entry so the INVITE is refused with [code] and a "missing" removes it. */
    private fun withdraw(entry: Entry, code: Long) {
        try {
            sip.forgetAnnouncement(entry.announcement)
            entry.announcement = 0L
            forget(entry)
        } catch (crossed: SipralException) {
            if (crossed.status == SipralStatus.WRONG_STATE) {
                entry.refuseWith = code
            } else {
                entry.announcement = 0L
                forget(entry)
            }
        }
    }

    private fun liveEntry(id: String): Entry? = entries[id]?.takeIf { it.call != 0L && !it.closedForTelecom }

    private fun callOf(id: String): Long? = liveEntry(id)?.call

    private fun render(entry: Entry) {
        val connection = entry.connection ?: return
        when (entry.phase) {
            TelecomPhase.RINGING -> connection.setRinging()
            TelecomPhase.DIALING -> connection.setDialing()
            TelecomPhase.ACTIVE -> connection.setActive()
            TelecomPhase.HELD -> connection.setOnHold()
            TelecomPhase.REQUESTED, TelecomPhase.ENDED -> Unit
        }
    }

    /** Tell the framework once, with [reason] when there is one, and let go
     * of the connection. */
    private fun tellClosed(entry: Entry, cause: TelecomDisconnect, reason: String? = null) {
        if (entry.closedForTelecom) {
            return
        }
        entry.closedForTelecom = true
        entry.closedWith = cause
        entry.phase = TelecomPhase.ENDED
        val connection = entry.connection ?: return
        entry.connection = null
        if (reason == null) {
            connection.setDisconnected(cause)
        } else {
            connection.setDisconnected(cause, reason)
        }
    }

    /** The call is over on both sides. */
    private fun end(entry: Entry, cause: TelecomDisconnect, reason: String? = null) {
        tellClosed(entry, cause, reason)
        if (entry.call != 0L) {
            quietly { sip.release(entry.call) }
        }
        forget(entry)
    }

    /** Let the call go. A consultation that goes with no transfer under way
     * takes the call it held off hold; a held call that goes leaves its
     * consultation an ordinary call. */
    private fun forget(entry: Entry) {
        val held = entry.consultFor?.let { entries[it] }?.takeIf { it.consultation == entry.id }
        entry.consultFor = null
        entry.consultation?.let { entries[it]?.consultFor = null }
        entry.consultation = null
        if (held != null) {
            held.consultation = null
            if (!held.transferring && held.call != 0L && !held.closedForTelecom) {
                unholdEntry(held)
            }
        }
        entry.phase = TelecomPhase.ENDED
        entries.remove(entry.id)
        if (entry.awaitingConnection) {
            endedBeforeConnection[entry.id] = entry.closedWith ?: TelecomDisconnect.CANCELED
        }
        if (entry.call != 0L && byCall[entry.call] === entry) {
            byCall.remove(entry.call)
        }
    }

    private fun causeOf(entry: Entry, status: Int): TelecomDisconnect = when {
        entry.endedLocally -> if (entry.confirmed) TelecomDisconnect.LOCAL else TelecomDisconnect.REJECTED
        status == 486 || status == 600 -> TelecomDisconnect.BUSY
        status == 603 -> TelecomDisconnect.REJECTED
        entry.direction == TelecomDirection.INCOMING && !entry.confirmed -> TelecomDisconnect.MISSED
        !entry.confirmed && status >= 400 -> TelecomDisconnect.ERROR
        else -> TelecomDisconnect.REMOTE
    }

    /**
     * Run [action] under the monitor, then publish the result under the same
     * monitor whether it returned or threw, so two entry points cannot publish
     * snapshots out of order. Setting a `StateFlow` never waits on collectors.
     */
    private inline fun <T> settle(action: () -> T): T = synchronized(lock) {
        try {
            action()
        } finally {
            publish()
        }
    }

    /** Called only from [settle], with the monitor held. */
    private fun publish() {
        callsFlow.value = entries.values.map {
            TelecomCall(
                id = it.id,
                direction = it.direction,
                account = it.account,
                caller = it.caller,
                displayName = it.displayName,
                phase = it.phase,
                call = it.call,
                remoteHold = it.remoteHold,
                announced = it.announced,
                consulting = it.consultFor,
            )
        }
    }

    private inline fun quietly(action: () -> Unit) {
        try {
            action()
        } catch (_: SipralException) {
            // the call moved on under this request (ended, or never got this far);
            // the event that says so settles it
        }
    }
}

/** The status code of a response; zero for a request or no message. A
 * `CALL_ENDED` message is the final response that ended the call, if
 * any. */
internal fun statusOf(message: ByteArray?): Int {
    if (message == null || message.size < 12) {
        return 0
    }
    val start = String(message, 0, 12, Charsets.US_ASCII)
    if (!start.startsWith("SIP/2.0 ")) {
        return 0
    }
    return start.substring(8, 11).toIntOrNull() ?: 0
}
