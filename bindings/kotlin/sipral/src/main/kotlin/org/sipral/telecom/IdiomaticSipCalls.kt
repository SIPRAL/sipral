// SPDX-License-Identifier: AGPL-3.0-only OR LicenseRef-Sipral-Commercial
// Copyright (c) 2026 Sipral

package org.sipral.telecom

import java.util.concurrent.ConcurrentHashMap
import org.sipral.SipralException
import org.sipral.SipralHeader
import org.sipral.SipralStatus
import org.sipral.idiomatic.SipralAccount
import org.sipral.idiomatic.SipralAnnounced
import org.sipral.idiomatic.SipralCall
import org.sipral.idiomatic.SipralAudioDevices
import org.sipral.idiomatic.SipralClient
import org.sipral.idiomatic.VideoOptions

/**
 * [SipCalls] over [org.sipral.idiomatic]: the accounts [TelecomBridge] may
 * name, by handle, on one [SipralClient].
 *
 * Each call answered or placed here is a [SipralCall] with its own media
 * socket on [mediaHost], or, when that is null, on the address this device
 * routes toward the call's account server through at the moment the call
 * starts: on a phone, whichever network is up then, so a call placed after
 * Wi-Fi gave way to mobile data is not offered at the address Wi-Fi had.
 * [call] hands it to whatever moves its audio.
 */
class IdiomaticSipCalls(
    private val client: SipralClient,
    accounts: Collection<SipralAccount>,
    private val mediaHost: String? = null,
) : SipCalls {
    private val accounts = ConcurrentHashMap<Long, SipralAccount>().apply {
        for (account in accounts) {
            put(account.handle, account)
        }
    }
    private val calls = ConcurrentHashMap<Long, SipralCall>()

    /** Make another account nameable after construction. */
    fun addAccount(account: SipralAccount) {
        accounts[account.handle] = account
    }

    /** The [SipralCall] behind a handle, once it has been answered or
     * placed here and until it ends. */
    fun call(handle: Long): SipralCall? = calls[handle]

    /** The client's audio engine in
     * [org.sipral.idiomatic.SipralAudioMode.Device]; null when the application
     * runs the audio. */
    val audio: SipralAudioDevices? get() = client.audio

    private fun account(handle: Long): SipralAccount =
        accounts[handle] ?: throw IllegalArgumentException("account ${handle.toString(16)} is not one this bridge was given")

    override fun announce(account: Long, caller: String?, callId: String?): SipralAnnounced =
        account(account).announce(caller, callId)

    override fun announceOnEveryAccount(target: String?, caller: String?, callId: String?): SipralAnnounced =
        client.announce(caller, callId, target)

    // user and host, as the library compares an address of record with a push's target
    override fun accountsAddressedAs(target: String): Set<Long> =
        accounts.values.filter { sameCaller(target, it.aor) }.map { it.handle }.toSet()

    override fun forgetAnnouncement(announcement: Long) {
        client.forgetAnnouncement(announcement)
    }

    override fun ring(call: Long) {
        client.ringCall(call)
    }

    override fun answer(call: Long) = answer(call, null)

    override fun answer(call: Long, video: VideoOptions?) {
        calls[call] = client.answerCall(call, mediaHost = mediaHost, video = video)
    }

    override fun reject(call: Long, code: Long) {
        client.rejectCall(call, code)
    }

    override fun place(account: Long, target: String): Long = place(account, target, emptyList())

    override fun place(account: Long, target: String, headers: List<SipralHeader>): Long =
        place(account, target, SipCallChoices(headers = headers))

    override fun place(account: Long, target: String, choices: SipCallChoices): Long {
        val call = client.placeCall(
            account(account), target, mediaHost = mediaHost, headers = choices.headers, ice = choices.ice,
            iceTrickle = choices.iceTrickle, caller = choices.caller, privacy = choices.privacy, video = choices.video,
        )
        calls[call.handle] = call
        return call.handle
    }

    /** [SipralCall.consult] from [call]'s [SipralCall], on [account]. */
    override fun consult(call: Long, account: Long, target: String): Long =
        consult(call, account, target, SipCallChoices())

    override fun consult(call: Long, account: Long, target: String, choices: SipCallChoices): Long {
        val held = known(call)
        val consultation = held.consult(
            target, account(account), mediaHost = mediaHost, ice = choices.ice, iceTrickle = choices.iceTrickle,
            caller = choices.caller, privacy = choices.privacy,
        )
        calls[consultation.handle] = consultation
        return consultation.handle
    }

    override fun transferTo(call: Long, other: Long) {
        known(call).transferTo(known(other))
    }

    private fun known(call: Long): SipralCall =
        calls[call] ?: throw SipralException(SipralStatus.STALE_HANDLE, "call ${call.toString(16)} was not answered or placed here")

    override fun hangup(call: Long) {
        val known = calls[call]
        if (known != null) {
            known.hangup()
        } else {
            client.rejectCall(call, 486)
        }
    }

    override fun hold(call: Long) {
        calls[call]?.hold()
    }

    override fun resume(call: Long) {
        calls[call]?.resume()
    }

    override fun sendDtmf(call: Long, digits: String) {
        calls[call]?.sendDtmf(digits)
    }

    override fun holdState(call: Long): Pair<Boolean, Boolean> = calls[call]?.holdState ?: (false to false)

    override fun release(call: Long) {
        calls.remove(call)?.close()
    }
}
