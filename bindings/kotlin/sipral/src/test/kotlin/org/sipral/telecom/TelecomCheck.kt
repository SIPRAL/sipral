// SPDX-License-Identifier: AGPL-3.0-only OR LicenseRef-Sipral-Commercial
// Copyright (c) 2026 Sipral
//
// TelecomBridge on a plain JVM: driven through recording fakes of the
// telecom framework and the SIP side, one sequence per race
// docs/15-mobile.md names, then end to end over two real SipralClients on
// loopback (push, matched INVITE, answer, hold both ways, a digit, hang up)
// with only the framework faked. Run by scripts/check.sh.

package org.sipral.telecom

import kotlinx.coroutines.CoroutineScope
import kotlinx.coroutines.CoroutineStart
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.SupervisorJob
import kotlinx.coroutines.async
import kotlinx.coroutines.cancel
import kotlinx.coroutines.delay
import kotlinx.coroutines.flow.first
import kotlinx.coroutines.runBlocking
import kotlinx.coroutines.withTimeout
import kotlin.system.exitProcess
import kotlin.test.assertEquals
import kotlin.test.assertFailsWith
import kotlin.test.assertFalse
import kotlin.test.assertNotEquals
import kotlin.test.assertTrue
import org.sipral.SipralEvent
import org.sipral.SipralEventKind
import org.sipral.SipralException
import org.sipral.SipralHeader
import org.sipral.SipralIce
import org.sipral.SipralIceTrickle
import org.sipral.SipralStatus
import org.sipral.idiomatic.SipralAnnounced
import org.sipral.idiomatic.SipralAudioMode
import org.sipral.idiomatic.SipralClient
import org.sipral.idiomatic.SipralPrivacy
import org.sipral.idiomatic.VideoOptions

fun main() {
    val said = try {
        val fakes = fakeSequences()
        val consults = consultSequences()
        val audio = callAudioSequences()
        val engine = engineAudioSequences()
        val real = runBlocking { overLoopback() }
        val lifecycle = runBlocking { lifecycleChecks() }
        val writer = runBlocking { lifecycleWriterChecks() }
        val late = runBlocking { lateAcceptanceChecks() }
        "$fakes; $consults; $audio; $engine; $real; $lifecycle; $writer; $late"
    } catch (failure: Throwable) {
        failure.printStackTrace()
        exitProcess(1)
    }
    println("kotlin telecom: $said")
    exitProcess(0)
}

// The fakes

/** Everything every fake was asked, in one order, so "reported before
 * announced" compares two indices. */
internal class Log {
    val lines = mutableListOf<String>()

    @Synchronized
    fun add(line: String) {
        lines.add(line)
    }

    @Synchronized
    fun snapshot(): List<String> = lines.toList()

    fun indexOf(prefix: String): Int = snapshot().indexOfFirst { it.startsWith(prefix) }

    fun count(prefix: String): Int = snapshot().count { it.startsWith(prefix) }
}

internal class FakePlatform(val log: Log) : TelecomPlatform {
    var bridge: TelecomBridge? = null
    val connections = mutableMapOf<String, FakeConnection>()

    /** Create the connection for an id, as the framework does on a device;
     * left to the test, since there it happens later on another thread. */
    fun create(id: String): FakeConnection {
        val connection = FakeConnection(id, log)
        connections[id] = connection
        bridge!!.connectionCreated(id, connection)
        return connection
    }

    /** The framework refusing every call, as Android does for an account
     * it does not know. */
    var refuse = false

    override fun reportIncomingCall(id: String, caller: String, displayName: String?) {
        log.add("report $id $caller")
        if (refuse) {
            throw SecurityException("no such PhoneAccount")
        }
    }

    override fun placeOutgoingCall(id: String, target: String) {
        log.add("place-request $id $target")
    }
}

internal class FakeConnection(val id: String, val log: Log) : TelecomConnection {
    @Volatile var state = "new"

    @Volatile var farEndHolding = false

    @Volatile var cause: TelecomDisconnect? = null

    override fun setRinging() {
        state = "ringing"; log.add("conn $id ringing")
    }

    override fun setDialing() {
        state = "dialing"; log.add("conn $id dialing")
    }

    override fun setActive() {
        state = "active"; log.add("conn $id active")
    }

    override fun setOnHold() {
        state = "held"; log.add("conn $id held")
    }

    override fun setRemoteHold(held: Boolean) {
        farEndHolding = held; log.add("conn $id remote-hold $held")
    }

    @Volatile var reason: String? = null

    override fun setDisconnected(cause: TelecomDisconnect) {
        state = "disconnected"; this.cause = cause; log.add("conn $id disconnected $cause")
    }

    override fun setDisconnected(cause: TelecomDisconnect, reason: String) {
        this.reason = reason
        setDisconnected(cause)
    }

    override fun setCaller(caller: String, displayName: String?) {
        log.add("conn $id caller $caller ${displayName ?: "-"}")
    }
}

internal class FakeSip(val log: Log) : SipCalls {
    var nextAnnounce: SipralAnnounced = SipralAnnounced.Waiting(100)
    var announceFails = false
    var forgetCrosses = false
    var nextCall = 500L
    var hold: Pair<Boolean, Boolean> = false to false

    /** What [place] throws, when it is to refuse. */
    var placeRefusal: Exception? = null

    override fun announce(account: Long, caller: String?, callId: String?): SipralAnnounced {
        val who = caller ?: "anybody"
        log.add(if (callId == null) "announce $account $who" else "announce $account $who $callId")
        if (announceFails) {
            throw SipralException(SipralStatus.STALE_HANDLE, "no such account")
        }
        val answer = nextAnnounce
        if (answer is SipralAnnounced.Waiting) {
            nextAnnounce = SipralAnnounced.Waiting(answer.announcement + 1)
        }
        return answer
    }

    /** Each account's address of record, for [accountsAddressedAs]. */
    var addresses: Map<Long, String> = emptyMap()

    override fun accountsAddressedAs(target: String): Set<Long> = addresses.filterValues { it == target }.keys

    override fun announceOnEveryAccount(target: String?, caller: String?, callId: String?): SipralAnnounced {
        log.add("announce every ${target ?: "-"} ${caller ?: "anybody"}")
        val answer = nextAnnounce
        if (answer is SipralAnnounced.Waiting) {
            nextAnnounce = SipralAnnounced.Waiting(answer.announcement + 1)
        }
        return answer
    }

    override fun forgetAnnouncement(announcement: Long) {
        log.add("forget $announcement")
        if (forgetCrosses) {
            throw SipralException(SipralStatus.WRONG_STATE, "already fulfilled")
        }
    }

    override fun ring(call: Long) = log.add("ring $call")
    override fun answer(call: Long) = log.add("answer $call")
    override fun answer(call: Long, video: VideoOptions?) =
        if (video == null) answer(call) else log.add("answer $call video=${video.codecs}")
    override fun reject(call: Long, code: Long) = log.add("reject $call $code")
    override fun place(account: Long, target: String): Long = place(account, target, emptyList())

    override fun place(account: Long, target: String, headers: List<SipralHeader>): Long =
        place(account, target, SipCallChoices(headers = headers))

    override fun place(account: Long, target: String, choices: SipCallChoices): Long {
        log.add("place $account $target" + choices.headers.joinToString("") { " ${it.name}: ${it.value}" } + chosen(choices))
        placeRefusal?.let { throw it }
        return nextCall++
    }

    override fun consult(call: Long, account: Long, target: String): Long = consult(call, account, target, SipCallChoices())

    override fun consult(call: Long, account: Long, target: String, choices: SipCallChoices): Long {
        log.add("consult $call $account $target" + chosen(choices))
        return nextCall++
    }

    private fun chosen(choices: SipCallChoices): String =
        listOfNotNull(
            choices.ice?.let { " ice=$it" },
            choices.iceTrickle?.let { " trickle=$it" },
            choices.caller?.let { " caller=$it" },
            choices.privacy?.let { " privacy=${it.joinToString("+")}" },
            choices.video?.let { " video=${it.codecs}" },
        ).joinToString("")

    override fun transferTo(call: Long, other: Long) = log.add("transfer $call $other")
    override fun hangup(call: Long) = log.add("hangup $call")
    override fun hold(call: Long) = log.add("hold $call")
    override fun resume(call: Long) = log.add("resume $call")
    override fun sendDtmf(call: Long, digits: String) = log.add("dtmf $call $digits")
    override fun holdState(call: Long): Pair<Boolean, Boolean> = hold
    override fun release(call: Long) = log.add("release $call")
}

private class Rig {
    val log = Log()
    val platform = FakePlatform(log)
    val sip = FakeSip(log)
    private var ids = 0
    val bridge = TelecomBridge(platform, sip) { "c${++ids}" }.also { platform.bridge = it }
}

internal const val ACCOUNT = 7L

internal fun event(
    kind: SipralEventKind,
    call: Long = 0,
    account: Long = 0,
    message: String? = null,
    announcement: Long = 0,
    transferStatus: Long = 0,
) = SipralEvent(
    size = 0,
    stack = 1,
    kind = kind.value.toLong(),
    account = account,
    call = call,
    message = message?.toByteArray(Charsets.UTF_8),
    payloadTransferNumbers = longArrayOf(transferStatus, 1),
    payloadAnnounceNumbers = longArrayOf(announcement, 0),
)

internal fun invite(from: String) =
    "INVITE sip:bob@example.invalid SIP/2.0\r\n" +
        "Via: SIP/2.0/UDP 192.0.2.1:5060;branch=z9hG4bK1\r\n" +
        "From: $from;tag=1\r\n" +
        "To: <sip:bob@example.invalid>\r\n" +
        "Call-ID: a@192.0.2.1\r\nCSeq: 1 INVITE\r\nContent-Length: 0\r\n\r\n"

/** The INVITE for [call], as the library queues it when it matched an
 * announcement: CALL_ANNOUNCED first, INCOMING_CALL straight after. With no
 * [announcement] the event names none, and the bridge's own rule decides. */
private fun announcedInvite(bridge: TelecomBridge, call: Long, from: String, announcement: Long = 0, account: Long = ACCOUNT) {
    bridge.onEvent(event(SipralEventKind.CALL_ANNOUNCED, call = call, announcement = announcement))
    bridge.onEvent(event(SipralEventKind.INCOMING_CALL, call = call, account = account, message = invite(from)))
}

private fun fakeSequences(): String {
    var ran = 0

    // C2 whole: reported before announced, the INVITE matched to the screen
    // already up rather than reported again, and every framework action
    // carried onto the call.
    Rig().run {
        val id = bridge.pushArrived(ACCOUNT, "sip:alice@example.invalid", "Alice")
        assertTrue(log.indexOf("report $id") in 0 until log.indexOf("announce $ACCOUNT"), "reported after announcing: ${log.snapshot()}")
        val conn = platform.create(id)
        assertEquals("ringing", conn.state)
        announcedInvite(bridge, 900, "\"Alice\" <sip:alice@example.invalid>")
        assertEquals(1, log.count("report"), "the matched INVITE was reported again: ${log.snapshot()}")
        assertEquals(900, bridge.callHandleOf(id))
        assertEquals(1, log.count("ring 900"), "the call shown was not rung once matched: ${log.snapshot()}")
        bridge.answer(id)
        assertTrue(log.count("answer 900") == 1)
        assertTrue(log.indexOf("ring 900") < log.indexOf("answer 900"))
        bridge.onEvent(event(SipralEventKind.CALL_CONFIRMED, call = 900))
        assertEquals("active", conn.state)
        bridge.hold(id)
        assertEquals(1, log.count("hold 900"))
        assertEquals("held", conn.state, "not held until the re-INVITE was answered")
        sip.hold = true to false
        bridge.onEvent(event(SipralEventKind.SESSION_CHANGED, call = 900))
        assertEquals("held", conn.state)
        bridge.unhold(id)
        assertEquals("active", conn.state, "not active until the re-INVITE was answered")
        sip.hold = false to true
        bridge.onEvent(event(SipralEventKind.SESSION_CHANGED, call = 900))
        assertEquals("active", conn.state)
        assertTrue(conn.farEndHolding, "the far end's hold was not passed on")
        sip.hold = false to false
        bridge.onEvent(event(SipralEventKind.SESSION_CHANGED, call = 900))
        assertFalse(conn.farEndHolding)
        bridge.playDtmf(id, '5')
        assertEquals(1, log.count("dtmf 900 5"))
        bridge.disconnect(id)
        assertEquals(1, log.count("hangup 900"))
        assertEquals(TelecomDisconnect.LOCAL, conn.cause)
        bridge.onEvent(event(SipralEventKind.CALL_ENDED, call = 900))
        assertEquals(1, log.count("release 900"))
        assertEquals(1, log.count("conn $id disconnected"), "the framework was told twice")
        assertTrue(bridge.calls.value.isEmpty())
        ran++
    }

    // A push to a token two accounts share: one screen, announced on every
    // account with the address of record it named; the INVITE the library
    // matched to it on the second account takes the screen and names that
    // account, and an INVITE matched to nothing on the first is a call of
    // its own.
    Rig().run {
        val id = bridge.pushArrivedOnEveryAccount("sip:alice@example.invalid", target = "sip:205@example.invalid")
        assertEquals(1, log.count("announce every sip:205@example.invalid sip:alice@example.invalid"), log.snapshot().toString())
        platform.create(id)
        assertEquals(0L, bridge.calls.value.single().account, "an account named before any INVITE did")
        bridge.onEvent(event(SipralEventKind.INCOMING_CALL, call = 930, account = ACCOUNT, message = invite("<sip:bob@example.invalid>")))
        assertEquals(2, log.count("report"), "a call the library matched to nothing took the push's screen")
        announcedInvite(bridge, 931, "<sip:alice@example.invalid>", announcement = 100, account = ACCOUNT + 1)
        assertEquals(2, log.count("report"), "the matched INVITE was reported again: ${log.snapshot()}")
        assertEquals(931, bridge.callHandleOf(id))
        assertEquals(ACCOUNT + 1, bridge.calls.value.single { it.id == id }.account)
        ran++
    }

    // A push for every account naming the second one's address finds the
    // same caller already ringing on the first: that call is not the one the
    // push is for, so it keeps its own screen and the push gets another.
    Rig().run {
        sip.addresses = mapOf(ACCOUNT to "sip:100@example.invalid", ACCOUNT + 1 to "sip:205@example.invalid")
        bridge.onEvent(event(SipralEventKind.INCOMING_CALL, call = 940, account = ACCOUNT, message = invite("<sip:alice@example.invalid>")))
        val ringing = bridge.calls.value.single().id
        val id = bridge.pushArrivedOnEveryAccount("sip:alice@example.invalid", target = "sip:205@example.invalid")
        assertNotEquals(ringing, id, "the push took a call ringing on an account it did not name")
        assertEquals(2, log.count("report"), log.snapshot().toString())
        ran++
    }

    // The platform holds the call for a cellular one: held at once, and
    // still held when the far end refuses the re-INVITE, since the
    // microphone is someone else's until the platform says otherwise. A
    // hold made on the call directly, not through the framework, is
    // followed once the framework's own request has been settled.
    Rig().run {
        bridge.onEvent(event(SipralEventKind.INCOMING_CALL, call = 910, account = ACCOUNT, message = invite("<sip:alice@example.invalid>")))
        val id = bridge.calls.value.single().id
        val conn = platform.create(id)
        bridge.answer(id)
        bridge.onEvent(event(SipralEventKind.CALL_CONFIRMED, call = 910))
        bridge.hold(id)
        assertEquals("held", conn.state)
        assertEquals(TelecomPhase.HELD, bridge.calls.value.single().phase)
        sip.hold = false to false
        bridge.onEvent(event(SipralEventKind.SESSION_CHANGE_FAILED, call = 910))
        assertEquals("held", conn.state, "a refused re-INVITE took the call off hold under the platform")
        assertEquals(TelecomPhase.HELD, bridge.calls.value.single().phase)
        bridge.unhold(id)
        assertEquals("active", conn.state)
        assertEquals(1, log.count("resume 910"))
        bridge.onEvent(event(SipralEventKind.SESSION_CHANGED, call = 910))
        sip.hold = true to false
        bridge.onEvent(event(SipralEventKind.SESSION_CHANGED, call = 910))
        assertEquals("held", conn.state, "a hold made on the call itself was not followed")
        ran++
    }

    // Answered before the INVITE came: the answer is owed, and given the
    // moment the INVITE is matched, with no 180 before the 200.
    Rig().run {
        val id = bridge.pushArrived(ACCOUNT, "sip:alice@example.invalid")
        platform.create(id)
        bridge.answer(id)
        assertEquals(0, log.count("answer"))
        announcedInvite(bridge, 901, "<sip:alice@example.invalid>")
        assertEquals(1, log.count("answer 901"))
        assertEquals(0, log.count("ring"), "a call answered before its INVITE was rung: ${log.snapshot()}")
        ran++
    }

    // An INVITE with no push: it rings once the framework has created its
    // connection, not when it is only reported, and only once.
    Rig().run {
        bridge.onEvent(event(SipralEventKind.INCOMING_CALL, call = 930, account = ACCOUNT, message = invite("<sip:alice@example.invalid>")))
        val id = bridge.calls.value.single().id
        assertEquals(0, log.count("ring"), "rung before the framework showed it: ${log.snapshot()}")
        platform.create(id)
        assertEquals(1, log.count("ring 930"), log.snapshot().toString())
        bridge.answer(id)
        bridge.onEvent(event(SipralEventKind.CALL_CONFIRMED, call = 930))
        assertEquals(1, log.count("ring"), log.snapshot().toString())
        ran++
    }

    // A push whose INVITE the library already had (announce answers
    // Arrived): bound before the framework shows it, rung once it does.
    Rig().run {
        sip.nextAnnounce = SipralAnnounced.Arrived(931)
        val id = bridge.pushArrived(ACCOUNT, "sip:alice@example.invalid")
        assertEquals(0, log.count("ring"), log.snapshot().toString())
        platform.create(id)
        assertEquals(1, log.count("ring 931"), log.snapshot().toString())
        ran++
    }

    // Declined, or the framework refusing the connection, before anything
    // rang: nothing rings afterwards.
    Rig().run {
        val id = bridge.pushArrived(ACCOUNT, "sip:alice@example.invalid")
        sip.forgetCrosses = true
        bridge.reject(id)
        announcedInvite(bridge, 932, "<sip:alice@example.invalid>")
        assertEquals(1, log.count("reject 932 603"), log.snapshot().toString())
        bridge.onEvent(event(SipralEventKind.INCOMING_CALL, call = 933, account = ACCOUNT, message = invite("<sip:bob@example.invalid>")))
        val refused = bridge.calls.value.single { it.call == 933L }.id
        bridge.connectionFailed(refused)
        assertEquals(0, log.count("ring"), "a call declined or never shown was rung: ${log.snapshot()}")
        ran++
    }

    // A push that carries the held INVITE's Call-ID hands it to the
    // announcement, so the library matches on it before the caller.
    Rig().run {
        bridge.pushArrived(ACCOUNT, "sip:alice@example.invalid", callId = "a84b4c76e66710@pc33.example.invalid")
        assertEquals(1, log.count("announce $ACCOUNT sip:alice@example.invalid a84b4c76e66710@pc33.example.invalid"), log.snapshot().toString())
        ran++
    }

    // Two calls in quick succession: Carol's INVITE takes Carol's screen
    // even though Bob's was announced first, and Bob's is the one that is
    // missing when the window runs out.
    Rig().run {
        val bob = bridge.pushArrived(ACCOUNT, "sip:bob@example.invalid")
        val carol = bridge.pushArrived(ACCOUNT, "sip:carol@example.invalid")
        val bobConn = platform.create(bob)
        val carolConn = platform.create(carol)
        announcedInvite(bridge, 902, "Carol <sip:carol@EXAMPLE.invalid:5070;transport=udp>")
        assertEquals(902, bridge.callHandleOf(carol))
        assertEquals(0, bridge.callHandleOf(bob))
        bridge.onEvent(event(SipralEventKind.ANNOUNCED_CALL_MISSING))
        assertEquals(TelecomDisconnect.MISSED, bobConn.cause)
        assertEquals(null, carolConn.cause)
        assertEquals(listOf(carol), bridge.calls.value.map { it.id })
        assertEquals("Carol", bridge.calls.value.single().displayName)
        ran++
    }

    // A push that named nobody, beside one naming Bob: the framework is shown
    // no address, the call is announced on the account alone, and the INVITE
    // the library matched to that announcement takes its screen, by the
    // announcement's handle rather than by age, and tells the connection who
    // is calling.
    Rig().run {
        val bob = bridge.pushArrived(ACCOUNT, "sip:bob@example.invalid")
        val nobody = bridge.pushArrived(ACCOUNT, null)
        assertEquals(1, log.count("report $nobody "), log.snapshot().toString())
        assertEquals(1, log.count("announce $ACCOUNT anybody"), log.snapshot().toString())
        platform.create(bob)
        platform.create(nobody)
        // 100 went to Bob's push and 101 to this one
        bridge.onEvent(event(SipralEventKind.CALL_ANNOUNCED, call = 905, announcement = 101))
        bridge.onEvent(event(SipralEventKind.INCOMING_CALL, call = 905, account = ACCOUNT, message = invite("Carol <sip:carol@example.invalid>")))
        assertEquals(905, bridge.callHandleOf(nobody))
        assertEquals(0, bridge.callHandleOf(bob), "the older push took a call the library gave another")
        assertEquals(1, log.count("conn $nobody caller sip:carol@example.invalid Carol"), log.snapshot().toString())
        val shown = bridge.calls.value.single { it.id == nobody }
        assertEquals("sip:carol@example.invalid", shown.caller)
        assertEquals("Carol", shown.displayName)
        ran++
    }

    // The INVITE for a push that named nobody arrives before the framework
    // has created its connection: the connection is told the caller when it
    // is.
    Rig().run {
        val id = bridge.pushArrived(ACCOUNT, null, callId = "a84b4c76e66710@pc33.example.invalid")
        assertEquals(1, log.count("announce $ACCOUNT anybody a84b4c76e66710@pc33.example.invalid"), log.snapshot().toString())
        announcedInvite(bridge, 906, "<sip:dave@example.invalid>")
        assertEquals(0, log.count("conn $id caller"))
        platform.create(id)
        assertEquals(1, log.count("conn $id caller sip:dave@example.invalid -"), log.snapshot().toString())
        ran++
    }

    // The INVITE beat the push, and the bridge saw it first: one screen,
    // and the push's id is that screen's.
    Rig().run {
        bridge.onEvent(event(SipralEventKind.INCOMING_CALL, call = 903, account = ACCOUNT, message = invite("<sip:alice@example.invalid>")))
        assertEquals(1, log.count("report"))
        val first = bridge.calls.value.single().id
        sip.nextAnnounce = SipralAnnounced.Arrived(903)
        val pushed = bridge.pushArrived(ACCOUNT, "sip:alice@example.invalid")
        assertEquals(first, pushed)
        assertEquals(1, log.count("report"), "a second screen for a call already ringing: ${log.snapshot()}")
        assertEquals(1, log.count("announce"), "the library was not told about the push")
        ran++
    }

    // The INVITE beat the push, and the library saw it first: announce
    // answers Arrived, the push's screen is the call, and the INVITE that
    // reaches the bridge afterwards is not a second call.
    Rig().run {
        sip.nextAnnounce = SipralAnnounced.Arrived(904)
        val id = bridge.pushArrived(ACCOUNT, "sip:alice@example.invalid")
        assertEquals(904, bridge.callHandleOf(id))
        announcedInvite(bridge, 904, "<sip:alice@example.invalid>")
        assertEquals(1, log.count("report"))
        ran++
    }

    // A push arrives late for an INVITE that has rung unannounced past the
    // announce window: the library no longer counts that call as ringing
    // and answers with an announcement of its own, which no screen waits
    // for. It is forgotten at once rather than left to catch a redial or
    // to run out.
    Rig().run {
        bridge.onEvent(event(SipralEventKind.INCOMING_CALL, call = 920, account = ACCOUNT, message = invite("<sip:alice@example.invalid>")))
        val ringing = bridge.calls.value.single().id
        assertEquals(ringing, bridge.pushArrived(ACCOUNT, "sip:alice@example.invalid"))
        assertEquals(1, log.count("report"), log.snapshot().toString())
        assertEquals(1, log.count("forget 100"), "an announcement no screen waits for was kept: ${log.snapshot()}")
        ran++
    }

    // The announcement that ran out is the one the event names: Bob's push,
    // announced after Alice's, is missing first, and Alice's screen keeps
    // waiting for its INVITE.
    Rig().run {
        val alice = bridge.pushArrived(ACCOUNT, "sip:alice@example.invalid")
        val bob = bridge.pushArrived(ACCOUNT, "sip:bob@example.invalid")
        val aliceConn = platform.create(alice)
        val bobConn = platform.create(bob)
        bridge.onEvent(event(SipralEventKind.ANNOUNCED_CALL_MISSING, announcement = 101))
        assertEquals(null, aliceConn.cause, "a screen whose announcement had not run out was ended")
        assertEquals(TelecomDisconnect.MISSED, bobConn.cause)
        announcedInvite(bridge, 921, "<sip:alice@example.invalid>", announcement = 100)
        assertEquals(921, bridge.callHandleOf(alice))
        ran++
    }

    // A call the library matched to an announcement no screen holds takes
    // no other push's screen: it is shown as a call of its own, and the
    // screen waiting for its own INVITE keeps waiting.
    Rig().run {
        val bob = bridge.pushArrived(ACCOUNT, "sip:bob@example.invalid")
        platform.create(bob)
        announcedInvite(bridge, 922, "<sip:alice@example.invalid>", announcement = 300)
        assertEquals(0, bridge.callHandleOf(bob), "Alice's call took the screen of Bob's push")
        assertEquals(2, log.count("report"), log.snapshot().toString())
        announcedInvite(bridge, 923, "<sip:bob@example.invalid>", announcement = 100)
        assertEquals(923, bridge.callHandleOf(bob))
        assertEquals(2, log.count("report"), log.snapshot().toString())
        ran++
    }

    // Declined before the INVITE: the announcement is forgotten.
    Rig().run {
        val id = bridge.pushArrived(ACCOUNT, "sip:alice@example.invalid")
        val conn = platform.create(id)
        bridge.reject(id)
        assertEquals(1, log.count("forget 100"))
        assertEquals(TelecomDisconnect.REJECTED, conn.cause)
        assertTrue(bridge.calls.value.isEmpty())
        ran++
    }

    // Declined before the INVITE, but the INVITE was already matched: the
    // forget crosses it, and the INVITE is refused when it arrives rather
    // than reported as a call.
    Rig().run {
        sip.forgetCrosses = true
        val id = bridge.pushArrived(ACCOUNT, "sip:alice@example.invalid")
        platform.create(id)
        bridge.reject(id)
        announcedInvite(bridge, 905, "<sip:alice@example.invalid>")
        assertEquals(1, log.count("reject 905 603"))
        assertEquals(1, log.count("report"))
        bridge.onEvent(event(SipralEventKind.CALL_ENDED, call = 905))
        assertTrue(bridge.calls.value.isEmpty())
        ran++
    }

    // A push server says the announced call ended elsewhere before its
    // INVITE came: off the screen with the cause it names, found by id or by
    // Call-ID, with nothing declined; one whose INVITE is here is left to the
    // PBX's CANCEL; an INVITE that crossed the forget is refused 480, not 603.
    Rig().run {
        assertFailsWith<IllegalArgumentException> { bridge.endAnnounced(cause = TelecomDisconnect.REJECTED) }
        val elsewhere = bridge.pushArrived(ACCOUNT, "sip:alice@example.invalid", callId = "held-1@pbx")
        val elsewhereConn = platform.create(elsewhere)
        assertTrue(bridge.endAnnounced(callId = "held-1@pbx", cause = TelecomDisconnect.ANSWERED_ELSEWHERE))
        assertEquals(TelecomDisconnect.ANSWERED_ELSEWHERE, elsewhereConn.cause)
        assertEquals(1, log.count("forget 100"), log.snapshot().toString())
        assertFalse(bridge.endAnnounced(callId = "held-1@pbx", cause = TelecomDisconnect.MISSED), "ended twice")

        val missed = bridge.pushArrived(ACCOUNT, "sip:bob@example.invalid")
        assertTrue(bridge.endAnnounced(missed, cause = TelecomDisconnect.MISSED))
        assertEquals(TelecomDisconnect.MISSED, platform.create(missed).cause, "a connection created late was not told why")

        val arrived = bridge.pushArrived(ACCOUNT, "sip:carol@example.invalid")
        platform.create(arrived)
        announcedInvite(bridge, 930, "<sip:carol@example.invalid>", announcement = 102)
        assertFalse(bridge.endAnnounced(arrived, cause = TelecomDisconnect.ANSWERED_ELSEWHERE))
        assertEquals(930, bridge.callHandleOf(arrived), "a call whose INVITE was here was taken down")

        sip.forgetCrosses = true
        val crossed = bridge.pushArrived(ACCOUNT, "sip:dave@example.invalid")
        platform.create(crossed)
        assertTrue(bridge.endAnnounced(crossed, cause = TelecomDisconnect.MISSED))
        announcedInvite(bridge, 931, "<sip:dave@example.invalid>", announcement = 103)
        assertEquals(1, log.count("reject 931 480"), log.snapshot().toString())
        assertEquals(0, log.count("reject 931 603"), log.snapshot().toString())
        assertEquals(4, log.count("report"), "the crossed INVITE was reported as a call: ${log.snapshot()}")
        ran++
    }

    // Declined as busy, for do-not-disturb or a call past the ones the
    // phone takes: 486 on the wire, whether the INVITE was there or came
    // after; a code that is no refusal is refused itself.
    Rig().run {
        bridge.onEvent(event(SipralEventKind.INCOMING_CALL, call = 906, account = ACCOUNT, message = invite("<sip:alice@example.invalid>")))
        val ringing = bridge.calls.value.single().id
        val conn = platform.create(ringing)
        assertFailsWith<IllegalArgumentException> { bridge.reject(ringing, 200) }
        assertEquals(0, log.count("reject 906"), log.snapshot().toString())
        bridge.reject(ringing, 486)
        assertEquals(1, log.count("reject 906 486"), log.snapshot().toString())
        assertEquals(TelecomDisconnect.REJECTED, conn.cause)

        sip.forgetCrosses = true
        val pushed = bridge.pushArrived(ACCOUNT, "sip:carol@example.invalid")
        platform.create(pushed)
        bridge.reject(pushed, 486)
        announcedInvite(bridge, 907, "<sip:carol@example.invalid>")
        assertEquals(1, log.count("reject 907 486"), log.snapshot().toString())
        ran++
    }

    // Outgoing: nothing is sent until the framework allows it, and a busy
    // far end says busy.
    Rig().run {
        val id = bridge.placeCall(ACCOUNT, "sip:dave@example.invalid")
        assertEquals(0, log.count("place $ACCOUNT"))
        val conn = platform.create(id)
        assertEquals(1, log.count("place $ACCOUNT sip:dave@example.invalid"))
        assertEquals("dialing", conn.state)
        val call = bridge.callHandleOf(id)
        bridge.onEvent(event(SipralEventKind.CALL_ENDED, call = call, message = "SIP/2.0 486 Busy Here\r\nContent-Length: 0\r\n\r\n"))
        assertEquals(TelecomDisconnect.BUSY, conn.cause)
        ran++
    }

    // Outgoing with headers: they wait with the call for the framework and
    // reach the SIP side with it.
    Rig().run {
        val id = bridge.placeCall(ACCOUNT, "sip:dave@example.invalid", listOf(SipralHeader("X-Line", "7")))
        platform.create(id)
        assertEquals(1, log.count("place $ACCOUNT sip:dave@example.invalid X-Line: 7"), log.snapshot().toString())
        ran++
    }

    // Outgoing, and the library refuses to place it: the call ends as an
    // error, and why reaches both the framework and the application, the
    // latter once the call has left the list and outside the monitor.
    Rig().run {
        val heard = mutableListOf<TelecomPlaceFailure>()
        var listedWhenHeard: List<TelecomCall>? = null
        var monitorFree = false
        bridge.placeFailed = { failure ->
            heard += failure
            listedWhenHeard = bridge.calls.value
            val probe = Thread { bridge.callHandleOf(failure.id) }
            probe.start()
            probe.join(2_000)
            monitorFree = !probe.isAlive
        }
        sip.placeRefusal = SipralException(SipralStatus.INVALID_ARGUMENT, "the target is not a SIP or tel URI")
        val id = bridge.placeCall(ACCOUNT, "*43")
        val conn = platform.create(id)
        assertEquals(1, log.count("place $ACCOUNT *43"))
        assertEquals(TelecomDisconnect.ERROR, conn.cause)
        val reason = "INVALID_ARGUMENT: the target is not a SIP or tel URI"
        assertEquals(reason, conn.reason, "the framework was not told why")
        assertEquals(listOf(TelecomPlaceFailure(id, ACCOUNT, "*43", reason, sip.placeRefusal!!)), heard)
        assertEquals(emptyList(), listedWhenHeard, "the application heard of it while the call was still listed")
        assertTrue(monitorFree, "the application was told under the bridge's monitor")
        assertTrue(bridge.calls.value.isEmpty())
        ran++
    }

    // The framework refused an incoming call: it is turned away as busy.
    Rig().run {
        bridge.onEvent(event(SipralEventKind.INCOMING_CALL, call = 906, account = ACCOUNT, message = invite("<sip:alice@example.invalid>")))
        bridge.connectionFailed(bridge.calls.value.single().id)
        assertEquals(1, log.count("reject 906 486"))
        ran++
    }

    // A caller who gave up before anybody answered is a missed call.
    Rig().run {
        bridge.onEvent(event(SipralEventKind.INCOMING_CALL, call = 907, account = ACCOUNT, message = invite("<sip:alice@example.invalid>")))
        val conn = platform.create(bridge.calls.value.single().id)
        bridge.onEvent(event(SipralEventKind.CALL_ENDED, call = 907))
        assertEquals(TelecomDisconnect.MISSED, conn.cause)
        ran++
    }

    // An announce that throws takes its screen down rather than leaving it
    // ringing for nothing.
    Rig().run {
        sip.announceFails = true
        val id = bridge.pushArrived(ACCOUNT, "sip:alice@example.invalid")
        assertTrue(bridge.calls.value.none { it.id == id })
        val late = platform.create(id)
        assertEquals(TelecomDisconnect.ERROR, late.cause)
        ran++
    }

    // The framework refuses the screen. A push handler hears why, and nothing
    // is announced; an INVITE nobody can see ring is turned away, without
    // the throw ending the event stream it arrived on.
    Rig().run {
        platform.refuse = true
        assertFailsWith<SecurityException> { bridge.pushArrived(ACCOUNT, "sip:alice@example.invalid") }
        assertEquals(0, log.count("announce"))
        assertTrue(bridge.calls.value.isEmpty())
        bridge.onEvent(event(SipralEventKind.INCOMING_CALL, call = 908, account = ACCOUNT, message = invite("<sip:alice@example.invalid>")))
        assertEquals(1, log.count("reject 908 486"))
        bridge.onEvent(event(SipralEventKind.CALL_ENDED, call = 908))
        assertTrue(bridge.calls.value.isEmpty())
        ran++
    }

    // Hung up between the answer and its confirmation: the confirmation
    // that was already on its way does not bring the call back to life.
    Rig().run {
        bridge.onEvent(event(SipralEventKind.INCOMING_CALL, call = 910, account = ACCOUNT, message = invite("<sip:alice@example.invalid>")))
        val id = bridge.calls.value.single().id
        val conn = platform.create(id)
        bridge.answer(id)
        bridge.disconnect(id)
        assertEquals(TelecomDisconnect.LOCAL, conn.cause)
        bridge.onEvent(event(SipralEventKind.CALL_CONFIRMED, call = 910))
        assertEquals(TelecomPhase.ENDED, bridge.calls.value.single().phase, "a call hung up came back as ${bridge.calls.value}")
        assertEquals(0, log.count("conn $id active"))
        bridge.onEvent(event(SipralEventKind.CALL_ENDED, call = 910))
        assertTrue(bridge.calls.value.isEmpty())
        ran++
    }

    // A call over before the framework got round to creating its
    // connection: the connection is created all the same, and is told why
    // the call ended rather than that something failed.
    Rig().run {
        bridge.onEvent(event(SipralEventKind.INCOMING_CALL, call = 911, account = ACCOUNT, message = invite("<sip:alice@example.invalid>")))
        val missed = bridge.calls.value.single().id
        bridge.onEvent(event(SipralEventKind.CALL_ENDED, call = 911))
        assertTrue(bridge.calls.value.isEmpty())
        assertEquals(TelecomDisconnect.MISSED, platform.create(missed).cause)

        val outgoing = bridge.placeCall(ACCOUNT, "sip:dave@example.invalid")
        bridge.disconnect(outgoing)
        assertEquals(TelecomDisconnect.LOCAL, platform.create(outgoing).cause)
        assertEquals(0, log.count("place $ACCOUNT"), "a call hung up before it was allowed was sent anyway")

        val pushed = bridge.pushArrived(ACCOUNT, "sip:bob@example.invalid")
        bridge.onEvent(event(SipralEventKind.ANNOUNCED_CALL_MISSING))
        assertEquals(TelecomDisconnect.MISSED, platform.create(pushed).cause)

        // Told once: the framework answers each report once, and what was
        // kept for the answer is not kept after it.
        val refused = bridge.placeCall(ACCOUNT, "sip:erin@example.invalid")
        bridge.disconnect(refused)
        bridge.connectionFailed(refused)
        assertEquals(TelecomDisconnect.ERROR, platform.create(refused).cause)
        ran++
    }

    // The application closing its stack ends every call it has: each
    // connection the framework holds is disconnected, each SIP call ended
    // and let go, each announcement forgotten -- and a connection the
    // framework creates afterwards is disconnected the moment it exists.
    Rig().run {
        bridge.onEvent(event(SipralEventKind.INCOMING_CALL, call = 912, account = ACCOUNT, message = invite("<sip:alice@example.invalid>")))
        val ringing = bridge.calls.value.single().id
        val ringingConn = platform.create(ringing)
        bridge.onEvent(event(SipralEventKind.INCOMING_CALL, call = 913, account = ACCOUNT, message = invite("<sip:bob@example.invalid>")))
        val active = bridge.calls.value.last().id
        val activeConn = platform.create(active)
        bridge.answer(active)
        bridge.onEvent(event(SipralEventKind.CALL_CONFIRMED, call = 913))
        val pushed = bridge.pushArrived(ACCOUNT, "sip:carol@example.invalid")
        val pushedConn = platform.create(pushed)
        val requested = bridge.placeCall(ACCOUNT, "sip:dave@example.invalid")

        bridge.endAll()
        assertTrue(bridge.calls.value.isEmpty(), "calls left after endAll: ${bridge.calls.value}")
        for (conn in listOf(ringingConn, activeConn, pushedConn)) {
            assertEquals(TelecomDisconnect.LOCAL, conn.cause, "connection ${conn.id} left ${conn.state}")
        }
        assertEquals(1, log.count("reject 912 486"))
        assertEquals(1, log.count("hangup 913"))
        assertEquals(1, log.count("release 912"))
        assertEquals(1, log.count("release 913"))
        assertEquals(1, log.count("forget 100"))
        assertEquals(TelecomDisconnect.LOCAL, platform.create(requested).cause)
        assertEquals(0, log.count("place $ACCOUNT"))
        ran++
    }

    // The matching rule itself.
    assertTrue(sameCaller("sip:alice@example.invalid", "sip:alice@EXAMPLE.INVALID:5060;user=phone"))
    assertTrue(sameCaller("sip:al%69ce@example.invalid", "sips:alice@example.invalid"))
    assertTrue(sameCaller("sip:bob@[2001:db8::1]", "sip:bob@[2001:DB8:0::1]:5061"))
    assertFalse(sameCaller("sip:Alice@example.invalid", "sip:alice@example.invalid"))
    assertFalse(sameCaller("sip:alice@example.invalid", "sip:alice@example.test"))
    assertFalse(sameCaller("sip:alice@example.invalid", "sip:example.invalid"))
    assertTrue(sameCaller("tel:+15550100", "TEL:+15550100"))
    assertEquals(
        CallerId("sip:carol@example.invalid", null),
        callerOf("INVITE sip:x@example.invalid SIP/2.0\r\nf: sip:carol@example.invalid;tag=9\r\n\r\n".toByteArray()),
    )
    assertEquals(
        CallerId("sip:erin@example.invalid", "Erin Q"),
        callerOf("INVITE sip:x@example.invalid SIP/2.0\r\nFrom: \"Erin Q\"\r\n <sip:erin@example.invalid>;tag=2\r\n\r\n".toByteArray()),
    )
    assertEquals(486, statusOf("SIP/2.0 486 Busy Here\r\n\r\n".toByteArray()))
    assertEquals(0, statusOf(invite("<sip:a@example.invalid>").toByteArray()))
    ran++

    return "$ran sequences against fake telecom and SIP sides (push before INVITE, the platform's hold " +
        "kept through a refused re-INVITE, answer before INVITE, a 180 once the framework shows the call and " +
        "none for a call answered, declined or refused first, " +
        "two callers out of order, INVITE before push both ways, a push past the window, the missing announcement " +
        "by name, a match no screen holds, decline crossing a match, an announced call ended elsewhere, declined as busy, busy, a call the library would not place " +
        "and why, refused, missed, " +
        "a framework that will not take the call, a late confirmation after a hang-up, a call over before its " +
        "connection existed, every call ended at once)"
}

/** An incoming [call] answered and up, its connection created: the call an
 * attended transfer starts from. */
private fun Rig.upCall(call: Long): Pair<String, FakeConnection> {
    bridge.onEvent(event(SipralEventKind.INCOMING_CALL, call = call, account = ACCOUNT, message = invite("<sip:bob@example.invalid>")))
    val id = bridge.calls.value.single { it.call == call }.id
    val connection = platform.create(id)
    bridge.answer(id)
    bridge.onEvent(event(SipralEventKind.CALL_CONFIRMED, call = call))
    return id to connection
}

/** [upCall], held while a consultation with Carol is placed from it and
 * comes up; the consultation's id, connection and SIP handle. */
private fun Rig.consulting(id: String): Triple<String, FakeConnection, Long> {
    val consultation = bridge.consult(id, CAROL)
    val connection = platform.create(consultation)
    val call = bridge.callHandleOf(consultation)
    bridge.onEvent(event(SipralEventKind.CALL_CONFIRMED, call = call))
    return Triple(consultation, connection, call)
}

private const val CAROL = "sip:carol@example.invalid"

private fun consultSequences(): String {
    var ran = 0

    // The consultation: the first call held, a second shown and placed from
    // it on the same account, tied to it; one at a time, none from a
    // consultation. Ending it takes the first call off hold.
    Rig().run {
        val (id, held) = upCall(950)
        val consultation = bridge.consult(id, CAROL)
        assertEquals(1, log.count("hold 950"))
        assertEquals("held", held.state)
        assertEquals(1, log.count("place-request $consultation $CAROL"), log.snapshot().toString())
        assertEquals(id, bridge.calls.value.single { it.id == consultation }.consulting)
        val second = platform.create(consultation)
        assertEquals(1, log.count("consult 950 $ACCOUNT $CAROL"), log.snapshot().toString())
        assertEquals(0, log.count("place $ACCOUNT"), "the consultation was placed as an unrelated call")
        val call = bridge.callHandleOf(consultation)
        bridge.onEvent(event(SipralEventKind.CALL_CONFIRMED, call = call))
        assertEquals("active", second.state)
        assertFailsWith<IllegalStateException> { bridge.consult(id, "sip:dave@example.invalid") }
        assertFailsWith<IllegalStateException> { bridge.consult(consultation, "sip:dave@example.invalid") }
        bridge.disconnect(consultation)
        assertEquals(1, log.count("hangup $call"))
        bridge.onEvent(event(SipralEventKind.CALL_ENDED, call = call))
        assertEquals(1, log.count("resume 950"), log.snapshot().toString())
        assertEquals("active", held.state, "the first call was left held")
        assertFailsWith<IllegalStateException> { bridge.transfer(id) }
        ran++
    }

    // Video is offered by the call that asked for it, not by its
    // consultation, and taken only by an answer that says so.
    Rig().run {
        val id = bridge.placeCall(ACCOUNT, "sip:bob@example.invalid", video = VideoOptions(codecs = "H264"))
        platform.create(id)
        assertEquals(1, log.count("place $ACCOUNT sip:bob@example.invalid video=H264"), log.snapshot().toString())
        bridge.onEvent(event(SipralEventKind.CALL_CONFIRMED, call = bridge.callHandleOf(id)))
        val held = bridge.callHandleOf(id)
        platform.create(bridge.consult(id, CAROL))
        assertEquals(1, log.count("consult $held $ACCOUNT $CAROL"), log.snapshot().toString())
        for ((call, video) in listOf(970L to VideoOptions(codecs = "VP8"), 971L to null)) {
            bridge.onEvent(event(SipralEventKind.INCOMING_CALL, call = call, account = ACCOUNT, message = invite("<$CAROL>")))
            val incoming = bridge.calls.value.first { it.call == call }.id
            platform.create(incoming)
            bridge.answer(incoming, video)
        }
        assertEquals(1, log.count("answer 970 video=VP8"), log.snapshot().toString())
        assertEquals(1, log.count("answer 971"), log.snapshot().toString())
        ran++
    }

    // ICE, the caller and the privacy asked for on a call go on its INVITE,
    // and on the consultation placed from it, but not its headers; a call
    // that asked for none leaves the stack's and the account's.
    Rig().run {
        val id = bridge.placeCall(
            ACCOUNT, "sip:bob@example.invalid", headers = listOf(SipralHeader("Alert-Info", "<urn:alert:service:normal>")),
            ice = SipralIce.OFFERED, iceTrickle = SipralIceTrickle.HALF, caller = "sip:+40215550100@example.invalid",
            privacy = setOf(SipralPrivacy.ID),
        )
        platform.create(id)
        val chosen = " ice=OFFERED trickle=HALF caller=sip:+40215550100@example.invalid privacy=ID"
        assertEquals(
            1,
            log.count("place $ACCOUNT sip:bob@example.invalid Alert-Info: <urn:alert:service:normal>$chosen"),
            log.snapshot().toString(),
        )
        bridge.onEvent(event(SipralEventKind.CALL_CONFIRMED, call = bridge.callHandleOf(id)))
        val held = bridge.callHandleOf(id)
        val consultation = bridge.consult(id, CAROL)
        platform.create(consultation)
        assertEquals(1, log.count("consult $held $ACCOUNT $CAROL$chosen"), log.snapshot().toString())
        val plain = bridge.placeCall(ACCOUNT, "sip:dave@example.invalid")
        platform.create(plain)
        assertEquals(1, log.count("place $ACCOUNT sip:dave@example.invalid"), log.snapshot().toString())
        ran++
    }

    // A transfer that succeeds: the party consulted hangs the consultation
    // up, the stack the first call, and nothing is taken off hold. The first
    // call leaves the framework as ended here, by the transfer.
    Rig().run {
        val (id, held) = upCall(960)
        val (consultation, _, call) = consulting(id)
        bridge.transfer(consultation)
        assertEquals(1, log.count("transfer 960 $call"))
        bridge.onEvent(event(SipralEventKind.CALL_ENDED, call = call))
        bridge.onEvent(event(SipralEventKind.TRANSFER_DONE, call = 960, transferStatus = 200))
        bridge.onEvent(event(SipralEventKind.CALL_ENDED, call = 960))
        assertEquals(0, log.count("resume 960"), "a transferred call was taken off hold: ${log.snapshot()}")
        assertEquals(TelecomDisconnect.LOCAL, held.cause)
        assertTrue(bridge.calls.value.isEmpty())
        ran++
    }

    // The consultation ends while its transfer is under way: nothing comes
    // off hold until the outcome, which fails, and then the first call does.
    Rig().run {
        val (id, held) = upCall(970)
        val (_, _, call) = consulting(id)
        bridge.transfer(id)
        assertEquals(1, log.count("transfer 970 $call"))
        bridge.onEvent(event(SipralEventKind.CALL_ENDED, call = call))
        assertEquals(0, log.count("resume 970"), "taken off hold with its transfer still under way")
        bridge.onEvent(event(SipralEventKind.TRANSFER_DONE, call = 970, transferStatus = 481))
        assertEquals(1, log.count("resume 970"), log.snapshot().toString())
        assertEquals("active", held.state)
        ran++
    }

    // A transfer refused while the consultation is up leaves both calls as
    // they were, to try again or to end the consultation.
    Rig().run {
        val (id, held) = upCall(980)
        val (consultation, _, call) = consulting(id)
        bridge.transfer(consultation)
        bridge.onEvent(event(SipralEventKind.TRANSFER_DONE, call = 980, transferStatus = 403))
        assertEquals(0, log.count("resume 980"), "taken off hold with its consultation still up")
        assertEquals("held", held.state)
        bridge.transfer(consultation)
        assertEquals(2, log.count("transfer 980 $call"))
        bridge.onEvent(event(SipralEventKind.TRANSFER_DONE, call = 980, transferStatus = 403))
        bridge.disconnect(consultation)
        bridge.onEvent(event(SipralEventKind.CALL_ENDED, call = call))
        assertEquals(1, log.count("resume 980"), log.snapshot().toString())
        ran++
    }

    // The first call ends while held: its consultation goes on as a call of
    // its own, and ending it takes nothing off hold.
    Rig().run {
        val (id, _) = upCall(990)
        val (consultation, _, call) = consulting(id)
        bridge.onEvent(event(SipralEventKind.CALL_ENDED, call = 990))
        assertEquals(null, bridge.calls.value.single().consulting)
        assertFailsWith<IllegalStateException> { bridge.transfer(consultation) }
        bridge.disconnect(consultation)
        bridge.onEvent(event(SipralEventKind.CALL_ENDED, call = call))
        assertEquals(0, log.count("resume"), log.snapshot().toString())
        ran++
    }

    return "$ran attended-transfer sequences against the fakes (consult and cancel, transferred, " +
        "the consultation ending mid-transfer, refused and retried, the first call ending first, " +
        "a call's ICE, caller and privacy carried to its consultation and its headers not)"
}

// The real thing, with only the telecom framework faked

/** Wait for [condition]; on timeout report what every fake was asked,
 * which shows where the sequence stopped. */
private suspend fun Log.waitFor(what: String, condition: () -> Boolean) {
    try {
        withTimeout(15_000) {
            while (!condition()) {
                delay(20)
            }
        }
    } catch (timeout: Exception) {
        throw AssertionError("timed out waiting for $what; the fakes were asked: ${snapshot()}", timeout)
    }
}

private suspend fun overLoopback(): String {
    val caller = SipralClient.open(audio = SipralAudioMode.Application, bindHost = "127.0.0.1")
    val callee = SipralClient.open(audio = SipralAudioMode.Application, bindHost = "127.0.0.1")
    val scope = CoroutineScope(SupervisorJob() + Dispatchers.Default)
    try {
        val alice = caller.addAccount(aor = "sip:alice@example.invalid", registrarAddress = callee.bindAddress)
        val bob = callee.addAccount(aor = "sip:bob@example.invalid", registrarAddress = caller.bindAddress)

        val log = Log()
        val platform = FakePlatform(log)
        val sip = IdiomaticSipCalls(callee, listOf(bob), mediaHost = "127.0.0.1")
        val bridge = TelecomBridge(platform, sip)
        platform.bridge = bridge
        bridge.collect(scope, callee.events)

        // A push for a call that will be declined before it arrives: the
        // library forgets the announcement, and nothing is left behind.
        val declined = bridge.pushArrived(bob.handle, "sip:carol@example.invalid")
        val declinedConn = platform.create(declined)
        bridge.reject(declined)
        assertEquals(TelecomDisconnect.REJECTED, declinedConn.cause)
        assertEquals(1, log.count("report"))

        // The push, then the INVITE it announced.
        val id = bridge.pushArrived(bob.handle, "sip:alice@example.invalid", "Alice")
        assertEquals(0L, bridge.callHandleOf(id), "the announce said the INVITE had already arrived")
        val conn = platform.create(id)
        // undispatched: subscribed before the INVITE goes, so the 180 cannot be missed
        val ringing = scope.async(start = CoroutineStart.UNDISPATCHED) {
            withTimeout(15_000) {
                caller.events.first {
                    it.kind == SipralEventKind.CALL_PROGRESS.value.toLong() && it.payload.call.statusCode == 180L
                }
            }
        }
        val placed = caller.placeCall(alice, target = "sip:bob@example.invalid")
        log.waitFor("the INVITE to be matched to the push") { bridge.callHandleOf(id) != 0L }
        assertEquals(2, log.count("report"), "the matched INVITE was reported as a second call: ${log.snapshot()}")
        assertEquals(placed.handle, ringing.await().call, "the 180 was not for the call placed")

        bridge.answer(id)
        placed.waitConfirmed(15_000)
        log.waitFor("the connection to go active") { conn.state == "active" }

        // Held and active again at once, as the framework requires; the far
        // end follows when the re-INVITE reaches it.
        bridge.hold(id)
        assertEquals("held", conn.state)
        log.waitFor("the caller to see itself held") { placed.holdState.second }
        bridge.unhold(id)
        assertEquals("active", conn.state)
        log.waitFor("the caller to see itself resumed") { !placed.holdState.second }

        placed.hold()
        log.waitFor("the far end's hold to reach the connection") { conn.farEndHolding }
        placed.resume()
        log.waitFor("the far end's resume to reach the connection") { !conn.farEndHolding }

        // undispatched: subscribed before the digit is sent
        val digit = scope.async(start = CoroutineStart.UNDISPATCHED) { withTimeout(15_000) { placed.digits.first() } }
        bridge.playDtmf(id, '7')
        digit.await()

        bridge.disconnect(id)
        assertEquals(TelecomDisconnect.LOCAL, conn.cause)
        placed.waitEnded(15_000)
        log.waitFor("the bridge to let the call go") { bridge.calls.value.isEmpty() }
        assertNotEquals(0, log.count("conn $id active"))
        assertEquals(1, log.count("conn $id disconnected"))
        placed.close()

        // An outgoing call's headers reach the far end on its INVITE.
        val invited = scope.async(start = CoroutineStart.UNDISPATCHED) {
            withTimeout(15_000) { caller.events.first { it.kind == SipralEventKind.INCOMING_CALL.value.toLong() } }
        }
        val outgoing = bridge.placeCall(bob.handle, "sip:alice@example.invalid", listOf(SipralHeader("X-Line", "7")))
        platform.create(outgoing)
        val invite = invited.await()
        val text = invite.message?.decodeToString().orEmpty()
        assertTrue(text.contains("\r\nX-Line: 7\r\n"), "the INVITE lost its header: $text")
        caller.rejectCall(invite)
        log.waitFor("the refused call to be let go") { bridge.calls.value.isEmpty() }

        return "over loopback, a push announced and its INVITE matched to the same screen, rung, answered, " +
            "held and resumed from each end, a digit sent, hung up and let go; a call placed with a header on its INVITE"
    } finally {
        scope.cancel()
        try {
            caller.close()
        } catch (_: Exception) {
        }
        try {
            callee.close()
        } catch (_: Exception) {
        }
    }
}
