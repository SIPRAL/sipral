// SPDX-License-Identifier: AGPL-3.0-only OR LicenseRef-Sipral-Commercial
// Copyright (c) 2026 Sipral
//
// Video over a path of its own through org.sipral.idiomatic: under ICE and
// DTLS-SRTP, under ICE alone, behind STUN and with a TURN relay over UDP and
// over TCP, its path lost and found again, a restart where a call without ICE
// moves, and clients closed while pictures flow. NatCheck.kt's servers, on an
// address of this machine that is not loopback. Run by IdiomaticCheck.kt's
// main under -Xcheck:jni.

package org.sipral.idiomatic

import java.nio.ByteBuffer
import kotlin.test.assertEquals
import kotlin.test.assertNotEquals
import kotlin.test.assertNull
import kotlin.test.assertSame
import kotlin.test.assertTrue
import kotlinx.coroutines.CoroutineScope
import kotlinx.coroutines.coroutineScope
import org.sipral.SipralEventKind
import org.sipral.SipralIce
import org.sipral.SipralSrtp
import org.sipral.SipralTransport
import org.sipral.SipralVideoChange

private val GIVEN_BACK = byteArrayOf(0, 0, 0, 0)

/** Two clients on [host], and calls between them. */
private class Lines(
    host: String,
    ice: SipralIce? = null,
    security: SipralAccountSecurity = SipralAccountSecurity(),
    stun: String? = null,
    turn: SipralTurnServer? = null,
) : AutoCloseable {
    // two lines with candidates do not fit the 1300 octets of an unknown path
    private fun open(host: String, ice: SipralIce?, stun: String?, turn: SipralTurnServer?) = SipralClient.open(
        audio = SipralAudioMode.Application, bindHost = host, ice = ice, codecs = "PCMU", stunServer = stun,
        turn = turn, pathMtu = 9000,
    )

    val alice = open(host, ice, stun, turn)
    val bob = open(host, ice, stun, null)
    private val toBob =
        alice.addAccount(aor = "sip:alice@example.invalid", registrarAddress = bob.bindAddress, security = security)

    init {
        bob.addAccount(aor = "sip:bob@example.invalid", registrarAddress = alice.bindAddress, security = security)
    }

    /** A call with video, its keys and its path in place at both ends. */
    suspend fun call(scope: CoroutineScope): Pair<End, End> {
        val (placed, incoming) = bob.events.awaitNext(SipralEventKind.INCOMING_CALL, timeoutMs = 15_000) {
            alice.placeCall(toBob, target = "sip:bob@${bob.bindAddress}", video = VideoOptions())
        }
        val a = End(placed, scope)
        assertTrue(bob.offersVideo(incoming.call))
        val b = End(bob.answerCall(incoming, video = VideoOptions()), scope)
        started(a, b)
        return a to b
    }

    override fun close() {
        alice.close()
        bob.close()
    }
}

private suspend fun started(a: End, b: End) {
    a.wanted.set(0)
    b.wanted.set(0)
    a.expect(SipralVideoChange.STARTED)
    b.expect(SipralVideoChange.STARTED)
    until("both may send") { a.video.info().sending == 1L && b.video.info().sending == 1L }
    until("and are asked for a keyframe") { a.wanted.get() > 0 && b.wanted.get() > 0 }
}

/** Keys of its own without ICE: such a video moves, its keys with it. */
private suspend fun keysAloneMoveWithTheCall(host: String): String = coroutineScope {
    Lines(host, security = SipralAccountSecurity(srtp = SipralSrtp.DTLS)).use { line ->
        val (a, b) = line.call(this)
        assertEquals(1L, a.video.info().encrypted)
        carries(a, b)
        a.call.waitConfirmed()
        until("the audio runs") { a.call.media != null }
        val before = a.video.localAddress
        a.call.moveMedia(host)
        a.expect(SipralVideoChange.CHANGED)
        b.expect(SipralVideoChange.CHANGED)
        carries(a, b)
        carries(b, a)
        assertNotEquals(before, a.video.localAddress)
        a.stop()
        b.stop()
    }
    "keyed by a handshake alone and moved"
}

/** The pictures' own path is cut by having Bob's video read elsewhere, for
 * [meanwhile], then found again by a restart. */
private suspend fun aLostPathIsFoundAgain(host: String, meanwhile: suspend () -> Unit): String = coroutineScope {
    Lines(host, security = SipralAccountSecurity(webrtc = true)).use { line ->
        val (a, b) = line.call(this)
        assertEquals(1L, a.video.info().encrypted)
        carries(a, b)
        carries(b, a)
        val kept = a.video
        val own = line.bob.videoAt(portOf(b))!!
        val away = line.bob.openVideo(host, 0)
        b.video.moveTo(away)
        // consent runs out after thirty seconds (RFC 7675 §5.1)
        meanwhile()
        a.expect(SipralVideoChange.FAILED, 60_000)
        b.expect(SipralVideoChange.FAILED, 60_000)
        assertSame(kept, a.call.video, "a lost path is not the end of the video")
        assertEquals(VideoSent.NOT_SENDING, a.video.sendFrame(ByteBuffer.wrap(picture(500, 0x90))))
        b.video.moveTo(own)
        a.wanted.set(0)
        b.wanted.set(0)
        a.call.restartIce()
        a.expect(SipralVideoChange.PATH_FOUND)
        b.expect(SipralVideoChange.PATH_FOUND)
        until("both are asked for a keyframe on the new path") { a.wanted.get() > 0 && b.wanted.get() > 0 }
        carries(a, b)
        carries(b, a)
        assertTrue(a.changes.isEmpty() && b.changes.isEmpty(), "${a.changes} ${b.changes}")

        // taken out, and added by the other end
        a.call.removeVideo()
        a.expect(SipralVideoChange.ENDED)
        b.expect(SipralVideoChange.ENDED)
        assertNull(a.call.video)
        until("its sockets are let go of") { line.bob.videoAt(own.port) == null }
        b.call.addVideo()
        a.expect(SipralVideoChange.OFFERED)
        b.expect(SipralVideoChange.REFUSED)
        a.call.addVideo()
        started(a, b)
        carries(a, b)
        carries(b, a)
        a.stop()
        b.stop()
    }
    "on a path of its own, lost and found again"
}

private fun portOf(end: End): Int = parseHostPort(end.video.localAddress).port

/** ICE without DTLS, both behind STUN: a restart finds the paths again from
 * the same sockets, and a call that moves finds them from new ones. */
private suspend fun iceAloneRestartsAndMoves(host: String): String = coroutineScope {
    FakeStunServer(host, publicHost = host).use { stun ->
        stun.open = true
        Lines(host, ice = SipralIce.REQUIRED, stun = stun.address).use { line ->
            val (a, b) = line.call(this)
            assertEquals(0L, a.video.info().encrypted)
            val port = portOf(a)
            assertTrue(stun.requests.toList().any { it.from == "$host:$port" }, "the video's socket was never mapped")
            carries(a, b)
            carries(b, a)
            a.call.waitConfirmed()
            until("the audio runs") { a.call.media != null }
            line.alice.events.awaitNext(SipralEventKind.MEDIA_PATH_CHOSEN, timeoutMs = 15_000) { a.call.restartIce() }
            assertEquals(port, portOf(a))
            carries(a, b)
            carries(b, a)
            line.alice.events.awaitNext(SipralEventKind.MEDIA_PATH_CHOSEN, timeoutMs = 15_000) { a.call.moveMedia(host) }
            until("the video took up its new sockets") { portOf(a) != port }
            a.expect(SipralVideoChange.CHANGED)
            b.expect(SipralVideoChange.CHANGED)
            until("and let go of the old ones") { line.alice.videoAt(port) == null }
            carries(a, b)
            carries(b, a)
            val had = b.video.statistics()
            assertTrue(had.framesReceived >= 9 && had.packetsReceived > had.framesReceived, "$had")
            assertEquals(0L, had.packetsLost)
            assertTrue(a.changes.isEmpty() && b.changes.isEmpty(), "${a.changes} ${b.changes}")

            // closed with a picture half sent: the video ends with its call, and the last figures stay
            val over = b.video
            val last = portOf(a)
            a.video.sendFrame(ByteBuffer.wrap(picture(100_000, 0x91)))
            line.alice.close()
            b.call.waitEnded()
            until("the far end's video ends") {
                over.sendFrame(ByteBuffer.wrap(picture(500, 0x90))) == VideoSent.NOT_SENDING
            }
            assertEquals(had.framesReceived, over.statistics().framesReceived)
            assertNull(line.alice.videoAt(last))
            a.stop()
            b.stop()
        }
    }
    "under ICE alone, restarted and moved"
}

/** The relay a video's socket holds is asked for before its call is offered,
 * given back when the call moves, under the nonce the server asks for then,
 * and when it ends, over UDP and over a connection. */
private suspend fun aRelayIsTakenAndGivenBack(host: String): String = coroutineScope {
    val password = "turn-secret-${System.nanoTime() % 1_000_000}"
    val credential = "alice-turn" to password
    val fresh = "fedcba9876543210"
    FakeStunServer(host, credential = credential, nextNonce = fresh).use { stun ->
        stun.open = true
        val turn = SipralTurnServer(stun.address, credential.first, password)
        Lines(host, security = SipralAccountSecurity(webrtc = true), stun = stun.address, turn = turn).use { line ->
            val (a, b) = line.call(this)
            fun givenBack(from: String) = stun.asked(0x0004, from).filter { it.attributes[0x000D].contentEquals(GIVEN_BACK) }
            val left = a.video.localAddress
            assertTrue(stun.asked(0x0003, left).isNotEmpty(), "no relay for the video")
            carries(a, b)
            a.call.waitConfirmed()
            until("the audio runs") { a.call.media != null }
            line.alice.events.awaitNext(SipralEventKind.MEDIA_PATH_CHOSEN, timeoutMs = 15_000) { a.call.moveMedia(host) }
            until("the video took up its new sockets") { a.video.localAddress != left }
            until("the relay it left is given back under the new nonce") {
                givenBack(left).any { it.attributes[0x0015].contentEquals(fresh.toByteArray()) }
            }
            carries(a, b)
            val from = a.video.localAddress
            assertTrue(stun.asked(0x0003, from).isNotEmpty() && stun.asked(0x0004, from).isEmpty(), "no relay on the new ones")
            line.alice.close()
            until("the video's relay is given back") { givenBack(from).isNotEmpty() }
            a.stop()
            b.stop()
        }
        FakeTurnOverStream(credential).use { server ->
            val streamed = SipralTurnServer(server.address, credential.first, password, transport = SipralTransport.TCP)
            Lines(host, security = SipralAccountSecurity(webrtc = true), stun = stun.address, turn = streamed).use { line ->
                val (a, b) = line.call(this)
                assertEquals(listOf(1, 2), server.allocations.sorted(), "a connection for the audio, one for the video")
                carries(a, b)
                a.stop()
                until("both relays are given back, each on its own") {
                    server.refreshes.filter { it.second.contentEquals(GIVEN_BACK) }.map { it.first }.toSet() == setOf(1, 2)
                }
                until("and the connections closed") { server.closed.toSet() == setOf(1, 2) }
                b.stop()
            }
        }
    }
    "with a relay taken and given back"
}

/** Everything above, for IdiomaticCheck.kt's main. */
internal suspend fun videoPathChecks(): String {
    val host = hostAddress() ?: error("no interface but loopback: ICE has no host candidate to check with")
    var others = ""
    val found = aLostPathIsFoundAgain(host) {
        others = iceAloneRestartsAndMoves(host) + ", " + aRelayIsTakenAndGivenBack(host)
    }
    return "video ${keysAloneMoveWithTheCall(host)}, $found, $others"
}
