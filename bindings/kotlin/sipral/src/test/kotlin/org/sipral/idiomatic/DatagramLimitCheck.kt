// SPDX-License-Identifier: AGPL-3.0-only OR LicenseRef-Sipral-Commercial
// Copyright (c) 2026 Sipral
//
// RFC 3261 §18.1.1 through org.sipral.idiomatic, the counterpart of
// bindings/python/tests/test_datagram_limit.py: a call whose answer to a
// challenge is too large for a datagram. The loopback PBX challenges every
// INVITE over UDP with a 401 whose nonce pushes the answer past 1300 bytes,
// and optionally listens on TCP, answering the credentialed INVITE with
// 486. With the listener the client opens the connection and carries on;
// without it, or with `streamFallback = false`, the call ends at once with
// 513 naming the limit. Run by IdiomaticCheck.kt's main, under -Xcheck:jni.

package org.sipral.idiomatic

import java.net.BindException
import java.net.DatagramPacket
import java.net.DatagramSocket
import java.net.InetAddress
import java.net.ServerSocket
import java.net.Socket
import java.net.SocketTimeoutException
import java.util.Collections
import kotlinx.coroutines.CoroutineStart
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.async
import kotlinx.coroutines.awaitAll
import kotlinx.coroutines.coroutineScope
import kotlinx.coroutines.delay
import kotlinx.coroutines.flow.first
import kotlinx.coroutines.withTimeout
import kotlin.test.assertEquals
import kotlin.test.assertNotNull
import kotlin.test.assertTrue
import org.sipral.SipralCallEndReason
import org.sipral.SipralEvent
import org.sipral.SipralEventKind
import org.sipral.SipralException
import org.sipral.SipralHeader
import org.sipral.SipralLink
import org.sipral.SipralSrtp
import org.sipral.SipralStatus
import org.sipral.SipralTransportError

/** RFC 3261 §7.3.3 compact names for the fields this PBX reads: an
 * oversized request is compacted before being measured, and a server
 * reads either form. */
private val compactNames = mapOf("via" to "v", "from" to "f", "to" to "t", "call-id" to "i", "content-length" to "l")

private fun header(name: String, message: String): String? {
    val names = setOf(name.lowercase(), compactNames[name.lowercase()] ?: name.lowercase())
    return message.split("\r\n")
        .firstOrNull { it.contains(':') && it.substringBefore(':').trim().lowercase() in names }
        ?.substringAfter(':')?.trim()
}

private fun response(request: String, status: String, extra: String = ""): ByteArray {
    val lines = mutableListOf("SIP/2.0 $status")
    for (name in listOf("Via", "From", "To", "Call-ID", "CSeq")) {
        var value = header(name, request) ?: ""
        if (name == "To" && !value.contains(";tag=")) {
            value += ";tag=pbx"
        }
        lines += "$name: $value"
    }
    return (lines.joinToString("\r\n") + "\r\n" + extra + "Content-Length: 0\r\n\r\n").toByteArray(Charsets.UTF_8)
}

/** The 200 that answers [request], an INVITE, with audio at [address]'s host. */
private fun answered(request: String, address: String): ByteArray {
    val host = address.substringBefore(':')
    val sdp = "v=0\r\no=- 1 1 IN IP4 $host\r\ns=-\r\nc=IN IP4 $host\r\nt=0 0\r\nm=audio 9 RTP/AVP 0\r\n"
    val described = "Contact: <sip:$address>\r\nContent-Type: application/sdp\r\nContent-Length: ${sdp.length}\r\n\r\n$sdp"
    return String(response(request, "200 OK"), Charsets.UTF_8)
        .replace("Content-Length: 0\r\n\r\n", described).toByteArray(Charsets.UTF_8)
}

/** A PBX challenging INVITEs over UDP, with a TCP listener when [tcp]: on
 * the same port, or with [apart] on its own (UDP 5060, TCP 5160). Over TCP
 * it is busy, or with [takes] takes the call. */
private class ChallengingPbx(tcp: Boolean, apart: Boolean = false, private val takes: Boolean = false) : AutoCloseable {
    private val listener: ServerSocket?
    private val udp: DatagramSocket

    init {
        val here = InetAddress.getByName("127.0.0.1")
        // the port one was given may be taken for the other
        val (first, second) = generateSequence {
            val datagrams = DatagramSocket(0, here).apply { soTimeout = 50 }
            try {
                datagrams to if (tcp) ServerSocket(if (apart) 0 else datagrams.localPort, 8, here).apply { soTimeout = 50 } else null
            } catch (_: BindException) {
                datagrams.close()
                null to null
            }
        }.first { it.first != null }
        udp = first!!
        listener = second
    }

    @Volatile private var stopped = false
    val address = "127.0.0.1:${udp.localPort}"
    val tcpAddress: String? = listener?.let { "127.0.0.1:${it.localPort}" }
    private val tcpHeads: MutableList<String> = Collections.synchronizedList(ArrayList())
    private val udpAnswered: MutableList<Pair<String, Int>> = Collections.synchronizedList(ArrayList())

    // Read as copies taken under each list's lock: the server's threads add
    // to them while a check iterates, and iterating a synchronized list
    // without its lock throws ConcurrentModificationException when they meet.
    val overTcp: List<String> get() = synchronized(tcpHeads) { tcpHeads.toList() }

    /** Every INVITE carrying credentials that arrived over UDP, and its size. */
    val answeredOverUdp: List<Pair<String, Int>> get() = synchronized(udpAnswered) { udpAnswered.toList() }
    @Volatile var connections = 0
    /** How many of those connections the client closed. */
    @Volatile var closedByTheClient = 0
    @Volatile private var open: Socket? = null

    /** Close the last connection, as a network that goes away does. */
    fun cut() {
        open?.close()
    }

    init {
        Thread(::serveUdp, "pbx-udp").apply { isDaemon = true; start() }
        if (listener != null) {
            Thread(::accept, "pbx-tcp").apply { isDaemon = true; start() }
        }
    }

    private fun serveUdp() {
        val nonce = "n".repeat(700)
        val buffer = ByteArray(65536)
        while (!stopped) {
            val packet = DatagramPacket(buffer, buffer.size)
            try {
                udp.receive(packet)
            } catch (_: SocketTimeoutException) {
                continue
            } catch (_: Exception) {
                return
            }
            val message = String(packet.data, 0, packet.length, Charsets.UTF_8)
            if (message.startsWith("INVITE ") && header("Authorization", message) == null) {
                val challenge = "WWW-Authenticate: Digest realm=\"asterisk\", nonce=\"$nonce\", qop=\"auth\"\r\n"
                val out = response(message, "401 Unauthorized", challenge)
                udp.send(DatagramPacket(out, out.size, packet.socketAddress))
            } else if (message.startsWith("INVITE ")) {
                udpAnswered += message to packet.length
                val out = response(message, "486 Busy Here")
                udp.send(DatagramPacket(out, out.size, packet.socketAddress))
            }
        }
    }

    private fun accept() {
        while (!stopped) {
            val socket = try {
                listener!!.accept()
            } catch (_: SocketTimeoutException) {
                continue
            } catch (_: Exception) {
                return
            }
            connections += 1
            open = socket
            Thread({ serve(socket) }, "pbx-tcp-conn").apply { isDaemon = true; start() }
        }
    }

    private fun serve(socket: Socket) {
        socket.use {
            val input = it.getInputStream()
            val buffer = ByteArray(65536)
            var held = ""
            while (!stopped) {
                val read = try {
                    input.read(buffer)
                } catch (_: Exception) {
                    -1
                }
                if (read < 0) {
                    closedByTheClient += 1
                    return
                }
                held += String(buffer, 0, read, Charsets.UTF_8)
                while (true) {
                    val end = held.indexOf("\r\n\r\n")
                    if (end < 0) break
                    val head = held.substring(0, end) + "\r\n"
                    val length = header("Content-Length", head)?.toInt() ?: 0
                    if (held.length < end + 4 + length) break
                    held = held.substring(end + 4 + length)
                    tcpHeads += head
                    if (head.startsWith("INVITE ")) {
                        it.getOutputStream().write(if (takes) answered(head, address) else response(head, "486 Busy Here"))
                    } else if (head.startsWith("BYE ")) {
                        it.getOutputStream().write(response(head, "200 OK"))
                    }
                }
            }
        }
    }

    override fun close() {
        stopped = true
        listener?.close()
        udp.close()
    }
}

/** Every event [client] raised from [place] until the call ended. */
private suspend fun untilTheEnd(client: SipralClient, place: () -> Unit): List<SipralEvent> =
    withTimeout(8_000) {
        coroutineScope {
            val seen = Collections.synchronizedList(ArrayList<SipralEvent>())
            val ended = async(start = CoroutineStart.UNDISPATCHED) {
                client.events.first {
                    seen += it
                    it.kind == SipralEventKind.CALL_ENDED.value.toLong()
                }
            }
            place()
            ended.await()
            seen.toList()
        }
    }

private fun place(client: SipralClient, pbx: ChallengingPbx) {
    val account = client.addAccount(
        aor = "sip:alice@example.com",
        registrarAddress = pbx.address,
        authUser = "alice",
        authPassword = "open sesame",
        security = SipralAccountSecurity(
            srtp = SipralSrtp.OFFERED,
            srtpSuites = listOf("AEAD_AES_256_GCM", "AES_CM_128_HMAC_SHA1_80"),
        ),
    )
    client.placeCall(account, "sip:bob@example.com")
}

private suspend fun aPbxListeningOnTcpGetsTheAnswerOverAConnectionTheClientOpened(): String {
    ChallengingPbx(tcp = true).use { pbx ->
        SipralClient.open(audio = SipralAudioMode.Application, bindHost = "127.0.0.1").use { client ->
            val seen = untilTheEnd(client) { place(client, pbx) }
            val wanted = seen.mapNotNull { transportWantedOf(it) }
            assertEquals(1, wanted.size)
            assertEquals(pbx.address, wanted[0].destination)
            assertTrue(wanted[0].requestBytes > 1300, "${wanted[0].requestBytes}")
            assertEquals(1300L, wanted[0].limitBytes)
            val ended = seen.last().payload.call
            assertEquals(486L, ended.statusCode, "the PBX's own answer, over the connection")
            assertEquals(SipralCallEndReason.REFUSED.value.toLong(), ended.endReason)
            assertEquals(1, pbx.connections)
            val invites = pbx.overTcp.filter { it.startsWith("INVITE ") }
            assertEquals(1, invites.size)
            assertNotNull(header("Authorization", invites[0]))
            assertTrue(header("Via", invites[0])?.startsWith("SIP/2.0/TCP ") == true)
            // the dialog continues on the connection: the 486 is acknowledged there
            // (RFC 3261 §17.1.1.3)
            repeat(100) {
                if (pbx.overTcp.none { it.startsWith("ACK ") }) delay(20)
            }
            assertTrue(pbx.overTcp.any { it.startsWith("ACK ") }, "${pbx.overTcp}")
        }
    }
    return "a challenged call over the datagram limit goes on a connection the client opened"
}

private suspend fun aPbxOnUdpAloneEndsTheCallAtOnceWithTheLimitNamed(): String {
    ChallengingPbx(tcp = false).use { pbx ->
        SipralClient.open(audio = SipralAudioMode.Application, bindHost = "127.0.0.1").use { client ->
            val started = System.currentTimeMillis()
            val seen = untilTheEnd(client) { place(client, pbx) }
            assertTrue(System.currentTimeMillis() - started < 5_000, "ended by the refusal, not by the wait")
            val lost = seen.mapNotNull { transportFailedOf(it) }
            assertEquals(SipralTransportError.CONNECTION_REFUSED.value.toLong(), lost.firstOrNull()?.error)
            // where the connection was going and what happened, for a log
            val detail = lost.firstOrNull()?.detail ?: ""
            assertTrue(detail.startsWith("TCP to ${pbx.address} refused"), detail)
            val ended = seen.last().payload.call
            assertEquals(SipralCallEndReason.UNREACHABLE.value.toLong(), ended.endReason)
            assertEquals(513L, ended.statusCode)
            assertEquals(513L, ended.causeSip)
            val text = ended.causeText?.toString(Charsets.UTF_8) ?: ""
            assertTrue(text.contains("1300-byte") && text.contains("18.1.1"), text)
        }
    }
    return "one with no stream to go on ends at once with the limit named"
}

/** A deliberate deviation from §18.1.1: no stream is available, and the
 * client was told the server accepts a large request over UDP. */
private suspend fun aPbxOnUdpAloneTakesTheRequestOverUdpUpToTheClientsLimit(): String {
    ChallengingPbx(tcp = false).use { pbx ->
        SipralClient.open(
            audio = SipralAudioMode.Application, bindHost = "127.0.0.1", pathMtu = 1500, datagramWithoutStreamBytes = 4000,
        ).use { client ->
            val seen = untilTheEnd(client) { place(client, pbx) }
            assertEquals(486L, seen.last().payload.call.statusCode, "the PBX's own answer, over UDP")
            val (invite, bytes) = pbx.answeredOverUdp.single()
            assertNotNull(header("Authorization", invite))
            assertTrue(bytes > 1300, "$bytes")
            val diagnostics = client.diagnosticsJson()
            assertTrue(diagnostics.contains("transport.kept.datagram"))
            // compacted first, and still over the limit
            assertTrue(diagnostics.contains("transport.compacted.size"))
        }
    }
    for ((options, what) in listOf(
        { SipralClient.open(audio = SipralAudioMode.Application, datagramWithoutStreamBytes = 65508) } to "past one datagram",
        { SipralClient.open(audio = SipralAudioMode.Application, pathMtu = 575) } to "under the IPv4 floor",
    )) {
        val refused = runCatching { options().close() }.exceptionOrNull()
        assertEquals(SipralStatus.INVALID_ARGUMENT, (refused as? SipralException)?.status, what)
    }
    return "one whose PBX takes UDP alone goes over UDP up to the client's limit"
}

private suspend fun aPbxTakingTcpOnAnotherPortIsReachedAtTheStreamServer(): String {
    ChallengingPbx(tcp = true, apart = true).use { pbx ->
        SipralClient.open(audio = SipralAudioMode.Application, bindHost = "127.0.0.1", streamServer = pbx.tcpAddress)
            .use { client ->
                val seen = untilTheEnd(client) { place(client, pbx) }
                assertEquals(486L, seen.last().payload.call.statusCode, "answered over the connection")
                assertEquals(1, pbx.connections)
                val invites = pbx.overTcp.filter { it.startsWith("INVITE ") }
                assertEquals(1, invites.size)
                assertNotNull(header("Authorization", invites[0]))
            }
    }
    return "one whose PBX takes TCP on another port reaches it at the stream server"
}

private suspend fun aClientToldToOpenNoStreamEndsTheCallWithoutTrying(): String {
    ChallengingPbx(tcp = true).use { pbx ->
        SipralClient.open(audio = SipralAudioMode.Application, bindHost = "127.0.0.1", streamFallback = false)
            .use { client ->
                val seen = untilTheEnd(client) { place(client, pbx) }
                assertEquals(513L, seen.last().payload.call.statusCode)
                assertEquals(0, pbx.connections, "nothing was opened")
                assertEquals(
                    "TCP to ${pbx.address} not tried: streamFallback is off",
                    seen.firstNotNullOfOrNull { transportFailedOf(it) }?.detail,
                )
            }
    }
    return "and so does one told to open none"
}

// RFC 5626 §4.4.1: the stack retires a stream that stopped answering
// keep-alives (TRANSPORT_FAILED); the socket is this layer's, and left
// open it would stand in for the next connection the stack asks for
private suspend fun aConnectionTheStackLetGoOfIsClosedHereToo(): String {
    ChallengingPbx(tcp = true).use { pbx ->
        SipralClient.open(audio = SipralAudioMode.Application, bindHost = "127.0.0.1").use { client ->
            untilTheEnd(client) { place(client, pbx) }
            assertEquals(1, pbx.connections)
            assertEquals(0, pbx.closedByTheClient, "the connection outlives the call")
            // the only connection opened has the last id handed out
            client.noteStreamLetGo(client.nextLink.get() - 1)
            repeat(150) {
                if (pbx.closedByTheClient == 0) delay(20)
            }
            assertEquals(1, pbx.closedByTheClient, "the connection was let go of")
        }
    }
    return "and a connection the stack let go of is closed here too"
}

// The stack holds only what it retries itself: a first INVITE that is too
// large is refused, and placed again here once the connection is there.
private suspend fun aCallTooLargeFromTheStartWaitsForItsConnection(): String {
    val padding = listOf(SipralHeader("X-Padding", "p".repeat(1_300)))
    for (tcp in listOf(true, false)) {
        ChallengingPbx(tcp).use { pbx ->
            SipralClient.open(audio = SipralAudioMode.Application, bindHost = "127.0.0.1").use { client ->
                val account = client.addAccount(aor = "sip:alice@example.com", registrarAddress = pbx.address)
                fun place() = client.placeCall(account, "sip:bob@example.com", headers = padding)
                if (tcp) {
                    assertEquals(486L, untilTheEnd(client) { place() }.last().payload.call.statusCode)
                    assertEquals(1, pbx.overTcp.count { it.startsWith("INVITE ") })
                } else {
                    val refused = runCatching { place() }.exceptionOrNull()
                    assertEquals(SipralStatus.NOT_SENT, (refused as? SipralException)?.status)
                }
            }
        }
    }
    return "one too large from the start is placed once its connection is open"
}

/** The first connection replaced because the [network] changed, or lost. */
private suspend fun aCallOutlivesTheConnectionItWasPlacedOver(network: Boolean): String {
    ChallengingPbx(tcp = true, takes = true).use { pbx ->
        SipralClient.open(audio = SipralAudioMode.Application, bindHost = "127.0.0.1").use { client ->
            suspend fun until(what: String, happened: () -> Boolean) {
                repeat(500) {
                    if (happened()) return
                    delay(20)
                }
                assertTrue(happened(), "$what: ${pbx.overTcp.map { it.lineSequence().first() }}")
            }
            fun asked(method: String) = pbx.overTcp.count { it.startsWith("$method ") }
            val account = client.addAccount(aor = "sip:alice@example.com", registrarAddress = pbx.address)
            val call = client.placeCall(
                account, "sip:bob@example.com", headers = listOf(SipralHeader("X-Padding", "p".repeat(1_300))),
            )
            until("the call is up") { asked("ACK") == 1 && call.media != null }

            suspend fun cut() = withTimeout(10_000) {
                val gone = async(start = CoroutineStart.UNDISPATCHED) { client.events.first { transportFailedOf(it) != null } }
                pbx.cut()
                gone.await()
            }
            if (network) {
                val elsewhere = hostAddress() ?: return "no other address to move a call's connection to"
                client.networkChanged(SipralNetwork(SipralLink.WIFI, elsewhere, "another"))
            } else {
                // the stack ends a call whose connection goes while its INVITE
                // still waits for another 2xx, 64*T1 (RFC 6026 §8.4)
                delay(33_000)
                cut()
                until("another is opened for the call") { pbx.connections == 2 }
                // and one that is not, by the request that wants it
                delay(200)
                cut()
            }
            call.moveMedia()
            until("the offer is answered") { asked("INVITE") == 2 && asked("ACK") == 2 }
            assertEquals(if (network) 2 else 3, pbx.connections)
            call.hangup()
            until("the goodbye arrives") { asked("BYE") == 1 }
            assertEquals(1, pbx.overTcp.mapNotNull { header("Call-ID", it) }.toSet().size)
        }
    }
    return "its call goes on over the next connection when " + if (network) "the network changes" else "that one is lost"
}

internal suspend fun datagramLimitChecks(): String = coroutineScope {
    val long = listOf(true, false).map { async(Dispatchers.IO) { aCallOutlivesTheConnectionItWasPlacedOver(it) } }
    listOf(
        aCallTooLargeFromTheStartWaitsForItsConnection(),
        aPbxListeningOnTcpGetsTheAnswerOverAConnectionTheClientOpened(),
        aPbxOnUdpAloneEndsTheCallAtOnceWithTheLimitNamed(),
        aPbxOnUdpAloneTakesTheRequestOverUdpUpToTheClientsLimit(),
        aPbxTakingTcpOnAnotherPortIsReachedAtTheStreamServer(),
        aClientToldToOpenNoStreamEndsTheCallWithoutTrying(),
        aConnectionTheStackLetGoOfIsClosedHereToo(),
        *long.awaitAll().toTypedArray(),
    ).joinToString(", ")
}
