// SPDX-License-Identifier: AGPL-3.0-only OR LicenseRef-Sipral-Commercial
// Copyright (c) 2026 Sipral
//
// The React Native module's logic with no React Native in it: one
// SipralClient, its accounts and calls kept by the handle JavaScript uses,
// and every event flattened into the spec's NativeEvent map. SipralModule
// hands this to the bridge; scripts/check.sh runs it on a JVM over two real
// stacks.

package org.sipral.reactnative.core

import java.util.concurrent.ConcurrentHashMap
import kotlinx.coroutines.CoroutineScope
import kotlinx.coroutines.CoroutineStart
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.SupervisorJob
import kotlinx.coroutines.Job
import kotlinx.coroutines.cancel
import kotlinx.coroutines.flow.onSubscription
import kotlinx.coroutines.launch
import org.sipral.Sipral
import org.sipral.SipralAudioActivation
import org.sipral.SipralAudioDirection
import org.sipral.SipralCallEndReason
import org.sipral.SipralCallState
import org.sipral.SipralDirection
import org.sipral.SipralEvent
import org.sipral.SipralEventKind
import org.sipral.SipralHeader
import org.sipral.SipralHeldAudio
import org.sipral.SipralException
import org.sipral.SipralLocateFailure
import org.sipral.SipralMediaFault
import org.sipral.SipralRegistrationFailure
import org.sipral.SipralRegistrationState
import org.sipral.SipralSrtp
import org.sipral.SipralTransport
import org.sipral.SipralVideoChange
import org.sipral.SipralVideoCodec
import org.sipral.idiomatic.CallVideo
import org.sipral.idiomatic.SipralAccount
import org.sipral.idiomatic.SipralAccountSecurity
import org.sipral.idiomatic.SipralAudioMode
import org.sipral.idiomatic.SipralCall
import org.sipral.idiomatic.SipralClient
import org.sipral.idiomatic.SipralHookVerdict
import org.sipral.idiomatic.SipralSubscription
import org.sipral.idiomatic.SipralTlsTrust
import org.sipral.idiomatic.VideoNews
import org.sipral.idiomatic.VideoOptions
import org.sipral.idiomatic.digitOf
import org.sipral.idiomatic.declinedChallengeOf
import org.sipral.idiomatic.locateOf
import org.sipral.idiomatic.networkTestOf
import org.sipral.idiomatic.tokenRequiredOf
import org.sipral.idiomatic.transferOf

/** A refusal JavaScript receives as `SipralError.code`: a status's name, or one of this layer's. */
class SipralRefusal(val code: String, message: String) : Exception(message)

/** What `open` takes, the fields of the spec's NativeOpenOptions. [bindHost]
 * null is the route toward the server, the Kotlin layer's default. */
data class SipralOpenOptions(
    val bindHost: String? = null,
    val bindPort: Int = 0,
    val userAgent: String? = null,
    val codecs: String? = null,
    val signalling: String = "udp",
    val signallingServer: String? = null,
    val stunServer: String? = null,
    val manualAudio: Boolean = false,
    /** A `SipralSrtp` constant in lower camel case: "offered", "bestEffort"... */
    val srtp: String? = null,
    /** Suite names, comma-separated. */
    val srtpSuites: String? = null,
    val pathMtu: Long = 0,
    val datagramWithoutStreamBytes: Long = 0,
    /** The pseudonym salt, as hexadecimal. */
    val pseudonymSalt: String? = null,
    val diagnosticTrace: Boolean? = null,
    /** The fingerprint of the one certificate a TLS connection trusts. */
    val tlsPin: String? = null,
    /** False opens the devices past the platform's echo cancellation. */
    val systemEchoCancellation: Boolean? = null,
    /** What a party this end holds is sent: "silence" or "application";
     * null for silence. */
    val heldAudio: String? = null,
    /** The most calls held at once, 0 for 128. */
    val maxDialogs: Long = 0,
    /** The most requests from other ends worked on at once, 0 for 256. */
    val maxServerTransactions: Long = 0,
)

/** What `addAccount` takes, the fields of NativeAccountOptions. */
data class SipralAccountOptions(
    val aor: String,
    /** Null for an account whose server is [serverUri]. */
    val registrarAddress: String? = null,
    val serverUri: String? = null,
    val serverNaptr: Boolean = false,
    val keepaliveMs: Long = 0,
    val registrar: String? = null,
    val contact: String? = null,
    val displayName: String? = null,
    val authUser: String? = null,
    val authPassword: String? = null,
    val expiresSeconds: Long = 0,
    /** "tcp", "tls", "ws" or "wss": a connection of the account's own to its server. */
    val streamProtocol: String? = null,
    /** The fingerprint, as bare hexadecimal, of the one certificate that
     * connection trusts. */
    val tlsPin: String? = null,
    /** The realms the password answers, one per line. */
    val realms: String? = null,
    /** The `Host` of a WebSocket account's handshake. */
    val websocketHost: String? = null,
    /** The resource a WebSocket account's handshake asks for. */
    val websocketResource: String? = null,
    /** A PBX WebRTC line: DTLS-SRTP on UDP/TLS/RTP/SAVPF, ICE and BUNDLE. */
    val webrtc: Boolean = false,
    /** The `+sip.instance` URN on the `Contact` of every REGISTER. */
    val instanceId: String? = null,
    /** Header fields for every REGISTER, one `name:value` per line. */
    val headers: String? = null,
    /** Take a `message-summary` NOTIFY no subscription asked for, from the
     * account's server. */
    val unsolicitedMwi: Boolean = false,
    /** The longest, in seconds, a failed subscription of the account waits
     * before trying again; zero for RFC 5626's 1800. */
    val subscriptionRetryMaxSeconds: Long = 0,
    /** The same for the account's registration. */
    val registrationRetryMaxSeconds: Long = 0,
) {
    /** The header fields, split at each line and at the first colon of each. */
    internal val headerFields: List<SipralHeader>
        get() = headers.orEmpty().split('\n').filter { it.isNotEmpty() }.map { line ->
            SipralHeader(line.substringBefore(':'), line.substringAfter(':', ""))
        }
}

/**
 * What carries a call's pictures in an application's own native code: the
 * camera and its encoder, the decoder and the view. Pictures never cross into
 * JavaScript, which only places, answers and changes the video.
 */
fun interface SipralVideoHook {
    /** [call], by the handle JavaScript knows as its `id`, has [video] from
     * now on, or none when null. Set [CallVideo.listener] here for its
     * pictures and what the encoder is asked, and give it frames with
     * [CallVideo.sendFrame], H.264 as MediaCodec writes it (Annex B). On a
     * thread of the module's, which waits. */
    fun onVideo(call: String, video: CallVideo?)
}

/** Where the application says who carries its calls' pictures, before a call
 * is placed or answered with video, which is refused until then. */
object SipralReactVideo {
    @Volatile
    @JvmStatic
    var hook: SipralVideoHook? = null
}

/**
 * One client and what hangs off it. [emit] is called with each event,
 * flattened, on the thread that collects the client's events.
 *
 * [audio] decides who runs the calls' audio: [SipralReactCore.deviceAudio]
 * on a phone, `SipralAudioMode.Application` in a test that has no devices.
 * [video] is who carries the calls' pictures.
 */
class SipralReactCore(
    private val emit: (Map<String, Any>) -> Unit,
    private val audio: (manual: Boolean) -> SipralAudioMode = ::deviceAudio,
    private val video: () -> SipralVideoHook? = { SipralReactVideo.hook },
) {
    private var client: SipralClient? = null
    private var scope: CoroutineScope? = null
    /** Where every call's media is bound: what JavaScript named, or null for
     * the route toward the far end the Kotlin layer picks. */
    private var mediaHost: String? = null
    private val accounts = ConcurrentHashMap<String, SipralAccount>()
    private val calls = SipralCallBook<Kept>()
    private val arrived = ConcurrentHashMap<String, SipralEvent>()
    private val transfers = ConcurrentHashMap<String, SipralEvent>()
    /** Each mailbox subscription, and the account it is of: the library
     * names only the subscription on what one brings. */
    private val mailboxes = HashMap<String, Pair<SipralSubscription, String>>()
    /** What the message hook does: changed under this object's lock, then
     * the hook installed again with a copy, so it reads nothing shared while
     * the stack is locked around it. */
    private var messageRules: List<SipralMessageRule> = emptyList()
    private var watchingMessages = false
    /** Where a message seen is handed to [emit], off the stack's lock. */
    private val seen = java.util.concurrent.Executors.newSingleThreadExecutor { task ->
        Thread(task, "sipral-react-messages").apply { isDaemon = true }
    }

    /** Open the client; the address it signals from comes back. */
    @Synchronized
    fun open(options: SipralOpenOptions): String = guarded {
        if (client != null) {
            throw SipralRefusal("wrongState", "a client is already open; close it first")
        }
        val signalling = when (options.signalling) {
            "udp" -> SipralTransport.UDP
            "tcp" -> SipralTransport.TCP
            "tls" -> SipralTransport.TLS
            else -> throw SipralRefusal("invalidArgument", "signalling is udp, tcp or tls, not ${options.signalling}")
        }
        val srtp = options.srtp?.let { named ->
            SipralSrtp.entries.firstOrNull { camel(it.name) == named }
                ?: throw SipralRefusal("invalidArgument", "srtp is no SRTP policy: $named")
        }
        val heldAudio = when (options.heldAudio) {
            null -> SipralHeldAudio.DEFAULT
            "silence" -> SipralHeldAudio.SILENCE
            "application" -> SipralHeldAudio.APPLICATION
            else -> throw SipralRefusal("invalidArgument", "heldAudio is silence or application, not ${options.heldAudio}")
        }
        val opened = SipralClient.open(
            bindHost = options.bindHost?.takeIf { it.isNotEmpty() },
            bindPort = options.bindPort,
            userAgent = options.userAgent,
            codecs = options.codecs,
            stunServer = options.stunServer,
            audio = audio(options.manualAudio),
            srtp = srtp,
            signalling = signalling,
            signallingServer = options.signallingServer,
            tlsTrust = options.tlsPin?.let { SipralTlsTrust.Pinned(it) } ?: SipralTlsTrust.Platform,
            srtpSuites = options.srtpSuites?.split(',') ?: emptyList(),
            pathMtu = options.pathMtu,
            datagramWithoutStreamBytes = options.datagramWithoutStreamBytes,
            pseudonymSalt = options.pseudonymSalt?.let(::bytes),
            diagnosticTrace = options.diagnosticTrace,
            systemEchoCancellation = options.systemEchoCancellation,
            heldAudio = heldAudio,
            maxDialogs = options.maxDialogs,
            maxServerTransactions = options.maxServerTransactions,
        )
        val collecting = CoroutineScope(SupervisorJob() + Dispatchers.Default)
        collecting.launch(start = CoroutineStart.UNDISPATCHED) {
            opened.events.collect { event -> deliver(event) }
        }
        client = opened
        scope = collecting
        mediaHost = options.bindHost?.takeIf { it.isNotEmpty() }
        opened.bindAddress
    }

    @Synchronized
    fun close() {
        val closing = client ?: return
        client = null
        scope?.cancel()
        scope = null
        calls.closeAll()
        accounts.clear()
        arrived.clear()
        transfers.clear()
        synchronized(mailboxes) { mailboxes.clear() }
        messageRules = emptyList()
        watchingMessages = false
        closing.close()
    }

    /** The message rules, as `setMessageRules` crosses them, in place of the
     * ones before. */
    fun setMessageRules(text: String) = guarded {
        val rules = SipralMessageRule.parse(text)
        installMessageHook { messageRules = rules }
    }

    /** Whether every message is emitted as a `messageSeen` event. */
    fun watchMessages(on: Boolean) = guarded { installMessageHook { watchingMessages = on } }

    /** Make [change], then give the client the hook the rules and the watch
     * now call for, or none. */
    private fun installMessageHook(change: () -> Unit) {
        val (client, rules, watching) = synchronized(this) {
            val client = open()
            change()
            Triple(client, messageRules, watchingMessages)
        }
        if (rules.isEmpty() && !watching) {
            client.setMessageHook(null)
            return
        }
        client.setMessageHook { outgoing, message, remote ->
            val changed = SipralMessageRule.apply(rules, outgoing, message)
            if (watching) {
                val text = String(changed ?: message, Charsets.UTF_8)
                seen.execute {
                    emit(
                        mapOf(
                            "kind" to "messageSeen", "kindName" to "message seen", "account" to "", "call" to "",
                            "outgoing" to outgoing, "message" to text, "remote" to remote,
                        ),
                    )
                }
            }
            changed?.let { SipralHookVerdict.Replace(it) } ?: SipralHookVerdict.Keep
        }
    }

    fun addAccount(options: SipralAccountOptions): String = guarded {
        val stream = when (options.streamProtocol) {
            null -> null
            "tcp" -> SipralTransport.TCP
            "tls" -> SipralTransport.TLS
            "ws" -> SipralTransport.WS
            "wss" -> SipralTransport.WSS
            else -> throw SipralRefusal(
                "invalidArgument",
                "streamProtocol is tcp, tls, ws or wss, not ${options.streamProtocol}",
            )
        }
        val account = open().addAccount(
            aor = options.aor,
            registrarAddress = options.registrarAddress,
            serverUri = options.serverUri,
            serverNaptr = options.serverNaptr,
            keepaliveMs = options.keepaliveMs,
            registrar = options.registrar,
            contact = options.contact,
            displayName = options.displayName,
            authUser = options.authUser,
            authPassword = options.authPassword,
            expiresSeconds = options.expiresSeconds,
            tlsPin = options.tlsPin,
            streamProtocol = stream,
            realms = options.realms?.split('\n')?.filter { it.isNotEmpty() } ?: emptyList(),
            websocketHost = options.websocketHost,
            websocketResource = options.websocketResource,
            instanceId = options.instanceId,
            headers = options.headerFields,
            security = SipralAccountSecurity(webrtc = options.webrtc),
            unsolicitedMwi = options.unsolicitedMwi,
            subscriptionRetryMaxSeconds = options.subscriptionRetryMaxSeconds,
            registrationRetryMaxSeconds = options.registrationRetryMaxSeconds,
        )
        val id = account.handle.toString()
        accounts[id] = account
        id
    }

    fun register(account: String) = guarded { accountOf(account).register() }

    fun unregister(account: String) = guarded { accountOf(account).unregister() }

    /** The OAuth 2.0 access token [account]'s server asked for (RFC 8898);
     * an empty one takes it away. */
    fun setAccessToken(account: String, token: String) =
        guarded { accountOf(account).setAccessToken(token.ifEmpty { null }) }

    fun removeAccount(account: String) = guarded {
        accountOf(account).remove()
        accounts.remove(account)
        synchronized(mailboxes) { mailboxes.values.removeAll { it.second == account } }
        Unit
    }

    /** [account]'s `message-summary` subscription (RFC 3842) to [target];
     * its handle comes back. It is kept before the client's events are read
     * on, so the first NOTIFY finds the account it is of. */
    fun subscribeMailbox(account: String, target: String, expiresSeconds: Long = 0, destination: String? = null): String =
        guarded {
            val line = accountOf(account)
            synchronized(mailboxes) {
                val made = line.subscribe(target, "message-summary", expiresSeconds = expiresSeconds, destination = destination)
                val id = made.handle.toString()
                mailboxes[id] = made to account
                id
            }
        }

    /** Unsubscribe (`Expires: 0`); the handle goes after the notifier's last
     * NOTIFY, which may still report the mailbox. */
    fun endSubscription(subscription: String) = guarded {
        val kept = synchronized(mailboxes) { mailboxes[subscription] }
            ?: throw SipralRefusal("invalidHandle", "no subscription $subscription")
        kept.first.end()
    }

    fun placeCall(
        account: String,
        target: String,
        destination: String?,
        codecs: String?,
        followRedirects: Boolean = false,
        video: VideoOptions? = null,
    ): String = guarded {
        carried(video)
        val call = open().placeCall(
            accountOf(account),
            target,
            mediaHost = mediaHost,
            destination = destination,
            codecs = codecs,
            followRedirects = followRedirects,
            video = video,
        )
        keep(call)
    }

    fun answer(call: String, codecs: String? = null, video: VideoOptions? = null) = guarded {
        carried(video)
        val event = arrived.remove(call)
            ?: throw SipralRefusal("wrongState", "call $call is not waiting to be answered")
        try {
            keep(open().answerCall(event, mediaHost = mediaHost, codecs = codecs, video = video))
        } catch (refused: Exception) {
            arrived[call] = event
            throw refused
        }
        Unit
    }

    /** 180 Ringing for a call that arrived and waits to be answered. */
    fun ring(call: String) = guarded {
        val event = arrived[call] ?: throw SipralRefusal("wrongState", "call $call is not waiting to be answered")
        open().ringCall(event)
    }

    fun reject(call: String, code: Int) = guarded {
        val event = arrived.remove(call)
            ?: throw SipralRefusal("wrongState", "call $call is not waiting to be answered")
        try {
            open().rejectCall(event, code.toLong())
        } catch (refused: Exception) {
            arrived[call] = event
            throw refused
        }
    }

    /** A call answered or placed is hung up; one still ringing here is turned away, 486. */
    fun hangup(call: String) = guarded {
        val kept = calls[call]
        if (kept != null) {
            kept.call.hangup()
        } else {
            val event = arrived.remove(call) ?: throw SipralRefusal("invalidHandle", "no call $call")
            open().rejectCall(event)
        }
    }

    fun hold(call: String) = guarded { callOf(call).hold() }

    fun resume(call: String) = guarded { callOf(call).resume() }

    fun transfer(call: String, target: String) = guarded { callOf(call).transfer(target) }

    /** Take the transfer the far end of [call] asked for; the call placed to its target comes back. */
    fun acceptTransfer(call: String): String = guarded {
        val event = transfers.remove(call)
            ?: throw SipralRefusal("wrongState", "the far end of call $call asked for no transfer")
        try {
            keep(open().acceptReferral(event, mediaHost = mediaHost))
        } catch (refused: Exception) {
            transfers[call] = event
            throw refused
        }
    }

    fun rejectTransfer(call: String, code: Int) = guarded {
        val event = transfers.remove(call)
            ?: throw SipralRefusal("wrongState", "the far end of call $call asked for no transfer")
        open().rejectReferral(event, code.toLong())
    }

    fun sendDtmf(call: String, digits: String) = guarded { callOf(call).sendDtmf(digits) }

    /** Whether [call], arrived or running, was last offered video. */
    fun offersVideo(call: String): Boolean = guarded {
        val handle = calls[call]?.call?.handle ?: arrived[call]?.call
            ?: throw SipralRefusal("invalidHandle", "no call $call")
        open().offersVideo(handle)
    }

    fun addVideo(call: String, options: VideoOptions) = guarded {
        carried(options)
        callOf(call).addVideo(options)
    }

    fun removeVideo(call: String) = guarded { callOf(call).removeVideo() }

    fun directVideo(call: String, direction: String) = guarded { callOf(call).directVideo(videoDirection(direction)) }

    /** What the call's video runs with, as the spec's NativeCallVideo. */
    fun callVideo(call: String): Map<String, Any> = guarded {
        val info = videoOf(call).info()
        val read = linkedMapOf<String, Any>(
            "codec" to camel(SipralVideoCodec.of(info.codec.toInt())?.name ?: "UNKNOWN"),
            "direction" to camel(SipralDirection.of(info.direction.toInt())?.name ?: "UNKNOWN"),
            "sending" to (info.sending != 0L),
            "encrypted" to (info.encrypted != 0L),
        )
        if (info.hasRoundTrip != 0L) {
            read["roundTripMs"] = info.roundTripUs / 1000.0
        }
        read
    }

    /** What it has counted, as the spec's NativeVideoStatistics. */
    fun videoStatistics(call: String): Map<String, Any> = guarded {
        val counted = videoOf(call).statistics()
        val read = linkedMapOf<String, Any>(
            "packetsSent" to counted.packetsSent.toDouble(),
            "bytesSent" to counted.bytesSent.toDouble(),
            "framesSent" to counted.framesSent.toDouble(),
            "keyframesSent" to counted.keyframesSent.toDouble(),
            "keyframesRequested" to counted.keyframesRequested.toDouble(),
            "packetsReceived" to counted.packetsReceived.toDouble(),
            "packetsLost" to counted.packetsLost.toDouble(),
            "framesReceived" to counted.framesReceived.toDouble(),
            "framesDropped" to counted.framesDropped.toDouble(),
            "keyframesNeeded" to counted.keyframesNeeded.toDouble(),
            "jitterMs" to counted.jitterUs / 1000.0,
        )
        if (counted.hasFarLost != 0L) {
            read["farLost"] = counted.farLost.toDouble()
        }
        read
    }

    fun requestKeyframe(call: String) = guarded { videoOf(call).requestKeyframe() }

    fun adaptVideoBitRate(call: String, most: Double) = guarded { videoOf(call).adaptBitRate(most.toLong()) }

    fun activateAudio() = guarded { devices().activate() }

    fun deactivateAudio() = guarded { devices().deactivate() }

    fun setMuted(muted: Boolean) = guarded { devices().setMuted(SipralAudioDirection.INPUT, muted) }

    /** `sipral_audio_set_system_echo_cancellation`: open devices reopened at
     * once with or without the platform's canceller, where they were. */
    fun setSystemEchoCancellation(on: Boolean) = guarded { devices().setSystemEchoCancellation(on) }

    fun setDiagnosticTrace(on: Boolean) = guarded { open().setDiagnosticTrace(on) }

    /** A network test before a call: [account]'s server, and [echoCall]
     * measured and hung up, either "" to leave it out. Returns the test's
     * number, which its `networkTest` event carries. */
    fun networkTest(account: String, echoCall: String, echoMs: Int, timeoutMs: Int): Int = guarded {
        open().networkTest(
            account.takeIf { it.isNotEmpty() }?.let { accountOf(it) },
            echoCall.takeIf { it.isNotEmpty() }?.let { callOf(it) },
            echoMs.toLong(),
            timeoutMs.toLong(),
        ).toInt()
    }

    /** One call's own gain in one direction, "input" or "output". */
    fun setCallGain(call: String, direction: String, gain: Double) = guarded {
        devices().setGain(callOf(call), direction(direction), gain)
    }

    fun setCallMuted(call: String, direction: String, muted: Boolean) = guarded {
        devices().setMuted(callOf(call), direction(direction), muted)
    }

    /** One call's own gain, mute and meter in one direction, as the spec's
     * NativeCallAudio. */
    fun callAudio(call: String, direction: String): Map<String, Any> = guarded {
        val audio = devices()
        val kept = callOf(call)
        val way = direction(direction)
        mapOf(
            "gain" to audio.gain(kept, way),
            "muted" to audio.isMuted(kept, way),
            "level" to audio.level(kept, way),
        )
    }

    /** `sipral_media_set_app_rate` on the call's media, returning the rate
     * and frame length as NativeAppRate. `wrongState` before the call has
     * audio, and on the phone's own devices. */
    fun setAppRate(call: String, hz: Int): Map<String, Any> = guarded {
        val media = callOf(call).media
            ?: throw SipralRefusal("wrongState", "call $call has no audio yet")
        media.setAppRate(hz)
        mapOf("sampleRate" to media.sampleRate, "frameSamples" to media.frameSamples)
    }

    /** What the stack runs with, as the spec's NativeSettings. */
    fun settings(): Map<String, Any> = guarded {
        val read = open().settings()
        mapOf(
            "transport" to when (read.transport) {
                SipralTransport.TCP -> "tcp"
                SipralTransport.TLS -> "tls"
                else -> "udp"
            },
            "codecCount" to read.codecCount,
            "frameMs" to read.frameMs.toInt(),
            "srtpSuites" to read.srtpSuites.joinToString(",") { it.value.toString() },
            "pseudonymSalted" to read.pseudonymSalted,
            "diagnosticTrace" to read.diagnosticTrace,
            "systemEchoCancellation" to read.systemEchoCancellation,
        )
    }

    private fun deliver(event: SipralEvent) {
        val id = event.call.toString()
        when (event.kind) {
            SipralEventKind.INCOMING_CALL.value.toLong() -> arrived[id] = event
            SipralEventKind.TRANSFER_REQUESTED.value.toLong() -> transfers[id] = event
            else -> {}
        }
        val flat = flatten(event).toMutableMap()
        if (event.kind == SipralEventKind.MESSAGES_WAITING.value.toLong() && flat["account"] == "") {
            // a subscription's NOTIFY names no account; the one it is of
            (flat["subscription"] as? String)
                ?.let { subscription -> synchronized(mailboxes) { mailboxes[subscription] } }
                ?.let { flat["account"] = it.second }
        }
        emit(flat)
        if (event.kind == SipralEventKind.CALL_ENDED.value.toLong()) {
            arrived.remove(id)
            transfers.remove(id)
            calls.ended(id)
        }
    }

    /** [call] kept for JavaScript to name -- or closed, when its
     * `CALL_ENDED` went by before it could be ([SipralCallBook]). */
    private fun keep(call: SipralCall): String {
        val id = call.handle.toString()
        calls.keep(id, Kept(call, watchVideo(id, call)), call.ended)
        return id
    }

    /** A call and what tells of its video, over together. */
    private class Kept(val call: SipralCall, private val watch: Job?) : AutoCloseable {
        override fun close() {
            watch?.cancel()
            call.close()
        }
    }

    /** Tell [video] and JavaScript what becomes of [call]'s video, one that
     * started before this listened included. */
    private fun watchVideo(id: String, call: SipralCall): Job? = scope?.launch(start = CoroutineStart.UNDISPATCHED) {
        var told: CallVideo? = null
        try {
            call.videoChanges
                .onSubscription { if (call.video != null) emit(VideoNews(SipralVideoChange.STARTED)) }
                .collect { news ->
                    val now = call.video
                    if (news.change == SipralVideoChange.STARTED && now === told) {
                        return@collect
                    }
                    if (now !== told) {
                        told = now
                        video()?.onVideo(id, now)
                    }
                    emit(videoEvent(id, news))
                }
        } finally {
            if (told != null) {
                video()?.onVideo(id, null)
            }
        }
    }

    /** Pictures nobody carries are refused rather than sent black. */
    private fun carried(options: VideoOptions?) {
        if (options != null && video() == null) {
            throw SipralRefusal("notSupported", "no native code of the application carries video: SipralReactVideo.hook is not set")
        }
    }

    /** How many calls are kept, for the module's own check. */
    internal val keptCalls: Int
        get() = calls.size

    private fun open(): SipralClient = client ?: throw SipralRefusal("closed", "the client is not open")

    private fun accountOf(id: String): SipralAccount =
        accounts[id] ?: throw SipralRefusal("invalidHandle", "no account $id")

    private fun callOf(id: String): SipralCall =
        calls[id]?.call ?: throw SipralRefusal("invalidHandle", "no call $id answered or placed")

    private fun videoOf(id: String): CallVideo =
        callOf(id).video ?: throw SipralRefusal("wrongState", "call $id has no video running")

    private fun devices() = open().audio
        ?: throw SipralRefusal("notSupported", "the library runs no audio devices on this client")

    companion object {
        /** Device mode where the library has an engine (Android API 28+), else a
         * refusal: nothing in JavaScript could carry the audio. */
        fun deviceAudio(manual: Boolean): SipralAudioMode {
            if (SipralAudioMode.platformDefault !is SipralAudioMode.Device) {
                throw SipralRefusal("notSupported", "the library runs a phone's audio from Android 9 (API level 28)")
            }
            return SipralAudioMode.Device(if (manual) SipralAudioActivation.MANUAL else SipralAudioActivation.AUTOMATIC)
        }

        /** A direction by the name JavaScript gives it. */
        fun direction(named: String): SipralAudioDirection = when (named) {
            "input" -> SipralAudioDirection.INPUT
            "output" -> SipralAudioDirection.OUTPUT
            else -> throw SipralRefusal("invalidArgument", "a direction is input or output, not $named")
        }

        /** A video's direction by the name JavaScript gives it. */
        fun videoDirection(named: String): SipralDirection =
            SipralDirection.entries.firstOrNull { it != SipralDirection.UNKNOWN && camel(it.name) == named }
                ?: throw SipralRefusal("invalidArgument", "a video's direction is sendRecv, sendOnly, recvOnly or inactive, not $named")

        /** What a call's video may be, from the members JavaScript gives. */
        fun videoOptions(codecs: String?, direction: String?): VideoOptions = guarded {
            VideoOptions(codecs = codecs, direction = direction?.let(::videoDirection) ?: SipralDirection.SEND_RECV)
        }

        /** One change of a call's video as the spec's NativeEvent. */
        fun videoEvent(call: String, news: VideoNews): Map<String, Any> {
            val flat = linkedMapOf<String, Any>(
                "kind" to "videoChanged", "kindName" to "video changed", "account" to "", "call" to call,
                "videoChange" to camel(news.change.name),
            )
            news.fault?.takeIf { it != SipralMediaFault.NONE }?.let { flat["videoFault"] = camel(it.name) }
            return flat
        }

        /** The bytes [hex] writes, two digits each. */
        fun bytes(hex: String): ByteArray {
            if (hex.length % 2 != 0 || hex.any { it.digitToIntOrNull(16) == null }) {
                throw SipralRefusal("invalidArgument", "pseudonymSalt is bytes as hexadecimal")
            }
            return ByteArray(hex.length / 2) { hex.substring(it * 2, it * 2 + 2).toInt(16).toByte() }
        }

        /** `SIPRAL_EVENT_KIND_CALL_ENDED` as "callEnded". */
        fun camel(name: String): String = name.lowercase().split('_').mapIndexed { at, word ->
            if (at == 0) word else word.replaceFirstChar { it.uppercase() }
        }.joinToString("")

        /** Run [block], turning what it throws into the refusal JavaScript reads:
         * a status by name, anything else as the platform's. */
        fun <T> guarded(block: () -> T): T = try {
            block()
        } catch (refused: SipralRefusal) {
            throw refused
        } catch (failed: SipralException) {
            throw SipralRefusal(failed.status?.let { camel(it.name) } ?: "platform", failed.message ?: "")
        } catch (failed: IllegalArgumentException) {
            throw SipralRefusal("invalidArgument", failed.message ?: "")
        } catch (failed: Exception) {
            throw SipralRefusal("platform", failed.message ?: failed.toString())
        }

        private val callKinds = listOf(
            SipralEventKind.INCOMING_CALL, SipralEventKind.CALL_PROGRESS, SipralEventKind.CALL_FORKED,
            SipralEventKind.CALL_CONFIRMED, SipralEventKind.SESSION_CHANGED, SipralEventKind.SESSION_OFFERED,
            SipralEventKind.SESSION_CHANGE_FAILED, SipralEventKind.CALL_REPLACED, SipralEventKind.CALL_ENDED,
            SipralEventKind.DTMF_SENT, SipralEventKind.CALL_ADDRESS_WANTED,
        ).map { it.value.toLong() }.toSet()

        private val digitKinds = setOf(
            SipralEventKind.DIGIT_RECEIVED.value.toLong(),
            SipralEventKind.IN_BAND_DIGIT.value.toLong(),
        )

        private fun text(bytes: ByteArray?): String? = bytes?.toString(Charsets.UTF_8)

        /** One event as the spec's NativeEvent: the members its kind does not use are left out. */
        fun flatten(event: SipralEvent): Map<String, Any> {
            val kind = SipralEventKind.entries.firstOrNull { it.value.toLong() == event.kind }
            val flat = LinkedHashMap<String, Any>()
            flat["kind"] = kind?.let { camel(it.name) } ?: "unknown"
            flat["kindName"] = Sipral.eventKindName(event.kind) ?: "unknown"
            flat["account"] = if (event.account == 0L) "" else event.account.toString()
            flat["call"] = if (event.call == 0L) "" else event.call.toString()
            when {
                event.kind == SipralEventKind.REGISTRATION_CHANGED.value.toLong() -> {
                    val registration = event.payload.registration
                    SipralRegistrationState.entries.firstOrNull { it.value.toLong() == registration.state }
                        ?.let { flat["registrationState"] = camel(it.name) }
                    SipralRegistrationFailure.entries
                        .firstOrNull { it.value.toLong() == registration.failure && it != SipralRegistrationFailure.NONE }
                        ?.let { flat["registrationFailure"] = camel(it.name) }
                    flat["statusCode"] = registration.statusCode.toInt()
                    flat["retryInMs"] = registration.retryInMs.toDouble()
                }
                event.kind in callKinds -> {
                    val call = event.payload.call
                    SipralCallState.entries.firstOrNull { it.value.toLong() == call.state }
                        ?.let { flat["callState"] = camel(it.name) }
                    SipralCallEndReason.entries.firstOrNull { it.value.toLong() == call.endReason }
                        ?.let { flat["endReason"] = camel(it.name) }
                    flat["statusCode"] = call.statusCode.toInt()
                    flat["retryInMs"] = call.retryInMs.toDouble()
                    flat["heldHere"] = call.heldHere != 0L
                    flat["heldThere"] = call.heldThere != 0L
                    text(call.fromUri)?.let { flat["fromUri"] = it }
                    text(call.fromDisplay)?.let { flat["fromDisplay"] = it }
                    text(call.toUri)?.let { flat["toUri"] = it }
                }
                event.kind in digitKinds -> digitOf(event)?.let { flat["digit"] = it.toString() }
                event.kind == SipralEventKind.MESSAGES_WAITING.value.toLong() -> {
                    val mailbox = event.payload.message
                    flat["subscription"] = if (mailbox.subscription == 0L) "" else mailbox.subscription.toString()
                    flat["waiting"] = mailbox.waiting != 0L
                    flat["newMessages"] = mailbox.newMessages.toDouble()
                    flat["oldMessages"] = mailbox.oldMessages.toDouble()
                    flat["urgentNewMessages"] = mailbox.urgentNewMessages.toDouble()
                    flat["urgentOldMessages"] = mailbox.urgentOldMessages.toDouble()
                    mailbox.messageAccount?.let { flat["messageAccount"] = it }
                }
                declinedChallengeOf(event) != null -> {
                    val challenge = declinedChallengeOf(event)!!
                    challenge.refusal?.let { flat["challengeRefusal"] = camel(it.name) }
                    challenge.server?.let { flat["challengeServer"] = it }
                    flat["challengeRealms"] = challenge.realms.joinToString("\n")
                }
                networkTestOf(event) != null -> {
                    val found = networkTestOf(event)!!
                    flat["test"] = found.test.toInt()
                    found.verdict?.let { flat["verdict"] = camel(it.name) }
                    found.stun?.let { flat["stun"] = camel(it.name) }
                    found.nat?.let { flat["nat"] = camel(it.name) }
                    found.turn?.let { flat["turn"] = camel(it.name) }
                    found.server?.let { flat["server"] = camel(it.name) }
                    flat["serverStatus"] = found.serverStatus.toInt()
                    flat["serverRoundTripMs"] = found.serverRoundTripMs.toInt()
                    found.echo?.let { flat["echo"] = camel(it.name) }
                    found.echoVerdict?.let { flat["echoVerdict"] = camel(it.name) }
                    flat["lossPercent"] = found.lossPercent
                    flat["jitterMs"] = found.jitterMs
                    found.roundTripMs?.let { flat["roundTripMs"] = it.toInt() }
                    flat["rFactor"] = found.rFactor.toInt()
                    flat["mos"] = found.mos
                    found.local?.let { flat["local"] = it }
                    found.mapped?.let { flat["mapped"] = it }
                }
                tokenRequiredOf(event) != null -> {
                    val token = tokenRequiredOf(event)!!
                    token.error?.let { flat["tokenError"] = camel(it.name) }
                    token.errorCode?.let { flat["tokenErrorCode"] = it }
                    flat["tokenProxy"] = token.proxy
                    token.server?.let { flat["tokenServer"] = it }
                    flat["tokenRealm"] = token.realm
                    token.scope?.let { flat["tokenScope"] = it }
                    token.authzServer?.let { flat["tokenAuthzServer"] = it }
                }
                locateOf(event) != null -> {
                    val locate = locateOf(event)!!
                    locate.targets?.let { flat["targets"] = it }
                    if (event.kind == SipralEventKind.LOCATE_FAILED.value.toLong()) {
                        SipralLocateFailure.entries.firstOrNull { it.value.toLong() == locate.failure }
                            ?.let { flat["locateFailure"] = camel(it.name) }
                        flat["retryInMs"] = locate.retryInMs.toDouble()
                    }
                }
                else -> transferOf(event)?.let { transfer ->
                    flat["statusCode"] = transfer.statusCode.toInt()
                    flat["attended"] = transfer.attended != 0L
                    transfer.target?.let { flat["target"] = it }
                }
            }
            return flat
        }
    }
}
