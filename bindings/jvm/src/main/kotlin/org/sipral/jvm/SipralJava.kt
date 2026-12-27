// SPDX-License-Identifier: AGPL-3.0-only OR LicenseRef-Sipral-Commercial
// Copyright (c) 2026 Sipral
//
// org.sipral.idiomatic for Java callers. Plain methods (hangup, hold,
// close, getters) need nothing; what Java cannot reach is Kotlin default
// arguments, suspend functions and Flows. Here they become overloads,
// blocking calls plus CompletableFutures, and listeners.

package org.sipral.jvm

import java.nio.ByteBuffer
import java.util.concurrent.Callable
import java.util.concurrent.CompletableFuture
import java.util.concurrent.TimeoutException
import java.util.function.Consumer
import kotlinx.coroutines.CoroutineScope
import kotlinx.coroutines.CoroutineStart
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.SupervisorJob
import kotlinx.coroutines.TimeoutCancellationException
import kotlinx.coroutines.flow.Flow
import kotlinx.coroutines.flow.SharedFlow
import kotlinx.coroutines.flow.first
import kotlinx.coroutines.flow.mapNotNull
import kotlinx.coroutines.flow.onSubscription
import kotlinx.coroutines.future.future
import kotlinx.coroutines.launch
import kotlinx.coroutines.runBlocking
import kotlinx.coroutines.withTimeout
import org.sipral.SipralDirection
import org.sipral.SipralEvent
import org.sipral.SipralEventKind
import org.sipral.SipralH264Input
import org.sipral.SipralHeader
import org.sipral.SipralHeldAudio
import org.sipral.SipralStreamStats
import org.sipral.SipralTransport
import org.sipral.SipralVideoChange
import org.sipral.idiomatic.CallVideo
import org.sipral.idiomatic.SipralAccount
import org.sipral.idiomatic.SipralAccountSecurity
import org.sipral.idiomatic.SipralAudioMode
import org.sipral.idiomatic.SipralCall
import org.sipral.idiomatic.SipralClient
import org.sipral.idiomatic.SipralDeclinedChallenge
import org.sipral.idiomatic.SipralFarEnd
import org.sipral.idiomatic.SipralNetworkTest
import org.sipral.idiomatic.SipralTokenRequired
import org.sipral.idiomatic.VideoNews
import org.sipral.idiomatic.VideoOptions
import org.sipral.idiomatic.VideoSent
import org.sipral.idiomatic.awaitNext
import org.sipral.idiomatic.farEnd

/** What [SipralJava.awaitNext] hands back: what the action returned, and
 * the event it caused. */
class SipralAwaited<T>(
    /** What the action returned. */
    val result: T,
    /** The first matching event after the subscription went live. */
    val event: SipralEvent,
)

/**
 * The idiomatic layer's entry points for Java.
 *
 * ```java
 * try (SipralClient client = SipralJava.open("192.0.2.10")) {
 *     SipralAccount account = SipralJava.addAccount(client, "sip:agent@example.com", "203.0.113.5:5060");
 *     SipralCall call = SipralJava.placeCall(client, account, "sip:bob@example.com", "192.0.2.10");
 *     SipralJava.waitConfirmed(call, 30_000);
 *     call.hangup();
 * }
 * ```
 */
object SipralJava {
    /** Where futures and listeners run: never on a stack's poll thread. */
    private val scope = CoroutineScope(SupervisorJob() + Dispatchers.Default)

    /**
     * [SipralClient.open] on [bindHost]:[bindPort] (0 for any port), with
     * the application running each call's audio: a server has no sound card,
     * and [org.sipral.idiomatic.SipralMedia] carries the PCM. [userAgent]
     * names the stack in `User-Agent` and `Server`.
     */
    @JvmStatic
    @JvmOverloads
    fun open(bindHost: String = "127.0.0.1", bindPort: Int = 0, userAgent: String? = null): SipralClient =
        SipralClient.open(bindHost = bindHost, bindPort = bindPort, userAgent = userAgent, audio = SipralAudioMode.Application)

    /** [SipralClient.open] with the audio mode named, for a JVM that does
     * have devices the library runs. */
    @JvmStatic
    fun open(bindHost: String, bindPort: Int, userAgent: String?, audio: SipralAudioMode): SipralClient =
        SipralClient.open(bindHost = bindHost, bindPort = bindPort, userAgent = userAgent, audio = audio)

    /** [SipralClient.open] in application mode, a held party being sent
     * [heldAudio]: silence by default, or the application's frames (hold
     * music, an announcement). */
    @JvmStatic
    fun open(bindHost: String, bindPort: Int, userAgent: String?, heldAudio: SipralHeldAudio): SipralClient =
        SipralClient.open(
            bindHost = bindHost, bindPort = bindPort, userAgent = userAgent, audio = SipralAudioMode.Application,
            heldAudio = heldAudio,
        )

    /** [SipralClient.open] in application mode with at most [maxDialogs]
     * calls (0 for 128; past it an incoming call gets 503 with
     * `Retry-After: 2`) and [maxServerTransactions] requests in progress (0
     * for 256). A server past a hundred calls raises both. */
    @JvmStatic
    fun open(bindHost: String, bindPort: Int, userAgent: String?, maxDialogs: Long, maxServerTransactions: Long): SipralClient =
        SipralClient.open(
            bindHost = bindHost, bindPort = bindPort, userAgent = userAgent, audio = SipralAudioMode.Application,
            maxDialogs = maxDialogs, maxServerTransactions = maxServerTransactions,
        )

    /**
     * [SipralClient.addAccount]: [registrarAddress] is where requests go,
     * `host:port`; with [registrar] the account can register there, as
     * [authUser] with [authPassword]. [streamProtocol] (`SipralTransport.TCP`,
     * `TLS`, `WS` or `WSS`) puts the account on its own connection, held to
     * [tlsPin] if given; a WebSocket asks for [websocketResource] with
     * [websocketHost] as `Host`. [realms] are the realms the password answers, for a server that
     * challenges calls under a realm REGISTER never sees; other challenges go
     * unanswered and raise `CHALLENGE_DECLINED` ([declinedChallengeOf]).
     * [webrtc] makes the account a PBX WebRTC line
     * ([SipralAccountSecurity.webrtc]). [instanceId] is the `+sip.instance`
     * URN every REGISTER's `Contact` carries (RFC 5626 §4.1), and [headers]
     * go on every REGISTER, as [SipralClient.addAccount] takes them.
     * [unsolicitedMwi] takes message-waiting notifications nobody subscribed
     * to from the registrar's address, departing from RFC 6665 §4.1.3 on
     * purpose, and is off by default ([SipralClient.addAccount]).
     * [subscriptionRetryMaxSeconds] caps how long a failed subscription of
     * the account waits before trying again, from 30 seconds; zero keeps RFC
     * 5626's 1800. [registrationRetryMaxSeconds] is the same for its
     * registration, so that it is back soon after a long outage of its
     * registrar.
     */
    @JvmStatic
    @JvmOverloads
    fun addAccount(
        client: SipralClient,
        aor: String,
        registrarAddress: String,
        registrar: String? = null,
        authUser: String? = null,
        authPassword: String? = null,
        streamProtocol: SipralTransport? = null,
        tlsPin: String? = null,
        realms: List<String> = emptyList(),
        websocketHost: String? = null,
        websocketResource: String? = null,
        webrtc: Boolean = false,
        instanceId: String? = null,
        headers: List<SipralHeader> = emptyList(),
        unsolicitedMwi: Boolean = false,
        subscriptionRetryMaxSeconds: Long = 0,
        registrationRetryMaxSeconds: Long = 0,
    ): SipralAccount = client.addAccount(
        aor = aor,
        registrarAddress = registrarAddress,
        registrar = registrar,
        authUser = authUser,
        authPassword = authPassword,
        streamProtocol = streamProtocol,
        tlsPin = tlsPin,
        realms = realms,
        websocketHost = websocketHost,
        websocketResource = websocketResource,
        security = SipralAccountSecurity(webrtc = webrtc),
        instanceId = instanceId,
        headers = headers,
        unsolicitedMwi = unsolicitedMwi,
        subscriptionRetryMaxSeconds = subscriptionRetryMaxSeconds,
        registrationRetryMaxSeconds = registrationRetryMaxSeconds,
    )

    /** The challenge a `CHALLENGE_DECLINED` [event] reports, or null for
     * any other event ([org.sipral.idiomatic.declinedChallengeOf]). */
    @JvmStatic
    fun declinedChallengeOf(event: SipralEvent): SipralDeclinedChallenge? =
        org.sipral.idiomatic.declinedChallengeOf(event)

    /** A `TOKEN_REQUIRED` [event]'s request for an OAuth 2.0 token (RFC 8898)
     * with authorization server and scope, or null for another event. The
     * token goes in with [setAccessToken]. */
    @JvmStatic
    fun tokenRequiredOf(event: SipralEvent): SipralTokenRequired? =
        org.sipral.idiomatic.tokenRequiredOf(event)

    /** A `NETWORK_TEST` [event]'s findings, or null for another event. */
    @JvmStatic
    fun networkTestOf(event: SipralEvent): SipralNetworkTest? =
        org.sipral.idiomatic.networkTestOf(event)

    /** What the far end last reported of this end's audio, out of what
     * `SipralMedia.statistics()` or `SipralCall.getFinalStatistics()`
     * returned, or null until its first report, and on a call whose RTCP
     * has a port of its own ([org.sipral.idiomatic.farEnd]). */
    @JvmStatic
    fun farEndOf(statistics: SipralStreamStats): SipralFarEnd? = statistics.farEnd

    /** [SipralClient.networkTest]: test [account]'s server and measure
     * [echoCall], then hang it up. Returns the test's number. */
    @JvmStatic
    @JvmOverloads
    fun networkTest(
        client: SipralClient,
        account: SipralAccount? = null,
        echoCall: SipralCall? = null,
        echoMs: Long = 0,
        timeoutMs: Long = 0,
    ): Long = client.networkTest(account, echoCall, echoMs, timeoutMs)

    /** [SipralAccount.setAccessToken]: the access token [account]'s server
     * asked for, or null to take it away. */
    @JvmStatic
    fun setAccessToken(account: SipralAccount, token: String?) = account.setAccessToken(token)

    /** [SipralClient.placeCall] to [target], media bound on [mediaHost];
     * [codecs] (`"PCMA,PCMU"`) replaces the client's order, and [video]
     * offers video beside the audio ([videoOptions]). */
    @JvmStatic
    @JvmOverloads
    fun placeCall(
        client: SipralClient,
        account: SipralAccount,
        target: String,
        mediaHost: String = "127.0.0.1",
        codecs: String? = null,
        video: VideoOptions? = null,
    ): SipralCall = client.placeCall(account, target, mediaHost = mediaHost, codecs = codecs, video = video)

    /** [SipralClient.answerCall] for an `INCOMING_CALL` [event], media bound
     * on [mediaHost]. An answer keeps the offer's order, so [codecs] chooses
     * which codecs, not which comes first. [video] takes the video the far
     * end offers ([SipralClient.offersVideo]), which is refused without it. */
    @JvmStatic
    @JvmOverloads
    fun answerCall(
        client: SipralClient,
        event: SipralEvent,
        mediaHost: String = "127.0.0.1",
        codecs: String? = null,
        video: VideoOptions? = null,
    ): SipralCall = client.answerCall(event, mediaHost = mediaHost, codecs = codecs, video = video)

    /** What a call's video may be ([VideoOptions]): [codecs] (`"H264,VP8"`,
     * null for both), which way pictures flow, and how the H.264 encoder
     * writes a frame. [host] and [port] place its socket, beside the audio's
     * by default. */
    @JvmStatic
    @JvmOverloads
    fun videoOptions(
        codecs: String? = null,
        direction: SipralDirection = SipralDirection.SEND_RECV,
        h264Input: SipralH264Input = SipralH264Input.ANNEX_B,
        h264ProfileLevelId: Long = 0,
        host: String? = null,
        port: Int = 0,
    ): VideoOptions = VideoOptions(codecs, h264ProfileLevelId, h264Input, direction, host, port)

    /** [SipralCall.addVideo] with nothing asked of it. */
    @JvmStatic
    fun addVideo(call: SipralCall) = call.addVideo()

    /** [CallVideo.sendFrame] for a frame captured now. */
    @JvmStatic
    fun sendFrame(video: CallVideo, frame: ByteBuffer): VideoSent = video.sendFrame(frame)

    /** [SipralCall.sendDtmf] the default way: RFC 4733, 100 ms a digit. */
    @JvmStatic
    fun sendDtmf(call: SipralCall, digits: String) = call.sendDtmf(digits)

    /** The digit a `DIGIT_RECEIVED` [event] carries, or null for any other
     * event ([org.sipral.idiomatic.digitOf]). */
    @JvmStatic
    fun digitOf(event: SipralEvent): Char? = org.sipral.idiomatic.digitOf(event)

    /** [SipralAccount.registerAndWait], blocking. */
    @JvmStatic
    @JvmOverloads
    @Throws(TimeoutException::class)
    fun registerAndWait(account: SipralAccount, timeoutMs: Long = 10_000) =
        blocking("registration") { account.registerAndWait(timeoutMs) }

    /** [SipralCall.waitConfirmed], blocking. */
    @JvmStatic
    @JvmOverloads
    @Throws(TimeoutException::class)
    fun waitConfirmed(call: SipralCall, timeoutMs: Long = 30_000) =
        blocking("the call's confirmation") { call.waitConfirmed(timeoutMs) }

    /** [SipralCall.waitEnded], blocking. */
    @JvmStatic
    @JvmOverloads
    @Throws(TimeoutException::class)
    fun waitEnded(call: SipralCall, timeoutMs: Long = 30_000) =
        blocking("the call's end") { call.waitEnded(timeoutMs) }

    /** Block until [call] has video running ([SipralCall.video]), and answer
     * with it. */
    @JvmStatic
    @JvmOverloads
    @Throws(TimeoutException::class)
    fun waitVideo(call: SipralCall, timeoutMs: Long = 30_000): CallVideo =
        blocking("the call's video") { withTimeout(timeoutMs) { runningVideo(call) } }

    /** [SipralAccount.registerAndWait], completing once registered. */
    @JvmStatic
    fun registered(account: SipralAccount, timeoutMs: Long): CompletableFuture<Void?> =
        later("registration") { account.registerAndWait(timeoutMs) }

    /** [SipralCall.waitConfirmed], completing once the call is confirmed. */
    @JvmStatic
    fun confirmed(call: SipralCall, timeoutMs: Long): CompletableFuture<Void?> =
        later("the call's confirmation") { call.waitConfirmed(timeoutMs) }

    /** [SipralCall.waitEnded], completing once the call has ended. */
    @JvmStatic
    fun ended(call: SipralCall, timeoutMs: Long): CompletableFuture<Void?> =
        later("the call's end") { call.waitEnded(timeoutMs) }

    /**
     * Subscribe to [events], run [action], and block until the first event of
     * one of [kinds]. The subscription is live before [action] runs, so its
     * own event is never missed ([org.sipral.idiomatic.awaitNext]).
     */
    @JvmStatic
    @Throws(TimeoutException::class)
    fun <T> awaitNext(
        events: SharedFlow<SipralEvent>,
        kinds: Set<SipralEventKind>,
        timeoutMs: Long,
        action: Callable<T>,
    ): SipralAwaited<T> = blocking("an event of ${kinds.joinToString()}") {
        val (result, event) = events.awaitNext(*kinds.toTypedArray(), timeoutMs = timeoutMs) { action.call() }
        SipralAwaited(result, event)
    }

    /**
     * Hand every event of [events] to [listener], in order, on a library
     * thread (never the poll thread), until the returned handle is closed.
     * Live once this returns. A throwing [listener] goes to the uncaught
     * exception handler and delivery continues.
     */
    @JvmStatic
    fun subscribe(events: Flow<SipralEvent>, listener: Consumer<SipralEvent>): AutoCloseable = listen(events, listener)

    /** Hand what becomes of [call]'s video ([SipralCall.videoChanges]) to
     * [listener], as [subscribe] does its events. */
    @JvmStatic
    fun subscribeVideo(call: SipralCall, listener: Consumer<VideoNews>): AutoCloseable = listen(call.videoChanges, listener)

    private fun <T : Any> listen(told: Flow<T>, listener: Consumer<T>): AutoCloseable {
        val job = scope.launch(start = CoroutineStart.UNDISPATCHED) {
            told.collect { event ->
                try {
                    listener.accept(event)
                } catch (thrown: Exception) {
                    val thread = Thread.currentThread()
                    thread.uncaughtExceptionHandler?.uncaughtException(thread, thrown)
                }
            }
        }
        return AutoCloseable { job.cancel() }
    }

    /** Subscribed before the first look, so that a start between is seen. */
    private suspend fun runningVideo(call: SipralCall): CallVideo =
        call.videoChanges.onSubscription { emit(VideoNews(SipralVideoChange.NONE)) }
            .mapNotNull { call.video }
            .first()

    private fun <T> blocking(what: String, body: suspend CoroutineScope.() -> T): T = try {
        runBlocking(block = body)
    } catch (late: TimeoutCancellationException) {
        throw TimeoutException("sipral: timed out waiting for $what").apply { initCause(late) }
    }

    private fun later(what: String, body: suspend CoroutineScope.() -> Unit): CompletableFuture<Void?> {
        val done = CompletableFuture<Void?>()
        scope.future(block = body).whenComplete { _, failure ->
            when (failure) {
                null -> done.complete(null)
                is TimeoutCancellationException ->
                    done.completeExceptionally(TimeoutException("sipral: timed out waiting for $what").apply { initCause(failure) })
                else -> done.completeExceptionally(failure)
            }
        }
        return done
    }
}
