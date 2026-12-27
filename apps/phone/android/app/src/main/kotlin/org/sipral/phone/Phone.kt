// SPDX-License-Identifier: AGPL-3.0-only OR LicenseRef-Sipral-Commercial
// Copyright (c) 2026 Sipral

package org.sipral.phone

import android.Manifest
import android.app.Application
import android.app.Notification
import android.app.NotificationChannel
import android.app.NotificationManager
import android.app.PendingIntent
import android.app.Person
import android.content.Context
import android.content.Intent
import android.content.pm.PackageManager
import android.media.AudioAttributes
import android.media.AudioManager
import android.net.Uri
import android.os.Build
import android.os.Handler
import android.os.Looper
import android.os.Process
import android.os.SystemClock
import android.provider.Settings
import android.util.Log
import androidx.compose.runtime.getValue
import androidx.compose.runtime.mutableStateOf
import androidx.compose.runtime.setValue
import java.io.File
import kotlinx.coroutines.CoroutineScope
import kotlinx.coroutines.CoroutineStart
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.Job
import kotlinx.coroutines.SupervisorJob
import kotlinx.coroutines.TimeoutCancellationException
import kotlinx.coroutines.currentCoroutineContext
import kotlinx.coroutines.delay
import kotlinx.coroutines.isActive
import kotlinx.coroutines.launch
import kotlinx.coroutines.withContext
import kotlinx.coroutines.withTimeoutOrNull
import org.sipral.SipralAudioActivation
import org.sipral.SipralAudioDirection
import org.sipral.SipralCallEndReason
import org.sipral.SipralDirection
import org.sipral.SipralDtmf
import org.sipral.SipralEvent
import org.sipral.SipralEventKind
import org.sipral.SipralException
import org.sipral.SipralIce
import org.sipral.SipralLink
import org.sipral.SipralLogLevel
import org.sipral.SipralMediaFault
import org.sipral.SipralRegistrationState
import org.sipral.SipralSrtp
import org.sipral.SipralStatus
import org.sipral.SipralTransport
import org.sipral.android.telecom.AndroidTelecomPlatform
import org.sipral.android.telecom.CoreTelecomPlatform
import org.sipral.android.telecom.SipralCallAudios
import org.sipral.android.telecom.SipralCallForeground
import org.sipral.android.telecom.SipralKeystoreStore
import org.sipral.android.telecom.SipralNetworkMonitor
import org.sipral.android.telecom.SipralTelecom
import org.sipral.android.telecom.SipralTelecomAdapter
import org.sipral.idiomatic.SipralAccount
import org.sipral.idiomatic.SipralAccountSecurity
import org.sipral.idiomatic.SipralAudioMode
import org.sipral.idiomatic.SipralClient
import org.sipral.idiomatic.SipralLifecycle
import org.sipral.idiomatic.SipralNetwork
import org.sipral.idiomatic.VideoOptions
import org.sipral.idiomatic.awaitNext
import org.sipral.telecom.AudioRoute
import org.sipral.telecom.IdiomaticSipCalls
import org.sipral.telecom.TelecomBridge
import org.sipral.telecom.TelecomCall
import org.sipral.telecom.TelecomDirection
import org.sipral.telecom.TelecomPhase

/** Where the account stands, for the dot in the top bar. */
enum class Registration { OFFLINE, CONNECTING, REGISTERED, FAILED }

/** The voicemail box, as the server last reported it (RFC 3842). */
data class Mailbox(val waiting: Boolean, val newMessages: Int, val oldMessages: Int)

/** What a call's pills say: the audio's score (100 flawless, 0 unusable),
 * whether the audio is encrypted, and the network it travels. */
data class CallQuality(val score: Float?, val encrypted: Boolean, val network: SipralLink)

/**
 * The phone: one stack, one account and the calls the telecom framework
 * shows, for as long as the process lives. Every call action goes through
 * the [TelecomBridge], as the framework's callbacks do, so a headset button
 * and an on-screen button behave the same. Adapted from the Android sample's
 * Phone, without push: calls reach this phone while the application runs.
 */
class Phone(private val app: Application) {
    private val scope = CoroutineScope(SupervisorJob() + Dispatchers.Main.immediate)
    private val main = Handler(Looper.getMainLooper())
    private val store = AccountStore(app)
    val settings = PhoneSettings(PreferenceValues(app, "phone"))
    private val history = RecentsStore(File(app.noBackupFilesDir, "recents.txt"))

    var account by mutableStateOf(AccountImport.take(app)?.also { (taken, voicemail) ->
        store.save(taken)
        voicemail?.let { settings.voicemail = it }
    }?.first ?: store.load())
        private set

    var recents by mutableStateOf(history.records)
        private set

    /** The permission steps and the Account test were gone through. */
    var setupDone by mutableStateOf(settings.setupDone)
        private set

    var registration by mutableStateOf(Registration.OFFLINE)
        private set

    /** Why the account is not registered, in plain words; null while it is. */
    var problem by mutableStateOf<String?>(null)
        private set

    /** The status line of the server's last answer to a REGISTER. */
    var lastAnswer by mutableStateOf("")
        private set

    var calls by mutableStateOf<List<TelecomCall>>(emptyList())
        private set

    var mailbox by mutableStateOf<Mailbox?>(null)
        private set

    /** Why the last call from the keypad did not start or connect. */
    var callError by mutableStateOf<String?>(null)

    /** Why the last transfer did not go through. */
    var transferError by mutableStateOf<String?>(null)

    /** Calls this phone muted, by id. */
    var muted by mutableStateOf<Set<String>>(emptySet())
        private set

    /** When each call was answered, on the elapsed-time clock, by id. */
    var answeredAt by mutableStateOf<Map<String, Long>>(emptyMap())
        private set

    /** Each live call's pills, by id. */
    var quality by mutableStateOf<Map<String, CallQuality>>(emptyMap())
        private set

    /** Calls with a transfer under way, by id. */
    var transferring by mutableStateOf<Set<String>>(emptySet())
        private set

    /** Each answered or placed call's video, whether or not it has any, by id. */
    var pictures by mutableStateOf<Map<String, CallPictures>>(emptyMap())
        private set

    /** Calls ringing here whose caller offers video, by id. */
    var videoOffered by mutableStateOf<Set<String>>(emptySet())
        private set

    /** What the call being placed or answered offers or takes of video. */
    private var videoGiven: SipralDirection? = null

    /** The address the stack is bound to, for Connection details. */
    var boundAddress by mutableStateOf("")
        private set

    /** The application's own lines, and the stack's log, for Send log. */
    val events = EventLog(5_000)
    val stackLog = EventLog(20_000)

    /** The decision records as the stack last had them, kept past the
     * stack's own life so that a log sent after a restart has them. */
    var lastDiagnostics: String? = null
        private set

    /** The first call the framework still shows. */
    val current: TelecomCall? get() = calls.firstOrNull { it.phase != TelecomPhase.ENDED }

    val running: Boolean get() = client != null

    private var client: SipralClient? = null
    private var added: SipralAccount? = null
    private var bridge: TelecomBridge? = null
    private var sipCalls: IdiomaticSipCalls? = null
    private var audio: SipralCallAudios? = null
    private var monitor: SipralNetworkMonitor? = null
    private var starting: Job? = null
    private var watching: Job? = null
    private var foreground: Job? = null
    private var wiredJobs: List<Job> = emptyList()
    private var registeredAt = 0L
    private var mailboxWatched = false

    /** Each call seen, until it is written to Recents. */
    private val tracked = HashMap<String, Tracked>()

    /** The final status and reason of each ended call, by SIP handle. */
    private val endings = HashMap<Long, Pair<Int, Int>>()

    /** The SIP handle of a call whose answer failed and whose final status
     * has not come yet: the call leaves the screen before it does. */
    private var answerFailed = 0L

    /** The names the keypad, Recents or Contacts gave a number they dialled. */
    private val dialledNames = HashMap<String, String>()

    /** The registration kept across processes, sealed by the Keystore. */
    val lifecycle = SipralLifecycle(SipralKeystoreStore(app)).apply {
        failed = { note("registration record: $it") }
    }

    /** When this process started, on the wall clock. */
    val processStartedAt: Long =
        System.currentTimeMillis() - (SystemClock.uptimeMillis() - Process.getStartUptimeMillis())

    init {
        history.changed = { recents = it }
        VideoTest.read(app)
    }

    fun note(line: String) {
        events.add(line)
        Log.i(TAG, line)
    }

    // The account

    /** Keep [changed] as the account and register it from the beginning. */
    fun saveAccount(changed: SipAccount) {
        store.save(changed)
        account = changed
        scope.launch {
            starting?.join()
            unregisterAndClose()
            start("the account was saved")
        }
    }

    /** Unregister, and forget the account and its voicemail number. */
    fun removeAccount() {
        scope.launch {
            starting?.join()
            unregisterAndClose()
            store.remove()
            settings.voicemail = ""
            settings.setupDone = false
            setupDone = false
            account = null
            mailbox = null
            problem = null
            registration = Registration.OFFLINE
        }
    }

    fun finishSetup() {
        settings.setupDone = true
        setupDone = true
    }

    /** Register, unless the stack is open or opening already. */
    fun ensureStarted(trigger: String) {
        if (account != null && client == null && starting?.isActive != true) {
            start(trigger)
        }
    }

    /** Register again from the beginning: the Account test's Check again. */
    fun registerAgain() {
        scope.launch {
            starting?.join()
            unregisterAndClose()
            start("registered again")
        }
    }

    /** The screen is up; off it, with no call, the account is unregistered. */
    private var onScreen = false

    /**
     * The screen went. With no push, Android freezes the process soon
     * after, and a registration left behind would send callers to a phone
     * that cannot ring: they wait, and never reach voicemail. So with no
     * call the account is unregistered and the stack closed; a call up
     * keeps both until it ends.
     */
    fun leftScreen() {
        onScreen = false
        for (shown in pictures.values) shown.onScreen(false)
        if (current == null) closeForBackground()
    }

    private fun closeForBackground() {
        scope.launch {
            starting?.join()
            if (!onScreen && current == null && client != null) {
                note("off the screen with no call: unregistering until it comes back")
                unregisterAndClose()
                // the screen came back while the un-REGISTER was waited for, and found the stack
                // still there to close
                if (onScreen) ensureStarted("the screen came back during the unregister")
            }
        }
    }

    /**
     * The screen came back: the account registers again if it was closed
     * for the background; otherwise a process Android froze may have
     * missed its refreshes, so a binding older than a minute is confirmed
     * now rather than at its next refresh.
     */
    fun cameToFront() {
        onScreen = true
        for (shown in pictures.values) shown.onScreen(true)
        val opened = added ?: return ensureStarted("the screen opened")
        if (registration == Registration.REGISTERED && SystemClock.elapsedRealtime() - registeredAt > 60_000) {
            scope.launch(Dispatchers.IO) {
                try {
                    opened.refreshBinding()
                } catch (failed: SipralException) {
                    note("refresh on return failed: ${failed.message}")
                }
            }
        }
    }

    private fun start(trigger: String): Job {
        val job = scope.launch { open(trigger) }
        starting = job
        return job
    }

    private suspend fun open(trigger: String) {
        val a = account ?: return
        registration = Registration.CONNECTING
        problem = null
        val began = SystemClock.elapsedRealtime()
        try {
            val network = SipralNetworkMonitor.current(app)
            val host = network.address ?: throw IllegalStateException("no network with an IPv4 address")
            val transport = when (a.transport) {
                Transport.TCP -> SipralTransport.TCP
                Transport.TLS -> SipralTransport.TLS
                Transport.UDP -> SipralTransport.UDP
            }
            val streamed = transport != SipralTransport.UDP
            // The stack takes the server as an address and a port; a name is
            // looked up here, off the main thread, and over TLS the
            // certificate is still checked against the name.
            val typed = a.connectTo
            val server = withContext(Dispatchers.IO) { addressOf(typed) }
            if (server != typed) {
                note("server $typed is $server")
            }
            val stun = a.stunServer.trim().ifEmpty { null }
            val (opened, made) = withContext(Dispatchers.IO) {
                // AAudio where the phone allows (API 28+), opening devices only
                // while the framework's call is active; older phones pump frames
                // through AudioRecord and AudioTrack.
                val mode = if (SipralAudioMode.platformDefault is SipralAudioMode.Device) {
                    SipralAudioMode.Device(SipralAudioActivation.MANUAL)
                } else {
                    SipralAudioMode.Application
                }
                val opened = SipralClient.open(
                    bindHost = host,
                    stunServer = stun,
                    ice = if (a.ice) SipralIce.OFFERED else null,
                    audio = mode,
                    network = network,
                    // sound and video with their paths outgrow a datagram; a server that takes no
                    // TCP either gets it in pieces rather than not at all
                    datagramWithoutStreamBytes = 4_000,
                    signalling = transport,
                    signallingServer = if (streamed) server else null,
                    tlsServerName = if (transport == SipralTransport.TLS && server != typed) {
                        hostPortOf(typed)?.first
                    } else {
                        null
                    },
                )
                opened.coldStart()
                logTo(opened)
                opened to opened.addAccount(
                    aor = a.aor,
                    registrarAddress = server,
                    registrar = a.registrarUri,
                    displayName = a.displayName.ifEmpty { null },
                    authUser = a.effectiveAuthUser,
                    authPassword = a.password,
                    expiresSeconds = a.registerSeconds?.toLong() ?: 0,
                    keepaliveMs = a.keepAliveMs,
                    security = SipralAccountSecurity(
                        srtp = when (a.encryption) {
                            Encryption.OFF -> SipralSrtp.NOT_OFFERED
                            Encryption.PREFERRED -> SipralSrtp.OFFERED
                            Encryption.REQUIRED -> SipralSrtp.REQUIRED
                        },
                        webrtc = VideoTest.webrtc,
                    ),
                    // a PBX that ties the mailbox to the extension reports it unasked
                    unsolicitedMwi = true,
                )
            }
            client = opened
            added = made
            boundAddress = opened.bindAddress
            wire(opened, made, network)
            note("opened on ${opened.bindAddress} (${a.transport.stored}), $trigger, ${SystemClock.elapsedRealtime() - began} ms")
            lifecycle.attach(opened, scope)
            // the answer itself reaches registrationChanged through the
            // collector wire() started; this only waits for it
            withContext(Dispatchers.IO) {
                opened.events.awaitNext(timeoutMs = 20_000, matches = { isFinal(it, made) }) {
                    // the record says where the binding stood; only an answer
                    // says it still stands, so it is confirmed now
                    if (lifecycle.restore(made, made.aor)) made.refreshBinding() else made.register()
                }
            }
        } catch (_: TimeoutCancellationException) {
            // the stack goes on trying; its next answer moves the state on
            registration = Registration.FAILED
            problem = registrationProblem(0)
            note("no answer to the REGISTER within 20 s")
        } catch (failed: Exception) {
            registration = Registration.FAILED
            problem = startProblem(failed)
            note("start failed: $failed")
        }
    }

    private fun isFinal(event: SipralEvent, account: SipralAccount): Boolean =
        event.kind == SipralEventKind.REGISTRATION_CHANGED.value.toLong() && event.account == account.handle &&
            when (stateOf(event)) {
                SipralRegistrationState.REGISTERED, SipralRegistrationState.FAILED,
                SipralRegistrationState.UNREGISTERED,
                -> true
                else -> false
            }

    private fun stateOf(event: SipralEvent): SipralRegistrationState =
        SipralRegistrationState.of(event.payload.registration.state.toInt()) ?: SipralRegistrationState.UNKNOWN

    /** The stack's log into [stackLog], every decision by name; `INFO` and
     * louder to logcat as well, under the tag `Sipral`. */
    private fun logTo(opened: SipralClient) {
        opened.setLog(SipralLogLevel.DEBUG) { level, where, line, suppressed ->
            val text = if (suppressed == 0L) line else "$line ($suppressed lines turned away before this one)"
            stackLog.add("${level.name} $where $text")
            val priority = when (level) {
                SipralLogLevel.ERROR -> Log.ERROR
                SipralLogLevel.WARN -> Log.WARN
                SipralLogLevel.INFO -> Log.INFO
                else -> return@setLog
            }
            Log.println(priority, "Sipral", "$where $text")
        }
    }

    private fun wire(opened: SipralClient, made: SipralAccount, network: SipralNetwork) {
        val sip = IdiomaticSipCalls(opened, listOf(made))
        sipCalls = sip
        val adapter = SipralTelecomAdapter.preferred(Build.VERSION.SDK_INT)
        val wired = when (adapter) {
            SipralTelecomAdapter.CONNECTION_SERVICE -> {
                val handle = SipralTelecom.registerAccount(app, "Sipral Phone")
                TelecomBridge(AndroidTelecomPlatform(app, handle), sip).also { made ->
                    SipralTelecom.install(made) { id, _ -> notifyIncoming(id, made) }
                }
            }
            SipralTelecomAdapter.CORE_TELECOM -> {
                // calls added, and the framework's callbacks run, off the main thread
                val platform = CoreTelecomPlatform(app, CoroutineScope(scope.coroutineContext + Dispatchers.Default)) { note(it) }
                TelecomBridge(platform, sip).also { made ->
                    platform.install(made) { id, _ -> notifyIncoming(id, made) }
                }
            }
        }
        bridge = wired
        wired.placeFailed = { failure ->
            note("call to ${failure.target} failed: ${failure.reason}")
            main.post { callError = "The call did not start: ${failure.reason}" }
        }
        note("telecom: $adapter, API ${Build.VERSION.SDK_INT}")
        val jobs = mutableListOf<Job>()
        // One collector for the stack's events, ahead of the bridge: a second
        // call while one is up is refused busy before the framework hears of
        // it, and each call's final status is kept before the bridge ends it.
        jobs += scope.launch(start = CoroutineStart.UNDISPATCHED) {
            opened.events.collect { event ->
                if (refusedBusy(opened, wired, event)) return@collect
                observe(event)
                wired.onEvent(event)
            }
        }
        // the calls follow the network by [findPath]
        monitor = SipralNetworkMonitor(app, opened, sip, scope, network, movesCalls = false) { note(it) }
        foreground = SipralCallForeground.follow(app, wired, scope, ::ongoing) { note(it) }
        val audios = SipralCallAudios(app, wired, sip, opened.events, scope)
        audio = audios
        note(if (opened.audio == null) "audio: AudioRecord and AudioTrack" else "audio: AAudio")
        jobs += scope.launch { audios.transitions.collect { (_, change) -> note("audio $change") } }
        jobs += scope.launch { wired.calls.collect { reconcile(it) } }
        // a headset or car control muting the call is shown on the call screen
        jobs += scope.launch {
            val followed = HashMap<String, Job>()
            SipralTelecom.callRoutes.collect { routes ->
                for ((id, routed) in routes) {
                    if (id in followed) continue
                    followed[id] = launch {
                        routed.muted.collect { on -> muted = if (on) muted + id else muted - id }
                    }
                }
                for (id in followed.keys - routes.keys) {
                    followed.remove(id)?.cancel()
                }
            }
        }
        wiredJobs = jobs
    }

    /** A call arriving while another is up: refused 486 Busy Here, written
     * to Recents, and kept from the bridge. One call at a time. */
    private fun refusedBusy(opened: SipralClient, wired: TelecomBridge, event: SipralEvent): Boolean {
        if (event.kind != SipralEventKind.INCOMING_CALL.value.toLong()) return false
        if (wired.calls.value.none { it.phase != TelecomPhase.ENDED }) return false
        val from = event.message?.let { fromOfInvite(String(it, Charsets.UTF_8)) }
        val caller = from?.let { (display, number) -> display ?: number } ?: "Unknown"
        try {
            opened.rejectCall(event.call, 486)
        } catch (failed: SipralException) {
            note("busy refusal failed: ${failed.message}")
        }
        // the number to call back, and the name beside it: never the name dialled
        history.add(
            CallRecord(
                startedAt = System.currentTimeMillis(),
                incoming = true,
                number = from?.second ?: "Unknown",
                name = from?.first,
                outcome = CallRecord.Outcome.BUSY_HERE,
            ),
        )
        note("second call from $caller refused busy")
        return true
    }

    /** What the application itself follows of the stack's events. */
    private fun observe(event: SipralEvent) {
        when (SipralEventKind.of(event.kind.toInt())) {
            SipralEventKind.REGISTRATION_CHANGED -> if (event.account == added?.handle) registrationChanged(event)
            SipralEventKind.MESSAGES_WAITING -> {
                val m = event.payload.message
                mailbox = Mailbox(m.waiting != 0L, m.newMessages.toInt(), m.oldMessages.toInt())
                note("voicemail: ${m.newMessages} new, ${m.oldMessages} old")
            }
            SipralEventKind.CALL_ENDED -> {
                val c = event.payload.call
                if (event.call == answerFailed) {
                    answerFailed = 0L
                    callError = answerFailedText(c.statusCode.toInt(), account?.encryption == Encryption.REQUIRED)
                } else {
                    endings[event.call] = c.statusCode.toInt() to c.endReason.toInt()
                }
                keepDiagnostics()
            }
            SipralEventKind.TRANSFER_DONE -> transferDone(event)
            SipralEventKind.CALL_ADDRESS_WANTED -> ofPath(event) { it.moved(SystemClock.elapsedRealtime()) }
            SipralEventKind.MEDIA_FAILED -> if (event.payload.media.fault.toInt() == SipralMediaFault.ICE.value) {
                note("the sound lost its path")
                ofPath(event) { it.soundLost = true }
            }
            SipralEventKind.MEDIA_PATH_CHOSEN -> ofPath(event) { it.soundLost = false }
            SipralEventKind.SESSION_CHANGED -> ofPath(event) { it.settled(refused = false, SystemClock.elapsedRealtime()) }
            SipralEventKind.SESSION_CHANGE_FAILED -> ofPath(event) {
                if (it.settled(refused = true, SystemClock.elapsedRealtime())) note("the far end did not take the other path")
            }
            else -> Unit
        }
    }

    /** What happened to a call's path is told to its search, and acted on. */
    private fun ofPath(event: SipralEvent, tell: (PathSearch) -> Unit) {
        val (id, call) = tracked.entries.firstOrNull { it.value.handle == event.call } ?: return
        tell(call.path)
        findPath(id)
    }

    /** Ask a call's far end for another path when it is time to: the network
     * changed, or ICE lost the path there was. Off the main thread, since a
     * new socket waits for the STUN server. */
    private fun findPath(id: String) {
        val path = tracked[id]?.path ?: return
        val call = sipCalls?.call(tracked[id]?.handle ?: return) ?: return
        val lost = path.soundLost || pictures[id]?.pathLost == true
        val way = path.next(SystemClock.elapsedRealtime(), lost) ?: return
        scope.launch {
            val refusal = withContext(Dispatchers.IO) {
                try {
                    if (way == PathSearch.Way.SAME_SOCKETS) call.restartIce() else call.moveMedia()
                    null
                } catch (refused: Exception) {
                    refused
                }
            }
            if ((refusal as? SipralException)?.status == SipralStatus.WRONG_STATE) {
                path.busy(SystemClock.elapsedRealtime())
                return@launch
            }
            path.done(sent = refusal == null)
            note(refusal?.let { "the call could not take another path: ${it.message} ($id)" } ?: "the call offered on another path, ${way.name.lowercase()} ($id)")
        }
    }

    private fun registrationChanged(event: SipralEvent) {
        val state = stateOf(event)
        val status = event.message?.let { String(it).lineSequence().firstOrNull()?.trim() }.orEmpty()
        if (status.startsWith("SIP/2.0")) lastAnswer = status
        val code = status.removePrefix("SIP/2.0 ").take(3).toIntOrNull() ?: 0
        note("registration ${state.name.lowercase()}" + (status.takeIf { it.isNotEmpty() }?.let { ": $it" } ?: ""))
        when (state) {
            SipralRegistrationState.REGISTERED, SipralRegistrationState.REFRESHING, SipralRegistrationState.RESTORED -> {
                if (state == SipralRegistrationState.REGISTERED) registeredAt = SystemClock.elapsedRealtime()
                registration = Registration.REGISTERED
                problem = null
                watchMailbox()
            }
            SipralRegistrationState.REGISTERING, SipralRegistrationState.UNVERIFIED -> {
                if (registration != Registration.REGISTERED) registration = Registration.CONNECTING
            }
            SipralRegistrationState.RETRYING -> {
                registration = Registration.CONNECTING
                if (code != 0) problem = registrationProblem(code)
            }
            SipralRegistrationState.FAILED -> {
                registration = Registration.FAILED
                problem = registrationProblem(code)
            }
            SipralRegistrationState.UNREGISTERED -> {
                registration = Registration.OFFLINE
                registeredAt = 0L
            }
            else -> Unit
        }
    }

    /** Ask the server for the account's voicemail box (RFC 3842), once per
     * stack; a server that refuses is no fault, only no indicator. */
    private fun watchMailbox() {
        val made = added ?: return
        if (mailboxWatched) return
        mailboxWatched = true
        scope.launch(Dispatchers.IO) {
            try {
                made.subscribe(made.aor, "message-summary", accept = "application/simple-message-summary")
            } catch (failed: SipralException) {
                note("voicemail subscription refused: ${failed.message}")
            }
        }
    }

    private fun transferDone(event: SipralEvent) {
        val id = calls.firstOrNull { it.call == event.call }?.id ?: return
        if (id !in transferring) return
        transferring = transferring - id
        val status = event.payload.transfer.statusCode.toInt()
        if (status in 200..299) {
            note("transfer of $id done")
        } else {
            transferError = "The transfer did not go through" + if (status > 0) " (SIP $status)." else "."
            note("transfer of $id failed: $status")
        }
    }

    private fun keepDiagnostics() {
        val opened = client ?: return
        scope.launch(Dispatchers.IO) {
            try {
                lastDiagnostics = opened.diagnosticsJson()
            } catch (_: SipralException) {
                // the stack is closing; the previous copy stands
            }
        }
    }

    private suspend fun unregisterAndClose() {
        val opened = client ?: return
        added?.let { lifecycle.forget(it.aor) }
        val made = added
        // a binding the server may still hold, not only one the screen shows as registered: a
        // refresh it refused leaves the earlier binding there, under RETRYING
        if (made != null && (registration == Registration.REGISTERED || registeredAt != 0L)) {
            withContext(Dispatchers.IO) {
                try {
                    withTimeoutOrNull(5_000) {
                        opened.events.awaitNext(timeoutMs = 5_000, matches = { isFinal(it, made) }) { made.unregister() }
                    }
                } catch (failed: Exception) {
                    note("unregister: $failed")
                }
            }
        }
        close()
        registration = Registration.OFFLINE
    }

    private fun close() {
        val opened = client ?: return
        try {
            lastDiagnostics = opened.diagnosticsJson()
        } catch (_: SipralException) {
            // nothing new to keep
        }
        lifecycle.attach(null, null)
        for (job in wiredJobs) job.cancel()
        wiredJobs = emptyList()
        foreground?.cancel()
        foreground = null
        monitor?.close()
        monitor = null
        audio?.close()
        audio = null
        for (shown in pictures.values) shown.close()
        pictures = emptyMap()
        // before the client goes: afterwards nothing would end the calls the
        // framework still shows
        bridge?.endAll()
        bridge = null
        opened.close()
        client = null
        added = null
        registeredAt = 0L
        sipCalls = null
        mailboxWatched = false
        boundAddress = ""
        note("stack closed")
    }

    // Calls

    /**
     * Call what the keypad, Recents or Contacts give: an emergency number
     * goes to the phone's own dialler; anything else through the account.
     * With STUN, placing waits for the media socket's mapping, so it runs off
     * the main thread. With [video] the call offers this phone's picture too.
     */
    fun dial(typed: String, name: String? = null, video: Boolean = VideoTest.place) {
        val number = typed.trim()
        if (number.isEmpty()) return
        callError = null
        if (isEmergency(number)) {
            app.startActivity(Intent(Intent.ACTION_DIAL, Uri.fromParts("tel", cleaned(number), null)).addFlags(Intent.FLAG_ACTIVITY_NEW_TASK))
            return
        }
        val a = account ?: return
        val made = added
        val wired = bridge
        if (made == null || wired == null || registration != Registration.REGISTERED) {
            callError = problem ?: "Not connected yet: the call can start once the account is registered."
            return
        }
        if (current != null) return
        val target = dialTarget(number, a.aor)
        name?.takeIf { it.isNotBlank() }?.let { dialledNames[target] = it }
        note("calling $target" + if (video) " with video" else "")
        val offered = giveVideo(video)
        scope.launch {
            try {
                withContext(Dispatchers.IO) { wired.placeCall(made.handle, target, video = offered) }
            } catch (failed: Exception) {
                callError = "The call did not start: ${failed.message}"
                note("call to $target failed: ${failed.message}")
            }
        }
    }

    fun callVoicemail() {
        settings.voicemail.takeIf { it.isNotBlank() }?.let { dial(it, "Voicemail") }
    }

    /** What a call placed or answered now does about video, kept for its
     * [CallPictures]: both ways, or only to see without the camera. */
    private fun giveVideo(wanted: Boolean): VideoOptions? {
        videoGiven = when {
            !wanted -> null
            mayFilm -> SipralDirection.SEND_RECV
            else -> SipralDirection.RECV_ONLY
        }
        return videoGiven?.let { VideoOptions(codecs = CallPictures.CODEC, direction = it) }
    }

    /** Whether this phone may send a picture: the camera is allowed, or a
     * test takes its place. */
    val mayFilm: Boolean
        get() = VideoTest.synthetic || app.checkSelfPermission(Manifest.permission.CAMERA) == PackageManager.PERMISSION_GRANTED

    /** Answer, with [video] when the caller's picture is wanted too. */
    fun answer(id: String, video: Boolean = false) {
        tracked[id]?.answering = true
        val taken = giveVideo(video)
        note("answering" + if (video) " with video" else "")
        scope.launch {
            try {
                withContext(Dispatchers.IO) { bridge?.answer(id, taken) }
            } catch (failed: Exception) {
                note("answer failed: ${failed.message}")
            }
        }
    }

    fun decline(id: String) {
        tracked[id]?.declined = true
        bridge?.reject(id)
    }

    fun hangup(id: String) {
        bridge?.disconnect(id)
    }

    fun toggleHold(call: TelecomCall) {
        if (call.phase == TelecomPhase.HELD) bridge?.unhold(call.id) else bridge?.hold(call.id)
    }

    /** Mute or unmute the microphone for [id]: the engine's input under
     * AAudio, the platform's microphone mute under AudioRecord. */
    fun toggleMute(id: String) {
        setMuted(id, id !in muted)
    }

    private fun setMuted(id: String, on: Boolean) {
        val engine = client?.audio
        if (engine != null) {
            engine.setMuted(SipralAudioDirection.INPUT, on)
        } else {
            app.getSystemService(AudioManager::class.java).isMicrophoneMute = on
        }
        muted = if (on) muted + id else muted - id
    }

    /** One keypad digit during a call, the way the account sends them. */
    fun dtmf(id: String, digit: Char) {
        val wired = bridge ?: return
        if (account?.keypadTones == KeypadTones.SIP_INFO) {
            val call = sipCalls?.call(wired.callHandleOf(id)) ?: return
            scope.launch(Dispatchers.IO) {
                try {
                    call.sendDtmf(digit.toString(), via = SipralDtmf.INFO_RELAY.value.toLong())
                } catch (failed: SipralException) {
                    note("INFO digit failed: ${failed.message}")
                }
            }
        } else {
            wired.playDtmf(id, digit)
        }
    }

    /** Blind transfer (RFC 3515): the far end is asked to call [typed] in
     * this phone's place; the call ends here once it has. */
    fun transfer(id: String, typed: String) {
        val a = account ?: return
        val call = sipCalls?.call(bridge?.callHandleOf(id) ?: 0L) ?: return
        val target = dialTarget(typed, a.aor)
        transferError = null
        transferring = transferring + id
        note("transferring $id to $target")
        scope.launch {
            try {
                withContext(Dispatchers.IO) { call.transfer(target) }
            } catch (failed: SipralException) {
                transferring = transferring - id
                transferError = "The transfer did not start: ${failed.message}"
            }
        }
    }

    /** The routes the platform offers for [id] (earpiece, speaker,
     * Bluetooth, wired headset), and the one in use. */
    fun routesOf(id: String): Pair<List<AudioRoute>, AudioRoute?> {
        val routed = SipralTelecom.callRoutes.value[id] ?: return emptyList<AudioRoute>() to null
        return routed.routes.value to routed.route.value
    }

    fun selectRoute(id: String, route: AudioRoute) {
        SipralTelecom.callRoutes.value[id]?.requestRoute(route)
    }

    /** A picture is looked at with the phone away from the ear: the speaker,
     * unless something else than the earpiece was chosen or plugged in. */
    fun speakerForVideo(id: String) {
        val (routes, now) = routesOf(id)
        if (now?.kind == AudioRoute.Kind.EARPIECE) {
            routes.firstOrNull { it.kind == AudioRoute.Kind.SPEAKER }?.let { selectRoute(id, it) }
        }
    }

    /** Speaker on, or back to the headset, Bluetooth or earpiece. */
    fun toggleSpeaker(id: String) {
        val (routes, now) = routesOf(id)
        val wanted = if (now?.kind == AudioRoute.Kind.SPEAKER) {
            routes.firstOrNull { it.kind == AudioRoute.Kind.BLUETOOTH }
                ?: routes.firstOrNull { it.kind == AudioRoute.Kind.WIRED_HEADSET }
                ?: routes.firstOrNull { it.kind == AudioRoute.Kind.EARPIECE }
        } else {
            routes.firstOrNull { it.kind == AudioRoute.Kind.SPEAKER }
        }
        wanted?.let { selectRoute(id, it) }
    }

    /** Hang up every call: the call notification's Hang up. */
    fun hangupAll() {
        for (call in calls) {
            if (call.phase != TelecomPhase.ENDED) bridge?.disconnect(call.id)
        }
    }

    fun deleteRecent(id: String) = history.delete(id)

    fun clearRecents() = history.clear()

    /** Show the calls the framework has, write each that ended to Recents,
     * and take the incoming-call notification down once nothing rings. */
    private fun reconcile(now: List<TelecomCall>) {
        calls = now
        val at = SystemClock.elapsedRealtime()
        for (call in now) {
            // a new call starts with nothing said about an earlier one's transfer
            if (call.id !in tracked) transferError = null
            val seen = tracked.getOrPut(call.id) {
                Tracked(
                    incoming = call.direction == TelecomDirection.INCOMING,
                    number = shownNumber(call.caller),
                    name = call.displayName ?: dialledNames.remove(call.caller),
                    startedAt = System.currentTimeMillis(),
                )
            }
            if (call.call != 0L) seen.handle = call.call
            if (call.displayName != null) seen.name = call.displayName
            if (call.phase == TelecomPhase.ACTIVE && seen.answeredAt == null) {
                seen.answeredAt = at
                answeredAt = answeredAt + (call.id to at)
            }
            followVideo(call, seen)
        }
        val gone = tracked.keys.filter { id -> now.none { it.id == id && it.phase != TelecomPhase.ENDED } }
        for (id in gone) {
            val seen = tracked.remove(id) ?: continue
            val ending = endings.remove(seen.handle)
            if (seen.answering && seen.answeredAt == null) {
                // Answer was tapped and the call ended instead: said on the keypad, and again
                // with the reason when the status that gives it comes
                if (ending == null) answerFailed = seen.handle
                callError = answerFailedText(ending?.first ?: 0, account?.encryption == Encryption.REQUIRED)
            }
            history.add(seen.record(at, ending))
            answeredAt = answeredAt - id
            quality = quality - id
            transferring = transferring - id
            pictures[id]?.close()
            pictures = pictures - id
            videoOffered = videoOffered - id
            if (id in muted) setMuted(id, false)
        }
        if (now.none { it.phase == TelecomPhase.RINGING }) {
            app.getSystemService(NotificationManager::class.java).cancel(SipralCallForeground.NOTIFICATION_ID)
        }
        if (gone.isNotEmpty() && !onScreen && now.none { it.phase != TelecomPhase.ENDED }) {
            // the last call ended with the screen away: as if it had just left
            closeForBackground()
        }
        if (now.any { it.call != 0L } && watching?.isActive != true) {
            watching = scope.launch(Dispatchers.IO) { watchMedia() }
        }
    }

    /** Ask once whether a ringing call comes with video, and give a call that
     * was placed or answered its [CallPictures]. */
    private fun followVideo(call: TelecomCall, seen: Tracked) {
        if (call.call == 0L || call.phase == TelecomPhase.ENDED) return
        val opened = client ?: return
        if (call.phase == TelecomPhase.RINGING && call.direction == TelecomDirection.INCOMING && !seen.askedVideo) {
            seen.askedVideo = true
            scope.launch {
                val offered = withContext(Dispatchers.IO) {
                    try {
                        opened.offersVideo(call.call)
                    } catch (_: SipralException) {
                        false
                    }
                }
                if (!offered || call.id !in tracked) return@launch
                note("the caller offers video")
                videoOffered = videoOffered + call.id
                if (VideoTest.answer) answer(call.id, video = true)
            }
        }
        if (call.id in pictures) return
        sipCalls?.call(call.call)?.let { answered ->
            pictures = pictures + (call.id to CallPictures(app, call.id, answered, videoGiven, onScreen, ::note))
            videoGiven = null
        }
    }

    /** One call between its first sight and Recents. */
    private class Tracked(val incoming: Boolean, val number: String, var name: String?, val startedAt: Long) {
        val path = PathSearch(outgoing = !incoming)
        var handle = 0L
        var askedVideo = false
        var answeredAt: Long? = null
        var declined = false
        var answering = false

        fun record(endedAt: Long, ending: Pair<Int, Int>?): CallRecord {
            val answered = answeredAt
            val (status, reason) = ending ?: (0 to 0)
            val outcome = when {
                answered != null -> CallRecord.Outcome.ANSWERED
                incoming && declined -> CallRecord.Outcome.DECLINED
                incoming -> CallRecord.Outcome.MISSED
                else -> CallRecord.Outcome.NOT_ANSWERED
            }
            val endText = when {
                outcome != CallRecord.Outcome.NOT_ANSWERED -> null
                reason == SipralCallEndReason.LOCAL_HANGUP.value || reason == SipralCallEndReason.CANCELLED.value -> "Cancelled"
                else -> callEndText(status)
            }
            return CallRecord(
                startedAt = startedAt,
                incoming = incoming,
                number = number,
                name = name,
                outcome = outcome,
                seconds = answered?.let { ((endedAt - it) / 1000).toInt() } ?: 0,
                endText = endText,
            )
        }
    }

    /**
     * Every live call's score, encryption and network, read each second while
     * there are calls, with a look at whether it is to ask for another path,
     * and a line in the log whenever inbound audio stops and when it comes
     * back, with the length of the gap.
     */
    private suspend fun watchMedia() {
        val watches = HashMap<String, MediaWatch>()
        var tick = 0
        while (currentCoroutineContext().isActive) {
            val live = calls.filter { it.call != 0L && it.phase != TelecomPhase.ENDED }
            if (live.isEmpty()) {
                main.post { quality = emptyMap() }
                return
            }
            val link = SipralNetworkMonitor.current(app).link
            val now = SystemClock.elapsedRealtime()
            val read = HashMap<String, CallQuality>()
            for (call in live) {
                val media = sipCalls?.call(call.call)?.media ?: continue
                val stats = try {
                    media.statistics()
                } catch (_: SipralException) {
                    null
                }
                val encrypted = try {
                    media.encryption().any { it.encrypted }
                } catch (_: SipralException) {
                    false
                }
                read[call.id] = CallQuality(stats?.score?.takeIf { stats.packetsReceived > 0 }, encrypted, link)
                if (stats != null) {
                    when (val change = watches.getOrPut(call.id) { MediaWatch() }.sample(now, stats.packetsReceived)) {
                        is MediaWatch.Change.Stopped -> note("inbound audio stopped (${call.id})")
                        is MediaWatch.Change.Back -> note("inbound audio back after ${change.gapMs} ms (${call.id})")
                        null -> Unit
                    }
                }
            }
            if (tick++ % 4 == 0) {
                main.post {
                    quality = read
                    for (call in live) findPath(call.id)
                }
            }
            delay(250)
        }
    }

    // Notifications

    /** The channel incoming calls ring through, made with the chosen
     * ringtone; a channel's sound is fixed once made, so a new ringtone is a
     * new channel and the old one goes. */
    private fun incomingChannel(context: Context): String {
        val manager = context.getSystemService(NotificationManager::class.java)
        val id = "incoming-${settings.ringtoneGeneration}"
        if (manager.getNotificationChannel(id) == null) {
            manager.notificationChannels.filter { it.id.startsWith("incoming-") && it.id != id }
                .forEach { manager.deleteNotificationChannel(it.id) }
            val sound = settings.ringtone?.let(Uri::parse) ?: Settings.System.DEFAULT_RINGTONE_URI
            val ringing = AudioAttributes.Builder()
                .setUsage(AudioAttributes.USAGE_NOTIFICATION_RINGTONE)
                .setContentType(AudioAttributes.CONTENT_TYPE_SONIFICATION)
                .build()
            manager.createNotificationChannel(
                NotificationChannel(id, "Incoming calls", NotificationManager.IMPORTANCE_HIGH).apply {
                    setSound(sound, ringing)
                    enableVibration(true)
                },
            )
        }
        return id
    }

    /**
     * The incoming-call UI a call owes the user: a notification whose
     * full-screen intent opens the call screen over the lock screen, ringing
     * the chosen ringtone until it is answered or ends, with Answer and
     * Decline. The foreground service shows it; it is posted here, under the
     * service's id, only when Android did not let the service start.
     */
    private fun notifyIncoming(id: String, from: TelecomBridge) {
        val caller = from.calls.value.firstOrNull { it.id == id }?.let { it.displayName ?: shownNumber(it.caller) } ?: "Incoming call"
        note("incoming call: $caller")
        scope.launch {
            // posted twice within a second it would be silenced, and the ringtone with it
            if (SipralCallForeground.awaitShown(id)) return@launch
            if (from.calls.value.none { it.id == id && it.phase == TelecomPhase.RINGING }) return@launch
            app.getSystemService(NotificationManager::class.java)
                .notify(SipralCallForeground.NOTIFICATION_ID, incoming(app, id, caller))
            note("incoming call shown without the call service")
        }
    }

    private fun incoming(context: Context, id: String, caller: String): Notification {
        val open = PendingIntent.getActivity(
            context,
            0,
            Intent(context, MainActivity::class.java).addFlags(Intent.FLAG_ACTIVITY_NEW_TASK),
            PendingIntent.FLAG_IMMUTABLE,
        )
        val answer = PendingIntent.getActivity(
            context,
            1,
            Intent(context, MainActivity::class.java).setAction(ACTION_ANSWER).putExtra(EXTRA_CALL, id)
                .addFlags(Intent.FLAG_ACTIVITY_NEW_TASK),
            PendingIntent.FLAG_IMMUTABLE or PendingIntent.FLAG_UPDATE_CURRENT,
        )
        val decline = PendingIntent.getBroadcast(
            context,
            2,
            Intent(context, CallActionReceiver::class.java).setAction(ACTION_DECLINE).putExtra(EXTRA_CALL, id),
            PendingIntent.FLAG_IMMUTABLE or PendingIntent.FLAG_UPDATE_CURRENT,
        )
        val builder = Notification.Builder(context, incomingChannel(context))
            .setSmallIcon(R.drawable.ic_call_notification)
            .setContentTitle(caller)
            .setContentText("Sipral Phone")
            .setCategory(Notification.CATEGORY_CALL)
            .setContentIntent(open)
            .setFullScreenIntent(open, true)
            .setOngoing(true)
        if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.S) {
            builder.setStyle(Notification.CallStyle.forIncomingCall(Person.Builder().setName(caller).build(), decline, answer))
        } else {
            builder.addAction(Notification.Action.Builder(null, "Decline", decline).build())
            builder.addAction(Notification.Action.Builder(null, "Answer", answer).build())
        }
        // the ringtone repeats until the call is answered, declined or gone
        return builder.build().apply { flags = flags or Notification.FLAG_INSISTENT }
    }

    /** What the call's foreground service shows: for a call that rings, the
     * incoming-call notification; for any other, the call style Android 12
     * and later give a call, with its Hang up. */
    private fun ongoing(context: Context, call: TelecomCall, hangUp: PendingIntent): Notification {
        if (call.phase == TelecomPhase.RINGING) {
            return incoming(context, call.id, call.displayName ?: shownNumber(call.caller).ifEmpty { "Incoming call" })
        }
        val manager = context.getSystemService(NotificationManager::class.java)
        manager.createNotificationChannel(NotificationChannel(ONGOING_CHANNEL, "Ongoing calls", NotificationManager.IMPORTANCE_LOW))
        val who = call.displayName ?: shownNumber(call.caller)
        val open = PendingIntent.getActivity(
            context, 0, Intent(context, MainActivity::class.java).addFlags(Intent.FLAG_ACTIVITY_NEW_TASK),
            PendingIntent.FLAG_IMMUTABLE,
        )
        val builder = Notification.Builder(context, ONGOING_CHANNEL)
            .setSmallIcon(R.drawable.ic_call_notification)
            .setContentTitle(who)
            .setContentText("Sipral Phone call")
            .setCategory(Notification.CATEGORY_CALL)
            .setContentIntent(open)
            .setOngoing(true)
        if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.S) {
            builder.setStyle(Notification.CallStyle.forOngoingCall(Person.Builder().setName(who).build(), hangUp))
        } else {
            builder.addAction(Notification.Action.Builder(null, "Hang up", hangUp).build())
        }
        return builder.build()
    }

    // Send log

    /** What the stack holds now, as the redacted text a report carries, or
     * null with no stack open. */
    fun state(): String? = client?.state()

    /** The decision records of every call the stack still holds, or the
     * last copy kept. */
    fun diagnostics(): String? = try {
        client?.diagnosticsJson()?.also { lastDiagnostics = it } ?: lastDiagnostics
    } catch (_: SipralException) {
        lastDiagnostics
    }

    /** The registration in words, for Connection details and the log. */
    val statusText: String
        get() = when (registration) {
            Registration.REGISTERED -> "Registered"
            Registration.CONNECTING -> "Connecting"
            Registration.FAILED -> "Not registered: ${problem.orEmpty()}"
            Registration.OFFLINE -> "Not registered"
        }

    internal companion object {
        /** The incoming-call notification's Answer, to [MainActivity]. */
        const val ACTION_ANSWER = "org.sipral.phone.ANSWER"

        /** Its Decline, to [CallActionReceiver]. */
        const val ACTION_DECLINE = "org.sipral.phone.DECLINE"
        const val EXTRA_CALL = "org.sipral.phone.CALL"
        const val TAG = "SipralPhone"
        const val ONGOING_CHANNEL = "ongoing"
    }
}
