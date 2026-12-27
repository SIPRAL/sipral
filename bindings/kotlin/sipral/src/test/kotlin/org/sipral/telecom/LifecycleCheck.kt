// SPDX-License-Identifier: AGPL-3.0-only OR LicenseRef-Sipral-Commercial
// Copyright (c) 2026 Sipral
//
// SipralLifecycle and wakeForPush on a plain JVM, over real stacks and the
// loopback registrar of ReachabilityCheck.kt, with only the telecom
// framework faked: a process that registered, wrote its registration down
// on every acceptance and on the way into the background, and told the
// stack it was suspending; then a new process woken by a push, which shows
// the call ringing before anything is sent, carries the binding on with
// the same Call-ID, and is ready a measured time after its cold start. The
// lifecycle entry points the idiomatic layer adds are called on a live
// client. Run by TelecomCheck.kt's main, under -Xcheck:jni.

package org.sipral.telecom

import java.util.concurrent.ConcurrentHashMap
import java.util.concurrent.CountDownLatch
import java.util.concurrent.Executors
import java.util.concurrent.atomic.AtomicInteger
import kotlinx.coroutines.CoroutineScope
import kotlinx.coroutines.CoroutineStart
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.SupervisorJob
import kotlinx.coroutines.asCoroutineDispatcher
import kotlinx.coroutines.cancel
import kotlinx.coroutines.delay
import kotlinx.coroutines.flow.first
import kotlinx.coroutines.launch
import kotlin.test.assertEquals
import kotlin.test.assertFalse
import kotlin.test.assertNotNull
import kotlin.test.assertNull
import kotlin.test.assertTrue
import org.sipral.SipralEventKind
import org.sipral.SipralRegistrationState
import org.sipral.idiomatic.DatagramRegistrar
import org.sipral.idiomatic.SipralAccount
import org.sipral.idiomatic.SipralAudioMode
import org.sipral.idiomatic.SipralClient
import org.sipral.idiomatic.SipralLifecycle
import org.sipral.idiomatic.SipralSnapshotStore

private class MemoryStore : SipralSnapshotStore {
    val records = ConcurrentHashMap<String, ByteArray>()
    @Volatile
    var writes = 0

    override fun write(key: String, record: ByteArray) {
        writes++
        records[key] = record
    }

    override fun read(key: String): ByteArray? = records[key]

    override fun remove(key: String) {
        records.remove(key)
    }
}

/** A store over a Keystore that is busy until [open], and that refuses the
 * first [refusals] writes the way a failed one throws. */
private class SlowStore(var refusals: Int = 0) : SipralSnapshotStore {
    val records = ConcurrentHashMap<String, ByteArray>()
    val gate = CountDownLatch(1)
    val writes = AtomicInteger()
    val reads = AtomicInteger()

    fun open() = gate.countDown()

    override fun write(key: String, record: ByteArray) {
        gate.await()
        synchronized(this) {
            if (refusals > 0) {
                refusals--
                throw IllegalStateException("the Keystore is busy")
            }
        }
        writes.incrementAndGet()
        records[key] = record
    }

    override fun read(key: String): ByteArray? {
        reads.incrementAndGet()
        gate.await()
        return records[key]
    }

    override fun remove(key: String) {
        gate.await()
        records.remove(key)
    }
}

private inline fun millisOf(block: () -> Unit): Long {
    val start = System.nanoTime()
    block()
    return (System.nanoTime() - start) / 1_000_000
}

/**
 * The store written off the calling thread: a busy store holds nothing up,
 * a burst for one account is merged into one write, a record still waiting
 * is what a restore reads, and a refused write is told and tried again.
 */
internal suspend fun lifecycleWriterChecks(): String {
    val aor = "sip:carol@example.com"
    val scope = CoroutineScope(SupervisorJob() + Dispatchers.Default)
    try {
        DatagramRegistrar().use { registrar ->
            val client = SipralClient.open(audio = SipralAudioMode.Application, bindHost = "127.0.0.1")
            try {
                val account = client.addAccount(aor, registrar.address, registrar = "sip:example.com")
                account.register()
                reaches(account, SipralRegistrationState.REGISTERED)

                // a Keystore that refuses twice, then takes the record
                val refusing = SlowStore(refusals = 2).apply { open() }
                val told = AtomicInteger()
                val retrying = SipralLifecycle(refusing).apply { failed = { told.incrementAndGet() } }
                retrying.keep(account, aor)
                val handed = millisOf { retrying.writeDown() }
                assertTrue(handed < 500, "handed over in $handed ms")
                assertTrue(retrying.awaitWritten(10_000), "the refused record was not written on a later try")
                assertEquals(2, told.get(), "each refusal told")
                assertEquals(1, refusing.writes.get(), "written once the store took it")
                assertNotNull(refusing.records["sipral.registration.$aor"])

                // an application whose callback throws, as a Toast off the main thread does:
                // the writer goes on and the record is still written
                val refusingOnce = SlowStore(refusals = 1).apply { open() }
                val throwing = SipralLifecycle(refusingOnce).apply {
                    failed = { throw IllegalStateException("no Looper on this thread") }
                }
                throwing.keep(account, aor)
                throwing.writeDown()
                assertTrue(
                    throwing.awaitWritten(10_000),
                    "a callback that threw left the writer stopped",
                )
                assertNotNull(refusingOnce.records["sipral.registration.$aor"])

                // a Keystore that stays busy
                val busy = SlowStore()
                val lifecycle = SipralLifecycle(busy)
                lifecycle.keep(account, aor)
                val burst = millisOf { repeat(5) { lifecycle.writeDown() } }
                assertTrue(burst < 500, "five records handed over in $burst ms with the store busy")
                assertFalse(lifecycle.awaitWritten(200), "the store is busy, nothing can be written yet")
                val other = SipralClient.open(audio = SipralAudioMode.Application, bindHost = "127.0.0.1")
                val readBack = try {
                    val added = other.addAccount(aor, registrar.address, registrar = "sip:example.com")
                    var carried = false
                    val restoring = millisOf { carried = lifecycle.restore(added, aor) }
                    assertTrue(carried, "the record waiting for the writer was read back")
                    assertTrue(restoring < 500, "read back in $restoring ms with the store busy")
                    assertEquals(0, busy.reads.get(), "the store was read while a record waited")
                    restoring
                } finally {
                    other.close()
                }
                lifecycle.keep(account, aor)
                lifecycle.attach(client, scope)
                val background = millisOf { assertNotNull(lifecycle.enteredBackground()) }
                assertTrue(background < 500, "into the background in $background ms with the store busy")
                busy.open()
                assertTrue(lifecycle.awaitWritten(5_000), "the writer did not finish once the store was free")
                // the first record, held at the busy store, then everything
                // after it merged into one
                assertEquals(2, busy.writes.get(), "writes once the store was free")
                lifecycle.attach(null, null)
                return "with the store busy, five records and the move to the background handed over in " +
                    "${burst + background} ms and a restore read the waiting record in $readBack ms; once free, " +
                    "one merged write; two refusals told and the record written on the second retry"
            } finally {
                client.close()
            }
        }
    } finally {
        scope.cancel()
    }
}

/**
 * An acceptance whose event is read only once the application is in the
 * background, as when the main thread was busy: the record written on the
 * way there stays.
 */
internal suspend fun lateAcceptanceChecks(): String {
    val aor = "sip:dave@example.com"
    val storeKey = "sipral.registration.$aor"
    val store = MemoryStore()
    val reader = Executors.newSingleThreadExecutor()
    val scope = CoroutineScope(SupervisorJob() + reader.asCoroutineDispatcher())
    val held = CountDownLatch(1)
    try {
        DatagramRegistrar().use { registrar ->
            val client = SipralClient.open(audio = SipralAudioMode.Application, bindHost = "127.0.0.1")
            try {
                val lifecycle = SipralLifecycle(store)
                val account = client.addAccount(aor, registrar.address, registrar = "sip:example.com")
                lifecycle.keep(account, aor)
                lifecycle.attach(client, scope)
                // the reader has subscribed once this has run after it
                scope.launch {}.join()
                scope.launch { held.await() }
                val accepted = CoroutineScope(Dispatchers.Unconfined).launch(start = CoroutineStart.UNDISPATCHED) {
                    client.events.first {
                        it.kind == SipralEventKind.REGISTRATION_CHANGED.value.toLong() &&
                            SipralRegistrationState.of(it.payload.registration.state.toInt()) ==
                            SipralRegistrationState.REGISTERED
                    }
                }
                account.register()
                accepted.join()
                reaches(account, SipralRegistrationState.REGISTERED)
                assertTrue(store.records.isEmpty(), "the event was read before the background")
                assertNotNull(lifecycle.enteredBackground())
                assertTrue(lifecycle.awaitWritten(10_000), "the writer did not finish")
                assertNotNull(store.records[storeKey], "written down on the way into the background")
                held.countDown()
                // after everything that waited for the reader
                scope.launch {}.join()
                assertTrue(lifecycle.awaitWritten(10_000), "the writer did not finish")
                assertNotNull(store.records[storeKey], "the late event removed the registration")
                // back for a moment and away again before the registrar has answered
                lifecycle.enteredForeground()
                assertNotNull(lifecycle.enteredBackground())
                assertTrue(lifecycle.awaitWritten(10_000), "the writer did not finish")
                assertNotNull(store.records[storeKey], "a look at the screen removed the registration")
                // an account that asked for nothing in this process has nothing to go on from
                val erin = client.addAccount("sip:erin@example.com", registrar.address, registrar = "sip:example.com")
                store.write("sipral.registration.erin", byteArrayOf(1))
                lifecycle.keep(erin, "erin")
                lifecycle.enteredForeground()
                assertNotNull(lifecycle.enteredBackground())
                assertTrue(lifecycle.awaitWritten(10_000), "the writer did not finish")
                assertNull(store.records["sipral.registration.erin"], "an account that never registered kept a record")
                return "an acceptance read only in the background leaves the record written on the way there"
            } finally {
                client.close()
            }
        }
    } finally {
        held.countDown()
        scope.cancel()
        reader.shutdown()
    }
}

private fun callIdOf(message: String): String? =
    message.split("\r\n").firstOrNull { it.lowercase().startsWith("call-id:") }?.substringAfter(':')?.trim()

private suspend fun until(what: String, condition: () -> Boolean) {
    repeat(400) {
        if (condition()) return
        delay(25)
    }
    throw AssertionError("timed out waiting for $what")
}

private suspend fun reaches(account: SipralAccount, state: SipralRegistrationState) =
    until("the account to read $state, it reads ${account.registrationState}") { account.registrationState == state }

internal suspend fun lifecycleChecks(): String {
    val aor = "sip:alice@example.com"
    val store = MemoryStore()
    var wall = 1_760_000_000_000L
    val scope = CoroutineScope(SupervisorJob() + Dispatchers.Default)
    try {
        DatagramRegistrar().use { registrar ->
            // the first process
            val first = SipralClient.open(audio = SipralAudioMode.Application, bindHost = "127.0.0.1")
            val lifecycle = SipralLifecycle(store) { wall }
            lifecycle.attach(first, scope)
            val account = first.addAccount(aor, registrar.address, registrar = "sip:example.com")
            assertNull(account.pushEcho, "an account that asked for no push has no echo")
            lifecycle.keep(account, aor)
            account.register()
            reaches(account, SipralRegistrationState.REGISTERED)
            until("the accepted registration to be written down") { store.records.isNotEmpty() }
            val onAcceptance = store.writes
            wall += 60_000
            val suspended = assertNotNull(lifecycle.enteredBackground())
            assertEquals(1L, suspended.unverified, "the one binding stopped counting as live")
            assertTrue(lifecycle.awaitWritten(5_000), "the writer did not finish")
            assertEquals(onAcceptance + 1, store.writes, "written once more on the way into the background")
            val firstCallId = callIdOf(registrar.registers.last())
            assertEquals(SipralRegistrationState.UNVERIFIED, account.registrationState)
            // back in the foreground the binding is proved again, and the
            // acceptance written down: the record is never behind the
            // sequence number the registrar last saw
            val beforeResume = store.writes
            lifecycle.enteredForeground()
            reaches(account, SipralRegistrationState.REGISTERED)
            until("the proof to be written down") { store.writes > beforeResume }
            first.interfaceLost()
            first.nameResolutionLost()
            lifecycle.attach(null, null)
            first.close()
            val sentBefore = registrar.registers.size

            // the process the system started again for a push, ten minutes on
            wall += 600_000
            val second = SipralClient.open(audio = SipralAudioMode.Application, bindHost = "127.0.0.1")
            try {
                val woken = SipralLifecycle(store) { wall }
                woken.attach(second, scope)
                val log = Log()
                val platform = FakePlatform(log)
                val added = second.addAccount(aor, registrar.address, registrar = "sip:example.com")
                val bridge = TelecomBridge(platform, IdiomaticSipCalls(second, listOf(added)))
                platform.bridge = bridge
                bridge.collect(scope, second.events)
                val wake = wakeForPush(second, added, bridge, woken, aor, "sip:bob@example.com", "Bob")
                assertTrue(wake.restored, "the registration was carried on")
                assertEquals(0, log.indexOf("report ${wake.id}"), "the call was shown before anything else: ${log.snapshot()}")
                reaches(added, SipralRegistrationState.REGISTERED)
                val refresh = registrar.registers.drop(sentBefore)
                assertEquals(1, refresh.size, "one REGISTER, the announce's refresh: $refresh")
                assertEquals(firstCallId, callIdOf(refresh.first()), "it continues the first process's binding")
                val ready = assertNotNull(added.timeToReadyMs)
                assertTrue(ready in 0..10_000, "ready $ready ms after the cold start")
                assertEquals(TelecomPhase.RINGING, bridge.calls.value.single().phase)
                bridge.reject(wake.id)
                woken.forget(aor)
                assertTrue(woken.awaitWritten(5_000), "the writer did not finish")
                assertTrue(store.records.isEmpty(), "forgotten")

                // a third process with nothing written down registers from the
                // beginning, and still shows the call first
                val third = SipralClient.open(audio = SipralAudioMode.Application, bindHost = "127.0.0.1")
                try {
                    val fresh = third.addAccount(aor, registrar.address, registrar = "sip:example.com")
                    val thirdLog = Log()
                    val thirdPlatform = FakePlatform(thirdLog)
                    val thirdBridge = TelecomBridge(thirdPlatform, IdiomaticSipCalls(third, listOf(fresh)))
                    thirdPlatform.bridge = thirdBridge
                    thirdBridge.collect(scope, third.events)
                    val cold = wakeForPush(third, fresh, thirdBridge, SipralLifecycle(store) { wall }, aor, "sip:bob@example.com")
                    assertFalse(cold.restored)
                    reaches(fresh, SipralRegistrationState.REGISTERED)
                    assertTrue(callIdOf(registrar.registers.last()) != firstCallId, "a new binding")
                    thirdBridge.reject(cold.id)
                } finally {
                    third.close()
                }
                return "a registration written down on acceptance and on the way into the background " +
                    "(suspending: ${suspended.unverified} unverified), a process woken by a push ten minutes " +
                    "later showed the call first, carried the binding on its Call-ID with one REGISTER and was " +
                    "ready $ready ms after its cold start; with nothing written down, a new binding"
            } finally {
                second.close()
            }
        }
    } finally {
        scope.cancel()
    }
}
