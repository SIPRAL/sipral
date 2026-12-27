// SPDX-License-Identifier: AGPL-3.0-only OR LicenseRef-Sipral-Commercial
// Copyright (c) 2026 Sipral

package org.sipral.idiomatic

import java.nio.ByteBuffer
import java.util.concurrent.Executors
import java.util.concurrent.ScheduledExecutorService
import java.util.concurrent.TimeUnit
import kotlinx.coroutines.CoroutineScope
import kotlinx.coroutines.Job
import kotlinx.coroutines.launch
import org.sipral.SipralEventKind
import org.sipral.SipralException
import org.sipral.SipralRegistrationState
import org.sipral.SipralStatus
import org.sipral.SipralSuspending

/**
 * Where [SipralLifecycle] writes registrations down: one record per key,
 * opaque bytes. On Android, `org.sipral.android.telecom.SipralKeystoreStore`
 * keeps them encrypted under a key the Android Keystore holds; a record
 * names an address of record, so it is the application's to protect.
 */
interface SipralSnapshotStore {
    fun write(key: String, record: ByteArray)
    fun read(key: String): ByteArray?
    fun remove(key: String)
}

/**
 * A client tied to the application's own lifecycle on a phone, the
 * Kotlin counterpart of the .NET `SipralAppLifecycle` (`docs/16-lifecycle.md`,
 * `docs/15-mobile.md` "C3"):
 *
 * - every registration a registrar accepts for a [keep]-ed account is
 *   written down ([SipralAccount.freeze]) with the wall-clock time, so the
 *   record is never older than the binding's last refresh, whose sequence
 *   number the next process has to continue past;
 * - [enteredBackground] writes each down once more and then tells the stack
 *   it is [SipralClient.suspending], in that order: once told, the stack no
 *   longer counts a registration as bound, and there would be nothing to
 *   write;
 * - [enteredForeground] is [SipralClient.resumed];
 * - [restore], in a process the system started again (a push, the user),
 *   reads the record back onto the account just added
 *   ([SipralAccount.thaw]) with how long it sat, measured on the wall clock,
 *   since a monotonic one does not survive the process.
 *
 * The cold start after a push, in the order a push needs it, is
 * `org.sipral.telecom.wakeForPush`, over this.
 *
 * The store is written on a thread of the lifecycle's own, never on the
 * thread that called: a store over the Android Keystore can wait seconds
 * while the Keystore is busy, and on the main thread that is an application
 * not responding. A registration is frozen where it is asked for, so the
 * record holds the
 * binding as it stood then, and handed over; records for one key that
 * arrive while the writer is busy are merged into the last of them. A write
 * the store refuses is told to [failed] and tried again, after 1, 2, 4, 8,
 * 16 and 32 seconds, and after that with the next record handed over;
 * meanwhile [restore] reads the record still waiting, never an older one
 * from the store. [awaitWritten] waits for the writer, off the main thread.
 */
class SipralLifecycle(
    private val store: SipralSnapshotStore,
    private val wallClockMs: () -> Long = System::currentTimeMillis,
) {
    private val writer: ScheduledExecutorService = storeWriter()
    private val lock = Object()
    private val kept = LinkedHashMap<String, SipralAccount>()
    private var client: SipralClient? = null
    private var watching: Job? = null

    /** Records not yet in the store, by store key; null removes it. */
    private val pending = LinkedHashMap<String, ByteArray?>()
    /** The batch the writer is putting into the store right now: still
     * what [restore] reads, until the store has it. */
    private var writing: Map<String, ByteArray?> = emptyMap()
    private var draining = false
    private var retries = 0

    /** Told, on the writer, when a record could not be written, and on the
     * calling thread when one could not be read back; the stack carries on
     * either way. */
    @Volatile
    var failed: (Exception) -> Unit = {}

    /** The client the lifecycle applies to, and the scope its
     * registrations are followed in; null to let it go. */
    fun attach(client: SipralClient?, scope: CoroutineScope?) {
        val previous = synchronized(lock) {
            val job = watching
            this.client = client
            watching = null
            job
        }
        previous?.cancel()
        if (client == null || scope == null) {
            return
        }
        val job = scope.launch {
            client.events.collect { event ->
                if (event.kind != SipralEventKind.REGISTRATION_CHANGED.value.toLong()) return@collect
                val state = SipralRegistrationState.of(event.payload.registration.state.toInt())
                val entry = synchronized(lock) { kept.entries.firstOrNull { it.value.handle == event.account } }
                    ?: return@collect
                when (state) {
                    SipralRegistrationState.REGISTERED -> write(entry.key, entry.value)
                    SipralRegistrationState.UNREGISTERED, SipralRegistrationState.FAILED -> hand(PREFIX + entry.key, null)
                    else -> Unit
                }
            }
        }
        synchronized(lock) { watching = job }
    }

    /** Write [account]'s registration down under [key] from now on. The
     * key names the account across processes, so it must not change between
     * runs; its address of record is the obvious one. */
    fun keep(account: SipralAccount, key: String) {
        require(key.isNotEmpty()) { "a key names the account across processes" }
        synchronized(lock) { kept[key] = account }
    }

    /** Stop keeping [key], and remove what was written: for an account the
     * user removed or unregistered. */
    fun forget(key: String) {
        synchronized(lock) { kept.remove(key) }
        hand(PREFIX + key, null)
    }

    /**
     * Read what was written under [key] back onto [account], just added and
     * not registered, and keep it from then on. True when it was carried on:
     * the account reads `RESTORED` until a registrar answers its next
     * REGISTER, which [SipralAccount.refreshBinding] (or the announce a push
     * makes) sends at once. False when there was nothing usable: the
     * application registers from the beginning.
     *
     * A record still waiting for the writer is read from memory; otherwise
     * the store is read on the calling thread, which over the Android
     * Keystore must not be the main one (a push's `wakeForPush` runs on the
     * messaging service's own thread).
     */
    fun restore(account: SipralAccount, key: String): Boolean {
        keep(account, key)
        val storeKey = PREFIX + key
        val waiting = synchronized(lock) {
            when {
                pending.containsKey(storeKey) -> Waiting(pending[storeKey])
                writing.containsKey(storeKey) -> Waiting(writing[storeKey])
                else -> null
            }
        }
        val record = when {
            waiting != null -> waiting.record
            else -> try {
                store.read(storeKey)
            } catch (unreadable: Exception) {
                failed(unreadable)
                null
            }
        } ?: return false
        val (writtenAt, snapshot) = parse(record) ?: run {
            hand(storeKey, null)
            return false
        }
        val asleep = (wallClockMs() - writtenAt).coerceAtLeast(0)
        return try {
            account.thaw(snapshot, asleep)
            true
        } catch (refused: SipralException) {
            failed(refused)
            hand(storeKey, null)
            false
        }
    }

    /**
     * Waits until every record handed over is in the store, or [timeoutMs]
     * has passed; true when nothing is left waiting. It blocks the calling
     * thread, so not the main one: for an application that has to know the
     * records are on disk, a worker finishing, or a test.
     */
    fun awaitWritten(timeoutMs: Long): Boolean {
        val deadline = System.nanoTime() + TimeUnit.MILLISECONDS.toNanos(timeoutMs)
        synchronized(lock) {
            while (pending.isNotEmpty() || draining) {
                val left = TimeUnit.NANOSECONDS.toMillis(deadline - System.nanoTime())
                if (left <= 0) return false
                lock.wait(left)
            }
        }
        return true
    }

    /** Every kept account frozen and handed to the writer, then
     * [SipralClient.suspending]; null when no client is attached. Neither
     * waits for the store. */
    fun enteredBackground(): SipralSuspending? {
        val current = synchronized(lock) { client } ?: return null
        writeDown()
        return current.suspending()
    }

    /** Every kept account frozen now and handed to the writer, the stack
     * told nothing. */
    fun writeDown() {
        val accounts = synchronized(lock) { kept.entries.map { it.key to it.value } }
        for ((key, account) in accounts) {
            write(key, account)
        }
    }

    /** [SipralClient.resumed], when a client is attached. */
    fun enteredForeground() {
        synchronized(lock) { client }?.resumed()
    }

    /** With no binding to freeze the record goes only when the registration
     * is over: in the background, and from a resume to the registrar's answer,
     * the stack counts none as bound and the record is still the one to keep. */
    private fun write(key: String, account: SipralAccount) {
        val snapshot = try {
            account.freeze()
        } catch (refused: SipralException) {
            if (refused.status != SipralStatus.WRONG_STATE) {
                failed(refused)
            } else if (runCatching { account.registrationState }.getOrNull() in ENDED) {
                hand(PREFIX + key, null)
            }
            return
        }
        hand(PREFIX + key, ByteBuffer.allocate(8 + snapshot.size).putLong(wallClockMs()).put(snapshot).array())
    }

    /** [record] (null: a removal) is what [storeKey] should hold; the writer
     * takes it, merged with any other still waiting for the same key. */
    private fun hand(storeKey: String, record: ByteArray?) {
        synchronized(lock) {
            pending.remove(storeKey)
            pending[storeKey] = record
            if (!draining) {
                draining = true
                retries = 0
                writer.execute(::drain)
            }
        }
    }

    /** On the writer: everything waiting, into the store; what it refuses
     * waits again, unless a newer record for its key came meanwhile. */
    private fun drain() {
        while (true) {
            val batch = synchronized(lock) {
                if (pending.isEmpty()) {
                    draining = false
                    lock.notifyAll()
                    return
                }
                LinkedHashMap(pending).also {
                    pending.clear()
                    writing = it
                }
            }
            val refused = LinkedHashMap<String, ByteArray?>()
            for ((storeKey, record) in batch) {
                try {
                    if (record == null) store.remove(storeKey) else store.write(storeKey, record)
                } catch (unwritable: Exception) {
                    refused[storeKey] = record
                    // the application's own: a callback that throws, as a Toast off the main
                    // thread does, must not leave the writer claimed with nothing scheduled
                    try {
                        failed(unwritable)
                    } catch (ignored: Exception) {
                    }
                }
            }
            synchronized(lock) { writing = emptyMap() }
            if (refused.isEmpty()) continue
            synchronized(lock) {
                for ((storeKey, record) in refused) {
                    if (!pending.containsKey(storeKey)) pending[storeKey] = record
                }
                if (retries < RETRY_SECONDS.size) {
                    // the Keystore is busy or has gone: the writer stays
                    // claimed, and tries again later rather than at once
                    writer.schedule(::drain, RETRY_SECONDS[retries++], TimeUnit.SECONDS)
                } else {
                    // given up for now: the next record handed over tries
                    // everything still waiting again
                    draining = false
                    lock.notifyAll()
                }
            }
            return
        }
    }

    /** A record [restore] found waiting for the writer; null for a removal. */
    private class Waiting(val record: ByteArray?)

    internal companion object {
        const val PREFIX = "sipral.registration."
        private val ENDED = setOf(SipralRegistrationState.FAILED, SipralRegistrationState.UNREGISTERED)
        private val RETRY_SECONDS = longArrayOf(1, 2, 4, 8, 16, 32)

        /** One daemon thread per lifecycle: the store is only ever written
         * from it, in the order records were handed over. */
        fun storeWriter(): ScheduledExecutorService = Executors.newSingleThreadScheduledExecutor { task ->
            Thread(task, "sipral-lifecycle-store").apply { isDaemon = true }
        }

        /** Eight bytes of wall-clock milliseconds, big-endian, then the
         * snapshot; null for anything shorter. */
        fun parse(record: ByteArray): Pair<Long, ByteArray>? {
            if (record.size <= 8) {
                return null
            }
            val buffer = ByteBuffer.wrap(record)
            return buffer.getLong() to record.copyOfRange(8, record.size)
        }
    }
}
