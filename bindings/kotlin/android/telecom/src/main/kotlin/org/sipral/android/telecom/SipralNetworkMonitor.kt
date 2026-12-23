// SPDX-License-Identifier: AGPL-3.0-only OR LicenseRef-Sipral-Commercial
// Copyright (c) 2026 Sipral

package org.sipral.android.telecom

import android.net.ConnectivityManager
import android.net.LinkProperties
import android.net.Network
import android.net.NetworkCapabilities
import android.content.Context
import java.net.Inet4Address
import java.net.InetAddress
import java.net.NetworkInterface
import java.net.SocketException
import kotlinx.coroutines.CoroutineScope
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.Job
import kotlinx.coroutines.channels.Channel
import kotlinx.coroutines.delay
import kotlinx.coroutines.launch
import org.sipral.SipralEventKind
import org.sipral.SipralException
import org.sipral.SipralLink
import org.sipral.SipralStatus
import org.sipral.idiomatic.SipralClient
import org.sipral.idiomatic.SipralNetwork
import org.sipral.telecom.IdiomaticSipCalls

/**
 * The phone's default network, followed: every change Android reports for
 * it becomes [SipralClient.networkChanged], and every call the stack then
 * asks to move (`SIPRAL_EVENT_KIND_CALL_ADDRESS_WANTED`) is offered at the
 * new network with [org.sipral.idiomatic.SipralCall.moveMedia].
 *
 * Wi-Fi giving way to mobile data, the reverse, and a network coming back
 * after airplane mode change the address the phone is reached at; without
 * this, the registration and every call go on naming the address that is
 * gone, and nothing arrives. Changes are handled one at a time, in the
 * order Android reported them, off the thread it reported them on.
 * [report] hears one line for each thing done, for the application's log.
 *
 * [initial] is the network the client was opened on (`network =` at
 * [SipralClient.open], built with [current]): Android reports the default
 * network as soon as this starts listening, and that first report is then
 * recognised as no change.
 *
 * [movesCalls] off leaves the calls to an application that moves them itself,
 * beside its own [org.sipral.idiomatic.SipralCall.restartIce] for a path lost.
 */
class SipralNetworkMonitor(
    context: Context,
    private val client: SipralClient,
    private val calls: IdiomaticSipCalls,
    scope: CoroutineScope,
    initial: SipralNetwork? = null,
    movesCalls: Boolean = true,
    private val report: (String) -> Unit = {},
) : AutoCloseable {
    private val connectivity = context.getSystemService(ConnectivityManager::class.java)
    private val changes = Channel<SipralNetwork>(Channel.UNLIMITED)
    private var last: SipralNetwork? = initial

    // What Android last said of the default network, and which network that
    // was: when the default moves, the new network's capabilities can arrive
    // before its link properties, and the two must never be mixed across
    // networks (Wi-Fi's kind with the mobile network's address).
    private var current: Network? = null
    private var capabilities: NetworkCapabilities? = null
    private var properties: LinkProperties? = null

    private val callback = object : ConnectivityManager.NetworkCallback() {
        override fun onCapabilitiesChanged(network: Network, now: NetworkCapabilities) {
            follow(network)
            capabilities = now
            offer()
        }

        override fun onLinkPropertiesChanged(network: Network, now: LinkProperties) {
            follow(network)
            properties = now
            offer()
        }

        override fun onLost(network: Network) {
            if (network != current) {
                return
            }
            current = null
            capabilities = null
            properties = null
            changes.trySend(SipralNetwork(SipralLink.DOWN))
        }
    }

    private fun follow(network: Network) {
        if (network != current) {
            current = network
            capabilities = null
            properties = null
        }
    }

    private val worker: Job = scope.launch(Dispatchers.IO) {
        for (next in changes) {
            apply(next)
        }
    }

    private val mover: Job = scope.launch(Dispatchers.IO) {
        if (!movesCalls) return@launch
        val moves = HashMap<Long, Job>()
        client.events.collect { event ->
            if (event.kind == SipralEventKind.CALL_ADDRESS_WANTED.value.toLong()) {
                moves.values.removeAll { it.isCompleted }
                moves.put(event.call, launch { move(event.call) })?.cancel()
            }
        }
    }

    init {
        connectivity.registerDefaultNetworkCallback(callback)
    }

    private fun offer() {
        val transports = capabilities?.let { held -> TRANSPORTS.filter { held.hasTransport(it) }.toSet() } ?: return
        val linked = properties ?: return
        changes.trySend(networkOf(transports, addressesOf(linked), linked.interfaceName))
    }

    private fun apply(next: SipralNetwork) {
        if (next == last) {
            return
        }
        last = next
        try {
            val recovery = client.networkChanged(next)
            report("network ${describe(next)}: ${recovery.name.lowercase()}")
        } catch (refused: SipralException) {
            report("network ${describe(next)} refused: ${refused.message}")
        } catch (refused: java.io.IOException) {
            report("network ${describe(next)}: no socket there (${refused.message})")
        }
    }

    private suspend fun move(handle: Long) {
        var tries = MOVE_TRIES
        while (true) {
            val call = calls.call(handle) ?: return
            try {
                call.moveMedia()
                report("call ${handle.toString(16)}: media offered on the new network")
                return
            } catch (refused: SipralException) {
                // another change of the call, the move to the network before
                // this one perhaps, still waits for its answer
                if (refused.status != SipralStatus.WRONG_STATE || call.media == null || --tries == 0) {
                    report("call ${handle.toString(16)}: media not moved, ${refused.message}")
                    return
                }
            } catch (refused: java.io.IOException) {
                report("call ${handle.toString(16)}: no media socket on the new network (${refused.message})")
                return
            }
            delay(MOVE_AGAIN_MS)
        }
    }

    override fun close() {
        try {
            connectivity.unregisterNetworkCallback(callback)
        } catch (_: IllegalArgumentException) {
            // never registered, or already let go
        }
        changes.close()
        worker.cancel()
        mover.cancel()
    }

    companion object {
        /** As long as a change goes unanswered at most: 64*T1 (RFC 3261
         * §17.1.1.2). */
        private const val MOVE_TRIES = 33
        private const val MOVE_AGAIN_MS = 1_000L

        private val TRANSPORTS = listOf(
            NetworkCapabilities.TRANSPORT_WIFI,
            NetworkCapabilities.TRANSPORT_CELLULAR,
            NetworkCapabilities.TRANSPORT_ETHERNET,
            NetworkCapabilities.TRANSPORT_VPN,
        )

        /**
         * What a network Android describes is to the stack: its kind from
         * the transports it runs over (a VPN over anything is a tunnel), the
         * first IPv4 address it holds, since the stack's sockets are IPv4,
         * and the interface it is on.
         */
        fun networkOf(transports: Set<Int>, addresses: List<InetAddress>, interfaceName: String?): SipralNetwork {
            val link = when {
                NetworkCapabilities.TRANSPORT_VPN in transports -> SipralLink.TUNNEL
                NetworkCapabilities.TRANSPORT_WIFI in transports -> SipralLink.WIFI
                NetworkCapabilities.TRANSPORT_CELLULAR in transports -> SipralLink.CELLULAR
                NetworkCapabilities.TRANSPORT_ETHERNET in transports -> SipralLink.WIRED
                transports.isEmpty() -> SipralLink.DOWN
                else -> SipralLink.WIRED
            }
            val address = addresses.firstOrNull {
                it is Inet4Address && !it.isLoopbackAddress && !it.isLinkLocalAddress
            }?.hostAddress
            return if (address == null) {
                SipralNetwork(SipralLink.DOWN, interfaceName = interfaceName)
            } else {
                SipralNetwork(link, address, interfaceName)
            }
        }

        /** The default network as it is now, [networkOf] what Android says
         * of it: what to open the client on. */
        fun current(context: Context): SipralNetwork {
            val connectivity = context.getSystemService(ConnectivityManager::class.java)
            val network = connectivity.activeNetwork ?: return SipralNetwork(SipralLink.DOWN)
            val held = connectivity.getNetworkCapabilities(network) ?: return SipralNetwork(SipralLink.DOWN)
            val linked = connectivity.getLinkProperties(network) ?: return SipralNetwork(SipralLink.DOWN)
            return networkOf(
                TRANSPORTS.filter { held.hasTransport(it) }.toSet(),
                addressesOf(linked),
                linked.interfaceName,
            )
        }

        /**
         * The addresses a network holds: its own, then, on a network with
         * IPv6 only, the IPv4 address Android's 464XLAT client takes for it
         * (RFC 6877; `192.0.0.4` on its `v4-` interface), through which an
         * IPv4 socket reaches IPv4 servers by the network's NAT64. The link
         * properties hold that one on a stacked link, which they do not show.
         */
        fun addressesOf(linked: LinkProperties): List<InetAddress> =
            addressesOf(linked.linkAddresses.map { it.address }, linked.interfaceName, ::translatorAddresses)

        /** [addressesOf], from a network's own addresses and its interface. */
        fun addressesOf(
            own: List<InetAddress>,
            interfaceName: String?,
            translator: (String) -> List<InetAddress>,
        ): List<InetAddress> {
            if (own.any { it is Inet4Address && !it.isLoopbackAddress && !it.isLinkLocalAddress } || interfaceName == null) {
                return own
            }
            return own + translator(interfaceName)
        }

        /** The IPv4 addresses on the 464XLAT interface beside `interfaceName`, if there is one. */
        fun translatorAddresses(interfaceName: String): List<InetAddress> =
            try {
                NetworkInterface.getByName("v4-$interfaceName")
                    ?.inetAddresses?.toList().orEmpty()
                    .filter { it is Inet4Address }
            } catch (_: SocketException) {
                emptyList()
            }

        private fun describe(network: SipralNetwork): String =
            listOfNotNull(network.link.name.lowercase(), network.interfaceName, network.address).joinToString(" ")
    }
}
