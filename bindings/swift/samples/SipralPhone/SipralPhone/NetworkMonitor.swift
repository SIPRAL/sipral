// SPDX-License-Identifier: AGPL-3.0-only OR LicenseRef-Sipral-Commercial
// Copyright (c) 2026 Sipral

import Darwin
import Network
import Sipral

/// Feeds `SipralStack.networkChanged(to:)` from `NWPathMonitor`. The
/// address is the one the system sends from toward the server (found by
/// connecting a UDP socket, which sends nothing), so Wi-Fi, cellular and a
/// VPN are each told apart by what actually carries the traffic.
final class NetworkMonitor: @unchecked Sendable {
    private let monitor = NWPathMonitor()
    private let queue = DispatchQueue(label: "org.sipral.sample.network")
    /// What the stack was last told, or created on. Only on `queue`.
    private var told: SipralStack.Network?

    /// The network toward `server` (`ip:port`) on `path`.
    static func network(toward server: String, path: NWPath) -> SipralStack.Network {
        guard path.status == .satisfied else { return SipralStack.Network(link: .down) }
        let address = localAddress(toward: server)
        return SipralStack.Network(
            link: link(of: path), address: address, interface: address.flatMap(interface(holding:))
        )
    }

    /// Starts watching and answers the network the stack is created on;
    /// `changed` is called on the monitor's queue whenever a path describes
    /// a different one.
    func start(toward server: String, _ changed: @escaping @Sendable (SipralStack.Network) -> Void) -> SipralStack.Network {
        let first = DispatchSemaphore(value: 0)
        monitor.pathUpdateHandler = { [self] path in
            let now = Self.network(toward: server, path: path)
            guard let before = told else {
                told = now
                first.signal()
                return
            }
            guard now != before else { return }
            told = now
            changed(now)
        }
        monitor.start(queue: queue)
        // NWPathMonitor answers at once; the wait only bounds a system
        // that does not, and then the stack starts on the route alone.
        if first.wait(timeout: .now() + 1) == .timedOut {
            let address = Self.localAddress(toward: server)
            let guess = SipralStack.Network(
                link: address == nil ? .down : .wifi, address: address, interface: address.flatMap(Self.interface(holding:))
            )
            queue.sync { if told == nil { told = guess } }
        }
        return queue.sync { told ?? SipralStack.Network(link: .down) }
    }

    func stop() {
        monitor.cancel()
    }

    static func link(of path: NWPath) -> SipralLink {
        guard path.status == .satisfied else { return .down }
        if path.usesInterfaceType(.wifi) { return .wifi }
        if path.usesInterfaceType(.cellular) { return .cellular }
        if path.usesInterfaceType(.wiredEthernet) { return .wired }
        return .tunnel
    }

    /// The local IPv4 address the system sends from toward `remote`
    /// (`Nat64.hostAddress` through a network's NAT64), or `nil` when
    /// nothing routes there.
    static func localAddress(toward remote: String) -> String? {
        let (host, port) = UDPSocket.parse(remote)
        let route = SipralStack.routeHost(toward: "\(host):\(port == 0 ? 5060 : port)")
        return route == "127.0.0.1" && !host.hasPrefix("127.") ? nil : route
    }

    /// The interface holding `address` (`en0` Wi-Fi, `pdp_ip0` cellular, a
    /// `utun` for a VPN).
    static func interface(holding address: String) -> String? {
        var list: UnsafeMutablePointer<ifaddrs>?
        guard getifaddrs(&list) == 0 else { return nil }
        defer { freeifaddrs(list) }
        var cursor = list
        while let entry = cursor {
            defer { cursor = entry.pointee.ifa_next }
            guard let raw = entry.pointee.ifa_addr, raw.pointee.sa_family == UInt8(AF_INET) else { continue }
            var host = [CChar](repeating: 0, count: Int(NI_MAXHOST))
            guard getnameinfo(raw, socklen_t(raw.pointee.sa_len), &host, socklen_t(host.count), nil, 0, NI_NUMERICHOST) == 0
            else { continue }
            if String(decoding: host.prefix { $0 != 0 }.map { UInt8(bitPattern: $0) }, as: UTF8.self) == address {
                return String(cString: entry.pointee.ifa_name)
            }
        }
        return nil
    }

    /// The server's IPv4 address: `name` itself when it is one, else the
    /// first the system's resolver answers, through the network's NAT64 on
    /// one with IPv6 only (`SipralDns.ipv4Addresses`).
    static func resolve(_ name: String) -> String? {
        var v4 = in_addr()
        if inet_pton(AF_INET, name, &v4) == 1 { return name }
        return SipralDns.ipv4Addresses(of: name).first
    }
}
