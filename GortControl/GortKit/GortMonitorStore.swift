//
//  GortMonitorStore.swift
//  GortKit
//
//  Shared observable state, UDP 5002 discovery packet builder/parser,
//  macOS UserNotifications health alerting, and formatting helpers used by
//  GortControl, GortMenuHelper, and gortctl.
//

import Foundation
import Observation
import Network
import UserNotifications

// MARK: - Human-Readable Capacity Formatting (Decimal TB/GB, matching B810i Firmware)

public enum GortFormat {
    public static func bytes(_ value: UInt64) -> String {
        let formatter = ByteCountFormatter()
        formatter.countStyle = .decimal
        formatter.allowedUnits = [.useGB, .useTB, .usePB]
        formatter.includesUnit = true
        formatter.isAdaptive = true
        return formatter.string(fromByteCount: Int64(clamping: value))
    }

    public static func exactTerabytes(_ value: UInt64) -> String {
        let tb = Double(value) / 1_000_000_000_000.0
        if tb >= 1.0 {
            return String(format: "%.1f TB", tb)
        }
        let gb = Double(value) / 1_000_000_000.0
        return String(format: "%.0f GB", gb)
    }

    public static func percentage(_ fraction: Double) -> String {
        String(format: "%.1f%%", fraction * 100.0)
    }

    /// Formats a byte count using binary (base-1024) IEC units (`TiB`, `GiB`, `MiB`),
    /// matching how OEM Dashboard reports usable OS/BeyondRAID capacity alongside
    /// decimal drive-label TB totals.
    public static func binary(_ value: UInt64) -> String {
        if value == 0 { return "0 B" }
        let tib = Double(value) / 1_099_511_627_776.0
        if tib >= 1.0 {
            return String(format: "%.2f TiB", tib)
        }
        let gib = Double(value) / 1_073_741_824.0
        if gib >= 1.0 {
            return String(format: "%.2f GiB", gib)
        }
        let mib = Double(value) / 1_048_576.0
        if mib >= 1.0 {
            return String(format: "%.1f MiB", mib)
        }
        return "\(value) B"
    }
}

// MARK: - UDP 5002 Discovery Packet Builder (NetBroadcastThread @ 0x1000b1482)

public struct DiscoveredGortDevice: Identifiable, Equatable, Sendable {
    public var id: String { "\(ipAddress):\(port)" }
    public let ipAddress: String
    public let port: UInt16
    public let serialOrName: String

    public init(ipAddress: String, port: UInt16 = GortProtocol.managementPort, serialOrName: String = "B810i") {
        self.ipAddress = ipAddress
        self.port = port
        self.serialOrName = serialOrName
    }
}

public enum GortDiscovery {
    /// Builds the 306-byte (0x132) DRINETTM UDP broadcast probe verified from
    /// NetBroadcastThread::HandleTimeoutEvent @ 0x1000b1482.
    public static func makeBroadcastProbe(
        localIPv4: UInt32 = 0,
        initiatorName: String = "iqn.2026-11.com.gortcontrol:discovery",
        callbackPort: UInt16 = 0x0001
    ) -> Data {
        var buf = [UInt8](repeating: 0, count: 0x132)
        let magic = Array("DRINETTM".utf8)
        buf.replaceSubrange(0..<8, with: magic)
        Wire.putBE32(&buf, 0x08, localIPv4)
        Wire.putBE16(&buf, 0x0c, callbackPort)
        Wire.putBE32(&buf, 0x0e, 0x0000_0036)

        let svcID = Array("GortControl-macOS".utf8.prefix(0x1f))
        buf.replaceSubrange(0x12..<(0x12 + svcID.count), with: svcID)

        let initBytes = Array(initiatorName.utf8.prefix(0xfe))
        buf.replaceSubrange(0x32..<(0x32 + initBytes.count), with: initBytes)
        return Data(buf)
    }

    public static func isSimulatorSerial(_ serial: String) -> Bool {
        let u = serial.uppercased()
        return u.hasPrefix("DRB810E") || u.hasPrefix("DRB810S") || u.hasPrefix("DRB8100")
    }

    /// One responder found by network discovery (UDP 5002 or verified TCP 5001 probe).
    public struct DiscoveryHit: Identifiable, Equatable, Sendable, Codable {
        public let sourceAddress: String
        public let serialOrName: String
        public let deviceName: String
        public let alternateAddresses: [String]
        public let isDRINETTMFramed: Bool
        public let opcode: UInt8
        public let rawHex: String
        public var id: String { sourceAddress }

        public init(
            sourceAddress: String,
            serialOrName: String,
            deviceName: String = "",
            alternateAddresses: [String] = [],
            isDRINETTMFramed: Bool,
            opcode: UInt8,
            rawHex: String
        ) {
            self.sourceAddress = sourceAddress
            self.serialOrName = serialOrName
            self.deviceName = deviceName
            self.alternateAddresses = alternateAddresses
            self.isDRINETTMFramed = isDRINETTMFramed
            self.opcode = opcode
            self.rawHex = rawHex
        }
    }

    /// Probes a specific IP on TCP 5001 (read-only GORTMGMT login + VPD/settings check)
    /// without mutating anything on the device.
    public static func probeHost(_ host: String, port: UInt16 = GortProtocol.managementPort) async throws -> GortSnapshot {
        let transport = GortTCPTransport(host: host, port: port, readOnlyLocked: true)
        try await transport.connect()
        defer {
            Task { await transport.disconnect() }
        }
        let client = GortClient(transport: transport)
        return try await client.pollSnapshot()
    }

    /// Fast non-blocking POSIX TCP port reachability check for IPv4 addresses (~1ms on ECONNREFUSED).
    public static func tcpPortOpen(host: String, port: UInt16 = GortProtocol.managementPort, timeoutMs: Int32 = 350) -> Bool {
        var inAddr = in_addr()
        guard inet_pton(AF_INET, host, &inAddr) == 1 else { return false }

        let fd = socket(AF_INET, SOCK_STREAM, 0)
        guard fd >= 0 else { return false }
        defer { close(fd) }

        let flags = fcntl(fd, F_GETFL, 0)
        if flags >= 0 {
            _ = fcntl(fd, F_SETFL, flags | O_NONBLOCK)
        }

        var addr = sockaddr_in()
        addr.sin_family = sa_family_t(AF_INET)
        addr.sin_port = port.bigEndian
        addr.sin_addr = inAddr

        let rc = withUnsafePointer(to: &addr) {
            $0.withMemoryRebound(to: sockaddr.self, capacity: 1) {
                connect(fd, $0, socklen_t(MemoryLayout<sockaddr_in>.size))
            }
        }
        if rc == 0 { return true }
        guard errno == EINPROGRESS else { return false }

        var pfd = pollfd(fd: fd, events: Int16(POLLOUT), revents: 0)
        let ready = poll(&pfd, 1, timeoutMs)
        guard ready > 0 else { return false }

        var soErr: Int32 = 0
        var soLen = socklen_t(MemoryLayout<Int32>.size)
        guard getsockopt(fd, SOL_SOCKET, SO_ERROR, &soErr, &soLen) == 0 else { return false }
        return soErr == 0
    }

    /// Enumerates host IPv4 addresses across active `en*` / LAN subnets that have at most
    /// `maxHostsPerInterface` hosts (i.e. `/24` or smaller, avoiding wide `/16` sweeps).
    public static func subnetIPv4Addresses(maxHostsPerInterface: Int = 254) -> [String] {
        var out: [String] = []
        var seen = Set<UInt32>()
        for iface in allLocalInterfaces() {
            let network = iface.ip & iface.mask
            let broadcast = iface.ip | ~iface.mask
            guard broadcast > network &+ 1 else { continue }
            let count = Int(broadcast - network - 1)
            guard count >= 1 && count <= maxHostsPerInterface else { continue }
            for hostInt in (network + 1)...(broadcast - 1) where seen.insert(hostInt).inserted {
                let s = "\((hostInt >> 24) & 0xff).\((hostInt >> 16) & 0xff).\((hostInt >> 8) & 0xff).\(hostInt & 0xff)"
                out.append(s)
            }
        }
        return out
    }

    /// Performs a fast read-only GORTMGMT identity probe (`VPD 0x80` serial + `0x09` device name)
    /// against one host. Returns nil immediately if TCP 5001 is closed.
    public static func probeIdentity(
        host: String,
        port: UInt16 = GortProtocol.managementPort,
        tcpTimeoutMs: Int32 = 350,
        sessionTimeout: TimeInterval = 2.0
    ) async -> DiscoveryHit? {
        let open = await Task.detached(priority: .userInitiated) {
            tcpPortOpen(host: host, port: port, timeoutMs: tcpTimeoutMs)
        }.value
        guard open else { return nil }

        let transport = GortTCPTransport(host: host, port: port, readOnlyLocked: true)
        do {
            try await transport.connect(timeout: sessionTimeout)
            defer { Task { await transport.disconnect() } }
            let client = GortClient(transport: transport)
            var serial = ""
            if let vpdRaw = try? await transport.dataIn(
                cdb: ESACDB.inquiry6(vpdPage: 0x80, allocationLength: 0x24),
                expectedLength: 0x24
            ), let parsed = try? ESAModePageCodec.parseVPDSerial(vpdRaw) {
                serial = parsed.uppercased()
            }
            var deviceName = ""
            if let sysRaw = try? await client.modeSense(subPage: .systemSettings, payloadSize: 0x30),
               let sys = try? ESAModePageCodec.parseSystemSettings(sysRaw) {
                deviceName = sys.name.trimmingCharacters(in: .whitespacesAndNewlines)
            }
            guard !serial.isEmpty || !deviceName.isEmpty else { return nil }
            return DiscoveryHit(
                sourceAddress: host,
                serialOrName: serial.isEmpty ? deviceName : serial,
                deviceName: deviceName,
                isDRINETTMFramed: false,
                opcode: 0x01,
                rawHex: ""
            )
        } catch {
            return nil
        }
    }

    /// Scans TCP 5001 across known hosts, loopback, and local `/24` LAN interfaces, returning
    /// only hosts that respond with valid read-only GORTMGMT identity. Useful alongside UDP 5002
    /// when `DDService64d` is co-resident on the same Mac (because B810i `AddHost` deduplicates by
    /// source IP and drops immediate callbacks to other processes on the same host).
    public static func scanTCP5001(
        extraTargets: [String] = [],
        includeSubnetScan: Bool = true,
        preferredHost: String? = nil
    ) async -> [DiscoveryHit] {
        var candidates: [String] = []
        var seen = Set<String>()
        func addCandidate(_ raw: String?) {
            guard let raw else { return }
            let s = raw.trimmingCharacters(in: .whitespacesAndNewlines)
            guard !s.isEmpty, seen.insert(s).inserted else { return }
            candidates.append(s)
        }
        addCandidate(preferredHost)
        for t in extraTargets { addCandidate(t) }
        addCandidate("127.0.0.1")
        for iface in allLocalInterfaces() {
            let ip = iface.ip
            addCandidate("\((ip >> 24) & 0xff).\((ip >> 16) & 0xff).\((ip >> 8) & 0xff).\(ip & 0xff)")
        }
        if includeSubnetScan {
            for ip in subnetIPv4Addresses() { addCandidate(ip) }
        }
        guard !candidates.isEmpty else { return [] }

        let openHosts: [String] = await Task.detached(priority: .userInitiated) {
            let lock = NSLock()
            var found = Array<String?>(repeating: nil, count: candidates.count)
            DispatchQueue.concurrentPerform(iterations: candidates.count) { idx in
                let host = candidates[idx]
                if tcpPortOpen(host: host, port: GortProtocol.managementPort, timeoutMs: 350) {
                    lock.lock()
                    found[idx] = host
                    lock.unlock()
                }
            }
            return found.compactMap { $0 }
        }.value

        guard !openHosts.isEmpty else { return [] }

        var rawHits: [DiscoveryHit] = []
        await withTaskGroup(of: DiscoveryHit?.self) { group in
            for host in openHosts {
                group.addTask {
                    await probeIdentity(host: host)
                }
            }
            for await hit in group {
                if let hit { rawHits.append(hit) }
            }
        }

        return consolidateHits(rawHits, preferredHost: preferredHost)
    }

    /// Merges duplicate hits for the same physical device (e.g. dual-NIC B810i `.3` + `.4`
    /// sharing one serial, or GortSim on both `127.0.0.1` and LAN IP) into one entry.
    public static func consolidateHits(_ hits: [DiscoveryHit], preferredHost: String? = nil) -> [DiscoveryHit] {
        var result: [DiscoveryHit] = []
        for hit in hits {
            if let idx = result.firstIndex(where: {
                (!hit.serialOrName.isEmpty && $0.serialOrName == hit.serialOrName) || $0.sourceAddress == hit.sourceAddress
            }) {
                let existing = result[idx]
                let pickNewPrimary: Bool = {
                    if let preferredHost, !preferredHost.isEmpty {
                        if hit.sourceAddress == preferredHost && existing.sourceAddress != preferredHost { return true }
                        if existing.sourceAddress == preferredHost && hit.sourceAddress != preferredHost { return false }
                    }
                    if existing.sourceAddress == "127.0.0.1" && hit.sourceAddress != "127.0.0.1" { return true }
                    if hit.sourceAddress == "127.0.0.1" && existing.sourceAddress != "127.0.0.1" { return false }
                    return false
                }()
                let primary = pickNewPrimary ? hit : existing
                let secondary = pickNewPrimary ? existing : hit
                var alts = Set(primary.alternateAddresses + secondary.alternateAddresses)
                if secondary.sourceAddress != primary.sourceAddress && secondary.sourceAddress != "127.0.0.1" {
                    alts.insert(secondary.sourceAddress)
                }
                let bestName = !primary.deviceName.isEmpty ? primary.deviceName : secondary.deviceName
                let bestSerial = !primary.serialOrName.isEmpty ? primary.serialOrName : secondary.serialOrName
                result[idx] = DiscoveryHit(
                    sourceAddress: primary.sourceAddress,
                    serialOrName: bestSerial,
                    deviceName: bestName,
                    alternateAddresses: alts.sorted(),
                    isDRINETTMFramed: primary.isDRINETTMFramed || secondary.isDRINETTMFramed,
                    opcode: primary.opcode != 0 ? primary.opcode : secondary.opcode,
                    rawHex: !primary.rawHex.isEmpty ? primary.rawHex : secondary.rawHex
                )
            } else {
                result.append(hit)
            }
        }
        return result.sorted { lhs, rhs in
            let lSim = isSimulatorSerial(lhs.serialOrName)
            let rSim = isSimulatorSerial(rhs.serialOrName)
            if lSim != rSim { return lSim }
            return lhs.sourceAddress < rhs.sourceAddress
        }
    }

    // MARK: UDP 5002 broadcast discovery

    /// Best-effort serial extraction: live B810i serials match D+[RA|RB]+6 digits+letter+5 digits
    /// (observed: DRA184801C00172; simulator: DRB162801A00429).
    public static func extractSerial(from data: Data) -> String {
        let s = String(decoding: data, as: UTF8.self)
        guard let re = try? NSRegularExpression(pattern: "D[RA][AB][0-9A-Z]{7}\\d{5}", options: [.caseInsensitive]),
              let m = re.firstMatch(in: s, range: NSRange(s.startIndex..., in: s)),
              let range = Range(m.range, in: s) else {
            return ""
        }
        return String(s[range]).uppercased()
    }

    /// Parses the 310-byte GORTMGMT TCP discovery callback sent by B810i / gortsim.
    public static func parseGortCallback(_ raw: Data, fallbackAddress: String) -> DiscoveryHit? {
        guard raw.count >= 0x120 else { return nil }
        let b = Array(raw)
        guard Array(b[0..<8]) == Array("GORTMGMT".utf8) else { return nil }
        let serialRaw = b[0x0d..<0x10d].prefix(while: { $0 != 0 })
        let serial = String(decoding: serialRaw, as: UTF8.self).uppercased()
        let rec0 = "\(b[0x11a]).\(b[0x11b]).\(b[0x11c]).\(b[0x11d])"
        let rec1 = "\(b[0x120]).\(b[0x121]).\(b[0x122]).\(b[0x123])"
        let addr = (rec0 != "0.0.0.0") ? rec0 : (rec1 != "0.0.0.0" ? rec1 : fallbackAddress)
        return DiscoveryHit(
            sourceAddress: addr,
            serialOrName: serial,
            isDRINETTMFramed: false,
            opcode: b[8],
            rawHex: raw.map { String(format: "%02x", $0) }.joined()
        )
    }

    /// Parses a raw discovery response. If it carries the documented 16-byte
    /// `DRINETTM` header (tm_socket_protocol_ref.md §4), the BE32 length at
    /// [12..15] selects the payload; otherwise the whole datagram is payload.
    /// The serial/name is then scanned out of the payload as data.
    public static func parseDiscoveryResponse(_ raw: Data, sourceAddress: String) -> DiscoveryHit {
        var isTM = false
        var opcode: UInt8 = 0
        var payload = raw
        if raw.count >= 16 {
            let bytes = Array(raw)
            if Array(bytes[0..<8]) == Array("DRINETTM".utf8) {
                isTM = true
                opcode = bytes[8]
                let len = Int(min(UInt32.max, raw.withUnsafeBytes { Wire.be32($0.bindMemory(to: UInt8.self), 12) }))
                let end = min(raw.count, 16 + len)
                if end > 16 { payload = raw.subdata(in: 16..<end) }
            }
        }
        return DiscoveryHit(
            sourceAddress: sourceAddress,
            serialOrName: extractSerial(from: payload),
            isDRINETTMFramed: isTM,
            opcode: isTM ? opcode : 0,
            rawHex: raw.map { String(format: "%02x", $0) }.joined()
        )
    }

    /// Returns all active, non-loopback IPv4 interfaces as host-order `(name, ip, mask)` tuples,
    /// sorted with `en*` interfaces first so primary Ethernet/Wi-Fi is used as the probe's
    /// advertised local IPv4 address.
    public static func allLocalInterfaces() -> [(name: String, ip: UInt32, mask: UInt32)] {
        var ifaddr: UnsafeMutablePointer<ifaddrs>?
        guard getifaddrs(&ifaddr) == 0, let first = ifaddr else { return [] }
        defer { freeifaddrs(ifaddr) }
        var out: [(name: String, ip: UInt32, mask: UInt32)] = []
        var ptr: UnsafeMutablePointer<ifaddrs>? = first
        while let p = ptr {
            let flags = p.pointee.ifa_flags
            let sa = p.pointee.ifa_addr
            if let sa,
               sa.pointee.sa_family == UInt8(AF_INET),
               (flags & UInt32(IFF_UP)) == UInt32(IFF_UP),
               (flags & UInt32(IFF_LOOPBACK)) == 0 {
                let name = String(cString: p.pointee.ifa_name)
                let ip = UInt32(bigEndian: sa.withMemoryRebound(to: sockaddr_in.self, capacity: 1) { $0.pointee.sin_addr.s_addr })
                // Skip link-local 169.254.x.x addresses if other interfaces exist, and skip 0.0.0.0.
                if ip != 0 && (ip & 0xFFFF_0000) != 0xA9FE_0000 {
                    var mask: UInt32 = 0xFFFF_FF00
                    if let netmask = p.pointee.ifa_netmask {
                        mask = UInt32(bigEndian: netmask.withMemoryRebound(to: sockaddr_in.self, capacity: 1) { $0.pointee.sin_addr.s_addr })
                    }
                    out.append((name, ip, mask))
                }
            }
            ptr = p.pointee.ifa_next
        }
        return out.sorted { lhs, rhs in
            let lEn = lhs.name.hasPrefix("en")
            let rEn = rhs.name.hasPrefix("en")
            if lEn != rEn { return lEn }
            return lhs.name < rhs.name
        }
    }

    /// First non-loopback `en*` IPv4 interface, as host-order (ip, netmask) UInt32s.
    public static func localInterface() -> (ip: UInt32, mask: UInt32)? {
        guard let first = allLocalInterfaces().first else { return nil }
        return (first.ip, first.mask)
    }

    /// Sends the 306-byte DRINETTM UDP 5002 discovery probe across all active IPv4
    /// interfaces (subnet broadcast + 255.255.255.255 + loopback + any known unicast IPs),
    /// advertising `callbackPort` so responders call back on that TCP port.
    public static func sendBroadcastProbes(callbackPort: UInt16, extraTargets: [String] = []) {
        let ifaces = allLocalInterfaces()
        let primaryIP = ifaces.first?.ip ?? 0
        let probe = makeBroadcastProbe(localIPv4: primaryIP, callbackPort: callbackPort)

        let udpFD = socket(AF_INET, SOCK_DGRAM, 0)
        guard udpFD >= 0 else { return }
        defer { close(udpFD) }

        var on: Int32 = 1
        _ = setsockopt(udpFD, SOL_SOCKET, SO_BROADCAST, &on, socklen_t(MemoryLayout<Int32>.size))

        var sentDestinations = Set<UInt32>()
        func sendTo(_ ip: UInt32, _ port: UInt16) {
            guard sentDestinations.insert(ip).inserted else { return }
            var addr = sockaddr_in()
            addr.sin_family = sa_family_t(AF_INET)
            addr.sin_port = port.bigEndian
            addr.sin_addr = in_addr(s_addr: ip.bigEndian)
            _ = probe.withUnsafeBytes { ptr -> Int in
                sendto(udpFD, ptr.baseAddress, probe.count, 0,
                       withUnsafePointer(to: &addr) { $0.withMemoryRebound(to: sockaddr.self, capacity: 1) { $0 } },
                       socklen_t(MemoryLayout<sockaddr_in>.size))
            }
        }

        for iface in ifaces {
            sendTo(iface.ip | ~iface.mask, 5002)
        }
        sendTo(0xFFFF_FFFF, 5002)
        sendTo(0x7F00_0001, 5002) // local gortsim loopback
        if let savedHost = UserDefaults.standard.string(forKey: "gort.savedHostAddress"),
           let savedIP = ipStringToUInt32(savedHost) {
            sendTo(savedIP, 5002)
        }
        for target in extraTargets {
            if let ip = ipStringToUInt32(target) {
                sendTo(ip, 5002)
            }
        }
    }

    /// Reads one 310-byte GORTMGMT (or raw DRINETTM) discovery callback from an accepted socket.
    fileprivate static func readCallbackHit(from conn: Int32, peerAddr: sockaddr_in) -> DiscoveryHit? {
        var tv = timeval(tv_sec: 1, tv_usec: 0)
        _ = setsockopt(conn, SOL_SOCKET, SO_RCVTIMEO, &tv, socklen_t(MemoryLayout<timeval>.size))

        var buf = [UInt8](repeating: 0, count: 512)
        var total = 0
        while total < 310 {
            let cap = buf.count - total
            let n = buf.withUnsafeMutableBytes { ptr in
                recv(conn, ptr.baseAddress!.advanced(by: total), cap, 0)
            }
            if n <= 0 { break }
            total += n
        }
        guard total > 0 else { return nil }
        let v = UInt32(bigEndian: peerAddr.sin_addr.s_addr)
        let src = "\(v >> 24 & 0xff).\(v >> 16 & 0xff).\(v >> 8 & 0xff).\(v & 0xff)"
        let raw = Data(buf[0..<total])
        return parseGortCallback(raw, fallbackAddress: src) ?? parseDiscoveryResponse(raw, sourceAddress: src)
    }

    /// Broadcasts the 306-byte DRINETTM probe on UDP 5002 and accepts the
    /// 310-byte GORTMGMT TCP callback(s) on an ephemeral listener port (matching
    /// DDService64d NetDiscoveryAgent + B810i DiscoveryAgent::SendUpdateToHost).
    public static func scan(timeout: TimeInterval = 2.0, extraTargets: [String] = []) -> [DiscoveryHit] {
        var hits: [DiscoveryHit] = []
        var seenKeys = Set<String>()

        // 1. Open ephemeral TCP callback listener
        let tcpFD = socket(AF_INET, SOCK_STREAM, 0)
        guard tcpFD >= 0 else { return hits }
        defer { close(tcpFD) }
        var yes: Int32 = 1
        _ = setsockopt(tcpFD, SOL_SOCKET, SO_REUSEADDR, &yes, socklen_t(MemoryLayout<Int32>.size))
        var bindAddr = sockaddr_in()
        bindAddr.sin_family = sa_family_t(AF_INET)
        bindAddr.sin_port = 0
        bindAddr.sin_addr = in_addr(s_addr: 0)
        let bound = withUnsafePointer(to: &bindAddr) {
            $0.withMemoryRebound(to: sockaddr.self, capacity: 1) {
                bind(tcpFD, $0, socklen_t(MemoryLayout<sockaddr_in>.size))
            }
        }
        guard bound == 0, listen(tcpFD, 16) == 0 else { return hits }
        var boundLen = socklen_t(MemoryLayout<sockaddr_in>.size)
        _ = withUnsafeMutablePointer(to: &bindAddr) {
            $0.withMemoryRebound(to: sockaddr.self, capacity: 1) {
                getsockname(tcpFD, $0, &boundLen)
            }
        }
        let callbackPort = UInt16(bigEndian: bindAddr.sin_port)

        // 2. Send initial UDP 5002 probes (and schedule a second burst 250ms in)
        sendBroadcastProbes(callbackPort: callbackPort, extraTargets: extraTargets)
        var sentSecondProbe = false
        let secondProbeAt = Date().addingTimeInterval(0.25)

        // 3. Accept incoming 310-byte GORTMGMT TCP callbacks until timeout
        let deadline = Date().addingTimeInterval(timeout)
        while true {
            if !sentSecondProbe && Date() >= secondProbeAt {
                sentSecondProbe = true
                sendBroadcastProbes(callbackPort: callbackPort, extraTargets: extraTargets)
            }
            let remainingMs = Int32(max(0, min(150, Int(deadline.timeIntervalSinceNow * 1000))))
            if deadline.timeIntervalSinceNow <= 0 { break }
            var pfd = pollfd(fd: tcpFD, events: Int16(POLLIN), revents: 0)
            let ready = poll(&pfd, 1, remainingMs)
            if ready <= 0 { continue }

            var peerAddr = sockaddr_in()
            var peerLen = socklen_t(MemoryLayout<sockaddr_in>.size)
            let conn = withUnsafeMutablePointer(to: &peerAddr) {
                $0.withMemoryRebound(to: sockaddr.self, capacity: 1) {
                    accept(tcpFD, $0, &peerLen)
                }
            }
            guard conn >= 0 else { continue }
            let hit = readCallbackHit(from: conn, peerAddr: peerAddr)
            close(conn)
            guard let hit else { continue }

            let dedupKey = !hit.serialOrName.isEmpty ? hit.serialOrName : hit.sourceAddress
            if let existingIdx = hits.firstIndex(where: { (!hit.serialOrName.isEmpty && $0.serialOrName == hit.serialOrName) || $0.sourceAddress == hit.sourceAddress }) {
                if hits[existingIdx].sourceAddress == "127.0.0.1" && hit.sourceAddress != "127.0.0.1" {
                    hits[existingIdx] = hit
                }
            } else if seenKeys.insert(dedupKey).inserted {
                hits.append(hit)
            }
        }
        return hits
    }

    /// Dotted-quad string -> host-order IPv4 (nil if not an IPv4 literal).
    public static func ipStringToUInt32(_ s: String) -> UInt32? {
        var parts: [UInt32] = []
        for comp in s.split(separator: ".") {
            guard let v = UInt32(comp), v <= 0xFF else { return nil }
            parts.append(v)
        }
        guard parts.count == 4 else { return nil }
        return (parts[0] << 24) | (parts[1] << 16) | (parts[2] << 8) | parts[3]
    }
}

// MARK: - Persistent TCP Callback Listener (Matches DDService64d NetDiscoveryAgent)

/// Keeps a single ephemeral TCP port open for the lifetime of `GortMonitorStore`
/// so real B810i units (which skip `QueueWaitingHost` when `AddHost` sees an already-
/// registered LAN IP and instead push every 60 s via `DiscoveryAgent::Run`) can always
/// deliver their 310-byte `GORTMGMT` device-info callback.
private final class PersistentDiscoveryListener: @unchecked Sendable {
    private let listenFD: Int32
    let callbackPort: UInt16
    private let lock = NSLock()
    private var stopped = false

    init?(onHit: @escaping @Sendable (GortDiscovery.DiscoveryHit) -> Void) {
        let fd = socket(AF_INET, SOCK_STREAM, 0)
        guard fd >= 0 else { return nil }
        var yes: Int32 = 1
        _ = setsockopt(fd, SOL_SOCKET, SO_REUSEADDR, &yes, socklen_t(MemoryLayout<Int32>.size))

        var bindAddr = sockaddr_in()
        bindAddr.sin_family = sa_family_t(AF_INET)
        bindAddr.sin_port = 0
        bindAddr.sin_addr = in_addr(s_addr: 0)
        let bound = withUnsafePointer(to: &bindAddr) {
            $0.withMemoryRebound(to: sockaddr.self, capacity: 1) {
                bind(fd, $0, socklen_t(MemoryLayout<sockaddr_in>.size))
            }
        }
        guard bound == 0, listen(fd, 16) == 0 else {
            close(fd)
            return nil
        }
        var boundLen = socklen_t(MemoryLayout<sockaddr_in>.size)
        _ = withUnsafeMutablePointer(to: &bindAddr) {
            $0.withMemoryRebound(to: sockaddr.self, capacity: 1) {
                getsockname(fd, $0, &boundLen)
            }
        }
        self.listenFD = fd
        self.callbackPort = UInt16(bigEndian: bindAddr.sin_port)

        let thread = Thread { [weak self] in
            self?.acceptLoop(onHit: onHit)
        }
        thread.name = "GortDiscoveryCallbackListener"
        thread.start()
    }

    private func isStopped() -> Bool {
        lock.lock()
        defer { lock.unlock() }
        return stopped
    }

    func stop() {
        lock.lock()
        stopped = true
        lock.unlock()
        close(listenFD)
    }

    private func acceptLoop(onHit: @escaping @Sendable (GortDiscovery.DiscoveryHit) -> Void) {
        while !isStopped() {
            var pfd = pollfd(fd: listenFD, events: Int16(POLLIN), revents: 0)
            let ready = poll(&pfd, 1, 500)
            if ready <= 0 { continue }

            var peerAddr = sockaddr_in()
            var peerLen = socklen_t(MemoryLayout<sockaddr_in>.size)
            let conn = withUnsafeMutablePointer(to: &peerAddr) {
                $0.withMemoryRebound(to: sockaddr.self, capacity: 1) {
                    accept(listenFD, $0, &peerLen)
                }
            }
            guard conn >= 0 else { continue }
            let hit = GortDiscovery.readCallbackHit(from: conn, peerAddr: peerAddr)
            close(conn)
            if let hit {
                onHit(hit)
            }
        }
    }
}

// MARK: - Observable Monitor Store (Shared by Main App & Menu-Bar Helper)

@MainActor
@Observable
public final class GortMonitorStore {
    public enum ConnectionMode: Equatable, Sendable {
        case unconnected
        case simulated(SimulatedB810iTransport.Scenario)
        case liveHost(host: String, port: UInt16)
    }

    private static let knownDevicesDefaultsKey = "gort.knownDiscoveredDevices"

    public private(set) var mode: ConnectionMode
    public private(set) var snapshot: GortSnapshot?
    public private(set) var isReadOnlyLocked: Bool = true
    public private(set) var isPolling: Bool = false
    public private(set) var lastError: String?
    public private(set) var activityLog: [ActivityEntry] = []

    // Chassis User Event Log (0xea sysop 0x22 — read-only safe)
    public private(set) var userEventLog: UserEventLog?
    public private(set) var isFetchingUserEventLog: Bool = false
    public private(set) var userEventLogError: String?

    // UDP 5002 network scan state (merged & persisted so playing with GortSim
    // never drops previously discovered real hardware from the sidebar).
    public private(set) var discovered: [GortDiscovery.DiscoveryHit] = []
    public private(set) var isScanning: Bool = false
    public private(set) var isDiscovering: Bool = false
    public private(set) var lastScanAt: Date?
    public var savedHostAddress: String {
        didSet {
            UserDefaults.standard.set(savedHostAddress, forKey: "gort.savedHostAddress")
        }
    }

    /// Demo Mode (opt-in): when ON, the B810i simulator and its health-scenario
    /// picker are available in the GUI. OFF is the default — on launch the app
    /// probes real hardware first and never pre-loads simulated data.
    public var demoModeEnabled: Bool {
        didSet {
            UserDefaults.standard.set(demoModeEnabled, forKey: "gort.demoModeEnabled")
        }
    }

    public struct ActivityEntry: Identifiable, Equatable, Sendable {
        public let id = UUID()
        public let timestamp: Date
        public let severity: GortHealthSeverity
        public let message: String
    }

    private var simTransport: SimulatedB810iTransport?
    private var liveTransport: GortTCPTransport?
    private var client: GortClient?
    private var pollLoopTask: Task<Void, Never>?
    private var discoveryListener: PersistentDiscoveryListener?
    private var currentScanHits: [GortDiscovery.DiscoveryHit] = []
    private var previousSeverity: GortHealthSeverity = .healthy

    /// Event-log entry IDs already surfaced into the activity log, so repeated
    /// refreshes of a long-lived 0x80 page don't re-log the same entries.
    private var seenEventIDs: Set<UInt32> = []
    /// Tracks whether an automatic initial `0xea 0x22` user event log fetch was
    /// already attempted for the current connection so a non-responding unit isn't
    /// re-polled on every 10-second tick.
    private var hasAttemptedInitialUserEventLog: Bool = false

    /// Real-hardware-first default: launch unconnected with no pre-loaded data,
    /// Read-Only Safe Mode locked, and Demo Mode off (unless the user enabled it
    /// in a previous session). Does not restore stale/unreachable cached devices
    /// into `discovered` — `All Arrays` is populated strictly by live verification.
    public init(
        initialMode: ConnectionMode = .unconnected,
        preloadedSnapshot: GortSnapshot? = nil,
        preloadedUserEventLog: UserEventLog? = nil
    ) {
        self.mode = initialMode
        self.snapshot = preloadedSnapshot
        self.userEventLog = preloadedUserEventLog
        self.savedHostAddress = UserDefaults.standard.string(forKey: "gort.savedHostAddress") ?? ""
        self.demoModeEnabled = UserDefaults.standard.bool(forKey: "gort.demoModeEnabled")
        UserDefaults.standard.removeObject(forKey: Self.knownDevicesDefaultsKey)
        configureTransport(for: initialMode)
    }

    public var isSimulated: Bool {
        if case .simulated = mode { return true }
        return false
    }

    public var isConnected: Bool {
        mode != .unconnected
    }

    /// The IP/hostname of the currently active `.liveHost` session (`""` when
    /// unconnected or running an in-memory `.simulated` scenario).
    public var activeHostAddress: String {
        if case let .liveHost(host, _) = mode {
            return host.trimmingCharacters(in: .whitespacesAndNewlines)
        }
        return ""
    }

    /// The TCP management port of the currently active `.liveHost` session, if any.
    public var activePort: UInt16? {
        if case let .liveHost(_, port) = mode {
            return port
        }
        return nil
    }

    public var currentScenario: SimulatedB810iTransport.Scenario {
        if case let .simulated(sc) = mode { return sc }
        return .healthy
    }

    /// Ensures the persistent TCP callback listener is active so both immediate
    /// scan replies and 60s periodic B810i `DiscoveryAgent::Run` updates populate
    /// `discovered`.
    private func ensureDiscoveryListener() -> UInt16? {
        if let listener = discoveryListener {
            return listener.callbackPort
        }
        let listener = PersistentDiscoveryListener { [weak self] hit in
            Task { @MainActor [weak self] in
                guard let self else { return }
                self.currentScanHits.append(hit)
                self.mergeDiscovered([hit])
            }
        }
        self.discoveryListener = listener
        return listener?.callbackPort
    }

    /// Merges newly arrived discovery hits into `discovered` and consolidates dual-NIC
    /// / loopback aliases by serial number.
    private func mergeDiscovered(_ incoming: [GortDiscovery.DiscoveryHit]) {
        guard !incoming.isEmpty else { return }
        let active = activeHostAddress
        let preferred = active.isEmpty ? savedHostAddress.trimmingCharacters(in: .whitespacesAndNewlines) : active
        let updated = GortDiscovery.consolidateHits(discovered + incoming, preferredHost: preferred)
        if updated != discovered {
            discovered = updated
        }
    }

    /// Replaces `discovered` with verified hits from the latest live scan, preserving
    /// only the actively connected live host (if any) so stale/stopped devices (such as an
    /// exited GortSim) never linger as ghosts.
    private func replaceDiscovered(with verifiedHits: [GortDiscovery.DiscoveryHit]) {
        var combined = verifiedHits
        if case let .liveHost(host, _) = mode, let snap = snapshot {
            combined.append(
                GortDiscovery.DiscoveryHit(
                    sourceAddress: host,
                    serialOrName: snap.serialNumber,
                    deviceName: snap.settings.name,
                    isDRINETTMFramed: false,
                    opcode: 0x01,
                    rawHex: ""
                )
            )
        }
        let active = activeHostAddress
        let preferred = active.isEmpty ? savedHostAddress.trimmingCharacters(in: .whitespacesAndNewlines) : active
        discovered = GortDiscovery.consolidateHits(combined, preferredHost: preferred)
    }

    /// Removes a specific device from the sidebar list (and clears `savedHostAddress` if it matches).
    public func removeDiscovered(_ hit: GortDiscovery.DiscoveryHit) {
        discovered.removeAll { $0.sourceAddress == hit.sourceAddress }
        if savedHostAddress == hit.sourceAddress || hit.alternateAddresses.contains(savedHostAddress) {
            savedHostAddress = ""
        }
    }

    /// Toggles the opt-in Demo Mode. Turning it off while a simulated device is
    /// active drops back to the unconnected (real-hardware) state.
    public func setDemoMode(_ enabled: Bool) async {
        guard demoModeEnabled != enabled else { return }
        demoModeEnabled = enabled
        if enabled {
            log("Demo Mode enabled — simulated B810i scenarios are now available.", severity: .healthy)
        } else {
            log("Demo Mode disabled — simulated B810i scenarios hidden.", severity: .healthy)
            if isSimulated {
                await disconnectCurrent()
                mode = .unconnected
                configureTransport(for: .unconnected)
            }
        }
    }

    /// Switches to a simulated B810i health scenario. Only available while
    /// Demo Mode is enabled — this is what keeps the demo opt-in.
    public func switchToSimulation(_ scenario: SimulatedB810iTransport.Scenario) async {
        guard demoModeEnabled else {
            log("Demo Mode is disabled — enable it to use simulator scenarios.", severity: .warning)
            return
        }
        await disconnectCurrent()
        mode = .simulated(scenario)
        configureTransport(for: mode)
        log("Switched to Simulated B810i (\(scenario.rawValue))", severity: .healthy)
        await refreshNow()
    }

    public func connectToLiveHost(_ host: String, port: UInt16 = GortProtocol.managementPort) async {
        let trimmed = host.trimmingCharacters(in: .whitespacesAndNewlines)
        guard !trimmed.isEmpty else { return }
        await disconnectCurrent()
        isReadOnlyLocked = true // Always re-engage Read-Only Safe Mode on live connection
        mode = .liveHost(host: trimmed, port: port)
        configureTransport(for: mode)
        log("Connecting to \(trimmed):\(port) (Read-Only Safe Mode ON)…", severity: .healthy)
        await refreshNow()
        if let snap = snapshot {
            if port == GortProtocol.managementPort,
               trimmed != "127.0.0.1",
               trimmed != "localhost",
               !GortDiscovery.isSimulatorSerial(snap.serialNumber),
               savedHostAddress != trimmed {
                savedHostAddress = trimmed
            }
            mergeDiscovered([
                GortDiscovery.DiscoveryHit(
                    sourceAddress: trimmed,
                    serialOrName: snap.serialNumber,
                    deviceName: snap.settings.name,
                    isDRINETTMFramed: false,
                    opcode: 0x01,
                    rawHex: ""
                )
            ])
            startAutoPolling(intervalSeconds: 10, pollImmediately: false)
        }
    }

    /// Cleanly disconnects from the current device and returns to the unconnected view.
    public func disconnect() async {
        await disconnectCurrent()
        mode = .unconnected
        configureTransport(for: .unconnected)
        lastError = nil
        log("Disconnected from device.", severity: .healthy)
    }

    public var isConnectedToSimulatorProcess: Bool {
        if let snap = snapshot, GortDiscovery.isSimulatorSerial(snap.serialNumber) { return true }
        return false
    }

    /// Secondary management/iSCSI IP addresses known for the currently connected device
    /// (from dual-NIC discovery hits and mode page `0x32` network interfaces).
    public var connectedAlternateAddresses: [String] {
        guard isConnected, !isSimulated else { return [] }
        let active = activeHostAddress
        guard !active.isEmpty else { return [] }
        let serial = snapshot?.serialNumber ?? ""
        var extras: [String] = []
        if let hit = discovered.first(where: {
            $0.sourceAddress == active
                || $0.alternateAddresses.contains(active)
                || (!serial.isEmpty && $0.serialOrName == serial)
        }) {
            for addr in [hit.sourceAddress] + hit.alternateAddresses {
                if !addr.isEmpty && addr != active && !extras.contains(addr) {
                    extras.append(addr)
                }
            }
        }
        if let nics = snapshot?.networkInterfaces {
            for nic in nics {
                let ip = nic.ipAddress.trimmingCharacters(in: .whitespacesAndNewlines)
                if !ip.isEmpty && ip != "0.0.0.0" && ip != active && !extras.contains(ip) {
                    extras.append(ip)
                }
            }
        }
        return extras
    }

    /// Runs live discovery across BOTH UDP 5002 (`DRINETTM`) and read-only TCP 5001
    /// (`GORTMGMT` subnet/known-host verification), then replaces `discovered` with only
    /// devices verified online right now (preventing dead GortSim ghosts).
    private func performVerifiedDiscoveryScan(timeout: TimeInterval) async {
        currentScanHits.removeAll()
        let saved = savedHostAddress.trimmingCharacters(in: .whitespacesAndNewlines)
        var extraIPs = discovered.map(\.sourceAddress).filter { $0 != "127.0.0.1" }
        if !saved.isEmpty && !extraIPs.contains(saved) {
            extraIPs.append(saved)
        }

        async let tcpHitsTask = GortDiscovery.scanTCP5001(
            extraTargets: extraIPs,
            includeSubnetScan: true,
            preferredHost: saved.isEmpty ? nil : saved
        )

        if let port = ensureDiscoveryListener() {
            await Task.detached(priority: .userInitiated) {
                GortDiscovery.sendBroadcastProbes(callbackPort: port, extraTargets: extraIPs)
            }.value
            try? await Task.sleep(for: .milliseconds(250))
            await Task.detached(priority: .userInitiated) {
                GortDiscovery.sendBroadcastProbes(callbackPort: port, extraTargets: extraIPs)
            }.value
            let remaining = max(0.35, min(timeout, 1.2) - 0.25)
            try? await Task.sleep(for: .seconds(remaining))
        } else {
            let udpHits = await Task.detached(priority: .userInitiated) {
                GortDiscovery.scan(timeout: min(timeout, 1.2), extraTargets: extraIPs)
            }.value
            currentScanHits.append(contentsOf: udpHits)
        }

        let tcpHits = await tcpHitsTask
        let combined = tcpHits + currentScanHits
        replaceDiscovered(with: combined)
        lastScanAt = Date()
    }

    /// Launch-time discovery: runs live UDP 5002 + TCP 5001 verification so `All Arrays`
    /// only reflects reachable devices, then connects ONLY to a saved host or a discovered
    /// GortSim (`DRB810E*`/`DRB810S*`). Unknown real hardware responders are surfaced in
    /// `discovered` for explicit click-to-connect (with Read-Only Safe Mode locked ON).
    public func discoverAndConnect(scanTimeout: TimeInterval = 1.5) async {
        guard !isDiscovering else { return }
        isDiscovering = true
        defer { isDiscovering = false }
        lastError = nil
        log("Scanning local network (UDP 5002 + TCP 5001) for B810i / Simulator…", severity: .healthy)

        await performVerifiedDiscoveryScan(timeout: scanTimeout)

        if discovered.isEmpty {
            log("Discovery scan: no reachable B810i units found", severity: .warning)
        } else {
            log("Discovered live devices: \(discovered.map { "\($0.deviceName.isEmpty ? $0.serialOrName : $0.deviceName) @ \($0.sourceAddress)" }.joined(separator: ", "))", severity: .healthy)
        }

        // If the user explicitly clicked a device while the scan was running, do not overwrite it.
        guard mode == .unconnected else { return }

        var candidates: [String] = []
        let saved = savedHostAddress.trimmingCharacters(in: .whitespacesAndNewlines)
        if !saved.isEmpty { candidates.append(saved) }
        for hit in discovered where GortDiscovery.isSimulatorSerial(hit.serialOrName) && !candidates.contains(hit.sourceAddress) {
            candidates.append(hit.sourceAddress)
        }

        var lastProbeError = "no auto-connect candidate"
        for candidate in candidates {
            await connectToLiveHost(candidate)
            if let snap = snapshot {
                log("Connected to \(snap.settings.name) (\(snap.serialNumber)) at \(candidate) (Read-Only Safe Mode ON)", severity: .healthy)
                return
            }
            lastProbeError = lastError ?? "probe of \(candidate) failed"
            log(lastProbeError, severity: .warning)
        }

        await disconnectCurrent()
        mode = .unconnected
        configureTransport(for: .unconnected)
        if !discovered.isEmpty {
            lastError = "Found \(discovered.count) live unit(s) in the sidebar. Select a device to connect (Read-Only Safe Mode ON)."
        } else if candidates.isEmpty {
            lastError = "No simulator or saved B810i found. Start the simulator or click Connect / Scan Network."
        } else {
            lastError = "Could not reach \(candidates.joined(separator: ", ")) (\(lastProbeError))."
        }
        log(lastError ?? "No device connected", severity: .warning)
    }

    /// Scans UDP 5002 + TCP 5001 across local interfaces and updates `discovered`
    /// with only devices that respond live (pruning any stopped GortSim/offline ghosts).
    public func scanNetwork(timeout: TimeInterval = 1.5) async {
        guard !isScanning else { return }
        isScanning = true
        defer { isScanning = false }
        await performVerifiedDiscoveryScan(timeout: timeout)
        if discovered.isEmpty {
            log("Network scan complete — no reachable B810i or simulator found", severity: .warning)
        } else {
            log("Network scan complete — \(discovered.count) live device(s): \(discovered.map { $0.sourceAddress }.joined(separator: ", "))", severity: .healthy)
        }
    }

    public func connectToDiscovered(_ hit: GortDiscovery.DiscoveryHit) async {
        await connectToLiveHost(hit.sourceAddress)
    }

    public func setReadOnlySafeMode(_ locked: Bool) async {
        isReadOnlyLocked = locked
        if let simTransport {
            await simTransport.setReadOnlyLocked(locked)
        }
        if let liveTransport {
            await liveTransport.setReadOnlyLocked(locked)
        }
        log(locked ? "Read-Only Safe Mode LOCKED (writes blocked)" : "Write actions UNLOCKED for this session",
            severity: locked ? .healthy : .warning)
    }

    public func startAutoPolling(intervalSeconds: TimeInterval = 10, pollImmediately: Bool = true) {
        pollLoopTask?.cancel()
        pollLoopTask = Task { [weak self] in
            guard let self else { return }
            if pollImmediately {
                await self.refreshNow()
            }
            while !Task.isCancelled {
                try? await Task.sleep(for: .seconds(intervalSeconds))
                guard !Task.isCancelled else { break }
                await self.refreshNow()
            }
        }
    }

    public func stopAutoPolling() {
        pollLoopTask?.cancel()
        pollLoopTask = nil
    }

    public func refreshNow() async {
        guard !isPolling else { return }
        isPolling = true
        defer { isPolling = false }

        do {
            if let liveTransport, !(await liveTransport.isConnected) {
                try await liveTransport.connect()
            }
            guard let client else { return }
            let next = try await client.pollSnapshot()
            let oldSeverity = previousSeverity
            snapshot = next
            lastError = nil
            previousSeverity = next.status.severity

            if let ex2Err = await client.lastLUNInfoEx2Error {
                log(ex2Err, severity: .warning)
            }

            // A core page that failed but was absorbed by pollSnapshot's
            // last-good fallback: surface it so the user can see *why* part of
            // the dashboard is showing cached values instead of a hard error.
            if let pageErr = await client.lastPollPageError {
                log("Using last known values — \(pageErr)", severity: .warning)
            }

            surfaceNewEventLogEntries(in: next)

            if next.status.severity > oldSeverity && next.status.severity >= .rebuilding {
                log(next.status.summaryMessage, severity: next.status.severity)
                await postSystemAlertIfNeeded(snapshot: next)
            } else if activityLog.isEmpty {
                log("Connected to \(next.settings.name) — \(next.status.summaryMessage)", severity: next.status.severity)
            }

            // Populate chassis event log (0xea 0x22) lazily in a separate task so any
            // slow/timeout response on 0x22 never blocks or stalls the snapshot poll.
            if !hasAttemptedInitialUserEventLog && userEventLog == nil {
                hasAttemptedInitialUserEventLog = true
                Task { @MainActor [weak self] in
                    await self?.refreshUserEventLog()
                }
            }
        } catch {
            lastError = error.localizedDescription
            log(error.localizedDescription, severity: .warning)
        }
    }

    /// Fetches and parses the chassis User Event Log via `0xea` `0x22` (read-only safe).
    public func refreshUserEventLog() async {
        guard !isFetchingUserEventLog else { return }
        isFetchingUserEventLog = true
        defer { isFetchingUserEventLog = false }
        userEventLogError = nil
        do {
            if let liveTransport, !(await liveTransport.isConnected) {
                try await liveTransport.connect()
            }
            guard let client else { return }
            let raw = try await client.fetchUserEventLog()
            let parsed = UserEventLogParser.parse(raw)
            userEventLog = parsed
            log("Fetched live event log: \(parsed.records.count) record(s) (\(parsed.totalBytes) bytes)", severity: .healthy)
        } catch {
            userEventLogError = error.localizedDescription
            log("Failed to fetch live event log: \(error.localizedDescription)", severity: .warning)
        }
    }

    /// Surfaces newly-observed 0x80 event-log entries into the local activity log.
    /// No-ops when the snapshot carries no event log (B810i 2.0.1 firmware hangs the
    /// page, so `fetchEventLogPage` stays OFF there and `snapshot.eventLog` is nil).
    private func surfaceNewEventLogEntries(in next: GortSnapshot) {
        guard let page = next.eventLog else { return }
        let unseen = page.entries.filter { !seenEventIDs.contains($0.eventID) }
        guard !unseen.isEmpty else { return }
        seenEventIDs.formUnion(unseen.map(\.eventID))
        for entry in unseen {
            let state = entry.state.map { String(format: " state=0x%02x", $0) } ?? ""
            log("Device event log: type=0x\(String(format: "%02x", entry.type)) eventID=0x\(String(format: "%08x", entry.eventID))\(state)",
                severity: .healthy)
        }
    }

    // MARK: Controlled User Actions

    public func dismissLastError() {
        lastError = nil
    }

    @discardableResult
    public func identifyArray() async -> Bool {
        guard let client else { return false }
        lastError = nil
        do {
            try await client.identifyBlinkLEDs()
            log("Sent Identify command (front-panel LEDs blinking)", severity: .healthy)
            return true
        } catch {
            lastError = error.localizedDescription
            log(error.localizedDescription, severity: .warning)
            return false
        }
    }

    @discardableResult
    public func updateLEDBrightness(_ level: UInt16) async -> Bool {
        guard let client else { return false }
        lastError = nil
        do {
            try await client.setDimLevel(level)
            log("Updated front-panel LED brightness to \(level)/10", severity: .healthy)
            await refreshNow()
            return true
        } catch {
            lastError = error.localizedDescription
            log(error.localizedDescription, severity: .warning)
            return false
        }
    }

    @discardableResult
    public func renameDevice(_ newName: String) async -> Bool {
        guard let client, let current = snapshot else { return false }
        let clean = newName.trimmingCharacters(in: .whitespacesAndNewlines)
        guard !clean.isEmpty else { return false }
        lastError = nil
        do {
            try await client.renameArray(clean, currentSettings: current.settings)
            log("Renamed array to '\(clean)'", severity: .healthy)
            await refreshNow()
            return true
        } catch {
            lastError = error.localizedDescription
            log(error.localizedDescription, severity: .warning)
            return false
        }
    }

    /// OEM "Shutdown" for B810i/MP devices: power-off sysop 0x17 followed by
    /// standby sysop 0x0d (see GortClient.shutdown). Named shutdownArray to
    /// match the Dashboard's Shutdown command — standby alone is only half
    /// the sequence.
    @discardableResult
    public func shutdownArray() async -> Bool {
        guard let client else { return false }
        lastError = nil
        do {
            try await client.shutdown()
            log("Sent Shutdown command (power off + standby) — ensure iSCSI volumes were ejected first", severity: .warning)
            await refreshNow()
            return true
        } catch {
            lastError = error.localizedDescription
            log(error.localizedDescription, severity: .warning)
            return false
        }
    }

    @discardableResult
    public func restartArray() async -> Bool {
        guard let client else { return false }
        lastError = nil
        do {
            try await client.restartArray()
            if let liveTransport {
                await liveTransport.disconnect()
                try? await Task.sleep(for: .milliseconds(150))
            }
            log("Sent Restart command to array", severity: .warning)
            await refreshNow()
            return true
        } catch {
            lastError = error.localizedDescription
            log(error.localizedDescription, severity: .warning)
            return false
        }
    }

    @discardableResult
    public func updateOptions(yellowPercent: UInt8, redPercent: UInt8, realtimeCheck: Bool) async -> Bool {
        guard let client, let current = snapshot else { return false }
        lastError = nil
        do {
            try await client.setOptions(
                yellowPercent: yellowPercent,
                redPercent: redPercent,
                realtimeDataCheck: realtimeCheck,
                current: current.options
            )
            log("Updated capacity alert thresholds (Yellow \(yellowPercent)%, Red \(redPercent)%)", severity: .healthy)
            await refreshNow()
            return true
        } catch {
            lastError = error.localizedDescription
            log(error.localizedDescription, severity: .warning)
            return false
        }
    }

    @discardableResult
    public func updateOptions2(dualDiskRedundancy: Bool, spinDownMinutes: UInt16) async -> Bool {
        guard let client, let current = snapshot else { return false }
        lastError = nil
        do {
            try await client.setOptions2(
                dualDiskRedundancy: dualDiskRedundancy,
                spinDownMinutes: spinDownMinutes,
                current: current.options2
            )
            log("Updated redundancy (\(dualDiskRedundancy ? "Dual-Disk" : "Single-Disk")) & spin-down (\(spinDownMinutes)m)", severity: .healthy)
            await refreshNow()
            return true
        } catch {
            lastError = error.localizedDescription
            log(error.localizedDescription, severity: .warning)
            return false
        }
    }

    @discardableResult
    public func updateNetworkConfig(
        port1IP: String? = nil,
        port1Subnet: String? = nil,
        port1GW: String? = nil,
        port1MTU: UInt16? = nil,
        port2IP: String? = nil,
        port2Subnet: String? = nil,
        port2GW: String? = nil,
        port2MTU: UInt16? = nil
    ) async -> Bool {
        guard let client, let current = snapshot else { return false }
        lastError = nil
        var updatedIfaces = current.networkInterfaces
        while updatedIfaces.count < 2 {
            let idx = updatedIfaces.count
            updatedIfaces.append(ESANetworkInterfaceInfo(
                id: idx,
                ipAddress: "0.0.0.0",
                subnetMask: "255.255.255.0",
                gateway: "0.0.0.0",
                mtu: 1500,
                macOrName: idx == 0 ? "Port 1 (iSCSI / Mgmt)" : "Port 2 (iSCSI Data)"
            ))
        }
        updatedIfaces[0] = ESANetworkInterfaceInfo(
            id: 0,
            ipAddress: port1IP ?? updatedIfaces[0].ipAddress,
            subnetMask: port1Subnet ?? updatedIfaces[0].subnetMask,
            gateway: port1GW ?? updatedIfaces[0].gateway,
            mtu: UInt32(port1MTU ?? UInt16(clamping: updatedIfaces[0].mtu)),
            macOrName: updatedIfaces[0].macOrName
        )
        updatedIfaces[1] = ESANetworkInterfaceInfo(
            id: 1,
            ipAddress: port2IP ?? updatedIfaces[1].ipAddress,
            subnetMask: port2Subnet ?? updatedIfaces[1].subnetMask,
            gateway: port2GW ?? updatedIfaces[1].gateway,
            mtu: UInt32(port2MTU ?? UInt16(clamping: updatedIfaces[1].mtu)),
            macOrName: updatedIfaces[1].macOrName
        )
        do {
            try await client.updateNetworkInterfaces(updatedIfaces)
            log("Updated network configuration (port IP/subnet/gateway/MTU)", severity: .healthy)
            await refreshNow()
            return true
        } catch {
            lastError = error.localizedDescription
            log(error.localizedDescription, severity: .warning)
            return false
        }
    }

    // MARK: Volume (LUN) Management

    /// Adds a new thin-provisioned iSCSI volume (firmware assigns the LUN id).
    @discardableResult
    public func addVolume(
        name: String = "",
        maxCapacityBytes: UInt64,
        format: ESACreationFormat = .unformatted,
        singleInitiator: Bool = true
    ) async -> Bool {
        guard let client else { return false }
        lastError = nil
        let maxCount = snapshot?.configuration.effectiveMaxLUNCount ?? 256
        if (snapshot?.volumes.count ?? 0) >= maxCount {
            let msg = "Maximum supported volume count (\(maxCount)) reached."
            lastError = msg
            log(msg, severity: .warning)
            return false
        }
        do {
            let assignedLUN = try await client.addVolume(
                name: name,
                maxCapacityBytes: maxCapacityBytes,
                format: format,
                singleInitiator: singleInitiator
            )
            let label = name.trimmingCharacters(in: .whitespacesAndNewlines)
            let desc = format == .unformatted
                ? "Added unformatted volume (LUN \(assignedLUN), \(GortFormat.bytes(maxCapacityBytes)))"
                : "Added FAT32 volume '\(label.isEmpty ? "Volume\(assignedLUN)" : label)' (LUN \(assignedLUN), \(GortFormat.bytes(maxCapacityBytes)))"
            log(desc, severity: .healthy)
            await refreshNow()
            return true
        } catch {
            lastError = error.localizedDescription
            log(error.localizedDescription, severity: .warning)
            return false
        }
    }

    /// Updates a volume's in-memory display label on the Drobo (`0x55 0x0d`).
    @discardableResult
    public func renameVolume(lunID: UInt8, to newName: String) async -> Bool {
        guard let client else { return false }
        lastError = nil
        let format = snapshot?.volumes.first(where: { $0.lunID == lunID })?.partitionFormat ?? .fat32
        do {
            try await client.renameVolume(lunID, to: newName, format: format)
            log("Updated cached label for LUN \(lunID) to '\(newName)'", severity: .healthy)
            await refreshNow()
            return true
        } catch {
            lastError = error.localizedDescription
            log(error.localizedDescription, severity: .warning)
            return false
        }
    }

    /// Toggles Single-Initiator vs Multi-Host access for a volume.
    @discardableResult
    public func setSingleInitiator(lunID: UInt8, enforce: Bool) async -> Bool {
        guard let client else { return false }
        lastError = nil
        do {
            try await client.setSingleInitiator(lunID: lunID, enforce: enforce)
            log("LUN \(lunID) access set to \(enforce ? "Single Initiator" : "Multi-Host")", severity: .healthy)
            await refreshNow()
            return true
        } catch {
            lastError = error.localizedDescription
            log(error.localizedDescription, severity: .warning)
            return false
        }
    }

    /// Configures or disables per-LUN iSCSI CHAP authentication (`0x55 0x0a`).
    /// Pass an empty string for `secret` to disable CHAP on that LUN.
    @discardableResult
    public func setCHAP(lunID: UInt8, secret: String) async -> Bool {
        guard let client else { return false }
        lastError = nil
        do {
            try await client.setCHAP(lunID: lunID, secret: secret)
            log(
                secret.isEmpty
                    ? "Disabled CHAP authentication on LUN \(lunID)"
                    : "Enabled CHAP authentication on LUN \(lunID)",
                severity: .healthy
            )
            await refreshNow()
            return true
        } catch {
            lastError = error.localizedDescription
            log(error.localizedDescription, severity: .warning)
            return false
        }
    }

    /// Deletes (de-provisions) a volume, freeing its slot in the protected pool.
    @discardableResult
    public func deleteVolume(lunID: UInt8) async -> Bool {
        guard let client else { return false }
        lastError = nil
        do {
            let uid = snapshot?.volumes.first(where: { $0.lunID == lunID })?.uniqueID ?? 0
            try await client.deleteVolume(lunID, uniqueID: uid)
            log("Deleted volume (LUN \(lunID))", severity: .warning)
            await refreshNow()
            return true
        } catch {
            lastError = error.localizedDescription
            log(error.localizedDescription, severity: .warning)
            return false
        }
    }

    public func clearActivityLog() {
        activityLog.removeAll()
    }

    /// Calls GortSim's HTTP fault-injection endpoint (port 5080) when connected to GortSim.
    public func sendSimControl(_ path: String) async {
        guard case let .liveHost(host, _) = mode, isConnectedToSimulatorProcess else { return }
        let clean = path.hasPrefix("/") ? path : "/\(path)"
        guard let url = URL(string: "http://\(host):5080\(clean)") else { return }
        var req = URLRequest(url: url)
        req.httpMethod = "POST"
        req.timeoutInterval = 3
        do {
            let (_, resp) = try await URLSession.shared.data(for: req)
            if let http = resp as? HTTPURLResponse, (200..<300).contains(http.statusCode) {
                log("Simulator control: POST \(clean)", severity: .healthy)
                await refreshNow()
            }
        } catch {
            log("Simulator control failed (\(clean)): \(error.localizedDescription)", severity: .warning)
        }
    }

    // MARK: Private Helpers

    private func configureTransport(for mode: ConnectionMode) {
        seenEventIDs.removeAll()
        switch mode {
        case .unconnected:
            self.simTransport = nil
            self.liveTransport = nil
            self.client = nil
        case let .simulated(scenario):
            let sim = SimulatedB810iTransport(scenario: scenario, readOnlyLocked: isReadOnlyLocked)
            self.simTransport = sim
            self.liveTransport = nil
            self.client = GortClient(transport: sim)
        case let .liveHost(host, port):
            let live = GortTCPTransport(host: host, port: port, readOnlyLocked: isReadOnlyLocked)
            self.liveTransport = live
            self.simTransport = nil
            self.client = GortClient(transport: live)
        }
    }

    private func disconnectCurrent() async {
        stopAutoPolling()
        if let liveTransport {
            await liveTransport.disconnect()
        }
        if let simTransport {
            await simTransport.disconnect()
        }
        snapshot = nil
        userEventLog = nil
        userEventLogError = nil
        hasAttemptedInitialUserEventLog = false
    }

    private func log(_ message: String, severity: GortHealthSeverity) {
        activityLog.insert(ActivityEntry(timestamp: Date(), severity: severity, message: message), at: 0)
        if activityLog.count > 50 {
            activityLog.removeLast(activityLog.count - 50)
        }
    }

    private func postSystemAlertIfNeeded(snapshot: GortSnapshot) async {
        let center = UNUserNotificationCenter.current()
        let granted = (try? await center.requestAuthorization(options: [.alert, .sound, .badge])) ?? false
        guard granted else { return }

        let content = UNMutableNotificationContent()
        content.title = "\(snapshot.settings.name): \(snapshot.status.overallLED.rawValue)"
        content.body = snapshot.status.summaryMessage
        content.sound = .default

        let req = UNNotificationRequest(
            identifier: "gort.health.\(snapshot.serialNumber).\(snapshot.status.statusFlags.rawValue)",
            content: content,
            trigger: nil
        )
        try? await center.add(req)
    }
}

// MARK: - Preview Factory

public extension GortSnapshot {
    static func preview(_ scenario: SimulatedB810iTransport.Scenario = .healthy) -> GortSnapshot {
        let tb: UInt64 = 1_000_000_000_000
        let statusFlags: ESAStatusFlags
        let relayout: UInt32
        switch scenario {
        case .healthy:
            statusFlags = []; relayout = 0
        case .rebuilding:
            statusFlags = [.relayoutInProgress]; relayout = 1480
        case .lowSpaceWarning:
            statusFlags = [.yellowCapacityExceeded]; relayout = 0
        case .driveFailedCritical:
            statusFlags = [.badDisk]; relayout = 0
        }
        let used: UInt64 = scenario == .lowSpaceWarning ? 35 * tb : 18_400_000_000_000
        let total: UInt64 = 40 * tb

        return GortSnapshot(
            host: "192.168.10.42:5001",
            serialNumber: "DRB162801A00429",
            settings: ESASystemSettingsPage(deviceTimestamp: 1_764_200_000, gmtOffsetMinutes: 0, name: "Studio-B810i"),
            protocolVersion: ESAProtocolVersionPage(major: 2, minor: 1),
            configuration: ESAConfigurationPage(maxSlotCount: 8, maxLUNCount: 0, maxLUNSize: 64 * tb),
            firmware: ESAFirmwarePage(
                major: 2, minor: 0, buildNumber: 50_795,
                releaseDate: "Jul 15 2021,23:08:41", architecture: "ArmMarvell     ",
                versionString: "2.0.1", featureFlags: 0xf8ef_fdff
            ),
            status: ESAStatusPage(statusFlags: statusFlags, relayoutCount: relayout),
            capacity: ESACapacityPage(
                freeProtected: total - used,
                usedProtected: used,
                totalProtected: total,
                totalUnprotected: 16 * tb
            ),
            options: ESAOptionsPage(),
            options2: ESAOptions2Page(
                featureStatesMask: 0x1,
                spinDownDelayMinutes: 0,
                port1IPAddress: "0.0.0.0",
                port1SubnetMask: "0.0.0.0",
                port1Gateway: "0.0.0.0",
                port1MTU: 0,
                port2IPAddress: "0.0.0.0",
                port2SubnetMask: "0.0.0.0",
                port2Gateway: "0.0.0.0",
                port2MTU: 0
            ),
            bays: [
                ESADriveBay(slotID: 0, rawStatus: 0x03, diskKind: .hdd, temperatureCelsius: 34, manufacturer: "WD Red Plus WD120EFBX", model: "WD120EFBX", firmwareRevision: "85.00A85", serialNumber: "WD-810A001", physicalCapacity: 12 * tb, managedCapacity: 12 * tb),
                ESADriveBay(slotID: 1, rawStatus: 0x03, diskKind: .hdd, temperatureCelsius: 35, manufacturer: "WD Red Plus WD120EFBX", model: "WD120EFBX", firmwareRevision: "85.00A85", serialNumber: "WD-810A002", physicalCapacity: 12 * tb, managedCapacity: 12 * tb),
                ESADriveBay(slotID: 2, rawStatus: 0x03, diskKind: .hdd, temperatureCelsius: 36, manufacturer: "WD Red Plus WD120EFBX", model: "WD120EFBX", firmwareRevision: "85.00A85", serialNumber: "WD-810A003", physicalCapacity: 12 * tb, managedCapacity: 12 * tb),
                ESADriveBay(slotID: 3, rawStatus: 0x03, diskKind: .hdd, temperatureCelsius: 35, manufacturer: "Seagate IronWolf ST12000VN", model: "ST12000VN", firmwareRevision: "SC60", serialNumber: "ZA29X110", physicalCapacity: 12 * tb, managedCapacity: 12 * tb),
                ESADriveBay(slotID: 4, rawStatus: scenario == .driveFailedCritical ? 0x06 : (scenario == .rebuilding ? 0x04 : 0x03), errorCount: scenario == .driveFailedCritical ? 14 : 0, diskKind: .hdd, temperatureCelsius: 38, manufacturer: "Seagate IronWolf ST8000VN", model: "ST8000VN", firmwareRevision: "SC60", serialNumber: "ZA11F892", physicalCapacity: 8 * tb, managedCapacity: 8 * tb),
                ESADriveBay(slotID: 5, rawStatus: 0x07, diskKind: .unknown),
                ESADriveBay(slotID: 6, rawStatus: 0x03, diskKind: .ssd, temperatureCelsius: 31, lifeRemainingPercent: 98, manufacturer: "Samsung SSD 870 EVO 1TB", model: "870 EVO 1TB", firmwareRevision: "SVT02B6Q", serialNumber: "S626NJ0R1", physicalCapacity: 1 * tb, managedCapacity: 1 * tb),
                ESADriveBay(slotID: 7, rawStatus: 0x03, diskKind: .ssd, temperatureCelsius: 32, lifeRemainingPercent: 98, manufacturer: "Samsung SSD 870 EVO 1TB", model: "870 EVO 1TB", firmwareRevision: "SVT02B6Q", serialNumber: "S626NJ0R2", physicalCapacity: 1 * tb, managedCapacity: 1 * tb)
            ],
            volumes: [
                ESALUNVolume(lunID: 0, uniqueID: 1001, maxCapacityBytes: 16 * tb, usedCapacityBytes: 9_200_000_000_000, partitionFormatRaw: ESALUNFormat.hfsPlus.rawFirmwareCode, name: "Media Vault", iSCSITargetName: "iqn.2026-11.com.gortcontrol:b810i.drb162801a00429.id0"),
                ESALUNVolume(lunID: 1, uniqueID: 1002, maxCapacityBytes: 32 * tb, usedCapacityBytes: 9_200_000_000_000, partitionFormatRaw: ESALUNFormat.ntfs.rawFirmwareCode, name: "Archive & Backups", iSCSITargetName: "iqn.2026-11.com.gortcontrol:b810i.drb162801a00429.id1")
            ],
            networkInterfaces: [
                ESANetworkInterfaceInfo(id: 0, ipAddress: "192.168.10.42", subnetMask: "255.255.255.0", gateway: "192.168.10.1", mtu: 9000, macOrName: "Port 1 (iSCSI / Mgmt)"),
                ESANetworkInterfaceInfo(id: 1, ipAddress: "192.168.11.42", subnetMask: "255.255.255.0", gateway: "0.0.0.0", mtu: 9000, macOrName: "Port 2 (iSCSI Multipath)")
            ],
            ledDimLevel: 15 // raw OEM scale = position 7/10 (live-unit value)
        )
    }
}
