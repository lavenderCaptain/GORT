//
//  DroboMonitorStore.swift
//  DroboKit
//
//  Shared observable state, UDP 5002 discovery packet builder/parser,
//  macOS UserNotifications health alerting, and formatting helpers used by
//  DroboControl, DroboMenuHelper, and droboctl.
//

import Foundation
import Observation
import Network
import UserNotifications

// MARK: - Human-Readable Capacity Formatting (Decimal TB/GB, matching Drobo Firmware)

public enum DroboFormat {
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
}

// MARK: - UDP 5002 Discovery Packet Builder (NetBroadcastThread @ 0x1000b1482)

public struct DiscoveredDrobo: Identifiable, Equatable, Sendable {
    public var id: String { "\(ipAddress):\(port)" }
    public let ipAddress: String
    public let port: UInt16
    public let serialOrName: String

    public init(ipAddress: String, port: UInt16 = GortProtocol.managementPort, serialOrName: String = "Drobo B810i") {
        self.ipAddress = ipAddress
        self.port = port
        self.serialOrName = serialOrName
    }
}

public enum DroboDiscovery {
    /// Builds the 306-byte (0x132) DRINETTM UDP broadcast probe verified from
    /// NetBroadcastThread::HandleTimeoutEvent @ 0x1000b1482.
    public static func makeBroadcastProbe(
        localIPv4: UInt32 = 0,
        initiatorName: String = "iqn.2026-11.com.droboctl:discovery",
        callbackPort: UInt16 = 0x0001
    ) -> Data {
        var buf = [UInt8](repeating: 0, count: 0x132)
        let magic = Array("DRINETTM".utf8)
        buf.replaceSubrange(0..<8, with: magic)
        Wire.putBE32(&buf, 0x08, localIPv4)
        Wire.putBE16(&buf, 0x0c, callbackPort)
        Wire.putBE32(&buf, 0x0e, 0x0000_0036)

        let svcID = Array("DroboControl-macOS".utf8.prefix(0x1f))
        buf.replaceSubrange(0x12..<(0x12 + svcID.count), with: svcID)

        let initBytes = Array(initiatorName.utf8.prefix(0xfe))
        buf.replaceSubrange(0x32..<(0x32 + initBytes.count), with: initBytes)
        return Data(buf)
    }

    public static func isSimulatorSerial(_ serial: String) -> Bool {
        let u = serial.uppercased()
        return u.hasPrefix("DRB810E") || u.hasPrefix("DRB810S") || u.hasPrefix("DRB8100")
    }

    /// One responder found by a UDP 5002 broadcast scan.
    public struct DiscoveryHit: Identifiable, Equatable, Sendable, Codable {
        public let sourceAddress: String
        public let serialOrName: String
        public let isDRINETTMFramed: Bool
        public let opcode: UInt8
        public let rawHex: String
        public var id: String { sourceAddress }
    }

    /// Probes a specific IP on TCP 5001 (read-only GORTMGMT login + VPD/settings check)
    /// without mutating anything on the device.
    public static func probeHost(_ host: String, port: UInt16 = GortProtocol.managementPort) async throws -> DroboSnapshot {
        let transport = GortTCPTransport(host: host, port: port, readOnlyLocked: true)
        try await transport.connect()
        defer {
            Task { await transport.disconnect() }
        }
        let client = DroboClient(transport: transport)
        return try await client.pollSnapshot()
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

    /// Parses the 310-byte GORTMGMT TCP discovery callback sent by B810i / drobosim.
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
        sendTo(0x7F00_0001, 5002) // local drobosim loopback
        if let savedHost = UserDefaults.standard.string(forKey: "drobo.savedHostAddress"),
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

/// Keeps a single ephemeral TCP port open for the lifetime of `DroboMonitorStore`
/// so real B810i units (which skip `QueueWaitingHost` when `AddHost` sees an already-
/// registered LAN IP and instead push every 60 s via `DiscoveryAgent::Run`) can always
/// deliver their 310-byte `GORTMGMT` device-info callback.
private final class PersistentDiscoveryListener: @unchecked Sendable {
    private let listenFD: Int32
    let callbackPort: UInt16
    private let lock = NSLock()
    private var stopped = false

    init?(onHit: @escaping @Sendable (DroboDiscovery.DiscoveryHit) -> Void) {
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
        thread.name = "DroboDiscoveryCallbackListener"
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

    private func acceptLoop(onHit: @escaping @Sendable (DroboDiscovery.DiscoveryHit) -> Void) {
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
            let hit = DroboDiscovery.readCallbackHit(from: conn, peerAddr: peerAddr)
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
public final class DroboMonitorStore {
    public enum ConnectionMode: Equatable, Sendable {
        case unconnected
        case simulated(SimulatedB810iTransport.Scenario)
        case liveHost(host: String, port: UInt16)
    }

    private static let knownDevicesDefaultsKey = "drobo.knownDiscoveredDevices"

    public private(set) var mode: ConnectionMode
    public private(set) var snapshot: DroboSnapshot?
    public private(set) var isReadOnlyLocked: Bool = true
    public private(set) var isPolling: Bool = false
    public private(set) var lastError: String?
    public private(set) var activityLog: [ActivityEntry] = []

    // Chassis User Event Log (0xea sysop 0x22 — read-only safe)
    public private(set) var userEventLog: UserEventLog?
    public private(set) var isFetchingUserEventLog: Bool = false
    public private(set) var userEventLogError: String?

    // UDP 5002 network scan state (merged & persisted so playing with DroboSim
    // never drops previously discovered real hardware from the sidebar).
    public private(set) var discovered: [DroboDiscovery.DiscoveryHit] = []
    public private(set) var isScanning: Bool = false
    public private(set) var isDiscovering: Bool = false
    public private(set) var lastScanAt: Date?
    public var savedHostAddress: String {
        didSet {
            UserDefaults.standard.set(savedHostAddress, forKey: "drobo.savedHostAddress")
        }
    }

    /// Demo Mode (opt-in): when ON, the B810i simulator and its health-scenario
    /// picker are available in the GUI. OFF is the default — on launch the app
    /// probes real hardware first and never pre-loads simulated data.
    public var demoModeEnabled: Bool {
        didSet {
            UserDefaults.standard.set(demoModeEnabled, forKey: "drobo.demoModeEnabled")
        }
    }

    public struct ActivityEntry: Identifiable, Equatable, Sendable {
        public let id = UUID()
        public let timestamp: Date
        public let severity: DroboHealthSeverity
        public let message: String
    }

    private var simTransport: SimulatedB810iTransport?
    private var liveTransport: GortTCPTransport?
    private var client: DroboClient?
    private var pollLoopTask: Task<Void, Never>?
    private var discoveryListener: PersistentDiscoveryListener?
    private var previousSeverity: DroboHealthSeverity = .healthy

    /// Event-log entry IDs already surfaced into the activity log, so repeated
    /// refreshes of a long-lived 0x80 page don't re-log the same entries.
    private var seenEventIDs: Set<UInt32> = []
    /// Tracks whether an automatic initial `0xea 0x22` user event log fetch was
    /// already attempted for the current connection so a non-responding unit isn't
    /// re-polled on every 10-second tick.
    private var hasAttemptedInitialUserEventLog: Bool = false

    /// Real-hardware-first default: launch unconnected with no pre-loaded data,
    /// Read-Only Safe Mode locked, and Demo Mode off (unless the user enabled it
    /// in a previous session). Restores previously discovered device entries
    /// (without auto-connecting to unknown real hardware).
    public init(
        initialMode: ConnectionMode = .unconnected,
        preloadedSnapshot: DroboSnapshot? = nil,
        preloadedUserEventLog: UserEventLog? = nil
    ) {
        self.mode = initialMode
        self.snapshot = preloadedSnapshot
        self.userEventLog = preloadedUserEventLog
        self.savedHostAddress = UserDefaults.standard.string(forKey: "drobo.savedHostAddress") ?? ""
        self.demoModeEnabled = UserDefaults.standard.bool(forKey: "drobo.demoModeEnabled")
        if let raw = UserDefaults.standard.data(forKey: Self.knownDevicesDefaultsKey),
           let restored = try? JSONDecoder().decode([DroboDiscovery.DiscoveryHit].self, from: raw) {
            self.discovered = restored
        }
        configureTransport(for: initialMode)
    }

    public var isSimulated: Bool {
        if case .simulated = mode { return true }
        return false
    }

    public var isConnected: Bool {
        mode != .unconnected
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
                self?.mergeDiscovered([hit])
            }
        }
        self.discoveryListener = listener
        return listener?.callbackPort
    }

    /// Merges newly arrived discovery hits into `discovered` without dropping
    /// previously seen devices, preferring LAN IPs over `127.0.0.1` for the same
    /// serial number and keeping live hardware and simulator cleanly ordered.
    private func mergeDiscovered(_ incoming: [DroboDiscovery.DiscoveryHit]) {
        guard !incoming.isEmpty else { return }
        var updated = discovered
        for hit in incoming {
            if let idx = updated.firstIndex(where: {
                (!hit.serialOrName.isEmpty && $0.serialOrName == hit.serialOrName) || $0.sourceAddress == hit.sourceAddress
            }) {
                // Keep non-loopback LAN address when both 127.0.0.1 and LAN IP answer for DroboSim
                if updated[idx].sourceAddress != "127.0.0.1" && hit.sourceAddress == "127.0.0.1" {
                    continue
                }
                updated[idx] = hit
            } else {
                updated.append(hit)
            }
        }
        updated.sort { lhs, rhs in
            let lSim = DroboDiscovery.isSimulatorSerial(lhs.serialOrName)
            let rSim = DroboDiscovery.isSimulatorSerial(rhs.serialOrName)
            if lSim != rSim { return lSim }
            return lhs.sourceAddress < rhs.sourceAddress
        }
        if updated != discovered {
            discovered = updated
            if let encoded = try? JSONEncoder().encode(updated) {
                UserDefaults.standard.set(encoded, forKey: Self.knownDevicesDefaultsKey)
            }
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
            if savedHostAddress != trimmed { savedHostAddress = trimmed }
            mergeDiscovered([
                DroboDiscovery.DiscoveryHit(
                    sourceAddress: trimmed,
                    serialOrName: snap.serialNumber,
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
        if let snap = snapshot, DroboDiscovery.isSimulatorSerial(snap.serialNumber) { return true }
        return false
    }

    /// Launch-time discovery: broadcasts UDP 5002 probes advertising the persistent
    /// TCP callback listener, waits `scanTimeout` for callbacks, and connects ONLY
    /// to a saved host or a discovered DroboSim (`DRB810E*`/`DRB810S*`). Real hardware
    /// responders are surfaced in `discovered` for explicit click-to-connect
    /// (with Read-Only Safe Mode locked ON) and are never auto-attached blindly.
    public func discoverAndConnect(scanTimeout: TimeInterval = 2.0) async {
        guard !isDiscovering else { return }
        isDiscovering = true
        defer { isDiscovering = false }
        lastError = nil
        log("Scanning UDP 5002 for Drobo B810i / DroboSim…", severity: .healthy)

        let knownIPs = discovered.map(\.sourceAddress).filter { $0 != "127.0.0.1" }
        if let port = ensureDiscoveryListener() {
            await Task.detached(priority: .userInitiated) {
                DroboDiscovery.sendBroadcastProbes(callbackPort: port, extraTargets: knownIPs)
            }.value
            try? await Task.sleep(for: .milliseconds(300))
            await Task.detached(priority: .userInitiated) {
                DroboDiscovery.sendBroadcastProbes(callbackPort: port, extraTargets: knownIPs)
            }.value
            try? await Task.sleep(for: .seconds(max(0.2, scanTimeout - 0.3)))
        } else {
            let hits = await Task.detached(priority: .userInitiated) {
                DroboDiscovery.scan(timeout: scanTimeout, extraTargets: knownIPs)
            }.value
            mergeDiscovered(hits)
        }

        lastScanAt = Date()
        if discovered.isEmpty {
            log("UDP 5002 scan: no responders", severity: .warning)
        } else {
            log("Known / discovered devices: \(discovered.map { "\($0.serialOrName) @ \($0.sourceAddress)" }.joined(separator: ", "))", severity: .healthy)
        }

        // If the user explicitly clicked a device while the scan was running, do not overwrite it.
        guard mode == .unconnected else { return }

        var candidates: [String] = []
        let saved = savedHostAddress.trimmingCharacters(in: .whitespacesAndNewlines)
        if !saved.isEmpty { candidates.append(saved) }
        for hit in discovered where DroboDiscovery.isSimulatorSerial(hit.serialOrName) && !candidates.contains(hit.sourceAddress) {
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
            lastError = "Found \(discovered.count) Drobo device(s) in the sidebar. Select a device to connect (Read-Only Safe Mode ON)."
        } else if candidates.isEmpty {
            lastError = "No DroboSim or saved B810i found. Start drobosim or click Connect / Scan Network."
        } else {
            lastError = "Could not reach \(candidates.joined(separator: ", ")) (\(lastProbeError))."
        }
        log(lastError ?? "No device connected", severity: .warning)
    }

    /// Broadcasts the DRINETTM UDP 5002 discovery probe across all active interfaces
    /// + known IPs and merges any responders into `discovered` (never drops previously
    /// seen real hardware).
    public func scanNetwork(timeout: TimeInterval = 2.0) async {
        guard !isScanning else { return }
        isScanning = true
        let knownIPs = discovered.map(\.sourceAddress).filter { $0 != "127.0.0.1" }
        if let port = ensureDiscoveryListener() {
            await Task.detached(priority: .userInitiated) {
                DroboDiscovery.sendBroadcastProbes(callbackPort: port, extraTargets: knownIPs)
            }.value
            try? await Task.sleep(for: .milliseconds(300))
            await Task.detached(priority: .userInitiated) {
                DroboDiscovery.sendBroadcastProbes(callbackPort: port, extraTargets: knownIPs)
            }.value
            try? await Task.sleep(for: .seconds(max(0.2, timeout - 0.3)))
        } else {
            let hits = await Task.detached(priority: .userInitiated) {
                DroboDiscovery.scan(timeout: timeout, extraTargets: knownIPs)
            }.value
            mergeDiscovered(hits)
        }
        isScanning = false
        lastScanAt = Date()
        if discovered.isEmpty {
            log("Network scan complete — no B810i responded on UDP 5002", severity: .warning)
        } else {
            log("Network scan complete — \(discovered.count) known device(s): \(discovered.map { $0.sourceAddress }.joined(separator: ", "))", severity: .healthy)
        }
    }

    public func connectToDiscovered(_ hit: DroboDiscovery.DiscoveryHit) async {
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
            var next = try await client.pollSnapshot()
            // If connected to DroboSim (DRB810S*), safely enable 0x80 event log + 0x0b overlay.
            if DroboDiscovery.isSimulatorSerial(next.serialNumber),
               !(await client.fetchEventLogPage) {
                await client.configure(fetchEventLogPage: true, fetchSingleInitiatorOverlay: true)
                next = try await client.pollSnapshot()
            }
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
    private func surfaceNewEventLogEntries(in next: DroboSnapshot) {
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

    public func identifyDrobo() async {
        guard let client else { return }
        do {
            try await client.identifyBlinkLEDs()
            log("Sent Identify command (front-panel LEDs blinking)", severity: .healthy)
        } catch {
            lastError = error.localizedDescription
            log(error.localizedDescription, severity: .warning)
        }
    }

    public func updateLEDBrightness(_ level: UInt16) async {
        guard let client else { return }
        do {
            try await client.setDimLevel(level)
            log("Updated front-panel LED brightness to \(level)/10", severity: .healthy)
            await refreshNow()
        } catch {
            lastError = error.localizedDescription
            log(error.localizedDescription, severity: .warning)
        }
    }

    public func renameDevice(_ newName: String) async {
        guard let client, let current = snapshot else { return }
        let clean = newName.trimmingCharacters(in: .whitespacesAndNewlines)
        guard !clean.isEmpty else { return }
        do {
            try await client.renameDrobo(clean, currentSettings: current.settings)
            log("Renamed Drobo to '\(clean)'", severity: .healthy)
            await refreshNow()
        } catch {
            lastError = error.localizedDescription
            log(error.localizedDescription, severity: .warning)
        }
    }

    /// OEM "Shutdown" for B810i/MP devices: power-off sysop 0x17 followed by
    /// standby sysop 0x0d (see DroboClient.shutdown). Named shutdownDrobo to
    /// match the Dashboard's Shutdown command — standby alone is only half
    /// the sequence.
    public func shutdownDrobo() async {
        guard let client else { return }
        do {
            try await client.shutdown()
            log("Sent Shutdown command (power off + standby) — ensure iSCSI volumes were ejected first", severity: .warning)
            await refreshNow()
        } catch {
            lastError = error.localizedDescription
            log(error.localizedDescription, severity: .warning)
        }
    }

    public func restartDrobo() async {
        guard let client else { return }
        do {
            try await client.restartDrobo()
            log("Sent Restart command to Drobo", severity: .warning)
            await refreshNow()
        } catch {
            lastError = error.localizedDescription
            log(error.localizedDescription, severity: .warning)
        }
    }

    public func updateOptions(yellowPercent: UInt8, redPercent: UInt8, realtimeCheck: Bool) async {
        guard let client, let current = snapshot else { return }
        do {
            try await client.setOptions(
                yellowPercent: yellowPercent,
                redPercent: redPercent,
                realtimeDataCheck: realtimeCheck,
                current: current.options
            )
            log("Updated capacity alert thresholds (Yellow \(yellowPercent)%, Red \(redPercent)%)", severity: .healthy)
            await refreshNow()
        } catch {
            lastError = error.localizedDescription
            log(error.localizedDescription, severity: .warning)
        }
    }

    public func updateOptions2(dualDiskRedundancy: Bool, spinDownMinutes: UInt16) async {
        guard let client, let current = snapshot else { return }
        do {
            try await client.setOptions2(
                dualDiskRedundancy: dualDiskRedundancy,
                spinDownMinutes: spinDownMinutes,
                current: current.options2
            )
            log("Updated redundancy (\(dualDiskRedundancy ? "Dual-Disk" : "Single-Disk")) & spin-down (\(spinDownMinutes)m)", severity: .healthy)
            await refreshNow()
        } catch {
            lastError = error.localizedDescription
            log(error.localizedDescription, severity: .warning)
        }
    }

    public func updateNetworkConfig(
        port1IP: String? = nil,
        port1Subnet: String? = nil,
        port1GW: String? = nil,
        port1MTU: UInt16? = nil,
        port2IP: String? = nil,
        port2Subnet: String? = nil,
        port2GW: String? = nil,
        port2MTU: UInt16? = nil
    ) async {
        guard let client, let current = snapshot else { return }
        let cur = current.options2
        let updated = ESAOptions2Page(
            featureStatesMask: cur.featureStatesMask,
            spinDownDelayMinutes: cur.spinDownDelayMinutes,
            port1IPAddress: port1IP ?? cur.port1IPAddress,
            port1SubnetMask: port1Subnet ?? cur.port1SubnetMask,
            port1Gateway: port1GW ?? cur.port1Gateway,
            port1MTU: port1MTU ?? cur.port1MTU,
            port2IPAddress: port2IP ?? cur.port2IPAddress,
            port2SubnetMask: port2Subnet ?? cur.port2SubnetMask,
            port2Gateway: port2GW ?? cur.port2Gateway,
            port2MTU: port2MTU ?? cur.port2MTU
        )
        do {
            try await client.setOptions2(updated)
            log("Updated network configuration (port IP/subnet/gateway/MTU)", severity: .healthy)
            await refreshNow()
        } catch {
            lastError = error.localizedDescription
            log(error.localizedDescription, severity: .warning)
        }
    }

    // MARK: Volume (LUN) Management

    /// Adds a new thin-provisioned iSCSI volume using the lowest unused LUN id.
    public func addVolume(name: String, maxCapacityBytes: UInt64) async {
        guard let client else { return }
        do {
            let usedIDs = Set(snapshot?.volumes.map(\.lunID) ?? [])
            let maxCount = Int(snapshot?.configuration.maxLUNCount ?? 11)
            let lunID = UInt8((0..<max(maxCount, 16)).first { !usedIDs.contains(UInt8($0)) } ?? usedIDs.count)
            try await client.addVolume(name: name, maxCapacityBytes: maxCapacityBytes, nextLunID: lunID)
            log("Added volume '\(name)' (LUN \(lunID), \(DroboFormat.bytes(maxCapacityBytes)))", severity: .healthy)
            await refreshNow()
        } catch {
            lastError = error.localizedDescription
            log(error.localizedDescription, severity: .warning)
        }
    }

    /// Renames an existing volume.
    public func renameVolume(lunID: UInt8, to newName: String) async {
        guard let client else { return }
        do {
            try await client.renameVolume(lunID, to: newName)
            log("Renamed LUN \(lunID) to '\(newName)'", severity: .healthy)
            await refreshNow()
        } catch {
            lastError = error.localizedDescription
            log(error.localizedDescription, severity: .warning)
        }
    }

    /// Resizes an existing volume's maximum thin-provisioned capacity.
    public func resizeVolume(lunID: UInt8, newMaxCapacityBytes: UInt64) async {
        guard let client else { return }
        do {
            try await client.resizeVolume(lunID: lunID, newMaxCapacityBytes: newMaxCapacityBytes)
            log("Resized LUN \(lunID) to \(DroboFormat.bytes(newMaxCapacityBytes))", severity: .healthy)
            await refreshNow()
        } catch {
            lastError = error.localizedDescription
            log(error.localizedDescription, severity: .warning)
        }
    }

    /// OEM-native global LUN resize (sysop 0x0f). Retiles every LUN to
    /// `newSizeInTiB` and the firmware restarts itself — see
    /// `DroboClient.resizeLUNs` for the reverse-engineering provenance.
    public func resizeLUNs(newSizeInTiB: UInt32) async {
        guard let client else { return }
        do {
            try await client.resizeLUNs(newSizeInTiB: newSizeInTiB)
            log("Sent OEM LUN resize: all LUNs → \(newSizeInTiB) TiB (device will restart)", severity: .healthy)
            await refreshNow()
        } catch {
            lastError = error.localizedDescription
            log(error.localizedDescription, severity: .warning)
        }
    }

    /// Toggles Single-Initiator vs Multi-Host access for a volume.
    public func setSingleInitiator(lunID: UInt8, enforce: Bool) async {
        guard let client else { return }
        do {
            try await client.setSingleInitiator(lunID: lunID, enforce: enforce)
            log("LUN \(lunID) access set to \(enforce ? "Single Initiator" : "Multi-Host")", severity: .healthy)
            await refreshNow()
        } catch {
            lastError = error.localizedDescription
            log(error.localizedDescription, severity: .warning)
        }
    }

    /// Deletes (de-provisions) a volume, freeing its slot in the protected pool.
    public func deleteVolume(lunID: UInt8) async {
        guard let client else { return }
        do {
            try await client.deleteVolume(lunID)
            log("Deleted volume (LUN \(lunID))", severity: .warning)
            await refreshNow()
        } catch {
            lastError = error.localizedDescription
            log(error.localizedDescription, severity: .warning)
        }
    }

    public func clearActivityLog() {
        activityLog.removeAll()
    }

    /// Calls DroboSim's HTTP fault-injection endpoint (port 5080) when connected to DroboSim.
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
            // The simulator fully implements 0x80 (no firmware hang risk) — exercise it.
            self.client = DroboClient(transport: sim, fetchEventLogPage: true)
        case let .liveHost(host, port):
            let live = GortTCPTransport(host: host, port: port, readOnlyLocked: isReadOnlyLocked)
            self.liveTransport = live
            self.simTransport = nil
            self.client = DroboClient(transport: live)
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

    private func log(_ message: String, severity: DroboHealthSeverity) {
        activityLog.insert(ActivityEntry(timestamp: Date(), severity: severity, message: message), at: 0)
        if activityLog.count > 50 {
            activityLog.removeLast(activityLog.count - 50)
        }
    }

    private func postSystemAlertIfNeeded(snapshot: DroboSnapshot) async {
        let center = UNUserNotificationCenter.current()
        let granted = (try? await center.requestAuthorization(options: [.alert, .sound, .badge])) ?? false
        guard granted else { return }

        let content = UNMutableNotificationContent()
        content.title = "\(snapshot.settings.name): \(snapshot.status.overallLED.rawValue)"
        content.body = snapshot.status.summaryMessage
        content.sound = .default

        let req = UNNotificationRequest(
            identifier: "drobo.health.\(snapshot.serialNumber).\(snapshot.status.statusFlags.rawValue)",
            content: content,
            trigger: nil
        )
        try? await center.add(req)
    }
}

// MARK: - Preview Factory

public extension DroboSnapshot {
    static func preview(_ scenario: SimulatedB810iTransport.Scenario = .healthy) -> DroboSnapshot {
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

        return DroboSnapshot(
            host: "192.168.10.42:5001",
            serialNumber: "DRB162801A00429",
            settings: ESASystemSettingsPage(deviceTimestamp: 1_764_200_000, gmtOffsetMinutes: 0, name: "Studio-B810i"),
            protocolVersion: ESAProtocolVersionPage(major: 0, minor: 11),
            configuration: ESAConfigurationPage(maxSlotCount: 8, maxLUNCount: 16, maxLUNSize: 64 * tb),
            firmware: ESAFirmwarePage(
                major: 3, minor: 5, buildNumber: 11408,
                releaseDate: "Oct 14 2020", architecture: "arm-marvell",
                versionString: "3.5.19 [8.11408]", featureFlags: 0x8008_0005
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
                // 0x17 = live-unit FeatureStates: dual-disk (bit 0) + spin-down (bit 1) on.
                featureStatesMask: 0x17,
                spinDownDelayMinutes: 0,
                port1IPAddress: "192.168.10.42",
                port1SubnetMask: "255.255.255.0",
                port1Gateway: "192.168.10.1",
                port1MTU: 9000,
                port2IPAddress: "192.168.11.42",
                port2SubnetMask: "255.255.255.0",
                port2Gateway: "0.0.0.0",
                port2MTU: 9000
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
                ESALUNVolume(lunID: 0, uniqueID: 1001, maxCapacityBytes: 16 * tb, usedCapacityBytes: 9_200_000_000_000, name: "Media Vault", iSCSITargetName: "iqn.2005-06.com.drobo:b810i.drb162801a00429.id0"),
                ESALUNVolume(lunID: 1, uniqueID: 1002, maxCapacityBytes: 32 * tb, usedCapacityBytes: 9_200_000_000_000, name: "Archive & Backups", iSCSITargetName: "iqn.2005-06.com.drobo:b810i.drb162801a00429.id1")
            ],
            networkInterfaces: [
                ESANetworkInterfaceInfo(id: 0, ipAddress: "192.168.10.42", subnetMask: "255.255.255.0", gateway: "192.168.10.1", mtu: 9000, macOrName: "Port 1 (iSCSI / Mgmt)"),
                ESANetworkInterfaceInfo(id: 1, ipAddress: "192.168.11.42", subnetMask: "255.255.255.0", gateway: "0.0.0.0", mtu: 9000, macOrName: "Port 2 (iSCSI Multipath)")
            ],
            ledDimLevel: 15 // raw OEM scale = position 7/10 (live-unit value)
        )
    }
}
