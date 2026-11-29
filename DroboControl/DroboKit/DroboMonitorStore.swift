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
        initiatorName: String = "iqn.2026-11.com.droboctl:discovery"
    ) -> Data {
        var buf = [UInt8](repeating: 0, count: 0x132)
        let magic = Array("DRINETTM".utf8)
        buf.replaceSubrange(0..<8, with: magic)
        Wire.putBE32(&buf, 0x08, localIPv4)
        Wire.putBE16(&buf, 0x0c, 0x0001)
        Wire.putBE32(&buf, 0x0e, 0x0000_0036)

        let svcID = Array("DroboControl-macOS".utf8.prefix(0x1f))
        buf.replaceSubrange(0x12..<(0x12 + svcID.count), with: svcID)

        let initBytes = Array(initiatorName.utf8.prefix(0xfe))
        buf.replaceSubrange(0x32..<(0x32 + initBytes.count), with: initBytes)
        return Data(buf)
    }

    /// One responder found by a UDP 5002 broadcast scan.
    public struct DiscoveryHit: Identifiable, Equatable, Sendable {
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
        guard let re = try? NSRegularExpression(pattern: "D[RA][AB]\\d{6}[A-Z]\\d{5}"),
              let m = re.firstMatch(in: s, range: NSRange(s.startIndex..., in: s)),
              let range = Range(m.range, in: s) else {
            return ""
        }
        return String(s[range])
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

    /// First non-loopback `en*` IPv4 interface, as host-order (ip, netmask) UInt32s.
    public static func localInterface() -> (ip: UInt32, mask: UInt32)? {
        var ifaddr: UnsafeMutablePointer<ifaddrs>?
        guard getifaddrs(&ifaddr) == 0, let first = ifaddr else { return nil }
        defer { freeifaddrs(ifaddr) }
        var ptr: UnsafeMutablePointer<ifaddrs>? = first
        while let p = ptr {
            let flags = p.pointee.ifa_flags
            let sa = p.pointee.ifa_addr
            if sa != nil,
               sa!.pointee.sa_family == UInt8(AF_INET),
               (flags & UInt32(IFF_UP)) == UInt32(IFF_UP),
               (flags & UInt32(IFF_LOOPBACK)) == 0 {
                let name = String(cString: p.pointee.ifa_name)
                if name.hasPrefix("en") {
                    let ip = UInt32(bigEndian: sa!.withMemoryRebound(to: sockaddr_in.self, capacity: 1) { $0.pointee.sin_addr.s_addr })
                    var mask: UInt32 = 0
                    if let netmask = p.pointee.ifa_netmask {
                        mask = UInt32(bigEndian: netmask.withMemoryRebound(to: sockaddr_in.self, capacity: 1) { $0.pointee.sin_addr.s_addr })
                    }
                    return (ip, mask)
                }
            }
            ptr = p.pointee.ifa_next
        }
        return nil
    }

    /// Broadcasts the 306-byte DRINETTM probe on UDP 5002 to the subnet broadcast
    /// address and 255.255.255.255, and collects distinct responders until `timeout`.
    ///
    /// NOTE: the probe layout is verified against the DDService64d builder; the
    /// *response* layout is NOT yet verified against live firmware — the raw hex of
    /// every responder is retained (`DiscoveryHit.rawHex`) so the first real scan
    /// can pin it.
    public static func scan(timeout: TimeInterval = 2.0) -> [DiscoveryHit] {
        var hits: [DiscoveryHit] = []
        var seen = Set<String>()
        let probe = makeBroadcastProbe(localIPv4: localInterface()?.ip ?? 0)

        let fd = socket(AF_INET, SOCK_DGRAM, 0)
        guard fd >= 0 else { return hits }
        defer { close(fd) }

        var on: Int32 = 1
        _ = setsockopt(fd, SOL_SOCKET, SO_BROADCAST, &on, socklen_t(MemoryLayout<Int32>.size))
        var tv = timeval(tv_sec: 0, tv_usec: 200_000)
        _ = setsockopt(fd, SOL_SOCKET, SO_RCVTIMEO, &tv, socklen_t(MemoryLayout<timeval>.size))

        func sendTo(_ ip: UInt32, _ port: UInt16) {
            var addr = sockaddr_in()
            addr.sin_family = sa_family_t(AF_INET)
            addr.sin_port = port.bigEndian
            addr.sin_addr = in_addr(s_addr: ip.bigEndian) // host-order -> network-order
            _ = probe.withUnsafeBytes { ptr -> Int in
                sendto(fd, ptr.baseAddress, probe.count, 0,
                       withUnsafePointer(to: &addr) { $0.withMemoryRebound(to: sockaddr.self, capacity: 1) { $0 } },
                       socklen_t(MemoryLayout<sockaddr_in>.size))
            }
        }

        if let (ip, mask) = localInterface() {
            sendTo(ip | ~mask, 5002) // subnet broadcast
        }
        sendTo(0xFFFFFFFF, 5002) // limited broadcast
        if let ip = localInterface()?.ip, let savedHost = UserDefaults.standard.string(forKey: "drobo.savedHostAddress"),
           let savedIP = ipStringToUInt32(savedHost) {
            sendTo(savedIP, 5002) // opportunistic unicast to the last configured host
        }

        let deadline = Date().addingTimeInterval(timeout)
        var buf = [UInt8](repeating: 0, count: 4096)
        while Date() < deadline {
            var recvAddr = sockaddr_in()
            var addrLen = socklen_t(MemoryLayout<sockaddr_in>.size)
            let n = recvfrom(fd, &buf, buf.count, 0,
                             withUnsafeMutablePointer(to: &recvAddr) { $0.withMemoryRebound(to: sockaddr.self, capacity: 1) { $0 } },
                             &addrLen)
            guard n > 0 else {
                // Per-recv timeout (EAGAIN/EWOULDBLOCK) is expected while waiting for a
                // responder — keep listening until the deadline rather than bailing on the
                // first quiet window. Other errors (e.g. closed fd) are fatal: break.
                let e = errno
                if e != EAGAIN && e != EWOULDBLOCK && e != EINTR { break }
                continue
            }
            let v = UInt32(bigEndian: recvAddr.sin_addr.s_addr)
            let src = "\(v >> 24 & 0xff).\(v >> 16 & 0xff).\(v >> 8 & 0xff).\(v & 0xff)"
            if seen.insert(src).inserted {
                hits.append(parseDiscoveryResponse(Data(buf[0..<n]), sourceAddress: src))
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

// MARK: - Observable Monitor Store (Shared by Main App & Menu-Bar Helper)

@MainActor
@Observable
public final class DroboMonitorStore {
    public enum ConnectionMode: Equatable, Sendable {
        case unconnected
        case simulated(SimulatedB810iTransport.Scenario)
        case liveHost(host: String, port: UInt16)
    }

    public private(set) var mode: ConnectionMode
    public private(set) var snapshot: DroboSnapshot?
    public private(set) var isReadOnlyLocked: Bool = true
    public private(set) var isPolling: Bool = false
    public private(set) var lastError: String?
    public private(set) var activityLog: [ActivityEntry] = []

    // UDP 5002 network scan state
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
    private var previousSeverity: DroboHealthSeverity = .healthy

    /// Event-log entry IDs already surfaced into the activity log, so repeated
    /// refreshes of a long-lived 0x80 page don't re-log the same entries.
    private var seenEventIDs: Set<UInt32> = []

    /// Real-hardware-first default: launch unconnected with no pre-loaded data,
    /// Read-Only Safe Mode locked, and Demo Mode off (unless the user enabled it
    /// in a previous session).
    public init(initialMode: ConnectionMode = .unconnected, preloadedSnapshot: DroboSnapshot? = nil) {
        self.mode = initialMode
        self.snapshot = preloadedSnapshot
        self.savedHostAddress = UserDefaults.standard.string(forKey: "drobo.savedHostAddress") ?? ""
        self.demoModeEnabled = UserDefaults.standard.bool(forKey: "drobo.demoModeEnabled")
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
        log("Connecting to live B810i at \(trimmed):\(port) (Read-Only Safe Mode ON)", severity: .healthy)
        await refreshNow()
        if snapshot != nil {
            if savedHostAddress != trimmed { savedHostAddress = trimmed }
            startAutoPolling(intervalSeconds: 10)
        }
    }

    /// Launch-time hardware discovery: probes the last saved host first, then
    /// falls back to a UDP 5002 broadcast scan, and connects (always Read-Only
    /// Safe Mode) to the first B810i that answers on TCP 5001. Never touches
    /// the simulator — that stays hidden behind Demo Mode.
    public func discoverAndConnect(scanTimeout: TimeInterval = 2.0) async {
        guard !isDiscovering else { return }
        isDiscovering = true
        defer { isDiscovering = false }
        lastError = nil
        log("Searching for a Drobo B810i on the network…", severity: .healthy)

        var candidates: [String] = []
        let saved = savedHostAddress.trimmingCharacters(in: .whitespacesAndNewlines)
        if !saved.isEmpty { candidates.append(saved) }

        let hits = await Task.detached(priority: .userInitiated) {
            DroboDiscovery.scan(timeout: scanTimeout)
        }.value
        discovered = hits
        lastScanAt = Date()
        if hits.isEmpty {
            log("UDP 5002 scan: no B810i responders", severity: .warning)
        } else {
            log("UDP 5002 scan found \(hits.count) responder(s): \(hits.map { $0.sourceAddress }.joined(separator: ", "))", severity: .healthy)
        }
        for hit in hits where !candidates.contains(hit.sourceAddress) {
            candidates.append(hit.sourceAddress)
        }
        candidates = Array(candidates.prefix(3))

        var lastProbeError = "no candidates"
        for candidate in candidates {
            await connectToLiveHost(candidate)
            if let snap = snapshot {
                log("Connected to \(snap.settings.name) at \(candidate):\(snap.host) (Read-Only Safe Mode ON)", severity: .healthy)
                return
            }
            lastProbeError = lastError ?? "probe of \(candidate) failed"
            log(lastProbeError, severity: .warning)
        }

        // Nothing reachable: settle back to the unconnected (real-hardware) state.
        await disconnectCurrent()
        mode = .unconnected
        configureTransport(for: .unconnected)
        if candidates.isEmpty {
            lastError = "No Drobo B810i found. Enter its management IP under “Connect to B810i…”, or run `droboctl discover`."
        } else {
            lastError = "No reachable Drobo B810i — tried \(candidates.joined(separator: ", ")) (last error: \(lastProbeError))."
        }
        log(lastError ?? "Drobo B810i not found", severity: .warning)
    }

    /// Broadcasts the DRINETTM UDP 5002 discovery probe and records any responders.
    /// Safe and read-only: the probe is a single UDP datagram; no TCP session is opened.
    public func scanNetwork(timeout: TimeInterval = 2.0) async {
        guard !isScanning else { return }
        isScanning = true
        let hits = await Task.detached(priority: .userInitiated) {
            DroboDiscovery.scan(timeout: timeout)
        }.value
        isScanning = false
        discovered = hits
        lastScanAt = Date()
        if hits.isEmpty {
            log("Network scan complete — no B810i responded on UDP 5002", severity: .warning)
        } else {
            log("Network scan found \(hits.count) responder(s): \(hits.map { $0.sourceAddress }.joined(separator: ", "))", severity: .healthy)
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

    public func startAutoPolling(intervalSeconds: TimeInterval = 10) {
        pollLoopTask?.cancel()
        pollLoopTask = Task { [weak self] in
            guard let self else { return }
            await self.refreshNow()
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
            if let liveTransport, snapshot == nil {
                try await liveTransport.connect()
            }
            guard let client else { return }
            let next = try await client.pollSnapshot()
            let oldSeverity = previousSeverity
            snapshot = next
            lastError = nil
            previousSeverity = next.status.severity

            surfaceNewEventLogEntries(in: next)

            if next.status.severity > oldSeverity && next.status.severity >= .rebuilding {
                log(next.status.summaryMessage, severity: next.status.severity)
                await postSystemAlertIfNeeded(snapshot: next)
            } else if activityLog.isEmpty {
                log("Connected to \(next.settings.name) — \(next.status.summaryMessage)", severity: next.status.severity)
            }
        } catch {
            lastError = error.localizedDescription
            log(error.localizedDescription, severity: .warning)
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

    public func putIntoStandby() async {
        guard let client else { return }
        do {
            try await client.standby()
            log("Sent Standby command — ensure iSCSI volumes are unmounted first", severity: .warning)
        } catch {
            lastError = error.localizedDescription
            log(error.localizedDescription, severity: .warning)
        }
    }

    // MARK: Volume (LUN) Management

    /// Adds a new thin-provisioned iSCSI volume of the given maximum capacity.
    public func addVolume(name: String, maxCapacityBytes: UInt64) async {
        guard let client else { return }
        do {
            let lunID = UInt8(clamping: snapshot?.volumes.count ?? 0)
            try await client.addVolume(name: name, maxCapacityBytes: maxCapacityBytes, nextLunID: lunID)
            log("Added volume '\(name)' (\(DroboFormat.bytes(maxCapacityBytes)))", severity: .healthy)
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
            log("Renamed volume to '\(newName)'", severity: .healthy)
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
        if let liveTransport {
            await liveTransport.disconnect()
        }
        if let simTransport {
            await simTransport.disconnect()
        }
        snapshot = nil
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
                featureStatesMask: 1 << 56,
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
            ledDimLevel: 7
        )
    }
}
