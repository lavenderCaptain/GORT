//
//  main.swift
//  gortsim
//
//  The gortsim executable: runs the B810i simulator's management + data planes.
//
//    * TCP 5001 — GORTMGMT login + CDB dispatch (SimEngine)
//    * UDP 5002 — discovery broadcast → 310-byte device-info over TCP callback
//    * TCP 5003 — HBConnection heartbeat (login ack + 0x08 frame every 5s)
//    * TCP 3260 — RFC 3720 iSCSI data-plane target (Discovery + Normal sessions)
//    * TCP 5080 — HTTP JSON control / fault-injection endpoint
//
//  Usage:
//    gortsim [--mgmt-port 5001] [--discovery-port 5002] [--heartbeat-port 5003]
//             [--iscsi-port 3260] [--control-port 5080] [--serial <s>] [--name <n>]
//             [--ip <addr>]... [--volume <name>:<sizeGB>[:<usedGB>]]...
//             [--state-file <path>] [--storage-dir <dir>] [--live-defaults]
//

import Foundation
import Darwin
import GortSimKit

// MARK: - Minimal blocking socket helpers

enum NetError: Error { case eof, closed }

@discardableResult
func recvExact(_ fd: Int32, _ count: Int) throws -> Data {
    guard count > 0 else { return Data() }
    var out = [UInt8](repeating: 0, count: count)
    var received = 0
    while received < count {
        let n = out.withUnsafeMutableBytes { ptr in
            recv(fd, ptr.baseAddress!.advanced(by: received), count - received, 0)
        }
        if n == 0 { throw NetError.eof }
        if n < 0 {
            if errno == EINTR { continue }
            throw NetError.closed
        }
        received += n
    }
    return Data(out)
}

func waitReadableUnlessRebooted(_ fd: Int32, generation: UInt64, engine: SimEngine) -> Bool {
    while true {
        if engine.rebootGeneration != generation { return false }
        var pfd = pollfd(fd: fd, events: Int16(POLLIN), revents: 0)
        let rc = poll(&pfd, 1, 500)
        if rc > 0 {
            return engine.rebootGeneration == generation
        }
        if rc < 0 && errno != EINTR {
            return false
        }
    }
}

@discardableResult
func sendAll(_ fd: Int32, _ data: Data) -> Bool {
    var sent = 0
    var ok = true
    data.withUnsafeBytes { (raw: UnsafeRawBufferPointer) in
        guard let base = raw.baseAddress else { return }
        while sent < data.count {
            let n = send(fd, base.advanced(by: sent), data.count - sent, 0)
            if n <= 0 {
                if n < 0 && errno == EINTR { continue }
                ok = false
                return
            }
            sent += n
        }
    }
    return ok
}

func peerString(_ sa: inout sockaddr) -> String {
    withUnsafePointer(to: &sa) { p in
        p.withMemoryRebound(to: sockaddr_in.self, capacity: 1) { sin in
            let addr = sin.pointee.sin_addr
            return String(cString: inet_ntoa(addr))
        }
    }
}

func localIPString(_ fd: Int32) -> String? {
    var localSin = sockaddr_in()
    var localLen = socklen_t(MemoryLayout<sockaddr_in>.size)
    let rc = withUnsafeMutablePointer(to: &localSin) { p in
        p.withMemoryRebound(to: sockaddr.self, capacity: 1) { sp in
            getsockname(fd, sp, &localLen)
        }
    }
    guard rc == 0, localSin.sin_addr.s_addr != 0 else { return nil }
    return String(cString: inet_ntoa(localSin.sin_addr))
}

func ipv4Addr(_ ip: String?) -> in_addr? {
    guard let ip, !ip.isEmpty else { return in_addr(s_addr: 0) }
    var out = in_addr()
    guard inet_pton(AF_INET, ip, &out) == 1 else { return nil }
    return out
}

func openTCPListener(port: UInt16, bindIP: String? = nil, label: String) -> Int32? {
    guard let sinAddr = ipv4Addr(bindIP) else {
        NSLog("\(label): invalid bind IP '\(bindIP ?? "")'"); return nil
    }
    let fd = socket(AF_INET, SOCK_STREAM, 0)
    guard fd >= 0 else { NSLog("\(label): socket() failed"); return nil }
    var yes: Int32 = 1
    setsockopt(fd, SOL_SOCKET, SO_REUSEADDR, &yes, socklen_t(MemoryLayout<Int32>.size))

    var addr = sockaddr_in()
    addr.sin_family = sa_family_t(AF_INET)
    addr.sin_port = port.bigEndian
    addr.sin_addr = sinAddr
    let bound = withUnsafePointer(to: &addr) { p in
        p.withMemoryRebound(to: sockaddr.self, capacity: 1) { sp in
            bind(fd, sp, socklen_t(MemoryLayout<sockaddr_in>.size))
        }
    }
    guard bound == 0, listen(fd, 16) == 0 else {
        NSLog("\(label): bind/listen failed on \(port)"); close(fd); return nil
    }
    NSLog("\(label): listening on TCP \(port)")
    return fd
}

// MARK: - TCP 5001 GORTMGMT server

final class MgmtServer: @unchecked Sendable {
    let port: UInt16
    let bindIP: String?
    let engine: SimEngine

    init(port: UInt16, bindIP: String? = nil, engine: SimEngine) {
        self.port = port
        self.bindIP = bindIP
        self.engine = engine
    }

    func serve() {
        guard let fd = openTCPListener(port: port, bindIP: bindIP, label: "mgmt") else { return }
        while true {
            var clientAddr = sockaddr()
            var len = socklen_t(MemoryLayout<sockaddr>.size)
            let client = accept(fd, &clientAddr, &len)
            if client < 0 {
                if errno == EINTR { continue }
                break
            }
            let peer = peerString(&clientAddr)
            NSLog("mgmt: accepted connection from %@", peer)
            Thread { [weak self] in self?.handle(client, peer: peer) }.start()
        }
        close(fd)
    }

    private func handle(_ fd: Int32, peer: String) {
        defer { close(fd) }
        let startGen = engine.rebootGeneration
        do {
            let hdr = try recvExact(fd, GortProtocol.headerSize)
            guard Array(hdr.prefix(8)) == GortProtocol.magic, hdr[8] == 0x00 else {
                sendAll(fd, GortResponse.login(status: 0x04)); return
            }
            let idLen = Int(UInt32(hdr[0x0f]) << 24 | UInt32(hdr[0x10]) << 16 | UInt32(hdr[0x11]) << 8 | UInt32(hdr[0x12]))
            guard idLen > 0, idLen <= 0x1000 else {
                sendAll(fd, GortResponse.login(status: 0x04)); return
            }
            let idBytes = try recvExact(fd, idLen)
            let resp = engine.handleLogin(hdr + idBytes)
            let idStr = String(decoding: idBytes.filter { $0 != 0 }, as: UTF8.self)
            NSLog("mgmt: login from %@ id='%@' -> status %02x", peer, idStr, resp[10])
            guard sendAll(fd, resp), resp[10] == 0x00 else { return }
        } catch { return }

        while waitReadableUnlessRebooted(fd, generation: startGen, engine: engine) {
            do {
                let hdr = try recvExact(fd, GortProtocol.headerSize)
                guard Array(hdr.prefix(8)) == GortProtocol.magic else { break }
                let direction = hdr[12]
                var payload = Data()
                if direction == 1 {
                    let plen = Int(UInt32(hdr[0x0f]) << 24 | UInt32(hdr[0x10]) << 16 | UInt32(hdr[0x11]) << 8 | UInt32(hdr[0x12]))
                    guard plen >= 0, plen <= 16_777_216 else { break }
                    if plen > 0 { payload = try recvExact(fd, plen) }
                }
                let resp = engine.handleCdb(header: hdr, payload: payload)
                if !sendAll(fd, resp) { break }
                if engine.rebootGeneration != startGen {
                    NSLog("mgmt: controller rebooted, dropping session from %@", peer)
                    break
                }
            } catch { break }
        }
    }
}

// MARK: - TCP 5003 HBConnection heartbeat server

final class HeartbeatServer: @unchecked Sendable {
    let port: UInt16
    let bindIP: String?
    let engine: SimEngine

    init(port: UInt16, bindIP: String? = nil, engine: SimEngine) {
        self.port = port
        self.bindIP = bindIP
        self.engine = engine
    }

    func serve() {
        guard port > 0, let fd = openTCPListener(port: port, bindIP: bindIP, label: "heartbeat") else { return }
        while true {
            var clientAddr = sockaddr()
            var len = socklen_t(MemoryLayout<sockaddr>.size)
            let client = accept(fd, &clientAddr, &len)
            if client < 0 {
                if errno == EINTR { continue }
                break
            }
            Thread { [weak self] in self?.handle(client) }.start()
        }
        close(fd)
    }

    private func handle(_ fd: Int32) {
        defer { close(fd) }
        let startGen = engine.rebootGeneration
        do {
            let hdr = try recvExact(fd, GortProtocol.headerSize)
            guard Array(hdr.prefix(8)) == GortProtocol.magic, hdr[8] == 0x00 else {
                sendAll(fd, GortResponse.login(status: 0x04)); return
            }
            let idLen = Int(UInt32(hdr[0x0f]) << 24 | UInt32(hdr[0x10]) << 16 | UInt32(hdr[0x11]) << 8 | UInt32(hdr[0x12]))
            guard idLen > 0, idLen <= 0xff else {
                sendAll(fd, GortResponse.login(status: 0x04)); return
            }
            let idBytes = try recvExact(fd, idLen)
            let id = String(decoding: idBytes.filter { $0 != 0 }, as: UTF8.self)
            guard id.contains(".") else {
                sendAll(fd, GortResponse.login(status: 0x04)); return
            }
            NSLog("heartbeat: client '%@' logged in on TCP %d", id, port)
            guard sendAll(fd, GortResponse.login(status: 0x00)) else { return }
        } catch { return }

        let beat = GortResponse.heartbeat()
        while engine.rebootGeneration == startGen && sendAll(fd, beat) {
            for _ in 0..<10 {
                if engine.rebootGeneration != startGen { return }
                Thread.sleep(forTimeInterval: 0.5)
            }
        }
    }
}

// MARK: - TCP 3260 iSCSI Data-Plane Target

final class ISCSIServer: @unchecked Sendable {
    let port: UInt16
    let bindIP: String?
    let engine: SimEngine

    init(port: UInt16, bindIP: String? = nil, engine: SimEngine) {
        self.port = port
        self.bindIP = bindIP
        self.engine = engine
    }

    func serve() {
        guard port > 0, let fd = openTCPListener(port: port, bindIP: bindIP, label: "iscsi") else { return }
        while true {
            var clientAddr = sockaddr()
            var len = socklen_t(MemoryLayout<sockaddr>.size)
            let client = accept(fd, &clientAddr, &len)
            if client < 0 {
                if errno == EINTR { continue }
                break
            }
            let peer = peerString(&clientAddr)
            Thread { [weak self] in self?.handle(client, peer: peer) }.start()
        }
        close(fd)
    }

    private func handle(_ fd: Int32, peer: String) {
        let startGen = engine.rebootGeneration
        let localIP = localIPString(fd) ?? engine.snapshotState().localIPs.first ?? "127.0.0.1"
        let session = ISCSISessionHandler(engine: engine, portalAddress: localIP, peerIP: peer)
        defer {
            session.close()
            close(fd)
        }
        NSLog("iscsi: accepted connection from %@", peer)

        while waitReadableUnlessRebooted(fd, generation: startGen, engine: engine) {
            do {
                let bhsData = try recvExact(fd, 48)
                let bhs = Array(bhsData)
                let ahsBytes = Int(bhs[4]) * 4
                if ahsBytes > 0 { _ = try recvExact(fd, ahsBytes) }
                let segLen = ISCSIPDU.parseDataSegmentLength(bhs)
                guard segLen >= 0, segLen <= 16_777_216 else { break }
                let padded = ISCSIPDU.paddedLength(segLen)
                var dataBytes: [UInt8] = []
                if padded > 0 {
                    let rawSeg = try recvExact(fd, padded)
                    dataBytes = Array(rawSeg.prefix(segLen))
                }
                let pdu = ISCSIPDU(bhs: bhs, data: dataBytes)
                let (responses, shouldClose) = session.handle(pdu)
                for r in responses {
                    if !sendAll(fd, r.serialize()) { return }
                }
                if shouldClose || engine.rebootGeneration != startGen { return }
            } catch {
                break
            }
        }
    }
}

// MARK: - TCP 5080 HTTP Control / Fault Injection Server

final class ControlHTTPServer: @unchecked Sendable {
    let port: UInt16
    let bindIP: String?
    let engine: SimEngine

    init(port: UInt16, bindIP: String? = nil, engine: SimEngine) {
        self.port = port
        self.bindIP = bindIP
        self.engine = engine
    }

    func serve() {
        guard port > 0, let fd = openTCPListener(port: port, bindIP: bindIP, label: "control") else { return }
        while true {
            var clientAddr = sockaddr()
            var len = socklen_t(MemoryLayout<sockaddr>.size)
            let client = accept(fd, &clientAddr, &len)
            if client < 0 {
                if errno == EINTR { continue }
                break
            }
            Thread { [weak self] in self?.handle(client) }.start()
        }
        close(fd)
    }

    private func handle(_ fd: Int32) {
        defer { close(fd) }
        var buf = [UInt8](repeating: 0, count: 8192)
        let cap = buf.count
        let n = buf.withUnsafeMutableBytes { ptr in
            recv(fd, ptr.baseAddress, cap, 0)
        }
        guard n > 0 else { return }
        let req = Data(buf[0..<n])
        let resp = SimControlHandler.handleHTTP(requestData: req, engine: engine)
        _ = sendAll(fd, resp)
    }
}

// MARK: - UDP 5002 discovery server

final class DiscoveryServer: @unchecked Sendable {
    let port: UInt16
    let bindIP: String?
    let engine: SimEngine

    init(port: UInt16, bindIP: String? = nil, engine: SimEngine) {
        self.port = port
        self.bindIP = bindIP
        self.engine = engine
    }

    func serve() {
        guard port > 0, let sinAddr = ipv4Addr(bindIP) else { return }
        let fd = socket(AF_INET, SOCK_DGRAM, 0)
        guard fd >= 0 else { NSLog("discovery: socket() failed"); return }
        var yes: Int32 = 1
        setsockopt(fd, SOL_SOCKET, SO_REUSEADDR, &yes, socklen_t(MemoryLayout<Int32>.size))

        var addr = sockaddr_in()
        addr.sin_family = sa_family_t(AF_INET)
        addr.sin_port = port.bigEndian
        addr.sin_addr = sinAddr
        let bound = withUnsafePointer(to: &addr) { p in
            p.withMemoryRebound(to: sockaddr.self, capacity: 1) { sp in
                bind(fd, sp, socklen_t(MemoryLayout<sockaddr_in>.size))
            }
        }
        guard bound == 0 else { NSLog("discovery: bind failed on \(port)"); close(fd); return }
        NSLog("discovery: listening on UDP \(port)")

        var buf = [UInt8](repeating: 0, count: 0x132)
        while true {
            var from = sockaddr()
            var fromLen = socklen_t(MemoryLayout<sockaddr>.size)
            let cap = buf.count
            let n = buf.withUnsafeMutableBytes { ptr in
                recvfrom(fd, ptr.baseAddress, cap, 0, &from, &fromLen)
            }
            if n < 0 { continue }
            guard n >= 8, Array(buf[0..<8]) == Array("DRINETTM".utf8) else { continue }
            let fromAddr = sockaddr_port_host(&from)
            var hostIP = fromAddr.host
            let isUnicastSrc = hostIP != 0 && hostIP != UInt32.max
            if !isUnicastSrc, n >= 0x0c {
                hostIP = UInt32(buf[8]) | (UInt32(buf[9]) << 8)
                    | (UInt32(buf[10]) << 16) | (UInt32(buf[11]) << 24)
            }
            var callbackPort = fromAddr.port
            if n >= 0x0e { callbackPort = (UInt16(buf[0x0c]) << 8) | UInt16(buf[0x0d]) }
            pushTo(host: (host: hostIP, port: callbackPort))
        }
    }

    private func sockaddr_port_host(_ from: inout sockaddr) -> (host: UInt32, port: UInt16) {
        withUnsafePointer(to: &from) { p in
            p.withMemoryRebound(to: sockaddr_in.self, capacity: 1) { sin in
                (sin.pointee.sin_addr.s_addr, UInt16(bigEndian: sin.pointee.sin_port))
            }
        }
    }

    private func pushTo(host: (host: UInt32, port: UInt16)) {
        var addr = sockaddr_in()
        addr.sin_family = sa_family_t(AF_INET)
        addr.sin_port = host.port.bigEndian
        addr.sin_addr = in_addr(s_addr: host.host)
        let cf = socket(AF_INET, SOCK_STREAM, 0)
        guard cf >= 0 else { return }

        let oldFlags = fcntl(cf, F_GETFL, 0)
        _ = fcntl(cf, F_SETFL, oldFlags | O_NONBLOCK)
        var pfd = pollfd(fd: cf, events: Int16(POLLOUT), revents: 0)
        let rc: Int32 = withUnsafePointer(to: &addr) { p in
            p.withMemoryRebound(to: sockaddr.self, capacity: 1) { sp in
                let started = connect(cf, sp, socklen_t(MemoryLayout<sockaddr_in>.size))
                if started == 0 { return 0 }
                guard errno == EINPROGRESS else { return -1 }
                if poll(&pfd, 1, 3000) <= 0 { return -2 }
                var soErr: Int32 = 0
                var soLen = socklen_t(MemoryLayout<Int32>.size)
                getsockopt(cf, SOL_SOCKET, SO_ERROR, &soErr, &soLen)
                return soErr == 0 ? 0 : -3
            }
        }
        _ = fcntl(cf, F_SETFL, oldFlags)

        if rc == 0 {
            let st = engine.snapshotState()
            var pkt = Array(DiscoveryBuilder.build(state: st))
            var localSin = sockaddr_in()
            var localLen = socklen_t(MemoryLayout<sockaddr_in>.size)
            let gsn = withUnsafeMutablePointer(to: &localSin) { p in
                p.withMemoryRebound(to: sockaddr.self, capacity: 1) { sp in
                    getsockname(cf, sp, &localLen)
                }
            }
            if gsn == 0, localSin.sin_addr.s_addr != 0 {
                DiscoveryBuilder.overridePortalIPs(&pkt, ipValue: localSin.sin_addr.s_addr.bigEndian)
            }
            sendAll(cf, Data(pkt))
            shutdown(cf, SHUT_WR)
            let advIP = (gsn == 0 && localSin.sin_addr.s_addr != 0)
                ? String(cString: inet_ntoa(localSin.sin_addr))
                : (st.localIPs.first ?? "?")
            NSLog("discovery: callback sent (310 bytes) to %@:%d (advertising %@)",
                  String(cString: inet_ntoa(in_addr(s_addr: host.host))), host.port, advIP)
        } else {
            NSLog("discovery: callback connect FAILED to %@:%d (rc=%d errno=%d)",
                  String(cString: inet_ntoa(in_addr(s_addr: host.host))), host.port, rc, errno)
        }
        close(cf)
    }
}

// MARK: - Helpers

func detectLanIPv4() -> String? {
    var ifap: UnsafeMutablePointer<ifaddrs>?
    guard getifaddrs(&ifap) == 0, let first = ifap else { return nil }
    defer { freeifaddrs(first) }
    var ifa: UnsafeMutablePointer<ifaddrs>? = first
    while let cur = ifa {
        ifa = cur.pointee.ifa_next
        guard let addr = cur.pointee.ifa_addr else { continue }
        let sin = withUnsafePointer(to: addr.pointee) {
            $0.withMemoryRebound(to: sockaddr_in.self, capacity: 1) { $0.pointee }
        }
        guard Int(sin.sin_family) == AF_INET else { continue }
        let flags = Int32(cur.pointee.ifa_flags)
        guard (flags & IFF_UP) != 0, (flags & IFF_LOOPBACK) == 0 else { continue }
        let a = sin.sin_addr.s_addr
        if a == 0 { continue }
        if a & 0xffff == 0xa9fe_0000 { continue }
        return withUnsafePointer(to: sin.sin_addr) { String(cString: inet_ntoa($0.pointee)) }
    }
    return nil
}

func isValidB810iSerial(_ s: String) -> Bool {
    let bytes = Array(s.utf8)
    guard bytes.count == 15, (bytes[0] | 0x20) == UInt8(ascii: "d") else { return false }
    let pidStr = String(decoding: bytes[7...9], as: UTF8.self)
    guard let pid = Int(pidStr, radix: 16) else { return false }
    return [0x10, 0x1c, 0x28, 0x2d].contains(pid)
}

// MARK: - Entry point

signal(SIGPIPE, SIG_IGN)

let args = CommandLine.arguments
var mgmtPort: UInt16 = 5001
var discPort: UInt16 = 5002
var hbPort: UInt16 = 5003
var iscsiPort: UInt16 = 3260
var controlPort: UInt16 = 5080
var serial: String? = nil
var name: String? = nil
var ips: [String] = []
var volumeSpecs: [String] = []
var bindAddress: String? = nil
var liveDefaults = false
var stateFilePath: String? = nil
var storageDirPath: String? = nil

var i = 1
while i < args.count {
    switch args[i] {
    case "--bind": if i + 1 < args.count { bindAddress = args[i + 1]; i += 1 }
    case "--mgmt-port": if i + 1 < args.count, let p = UInt16(args[i + 1]) { mgmtPort = p; i += 1 }
    case "--discovery-port": if i + 1 < args.count, let p = UInt16(args[i + 1]) { discPort = p; i += 1 }
    case "--heartbeat-port": if i + 1 < args.count, let p = UInt16(args[i + 1]) { hbPort = p; i += 1 }
    case "--iscsi-port": if i + 1 < args.count, let p = UInt16(args[i + 1]) { iscsiPort = p; i += 1 }
    case "--control-port": if i + 1 < args.count, let p = UInt16(args[i + 1]) { controlPort = p; i += 1 }
    case "--serial": if i + 1 < args.count { serial = args[i + 1]; i += 1 }
    case "--name": if i + 1 < args.count { name = args[i + 1]; i += 1 }
    case "--ip": if i + 1 < args.count { ips.append(args[i + 1]); i += 1 }
    case "--volume": if i + 1 < args.count { volumeSpecs.append(args[i + 1]); i += 1 }
    case "--state-file": if i + 1 < args.count { stateFilePath = args[i + 1]; i += 1 }
    case "--storage-dir": if i + 1 < args.count { storageDirPath = args[i + 1]; i += 1 }
    case "--live-defaults": liveDefaults = true
    case "--help", "-h":
        print("""
        gortsim [--bind <ip>] [--mgmt-port 5001] [--discovery-port 5002] [--heartbeat-port 5003]
                 [--iscsi-port 3260] [--control-port 5080]
                 [--serial <s>] [--name <n>] [--ip <addr>]...
                 [--volume <name>:<sizeGB>[:<usedGB>]]...
                 [--state-file <path>] [--storage-dir <dir>] [--live-defaults]
        """)
        exit(0)
    default: break
    }
    i += 1
}

let stateURL = stateFilePath.map { URL(fileURLWithPath: $0) }
var state: SimDeviceState
if let stateURL, let loaded = try? SimDeviceState.load(from: stateURL) {
    state = loaded
    state.bootDate = Date()
    NSLog("gortsim: restored state from %@", stateURL.path)
} else {
    state = liveDefaults ? SimDeviceState() : SimDeviceState.simulatorPreset()
}

if let s = serial { state.serial = s }
if let n = name { state.name = n }
if !volumeSpecs.isEmpty {
    var parsed: [VolumeState] = []
    for (idx, spec) in volumeSpecs.enumerated() {
        let parts = spec.split(separator: ":").map(String.init)
        guard parts.count >= 2, let gb = UInt64(parts[1]), gb > 0 else {
            NSLog("WARNING: ignoring invalid --volume '%@' (expected name:sizeGB[:usedGB])", spec)
            continue
        }
        let usedGB = parts.count >= 3 ? (UInt64(parts[2]) ?? 0) : 0
        parsed.append(VolumeState(
            lunID: UInt8(truncatingIfNeeded: idx),
            uniqueID: UInt16(truncatingIfNeeded: 1001 + idx),
            name: parts[0],
            maxCapacityBytes: gb * 1_000_000_000,
            usedCapacityBytes: min(usedGB, gb) * 1_000_000_000
        ))
    }
    if !parsed.isEmpty {
        state.volumes = parsed
        state.nextUniqueLUNID = UInt16(1001 + parsed.count)
    }
}

if !isValidB810iSerial(state.serial) {
    NSLog("WARNING: serial '%@' does NOT match DDService64d's 15-char B810i/B1200i format (e.g. DRB810S01C00001) — Dashboard will ignore it!", state.serial)
}

if !ips.isEmpty {
    state.localIPs = Array(ips.prefix(2))
} else if let bindAddress {
    state.localIPs = [bindAddress, "0.0.0.0"]
    NSLog("gortsim: bound strictly to \(bindAddress) (LAN detection skipped)")
} else if let lan = detectLanIPv4() {
    state.localIPs = [lan, "0.0.0.0"]
    NSLog("gortsim: no --ip given, defaulting portal IP to detected LAN address \(lan)")
}

let diskStore = VirtualDiskStore(storageDirectory: storageDirPath.map { URL(fileURLWithPath: $0) })
let engine = SimEngine(state: state, diskStore: diskStore, stateFileURL: stateURL)

let mgmt = MgmtServer(port: mgmtPort, bindIP: bindAddress, engine: engine)
let disc = DiscoveryServer(port: discPort, bindIP: bindAddress, engine: engine)
let hb = HeartbeatServer(port: hbPort, bindIP: bindAddress, engine: engine)
let iscsi = ISCSIServer(port: iscsiPort, bindIP: bindAddress, engine: engine)
let ctrl = ControlHTTPServer(port: controlPort, bindIP: bindAddress, engine: engine)
Thread { disc.serve() }.start()
Thread { hb.serve() }.start()
Thread { iscsi.serve() }.start()
Thread { ctrl.serve() }.start()
NSLog("gortsim running: mgmt=TCP \(mgmtPort), discovery=UDP \(discPort), heartbeat=TCP \(hbPort), iscsi=TCP \(iscsiPort), control=TCP \(controlPort), serial=\(state.serial), name=\(state.name), volumes=\(state.volumes.map { $0.name }.joined(separator: ","))")
mgmt.serve()
