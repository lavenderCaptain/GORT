//
//  main.swift
//  drobosim
//
//  The drobosim executable: runs the B810i simulator's two management planes.
//
//    * TCP 5001 — GORTMGMT login + CDB dispatch (SimEngine)
//    * UDP 5002 — discovery broadcast → 310-byte device-info over TCP callback
//
//  Usage:
//    drobosim [--mgmt-port 5001] [--discovery-port 5002] [--serial <s>] [--name <n>]
//
//  POSIX sockets, one thread per connection (first milestone). The protocol
//  logic lives in SimEngine and is covered by DroboSimTests.
//

import Foundation
import Darwin
import DroboSimKit

// MARK: - Minimal blocking socket helpers

enum NetError: Error { case eof, closed }

@discardableResult
func recvExact(_ fd: Int32, _ count: Int) throws -> Data {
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

func sendAll(_ fd: Int32, _ data: Data) {
    var sent = 0
    data.withUnsafeBytes { (raw: UnsafeRawBufferPointer) in
        guard let base = raw.baseAddress else { return }
        while sent < data.count {
            let n = send(fd, base.advanced(by: sent), data.count - sent, 0)
            if n <= 0 {
                if n < 0 && errno == EINTR { continue }
                return
            }
            sent += n
        }
    }
}

// MARK: - TCP 5001 GORTMGMT server

final class MgmtServer {
    let port: UInt16
    let engine: SimEngine
    let lock = NSLock()

    init(port: UInt16, engine: SimEngine) {
        self.port = port
        self.engine = engine
    }

    func serve() {
        let fd = socket(AF_INET, SOCK_STREAM, 0)
        guard fd >= 0 else { NSLog("mgmt: socket() failed"); return }
        var yes: Int32 = 1
        setsockopt(fd, SOL_SOCKET, SO_REUSEADDR, &yes, socklen_t(MemoryLayout<Int32>.size))

        var addr = sockaddr_in()
        addr.sin_family = sa_family_t(AF_INET)
        addr.sin_port = UInt16(port).bigEndian
        addr.sin_addr = in_addr(s_addr: 0) // INADDR_ANY
        let bound = withUnsafePointer(to: &addr) { p in
            p.withMemoryRebound(to: sockaddr.self, capacity: 1) { sp in
                bind(fd, sp, socklen_t(MemoryLayout<sockaddr_in>.size))
            }
        }
        guard bound == 0, listen(fd, 16) == 0 else {
            NSLog("mgmt: bind/listen failed on \(port)"); close(fd); return
        }
        NSLog("mgmt: listening on TCP \(port)")
        while true {
            var clientAddr = sockaddr()
            var len = socklen_t(MemoryLayout<sockaddr>.size)
            let client = accept(fd, &clientAddr, &len)
            if client < 0 {
                if errno == EINTR { continue }
                break
            }
            let t = Thread { [weak self] in self?.handle(client) }
            t.start()
        }
        close(fd)
    }

    private func handle(_ fd: Int32) {
        defer { close(fd) }
        // login
        do {
            let hdr = try recvExact(fd, GortProtocol.headerSize)
            guard Array(hdr.prefix(8)) == GortProtocol.magic, hdr[8] == 0x00 else {
                sendAll(fd, GortResponse.login(status: 0x04)); return
            }
            let idLen = Int(UInt32(hdr[0x0f]) << 24 | UInt32(hdr[0x10]) << 16 | UInt32(hdr[0x11]) << 8 | UInt32(hdr[0x12]))
            let idBytes = try recvExact(fd, idLen)
            lock.lock(); let resp = engine.handleLogin(hdr + idBytes); lock.unlock()
            sendAll(fd, resp)
        } catch { return }

        // command loop
        while true {
            do {
                let hdr = try recvExact(fd, GortProtocol.headerSize)
                guard Array(hdr.prefix(8)) == GortProtocol.magic else { break }
                let direction = hdr[12]
                var payload = Data()
                if direction == 1 {
                    let plen = Int(UInt32(hdr[0x0f]) << 24 | UInt32(hdr[0x10]) << 16 | UInt32(hdr[0x11]) << 8 | UInt32(hdr[0x12]))
                    if plen > 0 { payload = try recvExact(fd, plen) }
                }
                lock.lock(); let resp = engine.handleCdb(header: hdr, payload: payload); lock.unlock()
                sendAll(fd, resp)
            } catch { break }
        }
    }
}

// MARK: - UDP 5002 discovery server

final class DiscoveryServer {
    let port: UInt16
    let engine: SimEngine

    init(port: UInt16, engine: SimEngine) {
        self.port = port
        self.engine = engine
    }

    func serve() {
        let fd = socket(AF_INET, SOCK_DGRAM, 0)
        guard fd >= 0 else { NSLog("discovery: socket() failed"); return }
        var yes: Int32 = 1
        setsockopt(fd, SOL_SOCKET, SO_REUSEADDR, &yes, socklen_t(MemoryLayout<Int32>.size))

        var addr = sockaddr_in()
        addr.sin_family = sa_family_t(AF_INET)
        addr.sin_port = UInt16(port).bigEndian
        addr.sin_addr = in_addr(s_addr: 0) // INADDR_ANY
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
            if n < 0 { if errno == EINTR { continue }; continue }
            guard n >= 8, Array(buf[0..<8]) == Array("DRINETTM".utf8) else { continue }
            let fromAddr = sockaddr_port_host(&from)
            // The daemon's probe carries the callback TCP port as BE16 at
            // payload offset 0x0c (handoff: `[12:14]=callback TCP port BE16`).
            // Fall back to the UDP source port if the payload is too short.
            var callbackPort = fromAddr.port
            if n >= 0x0e { callbackPort = (UInt16(buf[0x0c]) << 8) | UInt16(buf[0x0d]) }
            pushTo(host: (host: fromAddr.host, port: callbackPort))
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
        let pkt = DiscoveryBuilder.build(state: engine.state)
        var addr = sockaddr_in()
        addr.sin_family = sa_family_t(AF_INET)
        addr.sin_port = host.port.bigEndian
        addr.sin_addr = in_addr(s_addr: host.host)
        let cf = socket(AF_INET, SOCK_STREAM, 0)
        guard cf >= 0 else { return }
        let rc = withUnsafePointer(to: &addr) { p in
            p.withMemoryRebound(to: sockaddr.self, capacity: 1) { sp in
                connect(cf, sp, socklen_t(MemoryLayout<sockaddr_in>.size))
            }
        }
        if rc == 0 {
            sendAll(cf, pkt)
            shutdown(cf, SHUT_WR)
        }
        close(cf)
    }
}

// MARK: - Entry point

let args = CommandLine.arguments
var mgmtPort: UInt16 = 5001
var discPort: UInt16 = 5002
var serial = "DRA184801C00172"
var name = "Drobo"
var ips: [String] = []

var i = 1
while i < args.count {
    switch args[i] {
    case "--mgmt-port": if i + 1 < args.count, let p = UInt16(args[i + 1]) { mgmtPort = p; i += 1 }
    case "--discovery-port": if i + 1 < args.count, let p = UInt16(args[i + 1]) { discPort = p; i += 1 }
    case "--serial": if i + 1 < args.count { serial = args[i + 1]; i += 1 }
    case "--name": if i + 1 < args.count { name = args[i + 1]; i += 1 }
    case "--ip": if i + 1 < args.count { ips.append(args[i + 1]); i += 1 }
    case "--help", "-h":
        print("""
        drobosim [--mgmt-port 5001] [--discovery-port 5002] [--serial <s>] [--name <n>]
                 [--ip <addr>]...

        --ip  portal IP(s) advertised in the discovery packet / Options2 page.
              Repeat for the second port. DEFAULT = the live unit's addresses
              (192.168.2.3, 192.168.2.4) — always pass --ip when testing so the
              Dashboard logs in to THIS sim, not a real Drobo.
        """)
        exit(0)
    default: break
    }
    i += 1
}

var state = SimDeviceState()
state.serial = serial
state.name = name
if !ips.isEmpty { state.localIPs = Array(ips.prefix(2)) }
let engine = SimEngine(state: state)

let mgmt = MgmtServer(port: mgmtPort, engine: engine)
let disc = DiscoveryServer(port: discPort, engine: engine)
let discT = Thread { disc.serve() }
discT.start()
NSLog("drobosim running: mgmt=TCP \(mgmtPort), discovery=UDP \(discPort), serial=\(serial)")
mgmt.serve() // blocks on the main thread in the accept loop
