//
//  SimulatorLoopbackE2ETests.swift
//  GortKitTests
//
//  Exhaustive simulator-only end-to-end verification (including every
//  destructive write path) against BOTH SimulatedB810iTransport and a real
//  POSIX TCP GORTMGMT server bound strictly to 127.0.0.1 (loopback only).
//
//  SAFETY INVARIANT: Never probe, broadcast, or connect to any non-loopback IP.
//

import Darwin
import Foundation
import Testing
@testable import GortKit

// MARK: - Strictly-Loopback (127.0.0.1) TCP GORTMGMT Server Harness

private final class LoopbackGortMgmtServer: @unchecked Sendable {
    private let listenFD: Int32
    let port: UInt16
    let backend: SimulatedB810iTransport

    private let stateLock = NSLock()
    private var stopped = false
    private var activeClientFDs: Set<Int32> = []
    private var rebootEpoch: UInt64 = 0

    init(backend: SimulatedB810iTransport) throws {
        self.backend = backend

        let fd = socket(AF_INET, SOCK_STREAM, 0)
        guard fd >= 0 else {
            throw ESAError.networkError("socket() failed: \(errno)")
        }
        var yes: Int32 = 1
        _ = setsockopt(fd, SOL_SOCKET, SO_REUSEADDR, &yes, socklen_t(MemoryLayout<Int32>.size))

        // SAFETY: bind strictly to 127.0.0.1 with OS-assigned ephemeral port 0.
        var addr = sockaddr_in()
        addr.sin_family = sa_family_t(AF_INET)
        addr.sin_port = 0
        guard inet_pton(AF_INET, "127.0.0.1", &addr.sin_addr) == 1 else {
            close(fd)
            throw ESAError.networkError("inet_pton failed")
        }

        let bound = withUnsafePointer(to: &addr) {
            $0.withMemoryRebound(to: sockaddr.self, capacity: 1) {
                bind(fd, $0, socklen_t(MemoryLayout<sockaddr_in>.size))
            }
        }
        guard bound == 0, listen(fd, 16) == 0 else {
            close(fd)
            throw ESAError.networkError("bind/listen 127.0.0.1 failed: \(errno)")
        }

        var boundAddr = sockaddr_in()
        var boundLen = socklen_t(MemoryLayout<sockaddr_in>.size)
        _ = withUnsafeMutablePointer(to: &boundAddr) {
            $0.withMemoryRebound(to: sockaddr.self, capacity: 1) {
                getsockname(fd, $0, &boundLen)
            }
        }
        self.listenFD = fd
        self.port = UInt16(bigEndian: boundAddr.sin_port)

        let thread = Thread { [weak self] in
            self?.acceptLoop()
        }
        thread.name = "LoopbackGortMgmtServer.\(self.port)"
        thread.start()
    }

    deinit {
        stop()
    }

    func stop() {
        stateLock.lock()
        let alreadyStopped = stopped
        stopped = true
        let fds = activeClientFDs
        activeClientFDs.removeAll()
        stateLock.unlock()

        if !alreadyStopped {
            shutdown(listenFD, SHUT_RDWR)
            close(listenFD)
            for cfd in fds {
                shutdown(cfd, SHUT_RDWR)
                close(cfd)
            }
        }
    }

    private func isStopped() -> Bool {
        stateLock.lock()
        defer { stateLock.unlock() }
        return stopped
    }

    private func currentEpoch() -> UInt64 {
        stateLock.lock()
        defer { stateLock.unlock() }
        return rebootEpoch
    }

    private func bumpEpoch() {
        stateLock.lock()
        rebootEpoch &+= 1
        stateLock.unlock()
    }

    private func acceptLoop() {
        while !isStopped() {
            var pfd = pollfd(fd: listenFD, events: Int16(POLLIN), revents: 0)
            let ready = poll(&pfd, 1, 100)
            if ready <= 0 { continue }

            var clientAddr = sockaddr_in()
            var clientLen = socklen_t(MemoryLayout<sockaddr_in>.size)
            let clientFD = withUnsafeMutablePointer(to: &clientAddr) {
                $0.withMemoryRebound(to: sockaddr.self, capacity: 1) {
                    accept(listenFD, $0, &clientLen)
                }
            }
            guard clientFD >= 0 else { continue }

            stateLock.lock()
            activeClientFDs.insert(clientFD)
            stateLock.unlock()

            Thread { [weak self] in
                self?.handleClient(clientFD)
            }.start()
        }
    }

    private func handleClient(_ fd: Int32) {
        defer {
            stateLock.lock()
            activeClientFDs.remove(fd)
            stateLock.unlock()
            close(fd)
        }

        // 1. Login handshake (0x00 -> 0x80)
        guard let loginHdr = Self.recvExact(fd, GortProtocol.headerSize),
              Array(loginHdr.prefix(8)) == Array("GORTMGMT".utf8),
              loginHdr[8] == 0x00 else {
            return
        }
        let idLen = loginHdr.withUnsafeBytes { Int(Wire.be32($0.bindMemory(to: UInt8.self), 0x0f)) }
        guard idLen > 0, idLen <= 0x1000, let idData = Self.recvExact(fd, idLen) else {
            _ = Self.sendAll(fd, Self.loginResponse(status: 0x04))
            return
        }
        let idStr = String(decoding: idData.prefix(while: { $0 != 0 }), as: UTF8.self)
        guard idStr.contains(".") else {
            _ = Self.sendAll(fd, Self.loginResponse(status: 0x04))
            return
        }
        guard Self.sendAll(fd, Self.loginResponse(status: 0x00)) else { return }

        // 2. CDB transaction loop (0x03 -> 0x83)
        let startEpoch = currentEpoch()
        while !isStopped() && currentEpoch() == startEpoch {
            var pfd = pollfd(fd: fd, events: Int16(POLLIN), revents: 0)
            let ready = poll(&pfd, 1, 100)
            if ready < 0 { break }
            if ready == 0 { continue }

            guard let hdr = Self.recvExact(fd, GortProtocol.headerSize),
                  Array(hdr.prefix(8)) == Array("GORTMGMT".utf8),
                  hdr[8] == 0x03 else {
                break
            }

            let direction = hdr[12]
            let dataLen = hdr.withUnsafeBytes { Int(Wire.be32($0.bindMemory(to: UInt8.self), 0x0f)) }
            var payload = Data()
            if direction == 1 && dataLen > 0 {
                guard dataLen <= 16_777_216, let received = Self.recvExact(fd, dataLen) else {
                    break
                }
                payload = received
            }

            let cdb = Array(hdr[0x1f..<(0x1f + 16)])
            let frame = dispatchOverWire(cdb: cdb, direction: direction, payload: payload)
            guard Self.sendAll(fd, frame) else { break }

            if currentEpoch() != startEpoch {
                // Mirror controller reboot / disconnect on 0xea 0x02 / 0x03 / 0x0f.
                break
            }
        }
    }

    private func dispatchOverWire(cdb: [UInt8], direction: UInt8, payload: Data) -> Data {
        let sem = DispatchSemaphore(value: 0)
        var outData = Data()
        var status: UInt8 = 0
        var sense: [UInt8] = []
        var rebootTriggered = false

        Task {
            do {
                if direction == 1 {
                    try await backend.dataOut(cdb: cdb, payload: payload, operationName: "LoopbackTCP")
                    if cdb.first == 0xea, cdb.count >= 4,
                       cdb[3] == ESASysOp.formatESA.rawValue
                        || cdb[3] == ESASysOp.restartESA.rawValue
                        || cdb[3] == ESASysOp.resizeLUNs.rawValue {
                        rebootTriggered = true
                    }
                } else {
                    let expectedLen = UInt32(cdb.count > 8 ? (UInt32(cdb[7]) << 8 | UInt32(cdb[8])) : 0)
                    outData = try await backend.dataIn(cdb: cdb, expectedLength: expectedLen)
                }
            } catch let err as ESAError {
                if case let .gortStatusError(st, sn) = err {
                    status = st
                    sense = sn
                } else {
                    status = 2
                    sense = [0x70, 0x00, 0x05, 0x00, 0x00, 0x00, 0x00, 0x06, 0x00, 0x00, 0x00, 0x00, 0x24, 0x00]
                }
            } catch {
                status = 2
                sense = [0x70, 0x00, 0x05, 0x00, 0x00, 0x00, 0x00, 0x06, 0x00, 0x00, 0x00, 0x00, 0x24, 0x00]
            }
            sem.signal()
        }
        sem.wait()

        if rebootTriggered {
            bumpEpoch()
        }

        // Exact 47-byte GORTMGMT 0x83 CDB response header: status @ [11],
        // total transfer length (data + sense) @ [0x0f..0x12], sense length @ [0x1d..0x1e].
        var resp = [UInt8](repeating: 0, count: GortProtocol.headerSize)
        resp.replaceSubrange(0..<8, with: Array("GORTMGMT".utf8))
        resp[8] = 0x83
        resp[9] = 0x01
        resp[11] = status
        Wire.putBE32(&resp, 0x0f, UInt32(outData.count + sense.count))
        Wire.putBE16(&resp, 0x1d, UInt16(sense.count))

        var frame = Data(resp)
        if !sense.isEmpty { frame.append(contentsOf: sense) }
        if !outData.isEmpty { frame.append(outData) }
        return frame
    }

    private static func loginResponse(status: UInt8) -> Data {
        var hdr = [UInt8](repeating: 0, count: GortProtocol.headerSize)
        hdr.replaceSubrange(0..<8, with: Array("GORTMGMT".utf8))
        hdr[8] = 0x80
        hdr[9] = 0x01
        hdr[10] = status
        return Data(hdr)
    }

    private static func recvExact(_ fd: Int32, _ count: Int) -> Data? {
        guard count > 0 else { return Data() }
        var buf = [UInt8](repeating: 0, count: count)
        var offset = 0
        while offset < count {
            let n = buf.withUnsafeMutableBytes { ptr in
                recv(fd, ptr.baseAddress!.advanced(by: offset), count - offset, 0)
            }
            if n == 0 { return nil }
            if n < 0 {
                if errno == EINTR { continue }
                return nil
            }
            offset += n
        }
        return Data(buf)
    }

    private static func sendAll(_ fd: Int32, _ data: Data) -> Bool {
        var sent = 0
        var ok = true
        data.withUnsafeBytes { raw in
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
}

// MARK: - Exhaustive Simulator-Only Tests

@Suite("Simulator Loopback E2E (127.0.0.1 TCP + In-Process)")
struct SimulatorLoopbackE2ETests {

    private static func isStatus(_ err: Error, key: UInt8, asc: UInt8) -> Bool {
        guard case let ESAError.gortStatusError(status, sense) = err else { return false }
        return status == 2 && sense.count >= 13 && sense[2] == key && sense[12] == asc
    }

    @Test("GortTCPTransport surfaces 0x83 CHECK CONDITION status at byte [11] and 14-byte sense over 127.0.0.1")
    func tcpStatusByte11SurfacesSenseErrors() async throws {
        let sim = SimulatedB810iTransport(scenario: .healthy, readOnlyLocked: false)
        let server = try LoopbackGortMgmtServer(backend: sim)
        defer { server.stop() }

        let tcp = GortTCPTransport(host: "127.0.0.1", port: server.port, readOnlyLocked: false)
        try await tcp.connect()
        defer { Task { await tcp.disconnect() } }

        // Phantom 0x5a sub-pages must throw gortStatusError(2, sense 0x05/0x24), never empty Data()
        for sub: UInt8 in [0x07, 0x0a, 0x0b, 0x12, 0x14, 0x80] {
            await #expect {
                _ = try await tcp.dataIn(cdb: ESACDB.modeSense10(subPage: sub, allocationLength: 0x40), expectedLength: 0x40)
            } throws: { err in
                Self.isStatus(err, key: 0x05, asc: 0x24)
            }
        }

        // Rejected 0x55 sub-pages & unknown sysop over TCP
        for sub: UInt8 in [0x04, 0x07, 0x15] {
            var buf = [UInt8](repeating: 0, count: 0x20)
            buf[0] = 0x7a; buf[1] = sub; buf[3] = 0x1c
            await #expect {
                try await tcp.dataOut(cdb: ESACDB.modeSelect10(subPage: sub, payloadLength: UInt16(buf.count)), payload: Data(buf), operationName: "Phantom")
            } throws: { err in
                Self.isStatus(err, key: 0x05, asc: 0x24)
            }
        }

        await #expect {
            try await tcp.dataOut(
                cdb: ESACDB.systemOperation(opcode: 0xfe, sequence: 1, length: 0, isDataIn: false),
                payload: Data(),
                operationName: "UnknownSysop"
            )
        } throws: { err in
            Self.isStatus(err, key: 0x05, asc: 0x24)
        }
    }

    @Test("Read-Only Safe Mode blocks every GortClient write API on both GortTCPTransport and SimulatedB810iTransport")
    func readOnlySafeModeBlocksAllMutatingOps() async throws {
        let simBackend = SimulatedB810iTransport(scenario: .healthy, readOnlyLocked: false)
        let server = try LoopbackGortMgmtServer(backend: simBackend)
        defer { server.stop() }

        let tcp = GortTCPTransport(host: "127.0.0.1", port: server.port, readOnlyLocked: true)
        try await tcp.connect()
        defer { Task { await tcp.disconnect() } }

        let simDirect = SimulatedB810iTransport(scenario: .healthy, readOnlyLocked: true)

        for transport in [tcp as any GortTransport, simDirect as any GortTransport] {
            let client = GortClient(transport: transport)
            // Read-only paths MUST succeed while locked
            let snap = try await client.pollSnapshot()
            #expect(snap.volumes.count == 2)
            _ = try await client.getDimLevel()
            let uel = try await client.fetchUserEventLog()
            #expect(!uel.isEmpty)

            func expectBlocked(_ body: () async throws -> Void) async {
                await #expect {
                    try await body()
                } throws: { err in
                    if case ESAError.writeBlockedInReadOnlyMode = err { return true }
                    return false
                }
            }

            await expectBlocked { try await client.identifyBlinkLEDs() }
            await expectBlocked { try await client.setDimLevel(4) }
            await expectBlocked { try await client.renameArray("Blocked", currentSettings: snap.settings) }
            await expectBlocked { try await client.pushOSUsedCapacity([]) }
            await expectBlocked { try await client.standby() }
            await expectBlocked { try await client.powerOff() }
            await expectBlocked { try await client.shutdown() }
            await expectBlocked { try await client.restartArray() }
            await expectBlocked { try await client.formatAllVolumes() }
            await expectBlocked { try await client.setOptions(yellowPercent: 80, redPercent: 90, realtimeDataCheck: true, current: snap.options) }
            await expectBlocked { try await client.setOptions2(dualDiskRedundancy: false, spinDownMinutes: 15, current: snap.options2) }
            await expectBlocked { try await client.updateNetworkInterfaces(snap.networkInterfaces) }
            await expectBlocked { try await client.setSingleInitiator(lunID: 0, enforce: true) }
            await expectBlocked { try await client.setCHAP(lunID: 0, secret: "s3cr3t") }
            await expectBlocked { try await client.resizeLUNs(newSizeInTiB: 16) }
            await expectBlocked { _ = try await client.addVolume(name: "Blocked", maxCapacityBytes: 1_000_000_000_000) }
            await expectBlocked { try await client.renameVolume(0, to: "Blocked") }
            await expectBlocked { try await client.deleteVolume(0, uniqueID: 1001) }

            let chap = ESAModePageCodec.generateSetCHAP(lunID: 0, secret: "s3cr3t")
            await expectBlocked {
                try await transport.dataOut(cdb: ESACDB.modeSelect10(subPage: 0x0a, payloadLength: UInt16(chap.count)), payload: chap, operationName: "CHAP")
            }
            let admin = ESAModePageCodec.generateISCSIAdmin(fieldA: "admin", fieldB: "pw", subPage: 0x12)
            await expectBlocked {
                try await transport.dataOut(cdb: ESACDB.modeSelect10(subPage: 0x12, payloadLength: UInt16(admin.count)), payload: admin, operationName: "Admin")
            }
        }
    }

    @Test("Non-destructive writes round-trip cleanly over live 127.0.0.1 TCP GortTCPTransport")
    func nonDestructiveWritesOverTCP() async throws {
        let backend = SimulatedB810iTransport(scenario: .healthy, readOnlyLocked: false)
        let server = try LoopbackGortMgmtServer(backend: backend)
        defer { server.stop() }

        let tcp = GortTCPTransport(host: "127.0.0.1", port: server.port, readOnlyLocked: false)
        try await tcp.connect()
        defer { Task { await tcp.disconnect() } }

        let client = GortClient(transport: tcp)
        var snap = try await client.pollSnapshot()

        // 1. Identify LEDs & user event log
        try await client.identifyBlinkLEDs()
        #expect(await backend.blinkCount == 1)
        let uel = UserEventLogParser.parse(try await client.fetchUserEventLog())
        #expect(uel.records.count == 4)

        // 2. Dim scale position -> raw BE16 OEM mapping (pos 3 -> raw 5, pos 10 -> raw 59)
        try await client.setDimLevel(3)
        #expect(try await client.getDimLevel() == 5)
        snap = try await client.pollSnapshot()
        #expect(snap.ledDimPosition == 3)
        try await client.setDimLevel(10)
        #expect(try await client.getDimLevel() == 59)

        // 3. Rename array (0x05)
        try await client.renameArray("Loopback-B810i", currentSettings: snap.settings)
        snap = try await client.pollSnapshot()
        #expect(snap.settings.name == "Loopback-B810i")

        // 4. Options2 (0x31): spin-down toggle 30 -> 0 -> 15 + dual-disk redundancy
        try await client.setOptions2(dualDiskRedundancy: false, spinDownMinutes: 30, current: snap.options2)
        snap = try await client.pollSnapshot()
        #expect(!snap.options2.dualDiskRedundancy)
        #expect((snap.options2.featureStatesMask & 0x02) == 0x02)
        #expect(snap.options2.spinDownDelayMinutes == 30)

        try await client.setOptions2(dualDiskRedundancy: true, spinDownMinutes: 0, current: snap.options2)
        snap = try await client.pollSnapshot()
        #expect(snap.options2.dualDiskRedundancy)
        #expect((snap.options2.featureStatesMask & 0x02) == 0x00)
        #expect(snap.options2.spinDownDelayMinutes == 0)

        try await client.setOptions2(dualDiskRedundancy: true, spinDownMinutes: 15, current: snap.options2)
        snap = try await client.pollSnapshot()
        #expect((snap.options2.featureStatesMask & 0x03) == 0x03)
        #expect(snap.options2.spinDownDelayMinutes == 15)

        // 5. Network Interfaces (0x32): independent Port 1 & Port 2 + disabling Port 1 preserves Port 2 slot
        let updatedNets = [
            ESANetworkInterfaceInfo(id: 0, ipAddress: "10.30.1.10", subnetMask: "255.255.255.0", gateway: "10.30.1.1", mtu: 1500, macOrName: "Port 1"),
            ESANetworkInterfaceInfo(id: 1, ipAddress: "10.30.2.20", subnetMask: "255.255.0.0", gateway: "10.30.0.1", mtu: 12000, macOrName: "Port 2")
        ]
        try await client.updateNetworkInterfaces(updatedNets)
        snap = try await client.pollSnapshot()
        #expect(snap.networkInterfaces[0].ipAddress == "10.30.1.10")
        #expect(snap.networkInterfaces[1].ipAddress == "10.30.2.20")
        #expect(snap.networkInterfaces[1].subnetMask == "255.255.0.0")
        #expect(snap.networkInterfaces[1].mtu == 9000)

        let disablePort1 = [
            ESANetworkInterfaceInfo(id: 0, ipAddress: "0.0.0.0", subnetMask: "0.0.0.0", gateway: "0.0.0.0", mtu: 0, macOrName: ""),
            updatedNets[1]
        ]
        try await client.updateNetworkInterfaces(disablePort1)
        snap = try await client.pollSnapshot()
        #expect(snap.networkInterfaces[0].ipAddress == "0.0.0.0")
        #expect(snap.networkInterfaces[1].ipAddress == "10.30.2.20")

        // All-zero network config rejected over TCP
        await #expect {
            try await client.updateNetworkInterfaces([
                ESANetworkInterfaceInfo(id: 0, ipAddress: "0.0.0.0", subnetMask: "0.0.0.0", gateway: "0.0.0.0", mtu: 0, macOrName: ""),
                ESANetworkInterfaceInfo(id: 1, ipAddress: "0.0.0.0", subnetMask: "0.0.0.0", gateway: "0.0.0.0", mtu: 0, macOrName: "")
            ])
        } throws: { err in
            Self.isStatus(err, key: 0x05, asc: 0x24)
        }

        // 6. Options (0x30) + dynamic 0x09 status threshold calculation + pushOSUsedCapacity (0x0c)
        try await client.setOptions(yellowPercent: 50, redPercent: 70, realtimeDataCheck: false, current: snap.options)
        let uid0 = snap.volumes[0].uniqueID
        let uid1 = snap.volumes[1].uniqueID
        // Total pool = 40 TB; push 22 TB (55% >= yellow 50%) with wrong uid ignored on LUN 1
        try await client.pushOSUsedCapacity([
            UsedCapacityEntry(lunID: 0, uniqueID: uid0, usedBytes: 12_800_000_000_000),
            UsedCapacityEntry(lunID: 1, uniqueID: uid1 &+ 99, usedBytes: 30_000_000_000_000)
        ])
        snap = try await client.pollSnapshot()
        #expect(snap.options.yellowThresholdWhole == 50)
        #expect(snap.options.redThresholdWhole == 70)
        #expect(!snap.options.realtimeDataCheck)
        #expect(snap.volumes[0].usedCapacityBytes == 12_800_000_000_000)
        #expect(snap.volumes[1].usedCapacityBytes == 9_200_000_000_000) // unchanged due to uid mismatch
        #expect(snap.status.statusFlags.contains(.yellowCapacityExceeded))

        // 7. Single-Initiator (0x0b), per-LUN CHAP (0x0a), iSCSI Admin (0x12 / 0x14)
        try await client.setSingleInitiator(lunID: 0, enforce: false)
        #expect(await backend.volumes[0].singleInitiator == false)
        snap = try await client.pollSnapshot()
        #expect(snap.volumes[0].singleInitiator == false)
        #expect(snap.volumes[1].singleInitiator == true)

        try await client.setCHAP(lunID: 1, secret: "LoopChap#99")
        #expect(await backend.perLunChapSecrets[1] == "LoopChap#99")
        snap = try await client.pollSnapshot()
        #expect(snap.volumes[0].chapEnabled == false)
        #expect(snap.volumes[1].chapEnabled == true)

        // >16 UTF-8 bytes must fail locally with invalidArgument rather than silently truncating
        await #expect {
            try await client.setCHAP(lunID: 1, secret: "0123456789abcdefX")
        } throws: { err in
            if case ESAError.invalidArgument = err { return true }
            return false
        }

        // Unknown LUN rejected with 0x05/0x24
        await #expect {
            try await client.setCHAP(lunID: 99, secret: "LoopChap#99")
        } throws: { err in
            Self.isStatus(err, key: 0x05, asc: 0x24)
        }

        // Empty secret disables CHAP on LUN 1
        try await client.setCHAP(lunID: 1, secret: "")
        #expect(await backend.perLunChapSecrets[1] == nil)
        snap = try await client.pollSnapshot()
        #expect(snap.volumes[1].chapEnabled == false)

        let setAdmin = ESAModePageCodec.generateISCSIAdmin(fieldA: "simadmin", fieldB: "Pass#1234", subPage: 0x12)
        try await tcp.dataOut(cdb: ESACDB.modeSelect10(subPage: 0x12, payloadLength: UInt16(setAdmin.count)), payload: setAdmin, operationName: "SetAdmin")

        let goodLogin = ESAModePageCodec.generateISCSIAdmin(fieldA: "simadmin", fieldB: "Pass#1234", subPage: 0x14)
        try await tcp.dataOut(cdb: ESACDB.modeSelect10(subPage: 0x14, payloadLength: UInt16(goodLogin.count)), payload: goodLogin, operationName: "AdminLogin")

        let badLogin = ESAModePageCodec.generateISCSIAdmin(fieldA: "simadmin", fieldB: "Wrong!", subPage: 0x14)
        await #expect {
            try await tcp.dataOut(cdb: ESACDB.modeSelect10(subPage: 0x14, payloadLength: UInt16(badLogin.count)), payload: badLogin, operationName: "BadLogin")
        } throws: { err in
            Self.isStatus(err, key: 0x05, asc: 0x24)
        }
        #expect(await backend.iscsiAdminPassword == "Pass#1234")
    }

    @Test("Destructive writes over live 127.0.0.1 TCP: LUN add/format-isolate/rename/delete, resizeLUNs, formatAllVolumes, shutdown/standby/restart")
    func destructiveWritesOverTCP() async throws {
        let backend = SimulatedB810iTransport(scenario: .healthy, readOnlyLocked: false)
        let server = try LoopbackGortMgmtServer(backend: backend)
        defer { server.stop() }

        let tcp = GortTCPTransport(host: "127.0.0.1", port: server.port, readOnlyLocked: false)
        try await tcp.connect()
        defer { Task { await tcp.disconnect() } }

        let client = GortClient(transport: tcp)

        // 1. Add volume LUN 2 (FAT32) -> relabel via op=3 -> isolate LUN 0 usedBytes!
        let lun2 = try await client.addVolume(name: "ScratchTCP", maxCapacityBytes: 4_000_000_000_000, format: .fat32)
        #expect(lun2 == 2)
        var snap = try await client.pollSnapshot()
        #expect(snap.volumes.map(\.lunID) == [0, 1, 2])
        #expect(snap.volumes.first(where: { $0.lunID == 2 })?.partitionFormat == .fat32)
        #expect(snap.volumes.first(where: { $0.lunID == 2 })?.singleInitiator == true)
        #expect(snap.volumes[0].usedCapacityBytes == 9_200_000_000_000) // untouched by LUN 2 format

        // Also verify default addVolume() creates an Unformatted (0x01) LUN 3 with blank name
        // and defaults to singleInitiator == true; renameVolume on Unformatted still exposes name == "" in 0xea 0x83.
        let lun3 = try await client.addVolume(maxCapacityBytes: 1_000_000_000_000)
        #expect(lun3 == 3)
        try await client.renameVolume(lun3, to: "IgnoredName", format: .unformatted)
        snap = try await client.pollSnapshot()
        let unfmtVol = snap.volumes.first(where: { $0.lunID == 3 })
        #expect(unfmtVol?.partitionFormat == .unformatted)
        #expect(unfmtVol?.name == "")
        #expect(unfmtVol?.singleInitiator == true)
        try await client.deleteVolume(lun3, uniqueID: unfmtVol?.uniqueID ?? 0)

        // Verify UTF-16BE non-ASCII rename on LUN 0 (HFS+) preserves special characters
        try await client.renameVolume(0, to: "Vault — ©2026", format: .hfsPlus)
        snap = try await client.pollSnapshot()
        #expect(snap.volumes.first(where: { $0.lunID == 0 })?.name == "Vault — ©2026")
        #expect(snap.volumes.first(where: { $0.lunID == 0 })?.partitionFormat == .hfsPlus)

        // op=3 relabel keeps usedCapacityBytes on LUN 0
        var relabelPayload = [UInt8](repeating: 0, count: 0x220)
        Wire.putBE32(&relabelPayload, 0, 0) // lun 0
        Wire.putBE32(&relabelPayload, 4, 3) // op = label
        let newLbl = Array("MediaRelabeled".utf8)
        relabelPayload.replaceSubrange(0x0c..<(0x0c + newLbl.count), with: newLbl)
        try await tcp.dataOut(
            cdb: ESACDB.systemOperation(opcode: ESASysOp.partitionFormatESA.rawValue, sequence: 10, length: 0x220, isDataIn: false),
            payload: Data(relabelPayload),
            operationName: "RelabelLUN0"
        )
        snap = try await client.pollSnapshot()
        #expect(snap.volumes.first(where: { $0.lunID == 0 })?.name == "MediaRelabeled")
        #expect(snap.volumes.first(where: { $0.lunID == 0 })?.usedCapacityBytes == 9_200_000_000_000)

        // 2. Rename & Delete LUN 0 and LUN 1 -> 0x04 slot-0 pool aggregate must NOT synthesize phantom LUN 0!
        try await client.renameVolume(2, to: "RenamedScratch")
        snap = try await client.pollSnapshot()
        #expect(snap.volumes.first(where: { $0.lunID == 2 })?.name == "RenamedScratch")

        for vol in snap.volumes where vol.lunID == 0 || vol.lunID == 1 {
            try await client.deleteVolume(vol.lunID, uniqueID: vol.uniqueID)
        }
        snap = try await client.pollSnapshot()
        #expect(snap.volumes.map(\.lunID) == [2])

        // Delete remaining volume -> immediate first poll sees empty volumes!
        for vol in snap.volumes {
            try await client.deleteVolume(vol.lunID, uniqueID: vol.uniqueID)
        }
        snap = try await client.pollSnapshot()
        #expect(snap.volumes.isEmpty)

        // 3. Re-add one LUN, then run destructive resizeLUNs(newSizeInTiB: 12) over TCP
        let readded = try await client.addVolume(name: "PreResize", maxCapacityBytes: 2_000_000_000_000)
        #expect(readded == 0)

        // resizeLUNs(0) rejected
        await #expect {
            try await client.resizeLUNs(newSizeInTiB: 0)
        } throws: { err in
            Self.isStatus(err, key: 0x05, asc: 0x24)
        }

        try await client.resizeLUNs(newSizeInTiB: 12)
        #expect(!(await tcp.isConnected))
        try await tcp.connect()
        snap = try await client.pollSnapshot()
        #expect(snap.volumes.isEmpty)
        #expect(snap.configuration.maxLUNSize == 0) // unformatted reports 0 on 0x01
        #expect(await backend.maxLUNSize == UInt64(12) << 40)

        // 4. Re-provision LUN + credentials, then run destructive formatAllVolumes (0xea 0x02)
        _ = try await client.addVolume(name: "PreFactoryReset", maxCapacityBytes: 3_000_000_000_000)
        try await client.renameArray("CustomPreReset", currentSettings: snap.settings)
        try await client.formatAllVolumes()
        #expect(!(await tcp.isConnected))
        try await tcp.connect()
        snap = try await client.pollSnapshot()
        #expect(snap.settings.name == "B810i")
        #expect(snap.volumes.isEmpty)
        #expect(snap.configuration.maxLUNSize == 0)
        #expect(snap.networkInterfaces.prefix(2).map(\.ipAddress) == ["192.168.10.42", "192.168.11.42"])
        #expect(snap.networkInterfaces.first?.mtu == 1500)

        // 5. shutdown (0x17 powerOff + 0x0d standby) -> standby rejects 0x5a 0x3a & 0xea over TCP with 0x02/0x04 -> restart recovers
        _ = try await client.addVolume(name: "PostResetVol", maxCapacityBytes: 2_000_000_000_000)
        try await client.shutdown()
        #expect(await backend.powerOffArmed == true)
        #expect(await backend.inStandby == true)

        await #expect {
            _ = try await client.modeSense(subPage: .configurationInfo, payloadSize: 0x1c)
        } throws: { err in
            Self.isStatus(err, key: 0x02, asc: 0x04)
        }
        await #expect {
            _ = try await client.getDimLevel()
        } throws: { err in
            Self.isStatus(err, key: 0x02, asc: 0x04)
        }
        // Standard INQUIRY 0x12 remains permitted in standby
        let inq = try await tcp.dataIn(cdb: ESACDB.inquiry6(vpdPage: 0x80, allocationLength: 0x24), expectedLength: 0x24)
        #expect(!inq.isEmpty)

        // Simulate power-on wake from standby, then restartArray (0x03) drops TCP and reconnects cleanly
        await backend.wakeFromStandby()
        try await client.restartArray()
        #expect(!(await tcp.isConnected))
        try await tcp.connect()
        snap = try await client.pollSnapshot()
        #expect(snap.volumes.count == 1)
        #expect(await backend.powerOffArmed == false)
        #expect(await backend.inStandby == false)
    }

    @MainActor
    @Test("GortMonitorStore full control lifecycle over 127.0.0.1 TCP does not pollute savedHostAddress")
    func storeLifecycleOverLoopbackTCP() async throws {
        let prevSavedHost = UserDefaults.standard.object(forKey: "gort.savedHostAddress")
        defer {
            if let prevSavedHost {
                UserDefaults.standard.set(prevSavedHost, forKey: "gort.savedHostAddress")
            } else {
                UserDefaults.standard.removeObject(forKey: "gort.savedHostAddress")
            }
        }
        UserDefaults.standard.set("192.168.99.99", forKey: "gort.savedHostAddress")

        let backend = SimulatedB810iTransport(scenario: .healthy, readOnlyLocked: false)
        let server = try LoopbackGortMgmtServer(backend: backend)
        defer { server.stop() }

        let store = GortMonitorStore()
        await store.connectToLiveHost("127.0.0.1", port: server.port)
        store.stopAutoPolling()

        #expect(store.isConnected)
        #expect(store.isReadOnlyLocked == true)
        #expect(store.snapshot?.volumes.count == 2)
        // Active host/port must track the live session, NEVER savedHostAddress
        #expect(store.activeHostAddress == "127.0.0.1")
        #expect(store.activePort == server.port)
        #expect(!store.connectedAlternateAddresses.contains("192.168.99.99"))
        // Loopback ephemeral port must NOT overwrite user's savedHostAddress
        #expect(store.savedHostAddress == "192.168.99.99")
        #expect(UserDefaults.standard.string(forKey: "gort.savedHostAddress") == "192.168.99.99")

        // Writes blocked until unlocked
        let blocked = await store.renameDevice("ShouldFail")
        #expect(!blocked)
        #expect(store.lastError != nil)

        await store.setReadOnlySafeMode(false)
        #expect(await store.identifyArray())
        #expect(await store.updateLEDBrightness(4))
        #expect(store.snapshot?.ledDimPosition == 4)

        #expect(await store.renameDevice("GortStoreLoopback"))
        #expect(store.snapshot?.settings.name == "GortStoreLoopback")

        #expect(await store.updateOptions(yellowPercent: 75, redPercent: 92, realtimeCheck: false))
        #expect(store.snapshot?.options.yellowThresholdWhole == 75)
        #expect(store.snapshot?.options.redThresholdWhole == 92)

        #expect(await store.updateOptions2(dualDiskRedundancy: true, spinDownMinutes: 20))
        #expect(store.snapshot?.options2.spinDownDelayMinutes == 20)
        #expect(((store.snapshot?.options2.featureStatesMask ?? 0) & 0x02) == 0x02)

        #expect(await store.updateNetworkConfig(port1IP: "10.44.1.10", port1MTU: 4000, port2IP: "10.44.2.10", port2MTU: 9000))
        #expect(store.snapshot?.networkInterfaces[0].ipAddress == "10.44.1.10")
        #expect(store.snapshot?.networkInterfaces[0].mtu == 4000)
        #expect(store.snapshot?.networkInterfaces[1].ipAddress == "10.44.2.10")

        #expect(await store.addVolume(name: "StoreVol", maxCapacityBytes: 3_000_000_000_000, format: .fat32))
        #expect(store.snapshot?.volumes.contains(where: { $0.lunID == 2 && $0.name == "StoreVol" && $0.partitionFormat == .fat32 && $0.singleInitiator }) == true)
        #expect(await store.addVolume(maxCapacityBytes: 1_000_000_000_000))
        #expect(store.snapshot?.volumes.contains(where: { $0.lunID == 3 && $0.name == "" && $0.partitionFormat == .unformatted && $0.singleInitiator }) == true)
        #expect(await store.deleteVolume(lunID: 3))
        #expect(await store.setSingleInitiator(lunID: 0, enforce: false))
        #expect(store.snapshot?.volumes.first(where: { $0.lunID == 0 })?.singleInitiator == false)
        #expect(await store.setCHAP(lunID: 1, secret: "StoreSecret123"))
        #expect(store.snapshot?.volumes.first(where: { $0.lunID == 1 })?.chapEnabled == true)
        #expect(store.activityLog.contains(where: { $0.message.contains("Enabled CHAP authentication on LUN 1") }))
        #expect(!store.activityLog.contains(where: { $0.message.contains("StoreSecret123") }))
        #expect(await store.setCHAP(lunID: 1, secret: ""))
        #expect(store.snapshot?.volumes.first(where: { $0.lunID == 1 })?.chapEnabled == false)
        #expect(store.activityLog.contains(where: { $0.message.contains("Disabled CHAP authentication on LUN 1") }))
        #expect(await store.renameVolume(lunID: 2, to: "StoreVolRenamed"))
        #expect(store.snapshot?.volumes.first(where: { $0.lunID == 2 })?.name == "StoreVolRenamed")
        #expect(await store.deleteVolume(lunID: 2))
        #expect(store.snapshot?.volumes.contains(where: { $0.lunID == 2 }) == false)

        await store.refreshUserEventLog()
        #expect(store.userEventLog?.records.count == 4)

        // Restart disconnects cleanly, sleeps 150ms, reconnects, and refreshes snapshot
        #expect(await store.restartArray())
        #expect(store.lastError == nil)
        #expect(store.snapshot?.settings.name == "GortStoreLoopback")

        await store.disconnect()
        #expect(!store.isConnected)
        #expect(store.snapshot == nil)
    }
}
