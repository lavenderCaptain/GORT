//
//  DiscoveryAndAcceptanceTests.swift
//  DroboSimTests
//
//  1. DiscoveryBuilder must reproduce the live unit's 310-byte packet
//     byte-for-byte (capture: b810i-analysis-handoff/captures/real_192.168.2.3.bin,
//     B810i fw 2.0.1, serial DRA184801C00172, 2026-11-27).
//
//  2. The full DroboSession.pollSnapshot fetch sequence (login + every
//     must-answer sub-page + sysops) must succeed through SimEngine and parse
//     with the client's own codecs — the Dashboard acceptance path.
//

import Foundation
import Testing
@testable import DroboSimKit

private func hex(_ data: Data) -> String {
    data.map { String(format: "%02x", $0) }.joined()
}

private func fromHex(_ s: String) -> Data {
    var out = [UInt8]()
    out.reserveCapacity(s.count / 2)
    var i = s.startIndex
    while i < s.endIndex {
        let next = s.index(i, offsetBy: 2)
        out.append(UInt8(s[i..<next], radix: 16)!)
        i = next
    }
    return Data(out)
}

// Live capture of the 310-byte discovery packet (real_192.168.2.3.bin).
// Live capture of the 310-byte discovery packet (real_192.168.2.3.bin),
// machine-generated from the file with `xxd -p` (620 hex chars = 310 bytes).
private let realDiscoveryHex =
    "474f52544d474d54010000012964726131383438303163303031373200000000" +
    "0000000000000000000000000000000000000000000000000000000000000000" +
    "0000000000000000000000000000000000000000000000000000000000000000" +
    "0000000000000000000000000000000000000000000000000000000000000000" +
    "0000000000000000000000000000000000000000000000000000000000000000" +
    "0000000000000000000000000000000000000000000000000000000000000000" +
    "0000000000000000000000000000000000000000000000000000000000000000" +
    "0000000000000000000000000000000000000000000000000000000000000000" +
    "0000000000000000000000000000000004000000000300000018c0a802031389" +
    "c0a80204138900000000138900000000000003030200"

struct DiscoveryTests {

    @Test("Discovery packet is byte-identical to the live B810i capture (310 bytes)")
    func discoveryMatchesLiveCapture() throws {
        let state = SimDeviceState() // serial DRA184801C00172, IPs 192.168.2.3/.4
        let pkt = DiscoveryBuilder.build(state: state)
        let real = fromHex(realDiscoveryHex)
        #expect(pkt.count == 310)
        #expect(hex(pkt) == hex(real))
    }

    @Test("Discovery packet for a custom identity: layout holds, serial lowercased")
    func discoveryCustomIdentity() throws {
        var state = SimDeviceState()
        state.serial = "DRB810I000000"
        state.localIPs = ["10.0.0.50", "10.0.0.51"]
        let pkt = Array(DiscoveryBuilder.build(state: state))
        // header + version
        #expect(Array(pkt[0..<8]) == Array("GORTMGMT".utf8))
        #expect(pkt[0x0c] == 0x29)
        // serial lowercase at 0x0d
        #expect(Array(pkt[0x0d..<0x0d + 13]) == Array("drb810i000000".utf8))
        // flag word (BE32 @ 0x10d = 0x04) + count + record-region size
        #expect(Array(pkt[0x10d...0x110]) == [0, 0, 0, 0x04])
        #expect(pkt[0x115] == 3)
        #expect(pkt[0x119] == 0x18)
        // records: [IP:4][port:2] at 0x11a / 0x120 / 0x126 / 0x12c
        #expect(Array(pkt[0x11a...0x11f]) == [10, 0, 0, 50, 0x13, 0x89])   // rec0
        #expect(Array(pkt[0x120...0x125]) == [10, 0, 0, 51, 0x13, 0x89])   // rec1
        // unused third record: zero IP, port stays 5001
        #expect(Array(pkt[0x126...0x12b]) == [0, 0, 0, 0, 0x13, 0x89])     // rec2
        // fourth slot: zero IP, zero port
        #expect(Array(pkt[0x12c...0x131]) == [0, 0, 0, 0, 0, 0])           // rec3
        // tail
        #expect(Array(pkt[0x132...]) == [3, 3, 2, 0])
    }

    @Test("Discovery callback override: records 0/1 hold the probe-source IP in dotted order")
    func discoveryPortalIPOverride() {
        var state = SimDeviceState()
        state.localIPs = ["192.168.2.3", "192.168.2.4"]
        var pkt = Array(DiscoveryBuilder.build(state: state))
        // Regression: the first version of this shift chain treated an `s_addr`
        // word as an integer IP value and emitted byte-reversed records
        // (127.0.0.1 → "1.0.0.127"), steering the daemon's dial to a dead IP.
        DiscoveryBuilder.overridePortalIPs(&pkt, ipValue: 0xC0A80269) // 192.168.2.105
        #expect(Array(pkt[0x11a...0x11f]) == [0xc0, 0xa8, 0x02, 0x69, 0x13, 0x89]) // rec0 + port
        #expect(Array(pkt[0x120...0x125]) == [0xc0, 0xa8, 0x02, 0x69, 0x13, 0x89]) // rec1 + port
        #expect(Array(pkt[0x126...0x12b]) == [0, 0, 0, 0, 0x13, 0x89])             // rec2 untouched

        var loop = Array(DiscoveryBuilder.build(state: state))
        DiscoveryBuilder.overridePortalIPs(&loop, ipValue: 0x7F000001) // 127.0.0.1
        #expect(Array(loop[0x11a...0x11f]) == [0x7f, 0, 0, 1, 0x13, 0x89])
        #expect(Array(loop[0x120...0x125]) == [0x7f, 0, 0, 1, 0x13, 0x89])

        // zero → no override
        let before = Array(pkt[0x11a...0x125])
        DiscoveryBuilder.overridePortalIPs(&pkt, ipValue: 0)
        #expect(Array(pkt[0x11a...0x125]) == before)
    }
}

/// A tiny transport over SimEngine that speaks the exact GORTMGMT wire protocol
/// (same calls the Dashboard-side DroboSession makes), for the acceptance path.
final class LoopbackTransport {
    let engine: SimEngine
    private var loggedIn = false
    init(engine: SimEngine) { self.engine = engine }

    func login() throws {
        let frame = GortProtocol.makeLoginRequest(clientID: "acceptancehost1.0000000001")
        let resp = Array(engine.handleLogin(frame))
        let hdr = try GortProtocol.parseResponseHeader(Data(resp))
        guard resp[8] == 0x80, hdr.status == 0 else {
            throw ESAError.gortLoginFailed(opcode: resp[8], status: hdr.status)
        }
        loggedIn = true
    }

    func dataIn(cdb: [UInt8], expectedLength: UInt32) throws -> Data {
        guard loggedIn else { throw ESAError.networkError("not logged in") }
        let hdr = GortProtocol.makeDataInRequest(cdb: cdb, expectedDataLength: expectedLength)
        let resp = Array(engine.handleCdb(header: hdr, payload: Data()))
        let parsed = try GortProtocol.parseResponseHeader(Data(resp.prefix(47)))
        guard resp[8] == 0x83 else { throw ESAError.gortStatusError(status: resp[8], sense: []) }
        if resp[11] != 0 {
            throw ESAError.gortStatusError(status: 2, sense: Array(resp[47..<47 + Int(parsed.senseLength)]))
        }
        let n = Int(parsed.dataLength)
        return Data(resp[47..<(47 + n)])
    }

    func dataOut(cdb: [UInt8], payload: Data) throws {
        guard loggedIn else { throw ESAError.networkError("not logged in") }
        let hdr = GortProtocol.makeDataOutRequest(cdb: cdb, payload: payload)
        let resp = Array(engine.handleCdb(header: hdr, payload: payload))
        let parsed = try GortProtocol.parseResponseHeader(Data(resp.prefix(47)))
        guard resp[8] == 0x83, resp[11] == 0 else {
            throw ESAError.gortStatusError(status: resp[11], sense: Array(resp[47..<47 + Int(parsed.senseLength)]))
        }
    }

    /// Mirrors DroboClient.modeSense: alloc = payloadSize + 0x10.
    func modeSense(subPage: UInt8, payloadSize: UInt16) throws -> Data {
        let alloc = payloadSize &+ 0x10
        let cdb = ESACDB.modeSense10(subPage: subPage, allocationLength: alloc)
        return try dataIn(cdb: cdb, expectedLength: UInt32(alloc))
    }

    /// Mirrors DroboClient.sysopDataIn: the parameter byte travels at CDB[4]
    /// (the sequence slot); for paged 0x83, CDB[9] carries the OEM constant 1.
    func sysopDataIn(opcode: UInt8, length: UInt16, subParam: UInt8 = 0) throws -> Data {
        let cdb = ESACDB.systemOperation(
            opcode: opcode, sequence: subParam, length: length, isDataIn: true,
            controlByte: opcode == ESASysOp.getLUNsInfoEx2.rawValue ? 1 : 0)
        return try dataIn(cdb: cdb, expectedLength: UInt32(length))
    }
}

struct AcceptanceTests {

    @Test("pollSnapshot sequence: every must-answer page succeeds and parses (Dashboard path)")
    func pollSnapshotSequence() throws {
        let engine = SimEngine()
        let t = LoopbackTransport(engine: engine)
        try t.login()

        // — must-answer pages (hard-fail in DroboClient.pollSnapshot) —
        let proto = try ESAModePageCodec.parseProtocolVersion(
            try t.modeSense(subPage: 0x06, payloadSize: 0x06))
        #expect(proto.major == 2)

        let cfg = try ESAModePageCodec.parseConfigurationInfo(
            try t.modeSense(subPage: 0x01, payloadSize: 0x1c))
        #expect(cfg.maxSlotCount == 8)
        #expect(cfg.maxLUNCount == 0x0b)

        let fw = try ESAModePageCodec.parseFirmwareInfo(
            try t.modeSense(subPage: 0x08, payloadSize: 0x13a))
        #expect(fw.major == 2)
        #expect(fw.minor == 0)
        #expect(fw.featureFlags == 0xf8ef_fdff)
        #expect(fw.extraFeatures == 0x0000_098f)
        #expect(fw.architecture.hasPrefix("ArmMarvell"))
        #expect(fw.versionString == "2.0.1")

        let sys = try ESAModePageCodec.parseSystemSettings(
            try t.modeSense(subPage: 0x05, payloadSize: 0x2a))
        #expect(sys.name == "Drobo")

        let status = try ESAModePageCodec.parseStatusInfo(
            try t.modeSense(subPage: 0x09, payloadSize: 0x18))
        #expect(status.relayoutCount == 0)

        let cap = try ESAModePageCodec.parseCapacityInfo(
            try t.modeSense(subPage: 0x02, payloadSize: 0x48))
        #expect(cap.totalProtected == 71_600_000_000_000)
        #expect(cap.usedProtected == 30_000_000_000_000)

        _ = try ESAModePageCodec.parseOptions(
            try t.modeSense(subPage: 0x30, payloadSize: 0x0d))

        let opt2Raw = try t.modeSense(subPage: 0x31, payloadSize: 0x200)
        #expect(opt2Raw.count == 0x200) // ESAOptions2::calculateModePageSize == 0x200
        let opt2 = try ESAModePageCodec.parseOptions2(opt2Raw)
        #expect(opt2.port1IPAddress == "192.168.2.3")
        #expect(opt2.port2IPAddress == "192.168.2.4")

        // bays: 0x35 preferred (client tries it first)
        let slot2 = try ESAModePageCodec.parseSlotInfo2(
            try t.modeSense(subPage: 0x35, payloadSize: 0x0c + 8 * 0x6c))
        #expect(slot2.count == 8)
        #expect(slot2[0].slotID == 0)
        #expect(slot2[0].physicalCapacity == 8_000_000_000_000)
        // OEM rotational code 36 → Dashboard renders 7200 RPM (code × 200)
        #expect(slot2[0].rotationalSpeedCode == 36)
        #expect(slot2[0].rotationalSpeedText == "7200 RPM")
        // and the 0x03 fallback also parses (OEM 0x48 stride, request within
        // ESASlotInfo::getMaximumModePageSize = 0x360: 5 + 8×0x48 = 0x245)
        let slot1 = try ESAModePageCodec.parseSlotInfo(
            try t.modeSense(subPage: 0x03, payloadSize: 0x245))
        #expect(slot1.count == 8)
        #expect(slot1[1].physicalCapacity == 8_000_000_000_000)
        #expect(slot1[1].model == "ST8000NM0005")

        // volumes: 0x04 page + 0x83 LUNInfoEx2 (authoritative)
        let lunPage = try ESAModePageCodec.parseLUNInfo(
            try t.modeSense(subPage: 0x04, payloadSize: 0x135))
        #expect(lunPage.count == 1)
        #expect(lunPage[0].lunID == 0)

        let ex2 = try t.sysopDataIn(opcode: 0x83, length: ESAModePageCodec.lunInfoEx2BatchBytes)
        let ex2Vols = try ESAModePageCodec.parseLUNInfoEx2([ex2])
        #expect(ex2Vols.count == 1)
        #expect(ex2Vols[0].lunID == 0)
        #expect(ex2Vols[0].maxCapacityBytes == 71_600_000_000_000)
        #expect(ex2Vols[0].name == "Volume0")
        #expect(ex2Vols[0].iSCSITargetName == "iqn.2005-06.com.drobo:b810i.dra184801c00172.id0")

        // network interfaces 0x32 (verify DDService64d offsets: count @ 4, flags @ +0, IP @ +8)
        let netRaw = try t.modeSense(subPage: 0x32, payloadSize: 0x148)
        #expect(Array(netRaw[4..<8]) == [0, 0, 0, 2]) // active count = 2
        #expect(Array(netRaw[8..<12]) == [0, 0, 0, 3]) // rec0 flags = 3
        #expect(Array(netRaw[0x10..<0x14]) == [192, 168, 2, 3]) // rec0 IP @ 0x08+0x08
        let nets = try ESAModePageCodec.parseNetworkInterfaces(netRaw)
        #expect(nets[0].ipAddress == "192.168.2.3")
        #expect(nets[1].ipAddress == "192.168.2.4")
        #expect(nets[2].ipAddress == "0.0.0.0") // unused slot

        // VPD serial
        let vpd = try t.dataIn(cdb: ESACDB.inquiry6(vpdPage: 0x80, allocationLength: 0x24),
                               expectedLength: 0x24)
        #expect(try ESAModePageCodec.parseVPDSerial(vpd) == "DRA184801C00172")

        // dim level (2-byte BE16)
        let dimRaw = try t.sysopDataIn(opcode: ESASysOp.getDimLevel.rawValue, length: 2)
        #expect(dimRaw.count == 2)

        // best-effort telemetry (served by the sim)
        let sysInfo = try ESAModePageCodec.parseSystemInfo(
            try t.modeSense(subPage: 0x33, payloadSize: 0x14))
        #expect(sysInfo.uptimeSeconds == 59_331)
        let perf = try ESAModePageCodec.parseSystemPerformance(
            try t.modeSense(subPage: 0x34, payloadSize: 0x1c))
        #expect(perf.metricCount == 512) // live wire bytes 02 00, BE-read (matches device + DDService64d)
    }

    @Test("Volume lifecycle: MODE SELECT add → visible in 0x04 + 0x83 + capacity; delete → gone")
    func volumeLifecycle() throws {
        let engine = SimEngine()
        let t = LoopbackTransport(engine: engine)
        try t.login()

        // add LUN 2 @ 4 TB (1-record 0x13 write page)
        var page = [UInt8](repeating: 0, count: 0x13)
        page[0] = 0x11
        page[1] = 0x00
        page[2] = 2
        Wire.putBE64(&page, 3, 4_000_000_000_000)
        try t.dataOut(cdb: ESACDB.modeSelect10(subPage: 0x04, payloadLength: 0x13), payload: Data(page))

        let luns = try ESAModePageCodec.parseLUNInfo(
            try t.modeSense(subPage: 0x04, payloadSize: 0x135))
        #expect(luns.count == 2)
        #expect(luns.contains { $0.lunID == 2 && $0.maxCapacityBytes == 4_000_000_000_000 })

        let cap = try ESAModePageCodec.parseCapacityInfo(
            try t.modeSense(subPage: 0x02, payloadSize: 0x48))
        #expect(cap.totalProtected == 75_600_000_000_000) // 71.6 + 4 TB

        // delete LUN 2 (all-zero-cap record)
        var del = [UInt8](repeating: 0, count: 0x13)
        del[0] = 0x11
        del[1] = 0x00
        del[2] = 2
        try t.dataOut(cdb: ESACDB.modeSelect10(subPage: 0x04, payloadLength: 0x13), payload: Data(del))

        let after = try ESAModePageCodec.parseLUNInfo(
            try t.modeSense(subPage: 0x04, payloadSize: 0x135))
        #expect(after.count == 1)
        #expect(after[0].lunID == 0)
    }

    @Test("Simulator preset: distinct serial, 4x 4TB drives + 4 empty, SimVol-Alpha/Beta")
    func simulatorPresetDistinctIdentity() throws {
        let state = SimDeviceState.simulatorPreset()
        let engine = SimEngine(state: state)
        let t = LoopbackTransport(engine: engine)
        try t.login()

        let sys = try ESAModePageCodec.parseSystemSettings(
            try t.modeSense(subPage: 0x05, payloadSize: 0x2a))
        #expect(sys.name == "DroboSim")

        let slot2 = try ESAModePageCodec.parseSlotInfo2(
            try t.modeSense(subPage: 0x35, payloadSize: 0x0c + 8 * 0x6c))
        #expect(slot2.count == 8)
        #expect(slot2[0].physicalCapacity == 4_000_000_000_000)
        #expect(slot2[0].model == "SIMDISK-4TB")
        #expect(slot2[4].physicalCapacity == 0)
        #expect(slot2[4].rawStatus == 0x07)

        let ex2 = try t.sysopDataIn(opcode: 0x83, length: ESAModePageCodec.lunInfoEx2BatchBytes)
        let vols = try ESAModePageCodec.parseLUNInfoEx2([ex2])
        #expect(vols.count == 2)
        #expect(vols[0].name == "SimVol-Alpha")
        #expect(vols[0].maxCapacityBytes == 2_000_000_000_000)
        #expect(vols[1].name == "SimVol-Beta")
        #expect(vols[1].maxCapacityBytes == 4_000_000_000_000)
        #expect(vols[0].iSCSITargetName == "iqn.2005-06.com.drobo:b810i.drb810e01c00001.id0")
    }

    @Test("0x83 pagination: CDB[4] start slices the table in batches of 4, empty final past the end")
    func lunInfoEx2Pagination() throws {
        var state = SimDeviceState.simulatorPreset()
        state.volumes = (0..<6).map {
            VolumeState(lunID: UInt8($0), uniqueID: UInt16(2000 + $0), name: "Vol\($0)",
                        maxCapacityBytes: UInt64($0 + 1) * 1_000_000_000_000)
        }
        let engine = SimEngine(state: state)
        let t = LoopbackTransport(engine: engine)
        try t.login()

        // Batch 0 (start 0): first 4 records, more-flag bit0 clear.
        let b0 = try t.sysopDataIn(opcode: 0x83, length: ESAModePageCodec.lunInfoEx2BatchBytes, subParam: 0)
        #expect(b0[2] & 1 == 0)
        let v0 = try ESAModePageCodec.parseLUNInfoEx2([b0])
        #expect(v0.map(\.lunID) == [0, 1, 2, 3])

        // Batch 1 (start = lastLUN + 1 = 4): remaining 2 records, final bit set.
        let b1 = try t.sysopDataIn(opcode: 0x83, length: ESAModePageCodec.lunInfoEx2BatchBytes, subParam: 4)
        #expect(b1[2] & 1 == 1)
        let v1 = try ESAModePageCodec.parseLUNInfoEx2([b1])
        #expect(v1.map(\.lunID) == [4, 5])

        // Start past the last LUN: empty final batch (what live firmware returns
        // when a client pages from an out-of-range start).
        let b2 = try t.sysopDataIn(opcode: 0x83, length: ESAModePageCodec.lunInfoEx2BatchBytes, subParam: 99)
        #expect(b2[2] & 1 == 1)
        #expect(try ESAModePageCodec.parseLUNInfoEx2([b2]).isEmpty)
    }
}
