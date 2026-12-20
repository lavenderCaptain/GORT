//
//  FramingAndRoundTripTests.swift
//  GortSimTests
//
//  Byte-exact checks for the GORTMGMT response framing and full request→response
//  round-trips driven through SimEngine + the client GortProtocol codec (i.e. the
//  exact bytes the Dashboard sends in → the exact bytes the simulator returns).
//

import Foundation
import Testing
@testable import GortSimKit

private func hex(_ data: Data) -> String {
    data.map { String(format: "%02x", $0) }.joined()
}

private func be32(_ a: [UInt8], _ o: Int) -> UInt32 {
    (UInt32(a[o]) << 24) | (UInt32(a[o + 1]) << 16) | (UInt32(a[o + 2]) << 8) | UInt32(a[o + 3])
}

struct FramingTests {

    @Test("Login response: 47-byte GORTMGMT header, opcode 0x80, version 1, status @ [10]")
    func loginResponseBytes() {
        let r = Array(GortResponse.login(status: 0x00))
        #expect(r.count == 47)
        #expect(Array(r[0..<8]) == Array("GORTMGMT".utf8))
        #expect(r[8] == 0x80)
        #expect(r[9] == 0x01)
        #expect(r[10] == 0x00)
    }

    @Test("Heartbeat frame: 47-byte GORTMGMT header, opcode 0x08, version 1")
    func heartbeatBytes() {
        let r = Array(GortResponse.heartbeat())
        #expect(r.count == 47)
        #expect(Array(r[0..<8]) == Array("GORTMGMT".utf8))
        #expect(r[8] == 0x08)
        #expect(r[9] == 0x01)
    }

    @Test("CDB data response: opcode 0x83 (not 0x80), status @ [11], total @ 0x0f, no sense")
    func cdbResponseNoSense() {
        let data: [UInt8] = [0x7a, 0x04, 0x00, 0x99]
        let r = Array(GortResponse.cdb(data: data, expectedLen: 4))
        #expect(r.count == 47 + data.count)
        #expect(Array(r[0..<8]) == Array("GORTMGMT".utf8))
        #expect(r[8] == 0x83)
        #expect(r[9] == 0x01)
        #expect(r[10] == 0x00)
        #expect(r[11] == 0x00)                    // status (no sense)
        #expect(be32(r, 0x0f) == UInt32(data.count)) // totalTransferLength
        #expect(be32(r, 0x1b) == 0)                 // senseLength
        #expect(Array(r[47...]) == data)
    }

    @Test("CDB response with sense: status 2, total = data+18, sense bytes precede data")
    func cdbResponseWithSense() {
        let data: [UInt8] = [0x7a]
        var sense = [UInt8](repeating: 0, count: 18)
        sense[0] = 0x70; sense[2] = 0x05; sense[14] = 0x25; sense[15] = 0x00
        let r = Array(GortResponse.cdb(data: data, expectedLen: 1, sense: sense))
        #expect(r[11] == 0x02)
        #expect(be32(r, 0x0f) == UInt32(data.count + sense.count))
        #expect(be32(r, 0x1b) == 18)
        #expect(Array(r[47..<47 + sense.count]) == sense)   // sense first
        #expect(Array(r[(47 + sense.count)..<r.count]) == data)
    }
}

struct RoundTripTests {

    private let engine = SimEngine()

    @Test("Login round-trip: GortProtocol.makeLoginRequest -> SimEngine -> 0x80/status 0")
    func loginRoundTrip() throws {
        let frame = GortProtocol.makeLoginRequest(clientID: "testhost1.0000000001")
        let resp = Array(engine.handleLogin(frame))
        let hdr = try GortProtocol.parseResponseHeader(Data(resp))
        #expect(resp[8] == 0x80)
        #expect(resp[10] == 0x00)
        #expect(hdr.version == 0x01)
        #expect(engine.currentClient == "testhost1.0000000001")
    }

    @Test("Reject login without a dot in the clientID")
    func loginRejectsNoDot() {
        let frame = GortProtocol.makeLoginRequest(clientID: "nodot-here")
        let resp = Array(engine.handleLogin(frame))
        #expect(resp[10] == 0x04)
    }

    @Test("MODE SENSE(10) sub-page 0x04 (GetLunInfo): fixed 0x9d array aggregate slot 0")
    func modeSenseLUN() throws {
        let cdb = ESACDB.modeSense10(subPage: 0x04, allocationLength: 256)
        let hdr = GortProtocol.makeDataInRequest(cdb: cdb, expectedDataLength: 256)
        let resp = Array(engine.handleCdb(header: hdr, payload: Data()))
        #expect(resp[8] == 0x83)
        #expect(resp[11] == 0x00) // status GOOD
        let total = be32(resp, 0x0f)
        let dataLen = Int(total) - Int(be32(resp, 0x1b))
        let data = Data(resp[47..<(47 + dataLen)])
        #expect(data.count == 0x9d)
        let luns = try ESAModePageCodec.parseLUNInfo(data)
        #expect(luns.count == 1)
        #expect(luns[0].lunID == 0)
        #expect(luns[0].maxCapacityBytes == 56_000_000_000_000) // N-1 BeyondRAID pool protected capacity
        #expect(luns[0].usedCapacityBytes == 0)
    }

    @Test("MODE SENSE(10) sub-page 0x01 (GetConfigInfo): wire byte [6]=0x00 (256 LUNs)")
    func modeSenseConfig() throws {
        let cdb = ESACDB.modeSense10(subPage: 0x01, allocationLength: 256)
        let hdr = GortProtocol.makeDataInRequest(cdb: cdb, expectedDataLength: 256)
        let resp = Array(engine.handleCdb(header: hdr, payload: Data()))
        let data = Data(resp[47...])
        let cfg = try ESAModePageCodec.parseConfigurationInfo(data)
        #expect(cfg.maxSlotCount == 8)
        #expect(cfg.maxLUNCount == 0) // (uchar)0x100 = 0x00 on wire for 256 LUNs
        #expect(cfg.maxLUNSize == 71_600_000_000_000)
    }

    @Test("TEST UNIT READY returns GOOD, no data")
    func testUnitReady() throws {
        let cdb: [UInt8] = [0x00, 0, 0, 0, 0, 0]
        let hdr = GortProtocol.makeDataInRequest(cdb: cdb, expectedDataLength: 0)
        let resp = Array(engine.handleCdb(header: hdr, payload: Data()))
        let total = be32(resp, 0x0f)
        #expect(total == 0)
        #expect(resp[11] == 0x00)
    }

    @Test("READ CAPACITY(16) for LUN 0: 64-bit lastLBA = maxCap/512 - 1, blockSize 512")
    func readCapacity() throws {
        let cdb: [UInt8] = [0x9e, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0x20]
        let hdr = GortProtocol.makeDataInRequest(cdb: cdb, expectedDataLength: 32)
        let resp = Array(engine.handleCdb(header: hdr, payload: Data()))
        let data = Array(resp[47...])
        #expect(data.count == 32)
        let lastLBA = Wire.be64(UnsafeBufferPointer(start: data, count: data.count), 0)
        let blockSize = Wire.be32(UnsafeBufferPointer(start: data, count: data.count), 12)
        #expect(blockSize == 512)
        #expect(lastLBA == 71_600_000_000_000 / 512 - 1)
    }

    @Test("getDimLevel sysop 0x21 returns 2-byte BE16")
    func dimLevel() throws {
        let cdb = ESACDB.systemOperation(opcode: ESASysOp.getDimLevel.rawValue, sequence: 1, length: 2, isDataIn: true)
        let hdr = GortProtocol.makeDataInRequest(cdb: cdb, expectedDataLength: 2)
        let resp = Array(engine.handleCdb(header: hdr, payload: Data()))
        let data = Array(resp[47...])
        #expect(data.count == 2)
        // Sim default is raw 15 (OEM dim scale: position 7/10 on a real B810i).
        #expect(Wire.be16(UnsafeBufferPointer(start: data, count: data.count), 0) == 15)
    }

    @Test("MODE SELECT(10) sub-page 0x04 fails (0x11 / 0x05 0x24); 0xea 0x12 createLUN adds volume in 0x83")
    func modeSelect04RejectedAndCreateLUNSucceeds() throws {
        // FW 2.0.1 HAManager::modeSelect returns 0x11 (CHECK CONDITION 0x05/0x24) for 0x04.
        var page = [UInt8](repeating: 0, count: 0x13)
        page[0] = 0x11
        page[1] = 0x00
        page[2] = 2
        Wire.putBE64(&page, 3, 4_000_000_000_000)
        let badCdb = ESACDB.modeSelect10(subPage: 0x04, payloadLength: 0x13)
        let badHdr = GortProtocol.makeDataOutRequest(cdb: badCdb, payload: Data(page))
        let badResp = Array(engine.handleCdb(header: badHdr, payload: Data(page)))
        #expect(badResp[11] == 0x02) // CHECK CONDITION
        #expect(badResp[47 + 2] == 0x05 && badResp[47 + 0x0c] == 0x24)
        #expect(!engine.snapshotState().volumes.contains { $0.lunID == 2 })

        // Real firmware path: 0xea 0x12 createLUN auto-allocates lowest free LUN slot (LUN 1).
        var payload = [UInt8](repeating: 0, count: 12)
        Wire.putBE64(&payload, 0, 4_000_000_000_000)
        payload[8] = 9 // ignored by FW 2.0.1
        Wire.putBE16(&payload, 10, 1050)
        let cdb = ESACDB.systemOperation(opcode: ESASysOp.createLUN.rawValue, sequence: 1, length: 12, isDataIn: false)
        let hdr = GortProtocol.makeDataOutRequest(cdb: cdb, payload: Data(payload))
        let resp = Array(engine.handleCdb(header: hdr, payload: Data(payload)))
        #expect(resp[11] == 0x00) // GOOD
        #expect(engine.snapshotState().volumes.contains { $0.lunID == 1 && $0.uniqueID == 1050 })

        // Verify via 0xea 0x83 getLUNsInfoEx2
        let scdb = ESACDB.systemOperation(opcode: ESASysOp.getLUNsInfoEx2.rawValue, sequence: 0, length: UInt16(ESAModePageCodec.lunInfoEx2BatchBytes), isDataIn: true, controlByte: 1)
        let shdr = GortProtocol.makeDataInRequest(cdb: scdb, expectedDataLength: UInt32(ESAModePageCodec.lunInfoEx2BatchBytes))
        let sresp = Array(engine.handleCdb(header: shdr, payload: Data()))
        let vols = try ESAModePageCodec.parseLUNInfoEx2([Data(sresp[47...])])
        #expect(vols.contains { $0.lunID == 1 && $0.maxCapacityBytes == 4_000_000_000_000 })
    }

    @Test("0xea identify sysop returns GOOD, no data")
    func sysopIdentify() throws {
        let cdb = ESACDB.systemOperation(opcode: ESASysOp.identifyESA.rawValue, sequence: 0, length: 0)
        let hdr = GortProtocol.makeDataOutRequest(cdb: cdb, payload: Data())
        let resp = Array(engine.handleCdb(header: hdr, payload: Data()))
        let total = be32(resp, 0x0f)
        #expect(total == 0)
        #expect(resp[11] == 0x00)
    }

    @Test("INQUIRY VPD 0x80: 19-byte page, 'D' @ +4, hex-filtered serial (client restores 'R')")
    func inquiryVPD80() throws {
        let cdb = ESACDB.inquiry6(vpdPage: 0x80, allocationLength: 0x24)
        let hdr = GortProtocol.makeDataInRequest(cdb: cdb, expectedDataLength: 0x24)
        let resp = Array(engine.handleCdb(header: hdr, payload: Data()))
        let data = Array(resp[47...])
        #expect(data[0] == 0x00)
        #expect(data[1] == 0x80)
        #expect(data[2] == 0x00)
        #expect(data[3] == 0x0f)
        #expect(data[4] == 0x44) // 'D'
        #expect(data.count == 0x13)
        // The client parser must recover the full serial from this exact page.
        let serial = try ESAModePageCodec.parseVPDSerial(Data(data))
        #expect(serial == "DRA184801C00172")
    }
}

/// Own engine: FW 2.0.1 0xea 0x0f resizeLUNs is array-wide destructive (wipes all volumes,
/// marks disk pack unformatted, updates maxLUNSize, and reboots).
struct ResizeLUNsTests {

    private let engine = SimEngine()

    @Test("resizeLUNs sysop 0x0f: 4-byte BE32 TiB wipes array, updates maxLUNSize, and reboots")
    func resizeLUNs() throws {
        let initialReboot = engine.rebootGeneration
        engine.diskStore.write(lun: 0, lba: 0, data: [UInt8](repeating: 0xab, count: 512), capacityBytes: 1_000_000_000)

        let cdb = ESACDB.systemOperation(opcode: ESASysOp.resizeLUNs.rawValue, sequence: 2, length: 4, isDataIn: false)
        var payload = [UInt8](repeating: 0, count: 4)
        Wire.putBE32(&payload, 0, 2) // 2 TiB
        let hdr = GortProtocol.makeDataOutRequest(cdb: cdb, payload: Data(payload))
        let resp = Array(engine.handleCdb(header: hdr, payload: Data(payload)))
        #expect(resp[11] == 0x00) // GOOD

        let tiB2: UInt64 = 2 << 40
        let snap = engine.snapshotState()
        #expect(snap.volumes.isEmpty)
        #expect(!snap.diskPackFormatted)
        #expect(snap.maxLUNSize == tiB2)
        #expect(engine.rebootGeneration == initialReboot + 1)
        #expect(engine.diskStore.allocatedBytes(lun: 0) == 0)

        // MODE SENSE 0x01 and 0x04 reflect unformatted state
        let cfgCdb = ESACDB.modeSense10(subPage: 0x01, allocationLength: 256)
        let cfgResp = Array(engine.handleCdb(header: GortProtocol.makeDataInRequest(cdb: cfgCdb, expectedDataLength: 256), payload: Data()))
        let cfg = try ESAModePageCodec.parseConfigurationInfo(Data(cfgResp[47...]))
        #expect(cfg.maxLUNSize == 0)

        let lunCdb = ESACDB.modeSense10(subPage: 0x04, allocationLength: 256)
        let lunResp = Array(engine.handleCdb(header: GortProtocol.makeDataInRequest(cdb: lunCdb, expectedDataLength: 256), payload: Data()))
        let luns = try ESAModePageCodec.parseLUNInfo(Data(lunResp[47...]))
        #expect(luns.isEmpty)
    }
}
