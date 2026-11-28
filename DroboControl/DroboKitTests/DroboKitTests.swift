//
//  DroboKitTests.swift
//  DroboKitTests
//
//  Byte-for-byte conformance tests against DDService64d Ghidra decompilation
//  and analysis/esacipher.py + safety-gate verification.
//

import Foundation
import Testing
@testable import DroboKit

private func hex(_ bytes: [UInt8]) -> String {
    bytes.map { String(format: "%02x", $0) }.joined()
}

private func hex(_ data: Data) -> String {
    hex(Array(data))
}

struct DroboKitConformanceTests {

    @Test("XOR LCG cipher matches DDService64d simpleEncryptDecryptData @ 0x10004b3da")
    func cipherExactVectorAndSymmetry() {
        let plain = Array("iq.20100-001".utf8)
        let enc = ESACipher.xor(plain)
        // Exact vector from analysis/iscsi_protocol_ref.md §2:
        #expect(enc == [0x2a, 0xb7, 0x43, 0xda, 0x17, 0x6b, 0xc1, 0xac, 0x66, 0x1e, 0x85, 0xa1])
        #expect(ESACipher.xor(enc) == plain)
    }

    @Test("CDB builders match ModeSense / ModeSelect / 0xea Sysop byte-for-byte")
    func cdbBuildersExactHex() {
        #expect(hex(ESACDB.modeSelect10(subPage: 0x12, payloadLength: 0x208)) == "55013a12000000020800")
        #expect(hex(ESACDB.modeSense10(subPage: 0x12, allocationLength: 0x200)) == "5a083a12000000020000")
        #expect(hex(ESACDB.systemOperation(opcode: 0x0d, sequence: 1, length: 0, isDataIn: false)) == "ea10000d010021000000")
        #expect(hex(ESACDB.systemOperation(opcode: 0x21, sequence: 4, length: 2, isDataIn: true)) == "ea108021040021000200")
    }

    @Test("GORTMGMT 47-byte TCP framing matches ESAMgmtServer & NETSCSISession")
    func gortFramingExactLayout() throws {
        let login = GortProtocol.makeLoginRequest(clientID: "mac1.0000000042")
        #expect(login.count == 47 + 16) // 15 chars + NUL
        #expect(String(decoding: login[0..<8], as: UTF8.self) == "GORTMGMT")
        #expect(login[8] == 0x00 && login[9] == 0x01)
        #expect(login[0x12] == 16 && login[0x16] == 16) // BE32(16) low byte at +3

        let cdb = ESACDB.modeSense10(subPage: 0x09, allocationLength: 0x28)
        let dataIn = GortProtocol.makeDataInRequest(cdb: cdb, expectedDataLength: 0x28, maxSenseLength: 0x20)
        #expect(dataIn.count == 47)
        #expect(dataIn[8] == 0x03 && dataIn[9] == 0x01 && dataIn[12] == 0x02)
        #expect(Array(dataIn[0x1f..<(0x1f + 10)]) == cdb)

        // Simulated 47-byte response header: opcode 0x80, status 0, total 0x38, sense 0x10 -> dataLength 0x28
        var rawResp = [UInt8](repeating: 0, count: 47)
        rawResp.replaceSubrange(0..<8, with: Array("GORTMGMT".utf8))
        rawResp[8] = 0x80
        rawResp[9] = 0x01
        rawResp[10] = 0x00
        rawResp[0x12] = 0x38
        rawResp[0x1e] = 0x10
        let parsed = try GortProtocol.parseLoginResponse(Data(rawResp))
        #expect(parsed.totalTransferLength == 0x38)
        #expect(parsed.senseLength == 0x10)
        #expect(parsed.dataLength == 0x28)
    }

    @Test("Mode page codecs round-trip Admin, CHAP, LUNMapping, LUNInfo, and SystemSettings")
    func modePageRoundTrips() throws {
        let admin = ESAModePageCodec.generateISCSIAdmin(fieldA: "iq2010", fieldB: "initiatorA")
        #expect(admin.count == 0x208)
        let parsedAdmin = try ESAModePageCodec.parseISCSIAdmin(admin)
        #expect(parsedAdmin.fieldA == "iq2010" && parsedAdmin.fieldB == "initiatorA")

        let chap = ESAModePageCodec.generateSetCHAP(secret: "secret123", flag: 1)
        let parsedChap = try ESAModePageCodec.parseSetCHAP(chap)
        #expect(parsedChap.secret == "secret123" && parsedChap.flag == 1)

        let lmap = ESAModePageCodec.generateLUNMapping(lunID: 5, index: 0x1234, name: "VolA")
        let parsedMap = try ESAModePageCodec.parseLUNMapping(lmap)
        #expect(parsedMap.lunID == 5 && parsedMap.index == 0x1234 && parsedMap.name == "VolA")

        let sys = ESAModePageCodec.generateSystemSettings(timestamp: 1_700_000_000, gmtOffsetMinutes: -480, name: "My-B810i")
        // Also test automatic stripping of the 8-byte SCSI MODE SENSE(10) parameter header:
        let withSenseHdr = Data([0, 0x30, 0, 0, 0, 0, 0, 0]) + sys
        let parsedSys = try ESAModePageCodec.parseSystemSettings(withSenseHdr)
        #expect(parsedSys.deviceTimestamp == 1_700_000_000)
        #expect(parsedSys.gmtOffsetMinutes == -480)
        #expect(parsedSys.name == "My-B810i")
    }

    @Test("Simulated B810i exercises full pollSnapshot pipeline & Read-Only Safe Mode gate")
    func simulatorPollAndReadOnlySafetyGate() async throws {
        let sim = SimulatedB810iTransport(scenario: .driveFailedCritical, readOnlyLocked: true)
        let client = DroboClient(transport: sim)

        let snap = try await client.pollSnapshot()
        #expect(snap.serialNumber == "DRB162801A00429")
        #expect(snap.settings.name == "Studio-B810i")
        #expect(snap.bays.count == 8)
        #expect(snap.bays[4].led == .redFlash)
        #expect(snap.bays[6].diskKind == .ssd)
        #expect(snap.status.severity == .critical)
        #expect(snap.volumes.count == 2)
        #expect(snap.options2.port1MTU == 9000)

        // Any mutating command MUST be rejected while readOnlyLocked == true:
        await #expect(throws: ESAError.writeBlockedInReadOnlyMode(operation: "Set LED Brightness")) {
            try await client.setDimLevel(3)
        }

        // Unlocking allows non-destructive settings writes:
        await sim.setReadOnlyLocked(false)
        try await client.setDimLevel(3)
        let updated = try await client.pollSnapshot()
        #expect(updated.ledDimLevel == 3)
    }
}
