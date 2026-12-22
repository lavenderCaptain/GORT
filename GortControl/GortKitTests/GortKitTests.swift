//
//  GortKitTests.swift
//  GortKitTests
//
//  Byte-for-byte conformance tests against DDService64d Ghidra decompilation
//  and analysis/esacipher.py + safety-gate verification.
//

import Foundation
import Testing
@testable import GortKit

private func hex(_ bytes: [UInt8]) -> String {
    bytes.map { String(format: "%02x", $0) }.joined()
}

private func hex(_ data: Data) -> String {
    hex(Array(data))
}

struct GortKitConformanceTests {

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

        let chap = ESAModePageCodec.generateSetCHAP(lunID: 2, secret: "secret123")
        let parsedChap = try ESAModePageCodec.parseSetCHAP(chap)
        #expect(parsedChap.secret == "secret123" && parsedChap.flag == 2)

        let si = ESAModePageCodec.generateSetSingleInitiator(lunID: 4, enforce: true)
        let parsedSI = try ESAModePageCodec.parseSetSingleInitiator(si)
        #expect(parsedSI.count == 1 && parsedSI[0].lunID == 4 && parsedSI[0].enforce == true)
        var badVersionSI = Array(si)
        badVersionSI[4] = 0x02
        #expect(throws: ESAError.self) {
            _ = try ESAModePageCodec.parseSetSingleInitiator(Data(badVersionSI))
        }
        #expect(throws: ESAError.self) {
            _ = try ESAModePageCodec.parseSetSingleInitiator(Data(si.prefix(6)))
        }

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

    @Test("ESADimScale matches the OEM kDimmingInfo table (Dashboard GeneralSettingsPresenter)")
    func dimScaleMatchesOEMTable() {
        // Raw values decoded from the Dashboard's kDimmingInfo[10] static
        // table: position i → raw. Verified against a live B810i whose bezel
        // is at position 7 and reports raw 15.
        let expectedRaw: [UInt16] = [1, 2, 5, 7, 9, 11, 15, 25, 40, 59]
        for pos in 1...10 {
            #expect(ESADimScale.raw(forPosition: UInt16(pos)) == expectedRaw[pos - 1])
            #expect(ESADimScale.position(forRaw: expectedRaw[pos - 1]) == UInt16(pos))
        }
        // Live-unit vector: raw 15 must map to position 7.
        #expect(ESADimScale.position(forRaw: 15) == 7)
        // Out-of-table raw values snap to the nearest position, no crash.
        #expect(ESADimScale.position(forRaw: 0) == 1)
        #expect(ESADimScale.position(forRaw: 65535) == 10)
        #expect(ESADimScale.position(forRaw: 12) == 6) // between 11 and 15 → 11
    }

    @Test("resizeLUNs sysop 0x0f: CDB + 4-byte BE32 TiB payload match ESASCSISession::resizeLUNS @ 0x1000a7f78")
    func resizeLUNsWireFormat() async throws {
        let cdb = ESACDB.systemOperation(
            opcode: ESASysOp.resizeLUNs.rawValue,
            sequence: 7,
            length: 4,
            isDataIn: false
        )
        // 0xea vendor op, cdb[2] data-out (no 0x80), opcode 0x0f, seq 7, BE16 length 4.
        #expect(cdb.count == 10)
        #expect(cdb[0] == 0xea && cdb[1] == 0x10)
        #expect(cdb[2] == 0x00)
        #expect(cdb[3] == 0x0f)
        #expect(cdb[4] == 7)
        #expect(Array(cdb[7...8]) == [0x00, 0x04])

        // Payload: new uniform LUN size in TiB as BE32 (OEM FormatLUN "LunSize" unit).
        let sim = SimulatedB810iTransport(scenario: .healthy, readOnlyLocked: false)
        let client = GortClient(transport: sim)
        let before = try await client.pollSnapshot()
        #expect(Set(before.volumes.map { $0.maxCapacityBytes }).count > 1) // mixed sizes

        try await client.resizeLUNs(newSizeInTiB: 17)
        // Wait twice or check cleanly: on FW 2.0.1 resizeLUNs is destructive
        // (wipes all volumes, sets maxLUNSize, leaves disk pack unformatted).
        let after = try await client.pollSnapshot()
        let after2 = try await client.pollSnapshot()
        let tiB17: UInt64 = 17 << 40
        #expect(after.configuration.maxLUNSize == 0) // 0x01 reports 0 while unformatted
        #expect(await sim.maxLUNSize == tiB17)
        #expect(after.capacity.totalProtected == 0)
        #expect(after2.volumes.isEmpty)
    }

    @Test("Options2: dual-disk is FeatureStates bit 0; mask round-trip preserves other bits")
    func options2DualDiskBit0() throws {
        // Live B810i feature mask 0x17 (dual-disk enabled) → bit 0 set.
        let liveMask = ESAOptions2Page(featureStatesMask: 0x17)
        #expect(liveMask.dualDiskRedundancy == true)
        #expect(ESAOptions2Page(featureStatesMask: 0x16).dualDiskRedundancy == false)

        // Toggling dual-disk must flip bit 0 only and preserve the rest.
        var mask = liveMask.featureStatesMask
        mask = mask | 0x1                          // enable
        #expect(mask == 0x17)
        mask = ESAOptions2Page(featureStatesMask: 0x16).featureStatesMask | 0x1
        #expect(mask == 0x17)
        mask = 0x17 & ~0x1                         // disable
        #expect(mask == 0x16)
    }

    @Test("Simulated B810i exercises full pollSnapshot pipeline & Read-Only Safe Mode gate")
    func simulatorPollAndReadOnlySafetyGate() async throws {
        let sim = SimulatedB810iTransport(scenario: .driveFailedCritical, readOnlyLocked: true)
        let client = GortClient(transport: sim)

        let snap = try await client.pollSnapshot()
        #expect(snap.serialNumber == "DRB162801A00429")
        #expect(snap.settings.name == "Studio-B810i")
        #expect(snap.bays.count == 8)
        #expect(snap.bays[4].led == .redFlash)
        #expect(snap.bays[6].diskKind == .ssd)
        #expect(snap.status.severity == .critical)
        #expect(snap.volumes.count == 2)
        // FW 2.0.1 zeros network fields [0x0e..0x29] on 0x31; live network lives in 0x32.
        #expect(snap.options2.port1IPAddress == "0.0.0.0")
        #expect(snap.options2.port1MTU == 0)
        #expect(snap.networkInterfaces.first?.mtu == 9000)
        // FeatureStates bit 0 = dual-disk redundancy (sim sends mask 0x1).
        #expect(snap.options2.dualDiskRedundancy == true)
        // Sim's raw dim value 15 must surface as OEM position 7/10.
        #expect(snap.ledDimLevel == 15)
        #expect(snap.ledDimPosition == 7)

        // Any mutating command MUST be rejected while readOnlyLocked == true:
        await #expect(throws: ESAError.writeBlockedInReadOnlyMode(operation: "Set LED Brightness")) {
            try await client.setDimLevel(3)
        }

        // Unlocking allows non-destructive settings writes. setDimLevel takes
        // the OEM 1–10 slider position and converts it to the raw wire value
        // (position 3 → raw 5 per ESADimScale).
        await sim.setReadOnlyLocked(false)
        try await client.setDimLevel(3)
        let updated = try await client.pollSnapshot()
        #expect(updated.ledDimLevel == 5)
        #expect(updated.ledDimPosition == 3)
        #expect(updated.networkInterfaces.first?.mtu == 9000)

        // 0xea 0x22 User Event Log fetch + parser round-trip
        let rawLog = try await client.fetchUserEventLog()
        let parsedLog = UserEventLogParser.parse(rawLog)
        #expect(parsedLog.software == "2.0.1")
        #expect(parsedLog.declaredNumRecords == 4)
        #expect(parsedLog.records.count == 4)
        #expect(parsedLog.records[0].code == 500)
        #expect(parsedLog.records[0].message.contains("Media Vault"))
    }

    @Test("0x32 network interfaces parser reads MTUSize at +0x1c (not +0x18 DNS2)")
    func networkInterfacesMTUOffset() throws {
        var page = [UInt8](repeating: 0, count: 0x148)
        page[0] = 0x7a
        page[1] = 0x32
        Wire.putBE16(&page, 2, 0x144)
        Wire.putBE32(&page, 4, 1)
        let base = 0x08
        Wire.putBE32(&page, base + 0x00, 3)            // flags
        Wire.putBE32(&page, base + 0x04, 1)            // portIdx
        Wire.putBE32(&page, base + 0x08, 0xC0A8_0203)  // 192.168.2.3
        Wire.putBE32(&page, base + 0x0c, 0xFFFF_FF00)  // 255.255.255.0
        Wire.putBE32(&page, base + 0x10, 0xC0A8_0201)  // 192.168.2.1
        Wire.putBE32(&page, base + 0x14, 0x0808_0808)  // DNS1 (must not leak into MTU)
        Wire.putBE32(&page, base + 0x18, 0x0000_0000)  // DNS2 = 0 (real B810i)
        Wire.putBE32(&page, base + 0x1c, 9000)         // MTUSize at +0x1c
        let label = Array("eth0".utf8)
        page.replaceSubrange((base + 0x20)..<(base + 0x20 + label.count), with: label)

        let parsed = try ESAModePageCodec.parseNetworkInterfaces(Data(page))
        #expect(parsed[0].ipAddress == "192.168.2.3")
        #expect(parsed[0].subnetMask == "255.255.255.0")
        #expect(parsed[0].gateway == "192.168.2.1")
        #expect(parsed[0].mtu == 9000)
        #expect(parsed[0].macOrName == "eth0")
    }

    @Test("UserEventLogParser strips NUL/EOT and parses legacy + real B810i formatted records")
    func userEventLogParserHandlesLiveFormat() {
        let legacyRaw = "Generated on: 2026-12-12 20:00:00\r\nSoftware: 2.0.1\r\nNumRecords: 2\r\n2026-12-12 10:00:00 : 500 : Drive bay 2 healthy\r\n2026-12-12 11:00:00 : 620 : Rebuild completed\u{0004}\0"
        let legacy = UserEventLogParser.parse(legacyRaw)
        #expect(legacy.generatedOn == "2026-12-12 20:00:00")
        #expect(legacy.software == "2.0.1")
        #expect(legacy.declaredNumRecords == 2)
        #expect(legacy.records.count == 2)
        #expect(legacy.records[0].timestamp == "2026-12-12 10:00:00")
        #expect(legacy.records[0].displayTimestamp == "2026-12-12 10:00:00 AM")
        #expect(legacy.records[0].code == 500)
        #expect(legacy.records[0].severity == .yellow)
        #expect(legacy.records[0].message == "Drive bay 2 healthy")
        #expect(legacy.records[1].code == 620)
        #expect(legacy.records[1].message == "Rebuild completed")

        let realRaw = """
        GORT Event Log Generated on Wed Dec 16 20:15:49 2026
        =====================================
        EventLog CREATED with s/w version : 10.43.116331(2.0.1) with disk pack version : 1/8
        =====================================
        Num records: 8
        Sun Jun 15 10:58:13 2025: 100:VERSION="2.0.1"
        Wed Dec 16 09:47:34 2026: 125:FREE_PERC="54.34",FREE_SPACE="35.40TiB",UPTIME="18Days:6Mins",USED_PERC="45.66",USED_SPACE="29.75TiB"
        Wed Dec 16 09:47:35 2026: 125:FREE_PERC="55.33",FREE_SPACE="36.11TiB",UPTIME="1Days:9Secs",USED_PERC="44.67",USED_SPACE="29.11TiB"
        Wed Dec 16 09:47:36 2026: 222:CAPACITY="10.91TiB",SERIAL_NUMBER="5PG4KA9F",SLOT_NUMBER="7"
        Wed Dec 16 09:48:00 2026: 201:SLOT_NUMBER="3"
        Wed Dec 16 09:49:00 2026: 229:SERIAL_NUMBER="ZA29X110",SLOT_NUMBER="3"
        Wed Dec 16 09:50:00 2026: 654:
        Wed Dec 16 09:51:00 2026: 670:
        =====================================
        GORT Event Log Generated on Wed Dec 16 20:15:49 2026
        """
        let realLog = UserEventLogParser.parse(realRaw)
        #expect(realLog.generatedOn == "Wed Dec 16 20:15:49 2026")
        #expect(realLog.software == "10.43.116331(2.0.1) with disk pack version : 1/8")
        #expect(realLog.declaredNumRecords == 8)
        #expect(realLog.records.count == 8)

        #expect(realLog.records[0].displayTimestamp == "2025-06-15 10:58:13 AM")
        #expect(realLog.records[0].severity == .green)
        #expect(realLog.records[0].message == "The storage array has been powered on. Firmware version: 2.0.1")

        #expect(realLog.records[1].displayTimestamp == "2026-12-16 09:47:34 AM")
        #expect(realLog.records[1].severity == .green)
        #expect(realLog.records[1].message == "Uptime: 18 days, 6 mins, Free Space: 35.40 TiB (54.34%), Used Space: 29.75 TiB (45.66%)")

        #expect(realLog.records[2].message == "Uptime: 1 day, 9 secs, Free Space: 36.11 TiB (55.33%), Used Space: 29.11 TiB (44.67%)")

        #expect(realLog.records[3].severity == .green)
        #expect(realLog.records[3].message == "Bay 7 contains serial number: 5PG4KA9F, capacity: 10.91 TiB")

        #expect(realLog.records[4].severity == .yellow)
        #expect(realLog.records[4].message == "Drive removed from bay 3.")

        #expect(realLog.records[5].severity == .red)
        #expect(realLog.records[5].message == "Drive in bay 3 with serial number ZA29X110 has failed.")

        #expect(realLog.records[6].severity == .green)
        #expect(realLog.records[6].message == "Dual disk redundancy enabled.")

        #expect(realLog.records[7].severity == .yellow)
        #expect(realLog.records[7].message == "Data protection started.")
    }

    @Test("GortClient preserves cached volumes across transient 0x83/0x04 errors on later polls")
    func clientPreservesVolumesAcrossTransientErrors() async throws {
        actor FlakyTransport: GortTransport {
            let backing = SimulatedB810iTransport(scenario: .healthy, readOnlyLocked: true)
            var failLunCalls = false

            var hostDescription: String { "flaky-sim" }
            var isReadOnlyLocked: Bool { true }
            func setReadOnlyLocked(_ locked: Bool) {}
            func setFailLunCalls(_ fail: Bool) { failLunCalls = fail }
            func connect() async throws {}
            func disconnect() async {}

            func dataIn(cdb: [UInt8], expectedLength: UInt32) async throws -> Data {
                if failLunCalls {
                    if cdb.first == 0xea && cdb.count > 3 && cdb[3] == ESASysOp.getLUNsInfoEx2.rawValue {
                        throw ESAError.networkError("Simulated 0x83 timeout")
                    }
                    if cdb.first == 0x5a && cdb.count > 3 && cdb[3] == ESASubPage.lunInfo.rawValue {
                        throw ESAError.networkError("Simulated 0x04 timeout")
                    }
                }
                return try await backing.dataIn(cdb: cdb, expectedLength: expectedLength)
            }

            func dataOut(cdb: [UInt8], payload: Data, operationName: String) async throws {
                throw ESAError.writeBlockedInReadOnlyMode(operation: operationName)
            }
        }

        let flaky = FlakyTransport()
        let client = GortClient(transport: flaky)

        // Poll 1: clean poll populates volumes
        let first = try await client.pollSnapshot()
        #expect(first.volumes.count == 2)

        // Poll 2: both 0x83 and 0x04 fail transiently — volumes must NOT disappear
        await flaky.setFailLunCalls(true)
        let second = try await client.pollSnapshot()
        #expect(second.volumes.count == 2)
        #expect(await client.lastLUNInfoEx2Error != nil)
    }

    /// Regression for the “iSCSI list disappears a few seconds after connecting” report:
    /// the app reuses a single connection for its 10 s polling loop, so repeating
    /// `pollSnapshot()` on the *same* client must keep returning both simulated LUNs.
    @Test("Repeated snapshot polls on one connection keep the volume list stable")
    func clientKeepsVolumesAcrossRepeatedPolls() async throws {
        let transport = SimulatedB810iTransport(scenario: .healthy, readOnlyLocked: true)
        let client = GortClient(transport: transport)

        for poll in 0..<5 {
            let snap = try await client.pollSnapshot()
            #expect(snap.volumes.count == 2, "poll \(poll) lost volumes")
            #expect(snap.volumes.map(\.lunID) == [0, 1], "poll \(poll) LUN ids changed")
        }
    }

    /// Regression for the live-device reports (blank LUN list / missing pool makeup
    /// after connect): `pollSnapshot()` previously used bare `try` per page, so one
    /// hiccupping ancillary page (firmware 0x08, capacity 0x02, slot pages 0x35/0x03)
    /// aborted the whole snapshot. Polling must now degrade per-page — falling back
    /// to the last good values — and still return volumes, bays, and capacity.
    @Test("GortClient poll survives individual core-page failures (partial success)")
    func clientPollSurvivesCorePageFailures() async throws {
        actor PageFlakyTransport: GortTransport {
            let backing = SimulatedB810iTransport(scenario: .healthy, readOnlyLocked: true)
            var failCorePages = false

            var hostDescription: String { "page-flaky-sim" }
            var isReadOnlyLocked: Bool { true }
            func setReadOnlyLocked(_ locked: Bool) {}
            func setFailCorePages(_ fail: Bool) { failCorePages = fail }
            func connect() async throws {}
            func disconnect() async {}

            func dataIn(cdb: [UInt8], expectedLength: UInt32) async throws -> Data {
                if failCorePages, cdb.first == 0x5a, cdb.count > 3 {
                    // Fail firmware (0x08), capacity (0x02), and both slot pages.
                    let failing: Set<UInt8> = [
                        ESASubPage.firmwareInfo.rawValue,
                        ESASubPage.capacityInfo.rawValue,
                        ESASubPage.slotInfo2.rawValue,
                        ESASubPage.slotInfo.rawValue
                    ]
                    if failing.contains(cdb[3]) {
                        throw ESAError.networkError("Simulated page 0x\(String(format: "%02x", cdb[3])) timeout")
                    }
                }
                return try await backing.dataIn(cdb: cdb, expectedLength: expectedLength)
            }

            func dataOut(cdb: [UInt8], payload: Data, operationName: String) async throws {
                throw ESAError.writeBlockedInReadOnlyMode(operation: operationName)
            }
        }

        let flaky = PageFlakyTransport()
        let client = GortClient(transport: flaky)

        let first = try await client.pollSnapshot()
        #expect(first.volumes.count == 2)
        #expect(first.bays.count == 8)
        #expect(first.capacity.totalProtected == 40_000_000_000_000)

        await flaky.setFailCorePages(true)
        let second = try await client.pollSnapshot()
        #expect(second.volumes.count == 2, "core-page failures must not blank the LUN list")
        #expect(second.bays.count == 8, "slot-page failures must keep last known bays")
        #expect(second.capacity.totalProtected == first.capacity.totalProtected,
                "capacity failure must keep last known pool numbers")
        #expect(second.firmware.displayVersion == first.firmware.displayVersion)
        #expect(await client.lastPollPageError != nil)
    }

    /// Regression for “the list shows for a few seconds, then all disappear leaving
    /// just LUN 0”: the 0x83 pager start must travel in CDB[4] (per OEM
    /// `sendSystemOperation` @ 0x1000a38b8), not CDB[9]. This client previously
    /// put its ever-increasing sequence number in CDB[4], so poll 1 (sequence
    /// 2,3,4…) accidentally enumerated the table while later polls paged from
    /// beyond the last LUN and got an empty final batch — collapsing the merged
    /// list to the 0x04-only LUN 0. The fake below mimics the firmware: it reads
    /// the start from CDB[4] and serves batches of 2 over LUNs 0…,1,2.
    @Test("Repeated polls keep the full LUN list (0x83 pager start in CDB[4])")
    func clientRepeatedPollsKeepLUNList() async throws {
        actor PagedEx2Transport: GortTransport {
            let backing = SimulatedB810iTransport(scenario: .healthy, readOnlyLocked: true)

            var hostDescription: String { "paged-ex2-sim" }
            var isReadOnlyLocked: Bool { true }
            func setReadOnlyLocked(_ locked: Bool) {}
            func connect() async throws {}
            func disconnect() async {}

            func dataIn(cdb: [UInt8], expectedLength: UInt32) async throws -> Data {
                if cdb.first == 0xea, cdb.count > 9, cdb[3] == ESASysOp.getLUNsInfoEx2.rawValue {
                    let start = cdb[4]
                    let all: [(lunID: UInt8, uniqueID: UInt16, iqn: String, name: String, maxBytes: UInt64?, usedBytes: UInt64?)] = [
                        (0, 1001, "iqn.2026-11.com.gortcontrol:b810i.fake.id0", "Alpha", 2_000_000_000_000, nil),
                        (1, 1002, "iqn.2026-11.com.gortcontrol:b810i.fake.id1", "Beta", 4_000_000_000_000, nil),
                        (2, 1003, "iqn.2026-11.com.gortcontrol:b810i.fake.id2", "Gamma", 8_000_000_000_000, nil)
                    ]
                    let eligible = all.filter { $0.lunID >= start }
                    let slice = Array(eligible.prefix(2))
                    let final: UInt8 = eligible.count <= slice.count ? 1 : 0
                    // The pager start must ride in CDB[4] with the OEM constant 1 in CDB[9].
                    #expect(cdb[9] == 1)
                    return ESAModePageCodec.generateLUNInfoEx2Batch(
                        records: slice, version: 1, moreFlag: final)
                }
                return try await backing.dataIn(cdb: cdb, expectedLength: expectedLength)
            }

            func dataOut(cdb: [UInt8], payload: Data, operationName: String) async throws {
                throw ESAError.writeBlockedInReadOnlyMode(operation: operationName)
            }
        }

        let client = GortClient(transport: PagedEx2Transport())
        for poll in 0..<3 {
            let snap = try await client.pollSnapshot()
            #expect(snap.volumes.map(\.lunID) == [0, 1, 2],
                    "poll \(poll) lost LUNs: got \(snap.volumes.map(\.lunID))")
            // ex2 capacities are authoritative: the backing sim's 0x04 page
            // reports pool-sized numbers for LUN 0 (16 TB max / 8 TB used) and
            // must NOT leak into the ex2 LUN 0 descriptor (2 TB, used unknown).
            #expect(snap.volumes[0].maxCapacityBytes == 2_000_000_000_000)
            #expect(snap.volumes[0].usedCapacityBytes == 0)
            #expect(snap.volumes[2].maxCapacityBytes == 8_000_000_000_000)
        }
    }

    /// OEM B810i shutdown (`ESAMPDevice::shutdownESA` @ 0x10008c74c) is sysop
    /// 0x17 (power off) followed by 0x0d (standby) — not standby alone.
    @Test("GortClient.shutdown sends power-off (0x17) then standby (0x0d)")
    func clientShutdownSequence() async throws {
        actor RecordingTransport: GortTransport {
            let backing = SimulatedB810iTransport(scenario: .healthy, readOnlyLocked: false)
            var sentSysops: [UInt8] = []
            var hostDescription: String { "recording-sim" }
            var isReadOnlyLocked: Bool { false }
            func setReadOnlyLocked(_ locked: Bool) {}
            func connect() async throws {}
            func disconnect() async {}
            func dataIn(cdb: [UInt8], expectedLength: UInt32) async throws -> Data {
                try await backing.dataIn(cdb: cdb, expectedLength: expectedLength)
            }
            func dataOut(cdb: [UInt8], payload: Data, operationName: String) async throws {
                if cdb.first == 0xea, cdb.count > 3 { sentSysops.append(cdb[3]) }
                try await backing.dataOut(cdb: cdb, payload: payload, operationName: operationName)
            }
            func sysops() -> [UInt8] { sentSysops }
        }

        let transport = RecordingTransport()
        let client = GortClient(transport: transport)
        try await client.shutdown()
        #expect(await transport.sysops() == [ESASysOp.powerOffESA.rawValue, ESASysOp.standbyESA.rawValue])
    }

    /// A poll that completes *successfully* but reports zero LUNs must not immediately
    /// wipe the cached list (e.g. the target briefly returning a zero-length page while
    /// restarting). The empty result is only accepted once it repeats on consecutive polls,
    /// so genuinely deleting every LUN still clears the UI within two cycles.
    @Test("A single clean empty LUN poll is ignored; a repeated one is accepted")
    func clientToleratesOneCleanEmptyPoll() async throws {
        /// Wraps the healthy simulator and can return *successful* empty LUN responses.
        actor EmptyLunTransport: GortTransport {
            let backing = SimulatedB810iTransport(scenario: .healthy, readOnlyLocked: true)
            var emptyLunCalls = false

            var hostDescription: String { "empty-lun-sim" }
            var isReadOnlyLocked: Bool { true }
            func setReadOnlyLocked(_ locked: Bool) {}
            func setEmptyLunCalls(_ empty: Bool) { emptyLunCalls = empty }
            func connect() async throws {}
            func disconnect() async {}

            func dataIn(cdb: [UInt8], expectedLength: UInt32) async throws -> Data {
                if emptyLunCalls {
                    // 0x83 getLUNsInfoEx2: single final batch, version 2, zero records.
                    if cdb.first == 0xea, cdb.count > 3,
                       cdb[3] == ESASysOp.getLUNsInfoEx2.rawValue {
                        return Data([0x02, 0x00, 0x01])
                    }
                    // 0x5a MODE SENSE 0x04: valid page header declaring zero LUNs.
                    if cdb.first == 0x5a, cdb.count > 3,
                       cdb[3] == ESASubPage.lunInfo.rawValue {
                        var page = [UInt8](repeating: 0, count: 0x135)
                        page[0] = 0x3a
                        page[1] = 0x04
                        page[4] = 0x00
                        return Data(page)
                    }
                }
                return try await backing.dataIn(cdb: cdb, expectedLength: expectedLength)
            }

            func dataOut(cdb: [UInt8], payload: Data, operationName: String) async throws {
                throw ESAError.writeBlockedInReadOnlyMode(operation: operationName)
            }
        }

        let transport = EmptyLunTransport()
        let client = GortClient(transport: transport)

        #expect(try await client.pollSnapshot().volumes.count == 2)

        // First clean empty poll: cache must be retained.
        await transport.setEmptyLunCalls(true)
        let firstEmpty = try await client.pollSnapshot()
        #expect(firstEmpty.volumes.count == 2, "single empty poll wiped the list")

        // Second consecutive clean empty poll: this is treated as a genuine empty state.
        let secondEmpty = try await client.pollSnapshot()
        #expect(secondEmpty.volumes.isEmpty, "repeated empty polls should be accepted")
    }

    @Test("addVolume(.fat32) executes 0xea 0x20 -> 0xea 0x12 -> 0xea 0x83 -> 0x55 0x0b -> 0xea 0x10 -> 0x55 0x0d")
    func addVolumeWirePipeline() async throws {
        actor WireSpyTransport: GortTransport {
            let backing = SimulatedB810iTransport(scenario: .healthy, readOnlyLocked: false)
            var ops: [String] = []
            var hostDescription: String { "spy-sim" }
            var isReadOnlyLocked: Bool { false }
            func setReadOnlyLocked(_ locked: Bool) {}
            func connect() async throws {}
            func disconnect() async {}
            func dataIn(cdb: [UInt8], expectedLength: UInt32) async throws -> Data {
                if cdb.count >= 4 {
                    ops.append(String(format: "IN:%02x:%02x", cdb[0], cdb[3]))
                }
                return try await backing.dataIn(cdb: cdb, expectedLength: expectedLength)
            }
            func dataOut(cdb: [UInt8], payload: Data, operationName: String) async throws {
                if cdb.count >= 4 {
                    ops.append(String(format: "OUT:%02x:%02x", cdb[0], cdb[3]))
                }
                try await backing.dataOut(cdb: cdb, payload: payload, operationName: operationName)
            }
            func recordedOps() -> [String] { ops }
        }

        let spy = WireSpyTransport()
        let client = GortClient(transport: spy)
        let lun = try await client.addVolume(name: "Scratch", maxCapacityBytes: 4_000_000_000_000, format: .fat32)
        #expect(lun == 2)
        #expect(await spy.recordedOps() == [
            "IN:ea:20",
            "OUT:ea:12",
            "IN:ea:83",
            "OUT:55:0b",
            "OUT:ea:10",
            "OUT:55:0d",
        ])

        let snap = try await client.pollSnapshot()
        let created = snap.volumes.first { $0.lunID == 2 }
        #expect(created != nil)
        #expect(created?.name == "Scratch")
        #expect(created?.partitionFormat == .fat32)
        #expect(created?.maxCapacityBytes == 4_000_000_000_000)
        #expect(created?.singleInitiator == true)

        // Default (.unformatted) executes 0xea 0x20 -> 0xea 0x12 -> 0xea 0x83 -> 0x55 0x0b (no 0xea 0x10 / 0x55 0x0d)
        let spyUnfmt = WireSpyTransport()
        let clientUnfmt = GortClient(transport: spyUnfmt)
        let lunUnfmt = try await clientUnfmt.addVolume(maxCapacityBytes: 4_000_000_000_000)
        #expect(lunUnfmt == 2)
        #expect(await spyUnfmt.recordedOps() == [
            "IN:ea:20",
            "OUT:ea:12",
            "IN:ea:83",
            "OUT:55:0b",
        ])
        let snapUnfmt = try await clientUnfmt.pollSnapshot()
        let createdUnfmt = snapUnfmt.volumes.first { $0.lunID == 2 }
        #expect(createdUnfmt?.name == "")
        #expect(createdUnfmt?.partitionFormat == .unformatted)
        #expect(createdUnfmt?.singleInitiator == true)

        // Explicit multi-host opt-in sets singleInitiator = false via 0x55 0x0b
        let spyMulti = WireSpyTransport()
        let clientMulti = GortClient(transport: spyMulti)
        let lunMulti = try await clientMulti.addVolume(maxCapacityBytes: 4_000_000_000_000, singleInitiator: false)
        #expect(lunMulti == 2)
        let snapMulti = try await clientMulti.pollSnapshot()
        #expect(snapMulti.volumes.first { $0.lunID == 2 }?.singleInitiator == false)
    }

    @Test("deleteVolume sends 0xea 0x13 with [be16(uniqueID), lunID, 0]")
    func deleteVolumeWirePipeline() async throws {
        actor DeleteSpyTransport: GortTransport {
            let backing = SimulatedB810iTransport(scenario: .healthy, readOnlyLocked: false)
            var lastDeleteCDB: [UInt8] = []
            var lastDeletePayload: [UInt8] = []
            var hostDescription: String { "del-sim" }
            var isReadOnlyLocked: Bool { false }
            func setReadOnlyLocked(_ locked: Bool) {}
            func connect() async throws {}
            func disconnect() async {}
            func dataIn(cdb: [UInt8], expectedLength: UInt32) async throws -> Data {
                try await backing.dataIn(cdb: cdb, expectedLength: expectedLength)
            }
            func dataOut(cdb: [UInt8], payload: Data, operationName: String) async throws {
                if cdb.first == 0xea, cdb.count >= 4, cdb[3] == ESASysOp.deleteLUN.rawValue {
                    lastDeleteCDB = cdb
                    lastDeletePayload = Array(payload)
                }
                try await backing.dataOut(cdb: cdb, payload: payload, operationName: operationName)
            }
            func captured() -> ([UInt8], [UInt8]) { (lastDeleteCDB, lastDeletePayload) }
        }

        let spy = DeleteSpyTransport()
        let client = GortClient(transport: spy)
        try await client.deleteVolume(1, uniqueID: 1002)
        let (cdb, payload) = await spy.captured()
        #expect(cdb.count >= 4 && cdb[0] == 0xea && cdb[3] == 0x13)
        #expect(payload == [0x03, 0xea, 0x01, 0x00]) // 1002 = 0x03ea, lunID = 1

        let snap = try await client.pollSnapshot()
        #expect(snap.volumes.map(\.lunID) == [0])
    }

    @Test("updateNetworkInterfaces writes 0x55 0x32 with MTU clamping while 0x31 stays zeroed")
    func updateNetworkInterfacesVia32() async throws {
        let sim = SimulatedB810iTransport(scenario: .healthy, readOnlyLocked: false)
        let client = GortClient(transport: sim)

        let updated = [
            ESANetworkInterfaceInfo(
                id: 0,
                ipAddress: "10.0.1.50",
                subnetMask: "255.255.255.0",
                gateway: "10.0.1.1",
                mtu: 12000, // clamps to 9000
                macOrName: "Port 1"
            ),
            ESANetworkInterfaceInfo(
                id: 1,
                ipAddress: "10.0.2.50",
                subnetMask: "255.255.255.0",
                gateway: "0.0.0.0",
                mtu: 500, // clamps to 1500
                macOrName: "Port 2"
            )
        ]
        try await client.updateNetworkInterfaces(updated)
        let snap = try await client.pollSnapshot()
        #expect(snap.networkInterfaces[0].ipAddress == "10.0.1.50")
        #expect(snap.networkInterfaces[0].gateway == "10.0.1.1")
        #expect(snap.networkInterfaces[0].mtu == 9000)
        #expect(snap.networkInterfaces[1].ipAddress == "10.0.2.50")
        #expect(snap.options2.port1IPAddress == "0.0.0.0")
        #expect(snap.options2.port1MTU == 0)
    }

    @Test("Config maxLUNCount 0 decodes to 256 and >16 LUNs provision cleanly via paged 0x83")
    func max256LUNsAndMultiBatch0x83() async throws {
        let cfg = ESAConfigurationPage(maxSlotCount: 8, maxLUNCount: 0, maxLUNSize: 0)
        #expect(cfg.effectiveMaxLUNCount == 256)

        let sim = SimulatedB810iTransport(scenario: .healthy, readOnlyLocked: false)
        let client = GortClient(transport: sim)
        let initial = try await client.pollSnapshot()
        #expect(initial.configuration.maxLUNCount == 0)
        #expect(initial.configuration.effectiveMaxLUNCount == 256)

        for i in 2..<18 {
            let assigned = try await client.addVolume(name: "Vol\(i)", maxCapacityBytes: 1_000_000_000_000, format: .fat32)
            #expect(assigned == UInt8(i))
        }
        let snap = try await client.pollSnapshot()
        #expect(snap.volumes.count == 18)
        #expect(snap.volumes.last?.lunID == 17)
        #expect(snap.volumes.last?.name == "Vol17")
    }

    @Test("Standby filter blocks 0x5a 0x01, 0x55 0x05, and 0xea 0x21 with Not Ready sense")
    func standbyFilterBlocksCommands() async throws {
        let sim = SimulatedB810iTransport(scenario: .healthy, readOnlyLocked: false)
        let client = GortClient(transport: sim)
        try await client.standby()

        await #expect {
            _ = try await sim.dataIn(cdb: ESACDB.modeSense10(subPage: 0x01, allocationLength: 0x20), expectedLength: 0x20)
        } throws: { err in
            guard case let ESAError.gortStatusError(status, sense) = err else { return false }
            return status == 2 && sense.count >= 13 && sense[2] == 0x02 && sense[12] == 0x04
        }

        let sysPage = ESAModePageCodec.generateSystemSettings(timestamp: 100, gmtOffsetMinutes: 0, name: "X")
        await #expect {
            try await sim.dataOut(
                cdb: ESACDB.modeSelect10(subPage: 0x05, payloadLength: UInt16(sysPage.count)),
                payload: sysPage,
                operationName: "Rename"
            )
        } throws: { err in
            guard case let ESAError.gortStatusError(status, sense) = err else { return false }
            return status == 2 && sense.count >= 13 && sense[2] == 0x02 && sense[12] == 0x04
        }

        await #expect {
            _ = try await client.getDimLevel()
        } throws: { err in
            guard case let ESAError.gortStatusError(status, sense) = err else { return false }
            return status == 2 && sense.count >= 13 && sense[2] == 0x02 && sense[12] == 0x04
        }
    }

    @Test("FW 2.0.1 strict allowlist rejects phantom 0x5a and 0x55 sub-pages with 0x05/0x24")
    func phantomSubpagesRejected() async throws {
        let sim = SimulatedB810iTransport(scenario: .healthy, readOnlyLocked: false)

        for sub: UInt8 in [0x07, 0x0a, 0x0b, 0x12, 0x14, 0x80] {
            await #expect {
                _ = try await sim.dataIn(cdb: ESACDB.modeSense10(subPage: sub, allocationLength: 0x40), expectedLength: 0x40)
            } throws: { err in
                guard case let ESAError.gortStatusError(status, sense) = err else { return false }
                return status == 2 && sense.count >= 13 && sense[2] == 0x05 && sense[12] == 0x24
            }
        }

        for sub: UInt8 in [0x04, 0x07, 0x15] {
            var buf = [UInt8](repeating: 0, count: 0x20)
            buf[0] = 0x7a; buf[1] = sub; buf[3] = 0x1c
            await #expect {
                try await sim.dataOut(
                    cdb: ESACDB.modeSelect10(subPage: sub, payloadLength: UInt16(buf.count)),
                    payload: Data(buf),
                    operationName: "Phantom"
                )
            } throws: { err in
                guard case let ESAError.gortStatusError(status, sense) = err else { return false }
                return status == 2 && sense.count >= 13 && sense[2] == 0x05 && sense[12] == 0x24
            }
        }
    }

    @Test("formatAllVolumes (0xea 0x02) factory-resets config and clears all LUNs")
    func formatAllVolumesFactoryReset() async throws {
        let sim = SimulatedB810iTransport(scenario: .healthy, readOnlyLocked: false)
        let client = GortClient(transport: sim)

        try await client.formatAllVolumes()
        _ = try await client.pollSnapshot()
        let snap = try await client.pollSnapshot()
        #expect(snap.settings.name == "B810i")
        #expect(snap.volumes.isEmpty)
        #expect(snap.configuration.maxLUNSize == 0)
        #expect(snap.capacity.totalProtected == 0)
        #expect(snap.networkInterfaces.first?.mtu == 1500)
        #expect(snap.options2.dualDiskRedundancy == false)
    }
}
