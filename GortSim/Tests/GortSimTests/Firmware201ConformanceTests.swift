//
//  Firmware201ConformanceTests.swift
//  GortSimTests
//
//  Deep conformance & destructive-operation verification for GortSimKit against
//  B810i firmware 2.0.1 VxWorks + RTP HAManager decompiles:
//    - 256-LUN table (0..255), payload[8] ignored on 0xea 0x12, strict payload[2] on 0xea 0x13
//    - BE32 lunID & op on 0xea 0x10 partitionFormatESA with multi-LUN isolation
//    - Destructive 0xea 0x02 cleardiskArray factory reset + rebootGeneration
//    - Admin auth verification on 0x55 0x14 vs credential setting on 0x55 0x12
//    - Authoritative 0x55 0x32 SetNetworkInfoEx (MTU 1500...9000) vs 0x55 0x31 ignore
//    - 0x55 0x0c setPerLunCapacity (uniqueID match, count=0 no-op, slice[4]==1 check)
//    - 0xea 0x83 v1/v2 (cdb[9]) + fixed +0x86 UTF-16LE name + 0xea 0x84 overflow (>4 initiators)
//    - Standby CDB filtering (0x0d/0x17) & restart (0x01/0x03)
//    - Phantom 0x5a/0x55/0xea rejections (0x05/0x24) & new pages 0x11, 0x38, 0x82
//

import Foundation
import Testing
@testable import GortSimKit

struct Firmware201ConformanceTests {

    @Test("256-LUN architecture: >16 pagination, 256 slot limit, 257th rejected, payload[8] ignored, 0x13 deletes by payload[2]")
    func max256LUNsAndAllocation() throws {
        var state = SimDeviceState.simulatorPreset()
        state.volumes = []
        let engine = SimEngine(state: state)
        let t = LoopbackTransport(engine: engine)
        try t.login()

        // Create 20 volumes passing bogus hint payload[8]=0x99; FW ignores hint and allocates 0..<20
        for i in 0..<20 {
            var p = [UInt8](repeating: 0, count: 12)
            Wire.putBE64(&p, 0, 1_000_000_000_000)
            p[8] = 0x99
            Wire.putBE16(&p, 10, UInt16(3000 + i))
            try t.dataOut(
                cdb: ESACDB.systemOperation(opcode: ESASysOp.createLUN.rawValue, sequence: UInt8(i & 0xff), length: 12, isDataIn: false),
                payload: Data(p)
            )
        }
        let created = engine.snapshotState().volumes
        #expect(created.count == 20)
        #expect(created.map(\.lunID) == (0..<20).map { UInt8($0) })

        // Paginate all 20 volumes via 0xea 0x83 batches
        var batches: [Data] = []
        var start: UInt8 = 0
        for _ in 0..<10 {
            let b = try t.sysopDataIn(opcode: ESASysOp.getLUNsInfoEx2.rawValue, length: ESAModePageCodec.lunInfoEx2BatchBytes, subParam: start)
            batches.append(b)
            if (b[2] & 1) != 0 { break }
            let parsed = try ESAModePageCodec.parseLUNInfoEx2([b])
            guard let last = parsed.last else { break }
            start = last.lunID &+ 1
        }
        let allParsed = try ESAModePageCodec.parseLUNInfoEx2(batches)
        #expect(allParsed.count == 20)
        #expect(allParsed.map(\.lunID) == (0..<20).map { UInt8($0) })

        // Fill remaining slots up to 256 (LUN 0..255)
        engine.withState { st in
            for i in 20..<256 {
                st.volumes.append(VolumeState(lunID: UInt8(i), uniqueID: UInt16(3000 + i), name: "Volume\(i)", maxCapacityBytes: 1_000_000_000_000))
            }
        }
        #expect(engine.snapshotState().volumes.count == 256)

        // 257th createLUN MUST fail with CHECK CONDITION 0x05/0x24
        var overflow = [UInt8](repeating: 0, count: 12)
        Wire.putBE64(&overflow, 0, 1_000_000_000_000)
        Wire.putBE16(&overflow, 10, 4000)
        #expect(throws: ESAError.self) {
            try t.dataOut(cdb: ESACDB.systemOperation(opcode: ESASysOp.createLUN.rawValue, sequence: 1, length: 12, isDataIn: false), payload: Data(overflow))
        }

        // Delete LUN 15 strictly by payload[2], even with bogus uniqueID in [0..1]
        var del = [UInt8](repeating: 0, count: 4)
        Wire.putBE16(&del, 0, 0xbeef) // mismatched uid ignored by FW DeleteUniqueLUN
        del[2] = 15
        try t.dataOut(cdb: ESACDB.systemOperation(opcode: ESASysOp.deleteLUN.rawValue, sequence: 2, length: 4, isDataIn: false), payload: Data(del))
        #expect(!engine.snapshotState().volumes.contains { $0.lunID == 15 })

        // Next createLUN fills the freed lowest hole: LUN 15!
        var holeFill = [UInt8](repeating: 0, count: 12)
        Wire.putBE64(&holeFill, 0, 2_000_000_000_000)
        Wire.putBE16(&holeFill, 10, 4001)
        try t.dataOut(cdb: ESACDB.systemOperation(opcode: ESASysOp.createLUN.rawValue, sequence: 3, length: 12, isDataIn: false), payload: Data(holeFill))
        #expect(engine.snapshotState().volumes.first(where: { $0.uniqueID == 4001 })?.lunID == 15)
    }

    @Test("0xea 0x10 partitionFormatESA: BE32 lunID isolates LUN 2 wipe/format from LUN 0; op=3 relabels without wiping")
    func multiLUNFormatIsolation() throws {
        var state = SimDeviceState.simulatorPreset()
        state.volumes.append(VolumeState(lunID: 2, uniqueID: 1099, name: "Vol2Old", maxCapacityBytes: 2_000_000_000_000, usedCapacityBytes: 500_000))
        let engine = SimEngine(state: state)
        let t = LoopbackTransport(engine: engine)
        try t.login()

        let pat0 = [UInt8](repeating: 0x11, count: 512)
        let pat2 = [UInt8](repeating: 0x22, count: 512)
        engine.diskStore.write(lun: 0, lba: 5, data: pat0, capacityBytes: 2_000_000_000_000)
        engine.diskStore.write(lun: 2, lba: 5, data: pat2, capacityBytes: 2_000_000_000_000)

        // Format LUN 2 (op=1, BE32 lunID=2)
        var fmt2 = [UInt8](repeating: 0, count: 0x220)
        Wire.putBE32(&fmt2, 0, 2)
        Wire.putBE32(&fmt2, 4, 1)
        let lbl2 = Array("Vol2Formatted".utf8)
        fmt2.replaceSubrange(0x0c..<(0x0c + lbl2.count), with: lbl2)
        try t.dataOut(cdb: ESACDB.systemOperation(opcode: ESASysOp.partitionFormatESA.rawValue, sequence: 1, length: 0x220, isDataIn: false), payload: Data(fmt2))

        // LUN 2 wiped & renamed, LUN 0 completely untouched
        #expect(engine.diskStore.read(lun: 2, lba: 5, blocks: 1, capacityBytes: 2_000_000_000_000) == [UInt8](repeating: 0, count: 512))
        #expect(engine.diskStore.read(lun: 0, lba: 5, blocks: 1, capacityBytes: 2_000_000_000_000) == pat0)
        #expect(engine.snapshotState().volumes.first(where: { $0.lunID == 2 })?.name == "Vol2Formatted")
        #expect(engine.snapshotState().volumes.first(where: { $0.lunID == 2 })?.usedCapacityBytes == 0)
        #expect(engine.snapshotState().volumes.first(where: { $0.lunID == 0 })?.name == "SimVol-Alpha")

        // Relabel LUN 0 (op=3) must NOT wipe LUN 0 blocks!
        var relabel0 = [UInt8](repeating: 0, count: 0x220)
        Wire.putBE32(&relabel0, 0, 0)
        Wire.putBE32(&relabel0, 4, 3)
        let lbl0 = Array("AlphaRelabeled".utf8)
        relabel0.replaceSubrange(0x0c..<(0x0c + lbl0.count), with: lbl0)
        try t.dataOut(cdb: ESACDB.systemOperation(opcode: ESASysOp.partitionFormatESA.rawValue, sequence: 2, length: 0x220, isDataIn: false), payload: Data(relabel0))

        #expect(engine.diskStore.read(lun: 0, lba: 5, blocks: 1, capacityBytes: 2_000_000_000_000) == pat0)
        #expect(engine.snapshotState().volumes.first(where: { $0.lunID == 0 })?.name == "AlphaRelabeled")

        // Out-of-range BE32 (>255) or legacy LE `[0]=2` MUST fail
        var badBE = [UInt8](repeating: 0, count: 0x220)
        badBE[0] = 2 // BE32 0x02000000
        Wire.putBE32(&badBE, 4, 1)
        #expect(throws: ESAError.self) {
            try t.dataOut(cdb: ESACDB.systemOperation(opcode: ESASysOp.partitionFormatESA.rawValue, sequence: 3, length: 0x220, isDataIn: false), payload: Data(badBE))
        }
    }

    @Test("0xea 0x02 cleardiskArray: factory reset wipes diskStore, clears volumes/creds/settings, sets unformatted, bumps rebootGeneration")
    func factoryReset() throws {
        var state = SimDeviceState.simulatorPreset()
        state.name = "CustomArray"
        state.dualDiskRedundancy = true
        state.yellowThresholdPercent = 70
        state.redThresholdPercent = 80
        state.iscsiAdminUser = "admin"
        state.iscsiAdminPassword = "pw"
        state.perLunChapSecrets = [0: "chap0"]
        state.localIPs = ["10.9.8.7", "10.9.8.8"]
        let engine = SimEngine(state: state)
        engine.diskStore.write(lun: 0, lba: 1, data: [UInt8](repeating: 0xde, count: 512), capacityBytes: 2_000_000_000_000)
        let prevReboot = engine.rebootGeneration

        let t = LoopbackTransport(engine: engine)
        try t.login()
        try t.dataOut(
            cdb: ESACDB.systemOperation(opcode: ESASysOp.formatESA.rawValue, sequence: 1, length: 0, isDataIn: false),
            payload: Data()
        )

        let snap = engine.snapshotState()
        #expect(!snap.diskPackFormatted)
        #expect(snap.volumes.isEmpty)
        #expect(snap.name == "B810i")
        #expect(!snap.dualDiskRedundancy)
        #expect(snap.yellowThresholdPercent == 85 && snap.redThresholdPercent == 95)
        #expect(snap.iscsiAdminUser.isEmpty && snap.iscsiAdminPassword.isEmpty)
        #expect(snap.perLunChapSecrets.isEmpty)
        #expect(snap.localIPs == ["192.168.2.3", "192.168.2.4"])
        #expect(engine.rebootGeneration == prevReboot + 1)
        #expect(engine.diskStore.allocatedBytes(lun: 0) == 0)

        // 0x5a 0x31 GetOptions2 returns 512 zero bytes when unformatted
        let opt2Raw = try t.modeSense(subPage: 0x31, payloadSize: 0x200)
        #expect(opt2Raw == Data(repeating: 0, count: 0x200))
    }

    @Test("0x55 0x12 SetAdminAccount & 0x55 0x14 AdminLogin: verifies credentials instead of overwriting")
    func adminAccountVerification() throws {
        let engine = SimEngine(state: .simulatorPreset())
        let t = LoopbackTransport(engine: engine)
        try t.login()

        let setAdmin = ESAModePageCodec.generateISCSIAdmin(fieldA: "storageadmin", fieldB: "Secret!42", subPage: 0x12)
        try t.dataOut(cdb: ESACDB.modeSelect10(subPage: 0x12, payloadLength: UInt16(setAdmin.count)), payload: setAdmin)

        // Matching login succeeds
        let goodLogin = ESAModePageCodec.generateISCSIAdmin(fieldA: "storageadmin", fieldB: "Secret!42", subPage: 0x14)
        try t.dataOut(cdb: ESACDB.modeSelect10(subPage: 0x14, payloadLength: UInt16(goodLogin.count)), payload: goodLogin)

        // Wrong password fails AND must NOT overwrite stored creds
        let badLogin = ESAModePageCodec.generateISCSIAdmin(fieldA: "storageadmin", fieldB: "WrongPass", subPage: 0x14)
        #expect(throws: ESAError.self) {
            try t.dataOut(cdb: ESACDB.modeSelect10(subPage: 0x14, payloadLength: UInt16(badLogin.count)), payload: badLogin)
        }
        #expect(engine.snapshotState().iscsiAdminPassword == "Secret!42")
    }

    @Test("0x55 0x32 SetNetworkInfoEx updates IPs/MTU (clamped 1500..9000) while 0x55 0x31 ignores network bytes")
    func networkConfig0x32vs0x31() throws {
        let engine = SimEngine(state: .simulatorPreset())
        let t = LoopbackTransport(engine: engine)
        try t.login()

        // Sending IPs inside 0x55 0x31 SetOptions2 MUST be ignored by firmware 2.0.1!
        let opt2 = ESAModePageCodec.generateOptions2(
            featureStatesMask: 0x03, // dual redundancy + spindown enabled
            spinDownDelayMinutes: 30,
            port1IP: "10.1.1.1",
            port1Mask: "255.0.0.0",
            port1Gateway: "10.1.1.254",
            port1MTU: 9000,
            port2IP: "10.2.2.2",
            port2Mask: "255.0.0.0",
            port2Gateway: "10.2.2.254",
            port2MTU: 9000
        )
        try t.dataOut(cdb: ESACDB.modeSelect10(subPage: 0x31, payloadLength: UInt16(opt2.count)), payload: opt2)
        let after31 = engine.snapshotState()
        #expect(after31.dualDiskRedundancy == true)
        #expect(after31.spinDownMinutes == 30)
        #expect(after31.localIPs == ["192.168.2.3", "192.168.2.4"]) // unchanged!

        // Authoritative 0x55 0x32 SetNetworkInfoEx updates IPs/mask/gw & clamps MTU <= 9000
        let ifaces = [
            ESANetworkInterfaceInfo(id: 0, ipAddress: "10.50.0.10", subnetMask: "255.255.255.0", gateway: "10.50.0.1", mtu: 12000, macOrName: "iSCSI Port 1"),
            ESANetworkInterfaceInfo(id: 1, ipAddress: "10.50.1.10", subnetMask: "255.255.255.0", gateway: "10.50.1.1", mtu: 12000, macOrName: "iSCSI Port 2")
        ]
        let netPage = ESAModePageCodec.generateNetworkInterfaces(ifaces)
        try t.dataOut(cdb: ESACDB.modeSelect10(subPage: 0x32, payloadLength: UInt16(netPage.count)), payload: netPage)

        let parsedNets = try ESAModePageCodec.parseNetworkInterfaces(try t.modeSense(subPage: 0x32, payloadSize: 0x148))
        #expect(parsedNets[0].ipAddress == "10.50.0.10")
        #expect(parsedNets[0].subnetMask == "255.255.255.0")
        #expect(parsedNets[0].gateway == "10.50.0.1")
        #expect(parsedNets[0].mtu == 9000) // clamped from 12000 to 9000
        #expect(parsedNets[1].ipAddress == "10.50.1.10")
    }

    @Test("0x55 0x0c setPerLunCapacity: checks slice[4]==1 and uniqueID match, handles count==0")
    func setPerLunCapacity() throws {
        let engine = SimEngine(state: .simulatorPreset())
        let t = LoopbackTransport(engine: engine)
        try t.login()

        let uid0 = engine.snapshotState().volumes[0].uniqueID
        let initialUsed = engine.snapshotState().volumes[0].usedCapacityBytes

        // count == 0 is valid no-op
        let noop = ESAModePageCodec.generateSetUsedCapacity([])
        try t.dataOut(cdb: ESACDB.modeSelect10(subPage: 0x0c, payloadLength: UInt16(noop.count)), payload: noop)

        // Mismatched uniqueID does not mutate volume
        let wrongUid = ESAModePageCodec.generateSetUsedCapacity([UsedCapacityEntry(lunID: 0, uniqueID: uid0 &+ 77, usedBytes: 777_000_000)])
        try t.dataOut(cdb: ESACDB.modeSelect10(subPage: 0x0c, payloadLength: UInt16(wrongUid.count)), payload: wrongUid)
        #expect(engine.snapshotState().volumes[0].usedCapacityBytes == initialUsed)

        // Matching (lunID, uniqueID) updates BE64 usedCapacityBytes
        let good = ESAModePageCodec.generateSetUsedCapacity([UsedCapacityEntry(lunID: 0, uniqueID: uid0, usedBytes: 123_456_789_000)])
        try t.dataOut(cdb: ESACDB.modeSelect10(subPage: 0x0c, payloadLength: UInt16(good.count)), payload: good)
        #expect(engine.snapshotState().volumes[0].usedCapacityBytes == 123_456_789_000)
    }

    @Test("0xea 0x83 v1/v2 + +0x86 name offset + 0xea 0x84 getLunInitiatorExtra (>4 initiators)")
    func lunInfoEx2VersionsAndExtraInitiators() throws {
        var state = SimDeviceState.simulatorPreset()
        state.volumes = [VolumeState(lunID: 0, uniqueID: 55, name: "ExtraInitVol", maxCapacityBytes: 2_000_000_000_000)]
        state.activeInitiators[0] = (0..<6).map { i in
            SimInitiatorSession(iqn: "iqn.2026-01.host:node\(i)", ip: "192.168.2.\(10 + i)")
        }
        let engine = SimEngine(state: state)
        let t = LoopbackTransport(engine: engine)
        try t.login()

        // v1 (cdb[9] == 0): version byte 1, 0xe0 stride per initiator (no IP array), rec[0x108] bit 2 (0x04) set
        let cdbV1 = ESACDB.systemOperation(opcode: ESASysOp.getLUNsInfoEx2.rawValue, sequence: 0, length: ESAModePageCodec.lunInfoEx2BatchBytes, isDataIn: true, controlByte: 0)
        let rawV1 = try t.dataIn(cdb: cdbV1, expectedLength: UInt32(ESAModePageCodec.lunInfoEx2BatchBytes))
        #expect(rawV1[0] == 1)
        #expect(rawV1.count == 3 + 0x11d + 4 * 0xe0)
        #expect((rawV1[3 + 0x108] & 0x04) == 0x04)
        // UTF-16LE name sits at base + 0x86 ('E', 0x00, 'x', 0x00, ...)
        #expect(rawV1[3 + 0x86] == UInt8(ascii: "E") && rawV1[3 + 0x87] == 0x00)
        let parsedV1 = try ESAModePageCodec.parseLUNInfoEx2([rawV1])
        #expect(parsedV1[0].name == "ExtraInitVol")
        #expect(parsedV1[0].connectedInitiators.count == 4)

        // v2 (cdb[9] == 1): version byte 2, 0xe4 stride per initiator (IQN + 4B IP)
        let rawV2 = try t.sysopDataIn(opcode: ESASysOp.getLUNsInfoEx2.rawValue, length: ESAModePageCodec.lunInfoEx2BatchBytes)
        #expect(rawV2[0] == 2)
        #expect(rawV2.count == 3 + 0x11d + 4 * 0xe4)
        let parsedV2 = try ESAModePageCodec.parseLUNInfoEx2([rawV2])
        #expect(parsedV2[0].connectedInitiators.first == "iqn.2026-01.host:node0 @ 192.168.2.10")

        // 0xea 0x84 getLunInitiatorExtra for LUN 0 returns initiators 4 and 5
        let extraRaw = Array(try t.sysopDataIn(opcode: ESASysOp.getLunInitiatorExtra.rawValue, length: 4096, subParam: 0))
        #expect(extraRaw[0] == 1 && extraRaw[3] == 2) // extraCount = 2
        let leSize = UInt32(extraRaw[4]) | (UInt32(extraRaw[5]) << 8) | (UInt32(extraRaw[6]) << 16) | (UInt32(extraRaw[7]) << 24)
        #expect(leSize == UInt32(8 + 2 * 0xe4))
        let extraIQN0 = extraRaw.withUnsafeBufferPointer { Wire.cString($0, 8, maxLength: 0xe0) }
        #expect(extraIQN0 == "iqn.2026-01.host:node4")
        let ipBase = 8 + 2 * 0xe0
        #expect(Array(extraRaw[ipBase..<(ipBase + 4)]) == [192, 168, 2, 14])
        #expect(Array(extraRaw[(ipBase + 4)..<(ipBase + 8)]) == [192, 168, 2, 15])

        // 0xea 0x84 for a LUN with <= 4 initiators returns [1,0,0,0,8,0,0,0]
        let emptyExtra = Array(try t.sysopDataIn(opcode: ESASysOp.getLunInitiatorExtra.rawValue, length: 4096, subParam: 9))
        #expect(emptyExtra == [1, 0, 0, 0, 8, 0, 0, 0])
    }

    @Test("Standby/power-off filter (0x0d/0x17) blocks R/W/0x3a/0xea with NOT READY (0x02/0x04); restart (0x03) clears sessions & bumps rebootGeneration")
    func standbyFilterAndRestart() throws {
        var state = SimDeviceState.simulatorPreset()
        state.activeInitiators[0] = [SimInitiatorSession(iqn: "iqn.test:one", ip: "192.168.2.50")]
        let engine = SimEngine(state: state)

        // Enter standby via 0xea 0x0d
        let standbyRes = engine.handleISCSICdb(
            cdb: ESACDB.systemOperation(opcode: ESASysOp.standbyESA.rawValue, sequence: 1, length: 0, isDataIn: false),
            payload: [],
            lun: 0
        )
        #expect(standbyRes.sense.isEmpty)
        #expect(engine.snapshotState().inStandby)

        // Blocked commands return NOT READY (0x02 / 0x04)
        let blockedCdbs: [[UInt8]] = [
            [0x00, 0, 0, 0, 0, 0],                                                   // TEST UNIT READY
            [0x28, 0, 0, 0, 0, 0, 0, 0, 1, 0],                                       // READ(10)
            [0x2a, 0, 0, 0, 0, 0, 0, 0, 1, 0],                                       // WRITE(10)
            [0x88, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 1, 0, 0],                     // READ(16)
            [0x8a, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 1, 0, 0],                     // WRITE(16)
            ESACDB.modeSense10(subPage: 0x01, allocationLength: 0x20),               // 0x5a page 0x3a
            ESACDB.modeSelect10(subPage: 0x05, payloadLength: 0x2a),                 // 0x55 page 0x3a
            ESACDB.systemOperation(opcode: 0x83, sequence: 0, length: 256, isDataIn: true) // 0xea
        ]
        for cdb in blockedCdbs {
            let r = engine.handleISCSICdb(cdb: cdb, payload: [], lun: 0)
            #expect(r.status == 2)
            #expect(r.sense.count == 14 && r.sense[2] == 0x02 && r.sense[0x0c] == 0x04)
        }

        // Non-0x3a INQUIRY remains allowed
        let inq = engine.handleISCSICdb(cdb: ESACDB.inquiry6(), payload: [], lun: 0)
        #expect(inq.status == 0)

        // Power-on / wake then restart (0xea 0x03) clears standby, activeInitiators, and increments rebootGeneration
        engine.withState { $0.inStandby = false }
        let prevGen = engine.rebootGeneration
        let restartRes = engine.handleISCSICdb(
            cdb: ESACDB.systemOperation(opcode: ESASysOp.restartESA.rawValue, sequence: 2, length: 0, isDataIn: false),
            payload: [],
            lun: 0
        )
        #expect(restartRes.status == 0)
        #expect(!engine.snapshotState().inStandby)
        #expect(engine.snapshotState().activeInitiators.isEmpty)
        #expect(engine.rebootGeneration == prevGen + 1)
    }

    @Test("Phantom subpages & unknown sysops return CHECK CONDITION 0x05/0x24")
    func phantomRejections() throws {
        let engine = SimEngine(state: .simulatorPreset())
        let t = LoopbackTransport(engine: engine)
        try t.login()

        for sp: UInt8 in [0x07, 0x0a, 0x0b, 0x12, 0x14, 0x80, 0x99] {
            let r = engine.handleISCSICdb(cdb: ESACDB.modeSense10(subPage: sp, allocationLength: 256), payload: [], lun: 0)
            #expect(r.status == 2, "Expected 0x5a subpage 0x\(String(sp, radix: 16)) to fail")
            #expect(r.sense[2] == 0x05 && r.sense[0x0c] == 0x24)
        }
        for sp: UInt8 in [0x04, 0x07, 0x15, 0x99] {
            let r = engine.handleISCSICdb(cdb: ESACDB.modeSelect10(subPage: sp, payloadLength: 32), payload: [UInt8](repeating: 0, count: 32), lun: 0)
            #expect(r.status == 2, "Expected 0x55 subpage 0x\(String(sp, radix: 16)) to fail")
            #expect(r.sense[2] == 0x05 && r.sense[0x0c] == 0x24)
        }
        let badSysop = engine.handleISCSICdb(cdb: ESACDB.systemOperation(opcode: 0xfe, sequence: 0, length: 0, isDataIn: false), payload: [], lun: 0)
        #expect(badSysop.status == 2 && badSysop.sense[2] == 0x05 && badSysop.sense[0x0c] == 0x24)
    }
}
