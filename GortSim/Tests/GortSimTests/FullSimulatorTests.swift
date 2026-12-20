//
//  FullSimulatorTests.swift
//  GortSimTests
//
//  End-to-end tests for stateful management mutations, VirtualDiskStore sparse
//  block persistence, RFC 3720 iSCSI data-plane target sessions, and the
//  HTTP fault-injection control plane.
//

import Foundation
import Testing
@testable import GortSimKit

struct FullSimulatorTests {

    @Test("VirtualDiskStore: sparse write, read, unmap, and wipe (memory + sparse file)")
    func virtualDiskStoreLifecycle() throws {
        let mem = VirtualDiskStore()
        let block = [UInt8](repeating: 0xa5, count: 512)
        mem.write(lun: 0, lba: 10, data: block, capacityBytes: 1_000_000_000)
        #expect(mem.allocatedBytes(lun: 0) == 4096)
        let readBack = mem.read(lun: 0, lba: 10, blocks: 1, capacityBytes: 1_000_000_000)
        #expect(readBack == block)
        let adjacent = mem.read(lun: 0, lba: 11, blocks: 1, capacityBytes: 1_000_000_000)
        #expect(adjacent == [UInt8](repeating: 0, count: 512))

        mem.unmap(lun: 0, lba: 10, blocks: 1, capacityBytes: 1_000_000_000)
        #expect(mem.allocatedBytes(lun: 0) == 0)
        #expect(mem.read(lun: 0, lba: 10, blocks: 1, capacityBytes: 1_000_000_000) == [UInt8](repeating: 0, count: 512))

        let tmpDir = FileManager.default.temporaryDirectory.appendingPathComponent("gortsim_disk_\(UUID().uuidString)")
        defer { try? FileManager.default.removeItem(at: tmpDir) }
        let fileStore = VirtualDiskStore(storageDirectory: tmpDir)
        let pattern = (0..<1024).map { UInt8($0 & 0xff) }
        fileStore.write(lun: 0, lba: 4, data: pattern, capacityBytes: 16_777_216)
        #expect(fileStore.read(lun: 0, lba: 4, blocks: 2, capacityBytes: 16_777_216) == pattern)
        fileStore.wipe(lun: 0)
        #expect(fileStore.read(lun: 0, lba: 4, blocks: 2, capacityBytes: 16_777_216) == [UInt8](repeating: 0, count: 1024))
    }

    @Test("Stateful management: 0xea 0x12/0x10/0x13 LUN lifecycle, 0x05/0x0d rename, 0x18 dim BE16, 0x0a/0x0b write-only, legacy rejections")
    func statefulManagementOperations() throws {
        let engine = SimEngine(state: .simulatorPreset())
        let t = LoopbackTransport(engine: engine)
        try t.login()

        // 1. nextUniqueLUNID returns 2-byte BE16 and increments
        let idRaw = try t.sysopDataIn(opcode: ESASysOp.getNextUniqueLUNID.rawValue, length: 2)
        #expect(idRaw.count == 2)
        let uid1 = idRaw.withUnsafeBytes { Wire.be16($0.bindMemory(to: UInt8.self), 0) }
        #expect(uid1 == 1003)

        // 2. Unsupported legacy MODE SELECT pages (0x04, 0x15) MUST return CHECK CONDITION 0x05/0x24
        let rec = ESAModePageCodec.generateLUNInfoRecord(lunID: 2, maxCapacity: 3_000_000_000_000, extra: 0)
        let page04 = ESAModePageCodec.generateLUNInfoPage(records: [rec], subPage: 0x04)
        #expect(throws: ESAError.self) {
            try t.dataOut(cdb: ESACDB.modeSelect10(subPage: 0x04, payloadLength: UInt16(page04.count)), payload: page04)
        }
        let mapPage = ESAModePageCodec.generateLUNMapping(lunID: 2, index: uid1, name: "MediaScratch")
        #expect(throws: ESAError.self) {
            try t.dataOut(cdb: ESACDB.modeSelect10(subPage: 0x15, payloadLength: UInt16(mapPage.count)), payload: mapPage)
        }

        // 3. Add volume via FW 2.0.1 sysops: 0xea 0x12 createLUN + 0xea 0x10 partitionFormatESA + 0x55 0x0d name
        var createPayload = [UInt8](repeating: 0, count: 12)
        Wire.putBE64(&createPayload, 0, 3_000_000_000_000)
        Wire.putBE16(&createPayload, 10, uid1)
        try t.dataOut(
            cdb: ESACDB.systemOperation(opcode: ESASysOp.createLUN.rawValue, sequence: 1, length: 12, isDataIn: false),
            payload: Data(createPayload)
        )
        var fmtPayload = [UInt8](repeating: 0, count: 0x220)
        Wire.putBE32(&fmtPayload, 0, 2) // lunID = 2
        Wire.putBE32(&fmtPayload, 4, 1) // op = format
        let lbl = Array("MediaScratch".utf8)
        fmtPayload.replaceSubrange(0x0c..<(0x0c + lbl.count), with: lbl)
        try t.dataOut(
            cdb: ESACDB.systemOperation(opcode: ESASysOp.partitionFormatESA.rawValue, sequence: 2, length: 0x220, isDataIn: false),
            payload: Data(fmtPayload)
        )

        let ex2 = try t.sysopDataIn(opcode: 0x83, length: ESAModePageCodec.lunInfoEx2BatchBytes)
        let vols = try ESAModePageCodec.parseLUNInfoEx2([ex2])
        #expect(vols.contains { $0.lunID == 2 && $0.name == "MediaScratch" && $0.uniqueID == 1003 })

        // 4. Rename volume via 0x0d
        let renameVol = ESAModePageCodec.generateSetLUNName(lunID: 2, name: "ScratchRenamed")
        try t.dataOut(cdb: ESACDB.modeSelect10(subPage: 0x0d, payloadLength: UInt16(renameVol.count)), payload: renameVol)
        #expect(engine.snapshotState().volumes.first(where: { $0.lunID == 2 })?.name == "ScratchRenamed")

        // 5. Delete volume via 0xea 0x13 deleteLUN
        var delPayload = [UInt8](repeating: 0, count: 4)
        Wire.putBE16(&delPayload, 0, uid1)
        delPayload[2] = 2
        try t.dataOut(
            cdb: ESACDB.systemOperation(opcode: ESASysOp.deleteLUN.rawValue, sequence: 3, length: 4, isDataIn: false),
            payload: Data(delPayload)
        )
        #expect(!engine.snapshotState().volumes.contains { $0.lunID == 2 })

        // 6. Rename B810i via MODE SELECT 0x05
        let sysPage = ESAModePageCodec.generateSystemSettings(timestamp: 1_700_000_000, gmtOffsetMinutes: -480, name: "LabB810i")
        try t.dataOut(cdb: ESACDB.modeSelect10(subPage: 0x05, payloadLength: UInt16(sysPage.count)), payload: sysPage)
        let sysAfter = try ESAModePageCodec.parseSystemSettings(try t.modeSense(subPage: 0x05, payloadSize: 0x2a))
        #expect(sysAfter.name == "LabB810i")
        #expect(sysAfter.gmtOffsetMinutes == -480)

        // 7. Set BE16 Dim Level via 0x18 (clamped <= 0x3c) and read back via 0x21
        var dimPayload = [UInt8](repeating: 0, count: 2)
        Wire.putBE16(&dimPayload, 0, 4)
        try t.dataOut(cdb: ESACDB.systemOperation(opcode: ESASysOp.setDimLevel.rawValue, sequence: 1, length: 2, isDataIn: false), payload: Data(dimPayload))
        let dimBack = try t.sysopDataIn(opcode: ESASysOp.getDimLevel.rawValue, length: 2)
        #expect(dimBack.withUnsafeBytes { Wire.be16($0.bindMemory(to: UInt8.self), 0) } == 4)

        // 8. Single-Initiator (0x0b) & per-LUN CHAP (0x0a): write-only via MODE SELECT, rejected on MODE SENSE
        let siPage = ESAModePageCodec.generateSetSingleInitiator(lunID: 0, enforce: false)
        try t.dataOut(cdb: ESACDB.modeSelect10(subPage: 0x0b, payloadLength: UInt16(siPage.count)), payload: siPage)
        #expect(engine.snapshotState().volumes.first(where: { $0.lunID == 0 })?.singleInitiator == false)
        #expect(throws: ESAError.self) {
            _ = try t.modeSense(subPage: 0x0b, payloadSize: 0x10)
        }

        let chapPage = ESAModePageCodec.generateSetCHAP(lunID: 1, secret: "SuperSecret123")
        try t.dataOut(cdb: ESACDB.modeSelect10(subPage: 0x0a, payloadLength: UInt16(chapPage.count)), payload: chapPage)
        #expect(engine.snapshotState().perLunChapSecrets[1] == "SuperSecret123")
        #expect(throws: ESAError.self) {
            _ = try t.modeSense(subPage: 0x0a, payloadSize: 0x20)
        }

        // 9. Legacy 0x80 MODE SENSE Event Log is rejected (FW uses 0xea 0x22 userEventLog)
        #expect(throws: ESAError.self) {
            _ = try t.modeSense(subPage: 0x80, payloadSize: 0x400)
        }
    }

    @Test("iSCSI target session: SendTargets discovery, Login, WRITE via R2T, READ back, Logout")
    func iscsiTargetEndToEnd() throws {
        let engine = SimEngine(state: .simulatorPreset())

        // 1. Discovery session: Login + Text SendTargets=All
        let disc = ISCSISessionHandler(engine: engine, portalAddress: "192.168.2.105", peerIP: "192.168.2.99")
        var loginBHS = [UInt8](repeating: 0, count: 48)
        loginBHS[0] = 0x43; loginBHS[1] = 0x87 // T=1, CSG=1, NSG=3
        Wire.putBE32(&loginBHS, 16, 1) // ITT=1
        Wire.putBE32(&loginBHS, 24, 1) // CmdSN=1
        let discLoginData = Array("InitiatorName=iqn.test:host1\0SessionType=Discovery\0".utf8)
        let (discLoginResp, discClose) = disc.handle(ISCSIPDU(bhs: loginBHS, data: discLoginData))
        #expect(!discClose)
        #expect(discLoginResp.count == 1)
        #expect(discLoginResp[0].opcode == 0x23)
        #expect((discLoginResp[0].flags & 0x83) == 0x83)

        var textBHS = [UInt8](repeating: 0, count: 48)
        textBHS[0] = 0x04; textBHS[1] = 0x80
        Wire.putBE32(&textBHS, 16, 2)
        let (textResp, _) = disc.handle(ISCSIPDU(bhs: textBHS, data: Array("SendTargets=All\0".utf8)))
        let textStr = String(decoding: textResp[0].data, as: UTF8.self)
        #expect(textStr.contains("TargetName=iqn.2005-06.com.drobo:b810i.drb810e01c00001.id0"))
        #expect(textStr.contains("TargetName=iqn.2005-06.com.drobo:b810i.drb810e01c00001.id1"))
        #expect(textStr.contains("TargetAddress=192.168.2.105:3260,1"))

        // 2. Normal session targeting LUN 1 (SimVol-Beta)
        let sess = ISCSISessionHandler(engine: engine, portalAddress: "192.168.2.105", peerIP: "192.168.2.99")
        let normData = Array("InitiatorName=iqn.test:host1\0SessionType=Normal\0TargetName=iqn.2005-06.com.drobo:b810i.drb810e01c00001.id1\0".utf8)
        let (normResp, _) = sess.handle(ISCSIPDU(bhs: loginBHS, data: normData))
        #expect(normResp[0].bhs[36] == 0)

        // Connected initiator now surfaces in 0x83 getLUNsInfoEx2!
        let t = LoopbackTransport(engine: engine)
        try t.login()
        let ex2 = try t.sysopDataIn(opcode: 0x83, length: ESAModePageCodec.lunInfoEx2BatchBytes)
        let vols = try ESAModePageCodec.parseLUNInfoEx2([ex2])
        #expect(vols.first(where: { $0.lunID == 1 })?.connectedInitiators == ["iqn.test:host1 @ 192.168.2.99"])

        // 3. WRITE(10) LBA 20, 2 blocks (1024 bytes) via R2T + Data-Out
        var writeBHS = [UInt8](repeating: 0, count: 48)
        writeBHS[0] = 0x01; writeBHS[1] = 0xa1 // F=1, W=1
        Wire.putBE32(&writeBHS, 16, 10)   // ITT=10
        Wire.putBE32(&writeBHS, 20, 1024) // ExpectedDataTransferLength
        writeBHS[32] = 0x2a               // WRITE(10)
        Wire.putBE32(&writeBHS, 34, 20)   // LBA 20
        Wire.putBE16(&writeBHS, 39, 2)    // 2 blocks
        let (r2tResp, _) = sess.handle(ISCSIPDU(bhs: writeBHS))
        #expect(r2tResp.count == 1)
        #expect(r2tResp[0].opcode == 0x31) // R2T

        var dataOutBHS = [UInt8](repeating: 0, count: 48)
        dataOutBHS[0] = 0x05; dataOutBHS[1] = 0x80
        Wire.putBE32(&dataOutBHS, 16, 10)
        let writePayload = (0..<1024).map { UInt8(($0 * 7) & 0xff) }
        let (wResp, _) = sess.handle(ISCSIPDU(bhs: dataOutBHS, data: writePayload))
        #expect(wResp[0].opcode == 0x21 && wResp[0].bhs[3] == 0x00) // GOOD

        // 4. READ(10) LBA 20, 2 blocks -> Data-In matches written payload
        var readBHS = [UInt8](repeating: 0, count: 48)
        readBHS[0] = 0x01; readBHS[1] = 0xc1 // F=1, R=1
        Wire.putBE32(&readBHS, 16, 11)
        Wire.putBE32(&readBHS, 20, 1024)
        readBHS[32] = 0x28                // READ(10)
        Wire.putBE32(&readBHS, 34, 20)
        Wire.putBE16(&readBHS, 39, 2)
        let (rResp, _) = sess.handle(ISCSIPDU(bhs: readBHS))
        #expect(rResp[0].opcode == 0x25)
        #expect((rResp[0].flags & 0x81) == 0x81) // F + S
        #expect(rResp[0].data == writePayload)

        // 5. Logout removes initiator from 0x83
        var logoutBHS = [UInt8](repeating: 0, count: 48)
        logoutBHS[0] = 0x06; logoutBHS[1] = 0x80
        Wire.putBE32(&logoutBHS, 16, 12)
        let (loResp, shouldClose) = sess.handle(ISCSIPDU(bhs: logoutBHS))
        #expect(shouldClose)
        #expect(loResp[0].opcode == 0x26)
        let ex2After = try t.sysopDataIn(opcode: 0x83, length: ESAModePageCodec.lunInfoEx2BatchBytes)
        let volsAfter = try ESAModePageCodec.parseLUNInfoEx2([ex2After])
        #expect(volsAfter.first(where: { $0.lunID == 1 })?.connectedInitiators.isEmpty == true)
    }

    @Test("HTTP control plane: bay fail/pull/ssd/healthy & rebuild status")
    func controlPlaneFaultInjection() throws {
        let engine = SimEngine(state: .simulatorPreset())
        let failResp = SimControlHandler.handleHTTP(
            requestData: Data("POST /bay/2/fail HTTP/1.1\r\nHost: localhost\r\n\r\n".utf8),
            engine: engine
        )
        #expect(String(decoding: failResp, as: UTF8.self).contains("200 OK"))
        #expect(engine.snapshotState().bays[1].statusByte == 0x06)

        _ = SimControlHandler.handleHTTP(
            requestData: Data("POST /bay/5/ssd HTTP/1.1\r\nHost: localhost\r\n\r\n".utf8),
            engine: engine
        )
        #expect(engine.snapshotState().bays[4].isSSD == true)
        #expect(engine.snapshotState().bays[4].present == true)

        _ = SimControlHandler.handleHTTP(
            requestData: Data("POST /status/healthy HTTP/1.1\r\nHost: localhost\r\n\r\n".utf8),
            engine: engine
        )
        #expect(engine.snapshotState().bays[1].statusByte == 0x03)

        // Low-space warning bitmask (bit 2 = 0x04) + fail bitmask (bit 4 = 0x10)
        _ = SimControlHandler.handleHTTP(
            requestData: Data("POST /status/lowspace HTTP/1.1\r\nHost: localhost\r\n\r\n".utf8),
            engine: engine
        )
        let statusLow = try ESAModePageCodec.parseStatusInfo(
            Data(CdbDispatcher.buildESAPage(subPage: 0x09, state: engine.snapshotState())!)
        )
        #expect(statusLow.statusFlags.contains(.yellowCapacityExceeded))

        _ = SimControlHandler.handleHTTP(
            requestData: Data("POST /bay/2/fail HTTP/1.1\r\nHost: localhost\r\n\r\n".utf8),
            engine: engine
        )
        let statusFail = try ESAModePageCodec.parseStatusInfo(
            Data(CdbDispatcher.buildESAPage(subPage: 0x09, state: engine.snapshotState())!)
        )
        #expect(statusFail.statusFlags.contains(.badDisk))
    }

    @Test("DDService64d OEM lifecycle: 0x12 createLUN, 0x10 BE32 format+label, 0x0e status, 0x13 deleteLUN, 0x22/0x04/0x07 logs, 0x15 identity, VPD 0x83")
    func oemDashboardCompatibility() throws {
        let engine = SimEngine(state: .simulatorPreset())
        let t = LoopbackTransport(engine: engine)
        try t.login()

        // Write sentinel block to LUN 0 beforehand — formatting LUN 2 MUST NOT wipe LUN 0!
        let lun0Sentinel = [UInt8](repeating: 0x5c, count: 512)
        engine.diskStore.write(lun: 0, lba: 0, data: lun0Sentinel, capacityBytes: 2_000_000_000_000)

        // 1. DDService64d CreateLUN: sysop 0x20 -> uniqueID, then 0xea 0x12 [be64 cap, 0, 0, be16 uid]
        let idRaw = try t.sysopDataIn(opcode: ESASysOp.getNextUniqueLUNID.rawValue, length: 2)
        let uid = idRaw.withUnsafeBytes { Wire.be16($0.bindMemory(to: UInt8.self), 0) }
        var createPayload = [UInt8](repeating: 0, count: 12)
        Wire.putBE64(&createPayload, 0, 5_000_000_000_000)
        Wire.putBE16(&createPayload, 10, uid)
        try t.dataOut(
            cdb: ESACDB.systemOperation(opcode: ESASysOp.createLUN.rawValue, sequence: 1, length: 12, isDataIn: false),
            payload: Data(createPayload)
        )
        let createdVol = engine.snapshotState().volumes.first(where: { $0.uniqueID == uid })
        #expect(createdVol != nil)
        #expect(createdVol?.lunID == 2)
        #expect(createdVol?.maxCapacityBytes == 5_000_000_000_000)

        // 2. Reflected immediately in 0x83 getLUNsInfoEx2 and MODE SENSE 0x15 (name zeroed per FW 2.0.1)
        let ex2 = try t.sysopDataIn(opcode: ESASysOp.getLUNsInfoEx2.rawValue, length: ESAModePageCodec.lunInfoEx2BatchBytes)
        let vols = try ESAModePageCodec.parseLUNInfoEx2([ex2])
        #expect(vols.contains { $0.lunID == 2 && $0.uniqueID == uid })
        let lun15 = engine.handleISCSICdb(cdb: ESACDB.modeSense10(subPage: 0x15, allocationLength: 0x31), payload: [], lun: 2)
        #expect(lun15.sense.isEmpty)
        let parsedMap = try ESAModePageCodec.parseLUNMapping(Data(lun15.data))
        #expect(parsedMap.lunID == 2 && parsedMap.index == uid)
        #expect(parsedMap.name.isEmpty)

        // 3. DoPartitionFormatLUN: 0xea 0x10 BE32 [0..3]=lunID, [4..7]=op (1=format), label @ +0x0c
        var fmtPayload = [UInt8](repeating: 0, count: 0x220)
        Wire.putBE32(&fmtPayload, 0, 2)
        Wire.putBE32(&fmtPayload, 4, 1)
        let label = Array("OEMVolume".utf8)
        fmtPayload.replaceSubrange(0x0c..<(0x0c + label.count), with: label)
        try t.dataOut(
            cdb: ESACDB.systemOperation(opcode: ESASysOp.partitionFormatESA.rawValue, sequence: 2, length: 0x220, isDataIn: false),
            payload: Data(fmtPayload)
        )
        #expect(engine.snapshotState().volumes.first(where: { $0.lunID == 2 })?.name == "OEMVolume")
        #expect(engine.diskStore.read(lun: 0, lba: 0, blocks: 1, capacityBytes: 2_000_000_000_000) == lun0Sentinel)
        let fmtStat = try t.sysopDataIn(opcode: ESASysOp.formatStatusQuery.rawValue, length: 4)
        #expect(Array(fmtStat) == [0, 0, 0, 0])

        // 4. DDService64d DeleteUniqueLUN: 0xea 0x13 [be16 uid, lunID, 0] removes from state
        var delPayload = [UInt8](repeating: 0, count: 4)
        Wire.putBE16(&delPayload, 0, uid)
        delPayload[2] = 2
        try t.dataOut(
            cdb: ESACDB.systemOperation(opcode: ESASysOp.deleteLUN.rawValue, sequence: 3, length: 4, isDataIn: false),
            payload: Data(delPayload)
        )
        #expect(!engine.snapshotState().volumes.contains { $0.uniqueID == uid })

        // 5. User Event Log (0x22) & Diagnostics (0x04 / 0x07) terminate cleanly on chunk 2 (no hang!)
        var st = engine.snapshotState()
        for k in 0..<20 { st.recordEvent(type: 0x01, state: UInt8(k)) }
        engine.withState { $0 = st }

        let uelChunk1 = try t.dataIn(
            cdb: ESACDB.systemOperation(opcode: ESASysOp.userEventLog.rawValue, sequence: 4, length: 0x8000, isDataIn: true, flags: 0x20),
            expectedLength: 0x8000
        )
        #expect(uelChunk1.count > 0x100)
        let uelChunk2 = try t.dataIn(
            cdb: ESACDB.systemOperation(opcode: ESASysOp.userEventLog.rawValue, sequence: 5, length: 0x8000, isDataIn: true, flags: 0x00),
            expectedLength: 0x8000
        )
        #expect(Array(uelChunk2) == [0x04]) // EOT

        let catChunk1 = try t.dataIn(
            cdb: ESACDB.systemOperation(opcode: ESASysOp.uploadDiagnostics.rawValue, sequence: 6, length: 0x800, isDataIn: true, flags: 0x40, controlByte: 0xff),
            expectedLength: 0x800
        )
        #expect(String(decoding: catChunk1, as: UTF8.self).contains("1="))
        let catChunk2 = try t.dataIn(
            cdb: ESACDB.systemOperation(opcode: ESASysOp.uploadDiagnostics.rawValue, sequence: 7, length: 0x800, isDataIn: true, flags: 0x00, controlByte: 0xff),
            expectedLength: 0x800
        )
        #expect(catChunk2.isEmpty)

        let lockedChunk2 = try t.dataIn(
            cdb: ESACDB.systemOperation(opcode: ESASysOp.lockedDiags.rawValue, sequence: 8, length: 0x8000, isDataIn: true, flags: 0x00, controlByte: 0xff),
            expectedLength: 0x8000
        )
        #expect(lockedChunk2.isEmpty)

        // 6. VPD 0x83 carries valid 00 83 header + B810i IEEE OUI
        let vpd83 = engine.handleISCSICdb(cdb: [0x12, 0x01, 0x83, 0x00, 0x40, 0x00], payload: [], lun: 1)
        #expect(vpd83.data.count == 0x17)
        #expect(vpd83.data[0] == 0x00 && vpd83.data[1] == 0x83)
        #expect(vpd83.data[8] == 0x60 && vpd83.data[9] == 0x01 && vpd83.data[10] == 0xa6 && vpd83.data[11] == 0x20)

        // 7. 0x32 network interfaces stores MTU at +0x1c (not +0x18 DNS2)
        let netRaw = engine.handleISCSICdb(cdb: ESACDB.modeSense10(subPage: 0x32, allocationLength: 0x158), payload: [], lun: 0)
        #expect(netRaw.sense.isEmpty)
        let nets = try ESAModePageCodec.parseNetworkInterfaces(Data(netRaw.data))
        #expect(nets[0].mtu == UInt32(engine.snapshotState().mtu))
        let page32 = ESAModePageCodec.extractModePageSlice(Data(netRaw.data))
        let dns2 = page32.withUnsafeBytes { Wire.be32($0.bindMemory(to: UInt8.self), 0x08 + 0x18) }
        let mtuAt1c = page32.withUnsafeBytes { Wire.be32($0.bindMemory(to: UInt8.self), 0x08 + 0x1c) }
        #expect(dns2 == 0)
        #expect(mtuAt1c == UInt32(engine.snapshotState().mtu))
    }
}
