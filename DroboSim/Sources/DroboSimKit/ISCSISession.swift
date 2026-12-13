//
//  ISCSISession.swift
//  DroboSimKit
//
//  RFC 3720 iSCSI target session state machine + BHS PDU codec for TCP 3260.
//  Handles Discovery (`SendTargets=All`) and Normal sessions, mapping target
//  IQNs (`iqn.2005-06.com.drobo:b810i.<serial>.id<lun>`) to SimEngine LUNs
//  and dispatching SCSI CDBs (READ/WRITE/UNMAP/INQUIRY/CAPACITY/REPORT LUNS)
//  against VirtualDiskStore.
//

import Foundation

/// RFC 3720 iSCSI PDU (48-byte Basic Header Segment + optional Data Segment padded to 4-byte boundary).
public struct ISCSIPDU: Equatable, Sendable {
    public var bhs: [UInt8] // always 48 bytes
    public var data: [UInt8]

    public var opcode: UInt8 { bhs[0] & 0x3f }
    public var immediate: Bool { (bhs[0] & 0x40) != 0 }
    public var flags: UInt8 { bhs[1] }
    public var itt: UInt32 {
        bhs.withUnsafeBufferPointer { Wire.be32($0, 16) }
    }
    public var cmdSN: UInt32 {
        bhs.withUnsafeBufferPointer { Wire.be32($0, 24) }
    }
    public var dataSegmentLength: Int {
        (Int(bhs[5]) << 16) | (Int(bhs[6]) << 8) | Int(bhs[7])
    }

    public init(bhs: [UInt8], data: [UInt8] = []) {
        var paddedBHS = bhs
        if paddedBHS.count < 48 {
            paddedBHS.append(contentsOf: [UInt8](repeating: 0, count: 48 - paddedBHS.count))
        }
        let len = data.count
        paddedBHS[5] = UInt8((len >> 16) & 0xff)
        paddedBHS[6] = UInt8((len >> 8) & 0xff)
        paddedBHS[7] = UInt8(len & 0xff)
        self.bhs = Array(paddedBHS.prefix(48))
        self.data = data
    }

    /// Serializes BHS + data + 0..3 zero pad bytes to a 4-byte boundary.
    public func serialize() -> Data {
        var out = bhs
        out.append(contentsOf: data)
        let rem = data.count & 3
        if rem != 0 {
            out.append(contentsOf: [UInt8](repeating: 0, count: 4 - rem))
        }
        return Data(out)
    }

    public static func paddedLength(_ dataLen: Int) -> Int {
        (dataLen + 3) & ~3
    }

    public static func parseDataSegmentLength(_ bhs: [UInt8]) -> Int {
        guard bhs.count >= 8 else { return 0 }
        return (Int(bhs[5]) << 16) | (Int(bhs[6]) << 8) | Int(bhs[7])
    }
}

/// Stateful RFC 3720 iSCSI session state machine for one accepted TCP 3260 connection.
///
/// Supports:
/// - **Discovery sessions (`SessionType=Discovery`)**: Login stage negotiation + `Text` (`SendTargets=All`) enumerating all active `SimDeviceState.volumes` IQNs and portals.
/// - **Normal sessions (`SessionType=Normal`)**: Target IQN → LUN resolution, initiator registration into `SimEngine.activeInitiators` (surfaced in `0x83 getLUNsInfoEx2`), `NOP-Out`, `SCSI Command` (`READ`/`WRITE`/`UNMAP`/`INQUIRY`/`READ CAPACITY`/`REPORT LUNS`/`MODE SENSE 0x15`), `R2T` + `Data-Out` multi-PDU writes, `Data-In` chunked reads, and `Logout`.
public final class ISCSISessionHandler {
    public let engine: SimEngine
    public let portalAddress: String
    public let peerIP: String

    private var statSN: UInt32 = 1
    private var expCmdSN: UInt32 = 1
    private var tsih: UInt16 = 0
    private var loggedIn = false
    private var isDiscovery = false
    private var targetLUN: UInt8?
    private var initiatorIQN: String = ""
    private var didRegister = false

    // Pending Data-Out write state (for multi-PDU writes via R2T)
    private struct PendingWrite {
        var cdb: [UInt8]
        var lun: UInt16
        var itt: UInt32
        var expectedLen: Int
        var buffer: [UInt8]
    }
    private var pendingWrite: PendingWrite?

    public init(engine: SimEngine, portalAddress: String, peerIP: String = "127.0.0.1") {
        self.engine = engine
        self.portalAddress = portalAddress
        self.peerIP = peerIP
    }

    public func close() {
        if didRegister, let lun = targetLUN {
            engine.unregisterInitiator(lunID: lun, iqn: initiatorIQN, ip: peerIP)
            didRegister = false
        }
    }

    /// Processes one incoming iSCSI PDU and returns 0 or more response PDUs plus
    /// whether the connection should be closed after sending them.
    public func handle(_ pdu: ISCSIPDU) -> (responses: [ISCSIPDU], shouldClose: Bool) {
        switch pdu.opcode {
        case 0x03: // Login Request
            return handleLogin(pdu)
        case 0x04: // Text Request
            return ([handleText(pdu)], false)
        case 0x00: // NOP-Out
            return ([handleNopOut(pdu)], false)
        case 0x01: // SCSI Command
            return (handleSCSICommand(pdu), false)
        case 0x05: // SCSI Data-Out
            return (handleDataOut(pdu), false)
        case 0x02: // Task Management Request
            return ([handleTaskMgmt(pdu)], false)
        case 0x06: // Logout Request
            return ([handleLogout(pdu)], true)
        default:
            return ([makeReject(itt: pdu.itt, reason: 0x04)], false)
        }
    }

    // MARK: - Login (0x03 -> 0x23)

    private func handleLogin(_ pdu: ISCSIPDU) -> ([ISCSIPDU], Bool) {
        let kv = parseKeyValues(pdu.data)
        if let ini = kv["InitiatorName"], !ini.isEmpty {
            initiatorIQN = ini
        }
        if kv["SessionType"]?.lowercased() == "discovery" {
            isDiscovery = true
        }
        if let tname = kv["TargetName"] {
            if let lun = resolveTargetLUN(tname) {
                targetLUN = lun
            } else {
                return ([makeLoginError(pdu, statusClass: 0x02, statusDetail: 0x03)], true)
            }
        }

        let transit = (pdu.flags & 0x80) != 0
        let csg = (pdu.flags >> 2) & 0x03
        let nsg = pdu.flags & 0x03

        if pdu.cmdSN != 0 && !loggedIn {
            expCmdSN = pdu.cmdSN
        }

        var respPairs: [(String, String)] = []
        if csg == 0 {
            respPairs.append(("TargetPortalGroupTag", "1"))
            if kv["AuthMethod"] != nil {
                respPairs.append(("AuthMethod", "None"))
            }
        }
        if csg == 1 || (csg == 0 && transit && nsg == 3) {
            if csg == 1 {
                respPairs.append(("TargetPortalGroupTag", "1"))
            }
            respPairs.append(("HeaderDigest", "None"))
            respPairs.append(("DataDigest", "None"))
            respPairs.append(("MaxRecvDataSegmentLength", "262144"))
            if !isDiscovery {
                respPairs.append(("InitialR2T", "Yes"))
                respPairs.append(("ImmediateData", "Yes"))
                respPairs.append(("MaxBurstLength", "262144"))
                respPairs.append(("FirstBurstLength", "65536"))
                respPairs.append(("DefaultTime2Wait", "2"))
                respPairs.append(("DefaultTime2Retain", "20"))
                respPairs.append(("MaxOutstandingR2T", "1"))
                respPairs.append(("DataPDUInOrder", "Yes"))
                respPairs.append(("DataSequenceInOrder", "Yes"))
                respPairs.append(("ErrorRecoveryLevel", "0"))
            }
        }

        let nextStage: UInt8 = transit ? nsg : csg
        if transit && nsg == 3 {
            loggedIn = true
            tsih = 1
            if !isDiscovery {
                if targetLUN == nil {
                    targetLUN = engine.snapshotState().volumes.first?.lunID
                }
                if let lun = targetLUN, !initiatorIQN.isEmpty {
                    engine.registerInitiator(lunID: lun, iqn: initiatorIQN, ip: peerIP)
                    didRegister = true
                }
            }
        }

        var bhs = [UInt8](repeating: 0, count: 48)
        bhs[0] = 0x23
        bhs[1] = (transit ? 0x80 : 0x00) | (csg << 2) | nextStage
        bhs.replaceSubrange(8..<14, with: pdu.bhs[8..<14]) // ISID
        Wire.putBE16(&bhs, 14, tsih)
        Wire.putBE32(&bhs, 16, pdu.itt)
        Wire.putBE32(&bhs, 24, nextStatSN())
        Wire.putBE32(&bhs, 28, expCmdSN)
        Wire.putBE32(&bhs, 32, expCmdSN &+ 16)
        return ([ISCSIPDU(bhs: bhs, data: encodeKeyValues(respPairs))], false)
    }

    private func makeLoginError(_ pdu: ISCSIPDU, statusClass: UInt8, statusDetail: UInt8) -> ISCSIPDU {
        var bhs = [UInt8](repeating: 0, count: 48)
        bhs[0] = 0x23
        bhs[1] = pdu.flags & 0x0f
        bhs.replaceSubrange(8..<14, with: pdu.bhs[8..<14])
        Wire.putBE32(&bhs, 16, pdu.itt)
        Wire.putBE32(&bhs, 24, statSN)
        Wire.putBE32(&bhs, 28, expCmdSN)
        Wire.putBE32(&bhs, 32, expCmdSN &+ 16)
        bhs[36] = statusClass
        bhs[37] = statusDetail
        return ISCSIPDU(bhs: bhs)
    }

    // MARK: - Text (0x04 -> 0x24)

    private func handleText(_ pdu: ISCSIPDU) -> ISCSIPDU {
        if !pdu.immediate { expCmdSN &+= 1 }
        let kv = parseKeyValues(pdu.data)
        var outPairs: [(String, String)] = []
        if let st = kv["SendTargets"] {
            let state = engine.snapshotState()
            let serialLower = state.serial.lowercased()
            let portal = (!portalAddress.isEmpty && portalAddress != "0.0.0.0")
                ? portalAddress
                : (state.localIPs.first(where: { $0 != "0.0.0.0" && !$0.isEmpty }) ?? "127.0.0.1")
            for v in state.volumes {
                let iqn = "iqn.2005-06.com.drobo:b810i.\(serialLower).id\(v.lunID)"
                if st.caseInsensitiveCompare("All") == .orderedSame || st == iqn {
                    outPairs.append(("TargetName", iqn))
                    outPairs.append(("TargetAddress", "\(portal):3260,1"))
                }
            }
        }
        var bhs = [UInt8](repeating: 0, count: 48)
        bhs[0] = 0x24
        bhs[1] = 0x80 // Final
        Wire.putBE32(&bhs, 16, pdu.itt)
        Wire.putBE32(&bhs, 20, 0xffff_ffff) // TTT
        Wire.putBE32(&bhs, 24, nextStatSN())
        Wire.putBE32(&bhs, 28, expCmdSN)
        Wire.putBE32(&bhs, 32, expCmdSN &+ 16)
        return ISCSIPDU(bhs: bhs, data: encodeKeyValues(outPairs))
    }

    // MARK: - NOP-Out (0x00 -> 0x20)

    private func handleNopOut(_ pdu: ISCSIPDU) -> ISCSIPDU {
        if !pdu.immediate && pdu.itt != 0xffff_ffff { expCmdSN &+= 1 }
        var bhs = [UInt8](repeating: 0, count: 48)
        bhs[0] = 0x20
        bhs[1] = 0x80
        bhs.replaceSubrange(8..<16, with: pdu.bhs[8..<16]) // LUN
        Wire.putBE32(&bhs, 16, pdu.itt)
        Wire.putBE32(&bhs, 20, 0xffff_ffff)
        Wire.putBE32(&bhs, 24, pdu.itt == 0xffff_ffff ? statSN : nextStatSN())
        Wire.putBE32(&bhs, 28, expCmdSN)
        Wire.putBE32(&bhs, 32, expCmdSN &+ 16)
        return ISCSIPDU(bhs: bhs, data: pdu.data)
    }

    // MARK: - SCSI Command (0x01) + Data-Out (0x05)

    private func handleSCSICommand(_ pdu: ISCSIPDU) -> [ISCSIPDU] {
        if !pdu.immediate { expCmdSN &+= 1 }
        let isWrite = (pdu.flags & 0x20) != 0
        let isRead = (pdu.flags & 0x40) != 0
        let expectedLen = pdu.bhs.withUnsafeBufferPointer { Int(Wire.be32($0, 20)) }
        let cdb = Array(pdu.bhs[32..<48])
        let lun = resolvedLUN(fromBHS: pdu.bhs)

        if isWrite && pdu.data.count < expectedLen {
            let remaining = expectedLen - pdu.data.count
            pendingWrite = PendingWrite(
                cdb: cdb,
                lun: lun,
                itt: pdu.itt,
                expectedLen: expectedLen,
                buffer: pdu.data
            )
            // Issue R2T (0x31) for the remaining bytes
            var r2t = [UInt8](repeating: 0, count: 48)
            r2t[0] = 0x31
            r2t[1] = 0x80
            r2t.replaceSubrange(8..<16, with: pdu.bhs[8..<16])
            Wire.putBE32(&r2t, 16, pdu.itt)
            Wire.putBE32(&r2t, 20, 1) // TTT
            Wire.putBE32(&r2t, 24, statSN)
            Wire.putBE32(&r2t, 28, expCmdSN)
            Wire.putBE32(&r2t, 32, expCmdSN &+ 16)
            Wire.putBE32(&r2t, 36, 0) // R2TSN
            Wire.putBE32(&r2t, 40, UInt32(pdu.data.count))
            Wire.putBE32(&r2t, 44, UInt32(remaining))
            return [ISCSIPDU(bhs: r2t)]
        }

        let result = engine.handleISCSICdb(cdb: cdb, payload: pdu.data, lun: lun)
        return buildSCSIReplies(itt: pdu.itt, isRead: isRead, expectedLen: expectedLen, result: result)
    }

    private func handleDataOut(_ pdu: ISCSIPDU) -> [ISCSIPDU] {
        guard var pw = pendingWrite, pw.itt == pdu.itt else {
            return [makeReject(itt: pdu.itt, reason: 0x09)]
        }
        pw.buffer.append(contentsOf: pdu.data)
        if pw.buffer.count < pw.expectedLen {
            pendingWrite = pw
            return []
        }
        pendingWrite = nil
        let payload = Array(pw.buffer.prefix(pw.expectedLen))
        let result = engine.handleISCSICdb(cdb: pw.cdb, payload: payload, lun: pw.lun)
        return buildSCSIReplies(itt: pdu.itt, isRead: false, expectedLen: pw.expectedLen, result: result)
    }

    private func buildSCSIReplies(itt: UInt32, isRead: Bool, expectedLen: Int, result: CdbResult) -> [ISCSIPDU] {
        if !result.sense.isEmpty {
            // 0x21 SCSI Response with CHECK CONDITION + sense
            var bhs = [UInt8](repeating: 0, count: 48)
            bhs[0] = 0x21
            bhs[1] = 0x80
            bhs[2] = 0x00 // Command Completed at Target
            bhs[3] = 0x02 // CHECK CONDITION
            Wire.putBE32(&bhs, 16, itt)
            Wire.putBE32(&bhs, 24, nextStatSN())
            Wire.putBE32(&bhs, 28, expCmdSN)
            Wire.putBE32(&bhs, 32, expCmdSN &+ 16)
            var seg = [UInt8](repeating: 0, count: 2 + result.sense.count)
            Wire.putBE16(&seg, 0, UInt16(result.sense.count))
            seg.replaceSubrange(2..<seg.count, with: result.sense)
            return [ISCSIPDU(bhs: bhs, data: seg)]
        }

        if isRead && !result.data.isEmpty {
            let maxSeg = 65536
            let total = min(result.data.count, expectedLen > 0 ? expectedLen : result.data.count)
            let residual = expectedLen > total ? expectedLen - total : 0
            var pdus: [ISCSIPDU] = []
            var offset = 0
            var dataSN: UInt32 = 0
            let sn = nextStatSN()
            while offset < total {
                let chunkLen = min(maxSeg, total - offset)
                let isLast = (offset + chunkLen) >= total
                var bhs = [UInt8](repeating: 0, count: 48)
                bhs[0] = 0x25
                bhs[1] = isLast ? (0x80 | 0x01 | (residual > 0 ? 0x02 : 0x00)) : 0x00 // F + S (+ U on underflow)
                bhs[3] = isLast ? 0x00 : 0x00
                Wire.putBE32(&bhs, 16, itt)
                Wire.putBE32(&bhs, 20, 0xffff_ffff)
                Wire.putBE32(&bhs, 24, sn)
                Wire.putBE32(&bhs, 28, expCmdSN)
                Wire.putBE32(&bhs, 32, expCmdSN &+ 16)
                Wire.putBE32(&bhs, 36, dataSN)
                Wire.putBE32(&bhs, 40, UInt32(offset))
                if isLast && residual > 0 {
                    Wire.putBE32(&bhs, 44, UInt32(residual))
                }
                pdus.append(ISCSIPDU(bhs: bhs, data: Array(result.data[offset..<(offset + chunkLen)])))
                offset += chunkLen
                dataSN &+= 1
            }
            return pdus
        }

        // 0x21 SCSI Response GOOD (no read data or 0-byte read)
        var bhs = [UInt8](repeating: 0, count: 48)
        bhs[0] = 0x21
        bhs[1] = 0x80 | (isRead && expectedLen > 0 ? 0x02 : 0x00)
        bhs[2] = 0x00
        bhs[3] = 0x00
        Wire.putBE32(&bhs, 16, itt)
        Wire.putBE32(&bhs, 24, nextStatSN())
        Wire.putBE32(&bhs, 28, expCmdSN)
        Wire.putBE32(&bhs, 32, expCmdSN &+ 16)
        if isRead && expectedLen > 0 {
            Wire.putBE32(&bhs, 44, UInt32(expectedLen))
        }
        return [ISCSIPDU(bhs: bhs)]
    }

    // MARK: - Task Management (0x02 -> 0x22) & Logout (0x06 -> 0x26)

    private func handleTaskMgmt(_ pdu: ISCSIPDU) -> ISCSIPDU {
        if !pdu.immediate { expCmdSN &+= 1 }
        var bhs = [UInt8](repeating: 0, count: 48)
        bhs[0] = 0x22
        bhs[1] = 0x80
        bhs[2] = 0x00 // Function Complete
        Wire.putBE32(&bhs, 16, pdu.itt)
        Wire.putBE32(&bhs, 24, nextStatSN())
        Wire.putBE32(&bhs, 28, expCmdSN)
        Wire.putBE32(&bhs, 32, expCmdSN &+ 16)
        return ISCSIPDU(bhs: bhs)
    }

    private func handleLogout(_ pdu: ISCSIPDU) -> ISCSIPDU {
        if !pdu.immediate { expCmdSN &+= 1 }
        close()
        var bhs = [UInt8](repeating: 0, count: 48)
        bhs[0] = 0x26
        bhs[1] = 0x80
        bhs[2] = 0x00 // Closed successfully
        Wire.putBE32(&bhs, 16, pdu.itt)
        Wire.putBE32(&bhs, 24, nextStatSN())
        Wire.putBE32(&bhs, 28, expCmdSN)
        Wire.putBE32(&bhs, 32, expCmdSN &+ 16)
        return ISCSIPDU(bhs: bhs)
    }

    private func makeReject(itt: UInt32, reason: UInt8) -> ISCSIPDU {
        var bhs = [UInt8](repeating: 0, count: 48)
        bhs[0] = 0x3f
        bhs[1] = 0x80
        bhs[2] = reason
        Wire.putBE32(&bhs, 16, itt)
        Wire.putBE32(&bhs, 24, nextStatSN())
        Wire.putBE32(&bhs, 28, expCmdSN)
        Wire.putBE32(&bhs, 32, expCmdSN &+ 16)
        return ISCSIPDU(bhs: bhs)
    }

    // MARK: - Helpers

    private func nextStatSN() -> UInt32 {
        let cur = statSN
        statSN &+= 1
        return cur
    }

    private func resolveTargetLUN(_ targetName: String) -> UInt8? {
        let state = engine.snapshotState()
        let serialLower = state.serial.lowercased()
        for v in state.volumes {
            let iqn = "iqn.2005-06.com.drobo:b810i.\(serialLower).id\(v.lunID)"
            if targetName.caseInsensitiveCompare(iqn) == .orderedSame {
                return v.lunID
            }
        }
        return nil
    }

    private func resolvedLUN(fromBHS bhs: [UInt8]) -> UInt16 {
        if let targetLUN { return UInt16(targetLUN) }
        // Single-level SAM LUN at [8..9]
        return (UInt16(bhs[8] & 0x3f) << 8) | UInt16(bhs[9])
    }

    private func parseKeyValues(_ data: [UInt8]) -> [String: String] {
        let text = String(decoding: data, as: UTF8.self)
        var out: [String: String] = [:]
        for part in text.split(separator: "\0") {
            let s = String(part)
            guard let eq = s.firstIndex(of: "=") else { continue }
            let k = String(s[..<eq])
            let v = String(s[s.index(after: eq)...])
            out[k] = v
        }
        return out
    }

    private func encodeKeyValues(_ pairs: [(String, String)]) -> [UInt8] {
        var bytes: [UInt8] = []
        for (k, v) in pairs {
            bytes.append(contentsOf: "\(k)=\(v)".utf8)
            bytes.append(0)
        }
        return bytes
    }
}
