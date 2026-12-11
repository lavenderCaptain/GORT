//
//  CdbDispatcher.swift
//  DroboSimKit
//
//  Maps an incoming CDB (+ optional payload) to byte-exact response bytes,
//  reading the device state to compose mode pages and mutating it for writes.
//
//  Page byte layouts are derived from the codec's parse* offsets (which were
//  themselves verified against DDService64d + live B810i), and the live sub-page
//  matrix. Where the live device pads (LUN page), the builder reproduces the
//  padding rather than the codec's minimal generator.
//
//  MARKS:
//   (LIVE)  = a retained live-capture byte sequence backs this exact layout.
//   (PARSE) = layout derived from a verified parse* offset map.
//   (APPROX)= structurally correct; exact bytes pending a live capture.
//

import Foundation

public struct CdbResult: Equatable, Sendable {
    public var data: [UInt8]
    public var sense: [UInt8]
    /// 0 = GOOD, 2 = CHECK CONDITION.
    public var status: UInt8 { sense.isEmpty ? 0 : 2 }
}

public enum CdbDispatcher {

    // MARK: - Fixed-format sense (18 bytes)

    static func senseGood() -> [UInt8] {
        var s = [UInt8](repeating: 0, count: 18)
        s[0] = 0x70
        s[2] = 0x00 // key NO SENSE
        return s
    }

    static func sense(key: UInt8, asc: UInt8, ascq: UInt8) -> [UInt8] {
        var s = [UInt8](repeating: 0, count: 18)
        s[0] = 0x70
        s[2] = key << 4
        s[14] = asc
        s[15] = ascq
        return s
    }

    static func senseInvalidCDBField() -> [UInt8] { sense(key: 0x05, asc: 0x25, ascq: 0x00) }
    static func senseIllegalCommand()  -> [UInt8] { sense(key: 0x05, asc: 0x20, ascq: 0x00) }

    // MARK: - Top-level dispatch

    public static func dispatch(
        cdb: [UInt8],
        payload: [UInt8] = [],
        state: inout SimDeviceState
    ) -> CdbResult {
        guard !cdb.isEmpty else { return CdbResult(data: [], sense: senseIllegalCommand()) }
        let op = cdb[0]
        switch op {
        case 0x00:                     // TEST UNIT READY
            return CdbResult(data: [], sense: [])
        case 0x03:                     // REQUEST SENSE
            return CdbResult(data: senseGood(), sense: [])
        case 0x12:                     // INQUIRY (standard / VPD)
            return inquiry(cdb: cdb, state: state)
        case 0x18:                     // READ BUFFER
            return CdbResult(data: [UInt8](repeating: 0, count: 4), sense: [])
        case 0x3c:                     // WRITE BUFFER
            return CdbResult(data: [], sense: [])
        case 0x25:                     // READ CAPACITY(10)
            return readCapacity10(cdb: cdb, state: state)
        case 0x9e:                     // READ CAPACITY(16)
            return readCapacity16(cdb: cdb, state: state)
        case 0x5a:                     // MODE SENSE(10)
            return modeSense10(cdb: cdb, state: state)
        case 0x55:                     // MODE SELECT(10)
            return modeSelect10(cdb: cdb, payload: payload, state: &state)
        case 0x15:                     // MODE SELECT(6)
            return modeSelect6(cdb: cdb, payload: payload, state: &state)
        case 0x1a:                     // MODE SENSE(6)
            return CdbResult(data: [], sense: senseIllegalCommand())
        case 0xa0:                     // REPORT LUNS
            return reportLuns(cdb: cdb, state: state)
        case 0xea:                     // vendor system operation
            return vendorSysop(cdb: cdb, payload: payload, state: &state)
        case 0x28, 0x2a:               // WRITE(10) / READ(10) — iSCSI data plane
            return dataCommand(op: op, cdb: cdb, payload: payload)
        default:
            return CdbResult(data: [], sense: senseIllegalCommand())
        }
    }

    /// Minimal handling of data-plane READ/WRITE (the full iSCSI storage plane is
    /// deferred). READ(10) returns zeroed blocks for the requested range;
    /// WRITE(10) acknowledges. This keeps the mgmt plane self-contained.
    static func dataCommand(op: UInt8, cdb: [UInt8], payload: [UInt8]) -> CdbResult {
        let blocks = Int(cdb[7]) << 16 | Int(cdb[8]) << 8 | Int(cdb[9])
        if op == 0x2a {
            return CdbResult(data: [UInt8](repeating: 0, count: blocks * 512), sense: [])
        }
        return CdbResult(data: [], sense: [])
    }

    // MARK: - INQUIRY

    static func inquiry(cdb: [UInt8], state: SimDeviceState) -> CdbResult {
        let alloc = Int(UInt16(cdb[3]) << 8 | UInt16(cdb[4]))
        let evpd = cdb.count > 1 && (cdb[1] & 0x01) != 0
        if !evpd {
            // (APPROX) standard 60-byte inquiry: type 0, vendor "DROBO", product "B810i".
            var d = [UInt8](repeating: 0, count: 0x3c)
            d[0] = 0x00        // direct-access
            d[1] = 0x80        // RMB
            d[2] = 0x05        // SBC
            d[3] = 0x37        // response data format / additional length
            let vendor = "DROBO   "
            d.replaceSubrange(8..<16, with: Array(vendor.utf8))
            let prod = "B810i                 "
            d.replaceSubrange(16..<36, with: Array(prod.utf8))
            let rev = state.firmwareVersion.padding(toLength: 8, withPad: " ", startingAt: 0)
            d.replaceSubrange(36..<44, with: Array(rev.utf8))
            return CdbResult(data: Array(d.prefix(alloc > 0 ? alloc : d.count)), sense: [])
        }
        let page = cdb[2]
        switch page {
        case 0x00: // supported VPD pages (LIVE-ish: 0x80,0x83,0xb0,0xb1,0xb2)
            var d: [UInt8] = [0x00, 0x00, 0x05, 0x00, 0x80, 0x83, 0xb0, 0xb1, 0xb2]
            return CdbResult(data: Array(d.prefix(alloc > 0 ? alloc : d.count)), sense: [])
        case 0x80: // unit serial — client contract (ESADeviceSerial::parse @ 0x10009b600):
            // reads the serial from byte 4 of the response and force-restores the
            // 2nd char to 'R' — matching the firmware's non-hex→'0' filter. So the
            // page is 19 bytes: 80 00 0f 00 + 15 hex-filtered serial chars @ +4.
            var d: [UInt8] = [0x80, 0x00, 0x0f, 0x00]
            let ser = serialUpperHex(state.serial)
            d.append(contentsOf: Array(ser.padding(toLength: 0x0f, withPad: "0", startingAt: 0).utf8))
            return CdbResult(data: Array(d.prefix(alloc > 0 ? alloc : d.count)), sense: [])
        case 0x83: // device serial (NAA) — (APPROX)
            var d: [UInt8] = [0x83, 0x00, 0x0c]
            d.append(contentsOf: Array(repeating: 0, count: 0x0c))
            let ser = serialUpperHex(state.serial)
            d.append(contentsOf: Array(ser.prefix(0x0c).utf8))
            return CdbResult(data: Array(d.prefix(alloc > 0 ? alloc : d.count)), sense: [])
        case 0xb1: // SCSI ports
            var d: [UInt8] = [0xb1, 0x00, 0x04]
            d.append(contentsOf: [0x00, 0x00, 0x00, 0x00])
            return CdbResult(data: d, sense: [])
        default:
            return CdbResult(data: [], sense: senseInvalidCDBField())
        }
    }

    /// Uppercase + keep only [0-9A-F] (the VPD serial filter in handleiSCSIGeneralMgmt).
    static func serialUpperHex(_ serial: String) -> String {
        String(serial.uppercased().map { c -> Character in
            let u = c.asciiValue ?? 0
            if (0x30...0x39).contains(u) || (0x41...0x46).contains(u) { return c }
            return "0"
        })
    }

    // MARK: - READ CAPACITY(10)/(16)

    static func readCapacity10(cdb: [UInt8], state: SimDeviceState) -> CdbResult {
        let lun = luno(cdb)
        guard let vol = state.volumes.first(where: { $0.lunID == lun }) else {
            return CdbResult(data: [], sense: senseInvalidCDBField())
        }
        let blockSize: UInt64 = 512
        let lastLBA = min(UInt64(UInt32.max), vol.maxCapacityBytes / blockSize - 1)
        var d = [UInt8](repeating: 0, count: 8)
        Wire.putBE32(&d, 0, UInt32(lastLBA))
        Wire.putBE32(&d, 4, UInt32(blockSize))
        return CdbResult(data: d, sense: [])
    }

    static func readCapacity16(cdb: [UInt8], state: SimDeviceState) -> CdbResult {
        let lun = luno(cdb)
        guard let vol = state.volumes.first(where: { $0.lunID == lun }) else {
            return CdbResult(data: [], sense: senseInvalidCDBField())
        }
        let blockSize: UInt64 = 512
        let lastLBA = vol.maxCapacityBytes / blockSize - 1
        var d = [UInt8](repeating: 0, count: 32)
        Wire.putBE64(&d, 0, lastLBA)
        Wire.putBE32(&d, 12, UInt32(blockSize))
        return CdbResult(data: d, sense: [])
    }

    // MARK: - MODE SENSE(10)

    static func modeSense10(cdb: [UInt8], state: SimDeviceState) -> CdbResult {
        let page = cdb[2] & 0x3f
        let subPage = cdb[3]
        let alloc = Int(UInt16(cdb[7]) << 8 | UInt16(cdb[8]))
        let dbd = (cdb[1] & 0x08) != 0 // disable block descriptors

        if page == 0x3a {
            guard let p = buildESAPage(subPage: subPage, state: state) else {
                return CdbResult(data: [], sense: senseInvalidCDBField())
            }
            return CdbResult(data: Array(p.prefix(alloc > 0 ? alloc : p.count)), sense: [])
        }
        if page == 0x3f || page == 0x00 {
            // all-pages / parameter header: return the vendor selector page list.
            // (APPROX) — real device lists supported 0x3a sub-pages.
            var pages = [UInt8]([0x3a, 0x01, 0x3a, 0x02, 0x3a, 0x04, 0x3a, 0x05,
                                 0x3a, 0x06, 0x3a, 0x08, 0x3a, 0x09, 0x3a, 0x30,
                                 0x3a, 0x33, 0x3a, 0x35])
            if !dbd && page == 0x00 {
                pages = [0x00, 0x00, 0x00, UInt8(pages.count / 2)] + pages
            }
            return CdbResult(data: Array(pages.prefix(alloc > 0 ? alloc : pages.count)), sense: [])
        }
        // Standard pages 0x01/0x08/0x1c/0x3f — minimal fixed buffers.
        return standardModePage(page: page, dbd: dbd, alloc: alloc)
    }

    static func standardModePage(page: UInt8, dbd: Bool, alloc: Int) -> CdbResult {
        // (APPROX) minimal standard pages.
        switch page {
        case 0x01:
            var p: [UInt8] = [0x01, 0x07, 0x04, 0x01, 0x00, 0x01, 0x00, 0x00]
            if !dbd { p = [0x00, 0x00, 0x00, 0x00] + p }
            return CdbResult(data: Array(p.prefix(alloc > 0 ? alloc : p.count)), sense: [])
        case 0x08:
            var p: [UInt8] = [0x08, 0x07, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00]
            if !dbd { p = [0x00, 0x00, 0x00, 0x00] + p }
            return CdbResult(data: Array(p.prefix(alloc > 0 ? alloc : p.count)), sense: [])
        default:
            return CdbResult(data: [], sense: senseInvalidCDBField())
        }
    }

    // MARK: - MODE SELECT(10) / (6)

    static func modeSelect10(cdb: [UInt8], payload: [UInt8], state: inout SimDeviceState) -> CdbResult {
        let subPage = cdb[3]
        let sp = (cdb[1] & 0x01) != 0 // save page
        if subPage == 0x04 {
            // LUN v1 write: [0x11, 0x00, lunID, be64 maxCap, be64 usedCap]
            let ok = applyLUNWrite(payload: payload, state: &state, saved: sp)
            return ok ? CdbResult(data: [], sense: []) : CdbResult(data: [], sense: senseInvalidCDBField())
        }
        // other sub-page writes: acknowledge (APPROX)
        return CdbResult(data: [], sense: [])
    }

    static func modeSelect6(cdb: [UInt8], payload: [UInt8], state: inout SimDeviceState) -> CdbResult {
        let subPage = cdb[2] & 0x3f
        if subPage == 0x04 {
            let ok = applyLUNWrite(payload: payload, state: &state, saved: true)
            return ok ? CdbResult(data: [], sense: []) : CdbResult(data: [], sense: senseInvalidCDBField())
        }
        return CdbResult(data: [], sense: [])
    }

    static func applyLUNWrite(payload: [UInt8], state: inout SimDeviceState, saved: Bool) -> Bool {
        _ = saved
        guard payload.count >= 0x13 else { return false }
        guard payload[0] == 0x11 && payload[1] == 0x00 else { return false }
        let lunID = payload[2]
        let maxCap = Wire.be64(UnsafeBufferPointer(start: payload, count: payload.count), 3)
        if maxCap == 0 {
            return state.deleteVolume(lunID: lunID)
        }
        return state.addVolume(lunID: lunID, name: "Volume\(lunID)", maxCapacityBytes: maxCap)
    }

    // MARK: - REPORT LUNS

    static func reportLuns(cdb: [UInt8], state: SimDeviceState) -> CdbResult {
        let alloc = Int(UInt16(cdb[7]) << 8 | UInt16(cdb[8]))
        let luns = state.volumes.map { $0.lunID }
        var d = [UInt8](repeating: 0, count: 4)
        Wire.putBE32(&d, 0, UInt32(luns.count * 4))
        for l in luns.sorted() {
            d.append(l)
            d.append(contentsOf: [0x00, 0x00, 0x00])
        }
        return CdbResult(data: Array(d.prefix(alloc > 0 ? alloc : d.count)), sense: [])
    }

    // MARK: - Vendor system operation (0xea)

    static func vendorSysop(cdb: [UInt8], payload: [UInt8], state: inout SimDeviceState) -> CdbResult {
        let dataIn = (cdb[2] & 0x80) != 0
        let opcode = cdb[3]
        let len = Int(UInt16(cdb[7]) << 8 | UInt16(cdb[8]))
        switch opcode {
        case ESASysOp.identifyESA.rawValue:
            return CdbResult(data: [], sense: [])                       // blink LEDs (no-op)
        case ESASysOp.setDimLevel.rawValue:
            if let lvl = payload.first { state.setDimming(lvl) }
            return CdbResult(data: [], sense: [])
        case ESASysOp.getDimLevel.rawValue:
            // Client parses a 2-byte BE16 (DroboSession.getDimLevel).
            var d = [UInt8](repeating: 0, count: 2)
            Wire.putBE16(&d, 0, UInt16(state.dimmingLevel))
            return CdbResult(data: d, sense: [])
        case ESASysOp.getNextUniqueLUNID.rawValue:
            var d = [UInt8](repeating: 0, count: 4)
            Wire.putBE32(&d, 0, UInt32(state.nextUniqueLUNID))
            return CdbResult(data: d, sense: [])
        case ESASysOp.getLUNsInfoEx2.rawValue:
            // Authoritative volume list: one final batch (more-flag bit0 set).
            let p = buildLUNInfoEx2(state: state)
            return CdbResult(data: p, sense: [])
        case ESASysOp.getLunInitiatorExtra.rawValue:
            return CdbResult(data: [UInt8](repeating: 0, count: min(len, 16)), sense: [])
        case ESASysOp.formatESA.rawValue,
             ESASysOp.restartESA.rawValue,
             ESASysOp.standbyESA.rawValue,
             ESASysOp.powerOffESA.rawValue,
             ESASysOp.resizeLUNs.rawValue,
             ESASysOp.setUsedCapacity.rawValue:
            return CdbResult(data: [], sense: [])                       // control ops (no-op)
        default:
            if dataIn { return CdbResult(data: [UInt8](repeating: 0, count: min(len, 8)), sense: []) }
            return CdbResult(data: [], sense: [])
        }
    }

    // MARK: - LUN id helper

    static func luno(_ cdb: [UInt8]) -> UInt8 {
        cdb.count > 4 ? cdb[4] : 0
    }
}
