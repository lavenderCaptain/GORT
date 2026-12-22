//
//  CdbDispatcher.swift
//  GortSimKit
//
//  Maps an incoming CDB (+ optional payload) to byte-exact response bytes
//  matching B810i firmware 2.0.1 (VxWorks + RTP HAManager).
//

import Foundation

public struct CdbResult: Equatable, Sendable {
    public var data: [UInt8]
    public var sense: [UInt8]
    /// 0 = GOOD, 2 = CHECK CONDITION.
    public var status: UInt8 { sense.isEmpty ? 0 : 2 }
}

public enum CdbDispatcher {

    // MARK: - Fixed-format sense (14 bytes — the firmware's exact layout)
    //
    // iscsiFillStatusBlockInfo @ 0x10b1ff0 (VxWorks):
    //   70 00 key 00 00 00 00 06 00 00 00 00 asc ascq

    static func senseGood() -> [UInt8] { sense(key: 0x00) }

    static func sense(key: UInt8, asc: UInt8 = 0, ascq: UInt8 = 0) -> [UInt8] {
        var s = [UInt8](repeating: 0, count: 14)
        s[0] = 0x70
        s[2] = key          // raw key (firmware quirk: low nibble)
        s[7] = 0x06         // additional sense length
        s[0xc] = asc
        s[0xd] = ascq
        return s
    }

    static func senseInvalidCDBField() -> [UInt8] { sense(key: 0x05, asc: 0x24) }
    static func senseIllegalCommand()  -> [UInt8] { sense(key: 0x05, asc: 0x20) }
    static func senseLUNNotSupported() -> [UInt8] { sense(key: 0x03, asc: 0x25) }
    static func senseLBAOutOfRange()   -> [UInt8] { sense(key: 0x05, asc: 0x21) }
    static func senseReadFailure()     -> [UInt8] { sense(key: 0x03, asc: 0x11, ascq: 0x01) }
    static func senseWriteFailure()    -> [UInt8] { sense(key: 0x03, asc: 0x00) }
    static func senseNotReady()        -> [UInt8] { sense(key: 0x02, asc: 0x04) }

    // MARK: - Standby Filter (`iSCSIMSFilterCommandWhenNotActive`)

    private static func isBlockedInStandby(_ cdb: [UInt8]) -> Bool {
        guard let op = cdb.first else { return false }
        switch op {
        case 0x28, 0x2a, 0x88, 0x8a, 0xea, 0xeb:
            return true
        case 0x55, 0x5a:
            return cdb.count > 2 && (cdb[2] & 0x3f) == 0x3a
        default:
            return false
        }
    }

    // MARK: - Top-level dispatch

    public static func dispatch(
        cdb: [UInt8],
        payload: [UInt8] = [],
        state: inout SimDeviceState,
        diskStore: VirtualDiskStore? = nil,
        lunOverride: UInt16? = nil
    ) -> CdbResult {
        guard !cdb.isEmpty else { return CdbResult(data: [], sense: senseIllegalCommand()) }
        if state.inStandby && isBlockedInStandby(cdb) {
            return CdbResult(data: [], sense: senseNotReady())
        }
        let op = cdb[0]
        let activeLUN = lunOverride ?? storageLUN(cdb)
        switch op {
        case 0x00:                     // TEST UNIT READY
            return state.inStandby ? CdbResult(data: [], sense: senseNotReady()) : CdbResult(data: [], sense: [])
        case 0x03:                     // REQUEST SENSE
            return CdbResult(data: senseGood(), sense: [])
        case 0x12:                     // INQUIRY (standard / VPD)
            return inquiry(cdb: cdb, state: state, lun: activeLUN)
        case 0x18:                     // READ BUFFER
            return CdbResult(data: [UInt8](repeating: 0, count: 4), sense: [])
        case 0x3c:                     // WRITE BUFFER
            return CdbResult(data: [], sense: [])
        case 0x1b, 0x1e, 0x2f, 0x35:   // START STOP UNIT, PREVENT ALLOW MEDIUM REMOVAL, VERIFY(10), SYNCHRONIZE CACHE(10)
            return CdbResult(data: [], sense: [])
        case 0x25:                     // READ CAPACITY(10)
            return readCapacity10(cdb: cdb, state: state, lunOverride: lunOverride)
        case 0x9e:                     // READ CAPACITY(16)
            return readCapacity16(cdb: cdb, state: state, lunOverride: lunOverride)
        case 0x5a:                     // MODE SENSE(10)
            return modeSense10(cdb: cdb, state: state, lun: activeLUN)
        case 0x55:                     // MODE SELECT(10)
            return modeSelect10(cdb: cdb, payload: payload, state: &state)
        case 0x15:                     // MODE SELECT(6)
            return modeSelect6(cdb: cdb, payload: payload, state: &state)
        case 0x1a:                     // MODE SENSE(6)
            return modeSense6(cdb: cdb)
        case 0xa0:                     // REPORT LUNS
            return reportLuns(cdb: cdb, state: state, lunOverride: lunOverride)
        case 0xea:                     // vendor system operation
            return vendorSysop(cdb: cdb, payload: payload, state: &state, diskStore: diskStore)
        case 0x28:                     // READ(10) — storage plane
            return read10(cdb: cdb, state: state, lun: activeLUN, diskStore: diskStore)
        case 0x2a:                     // WRITE(10) — storage plane
            let r = write10(cdb: cdb, payload: payload, state: state, lun: activeLUN, diskStore: diskStore)
            if r.sense.isEmpty, let diskStore, activeLUN <= 0xff {
                updateUsedFromDiskStore(lun: UInt8(activeLUN), state: &state, diskStore: diskStore)
            }
            return r
        case 0x88:                     // READ(16) — storage plane
            return read16(cdb: cdb, state: state, lun: activeLUN, diskStore: diskStore)
        case 0x8a:                     // WRITE(16) — storage plane
            let r = write16(cdb: cdb, payload: payload, state: state, lun: activeLUN, diskStore: diskStore)
            if r.sense.isEmpty, let diskStore, activeLUN <= 0xff {
                updateUsedFromDiskStore(lun: UInt8(activeLUN), state: &state, diskStore: diskStore)
            }
            return r
        case 0x93:                     // WRITE UNMAP (16) — storage plane
            return unmap16(cdb: cdb, payload: payload, state: state, lun: activeLUN, diskStore: diskStore)
        default:
            return CdbResult(data: [], sense: senseIllegalCommand())
        }
    }

    // MARK: - Storage plane (READ / WRITE / UNMAP) — VxWorks error map

    static func storageLUN(_ cdb: [UInt8]) -> UInt16 { 0 }

    static func maxBlockCount(lun: UInt16, state: SimDeviceState) -> UInt64? {
        guard let vol = state.volumes.first(where: { UInt16($0.lunID) == lun }) else {
            return nil
        }
        return vol.maxCapacityBytes / 512
    }

    @inline(__always)
    static func be16c(_ cdb: [UInt8], _ o: Int) -> UInt16 {
        UInt16(cdb[o]) << 8 | UInt16(cdb[o + 1])
    }
    @inline(__always)
    static func be32c(_ cdb: [UInt8], _ o: Int) -> UInt32 {
        UInt32(cdb[o]) << 24 | UInt32(cdb[o + 1]) << 16
            | UInt32(cdb[o + 2]) << 8 | UInt32(cdb[o + 3])
    }
    @inline(__always)
    static func be64c(_ cdb: [UInt8], _ o: Int) -> UInt64 {
        UInt64(be32c(cdb, o)) << 32 | UInt64(be32c(cdb, o + 4))
    }

    static func read10(
        cdb: [UInt8],
        state: SimDeviceState,
        lun: UInt16,
        diskStore: VirtualDiskStore? = nil
    ) -> CdbResult {
        guard cdb.count >= 10 else { return CdbResult(data: [], sense: senseInvalidCDBField()) }
        if lun > 0x100 { return CdbResult(data: [], sense: senseLUNNotSupported()) }
        guard let capacity = maxBlockCount(lun: lun, state: state) else {
            return CdbResult(data: [], sense: senseLUNNotSupported())
        }
        let lba = UInt64(be32c(cdb, 2))
        let blocks = UInt64(be16c(cdb, 7))
        guard lba + blocks <= capacity else {
            return CdbResult(data: [], sense: senseReadFailure())
        }
        if let diskStore {
            let data = diskStore.read(lun: UInt8(lun), lba: lba, blocks: Int(blocks), capacityBytes: capacity * 512)
            return CdbResult(data: data, sense: [])
        }
        return CdbResult(data: [UInt8](repeating: 0, count: Int(blocks * 512)), sense: [])
    }

    static func write10(
        cdb: [UInt8],
        payload: [UInt8],
        state: SimDeviceState,
        lun: UInt16,
        diskStore: VirtualDiskStore? = nil
    ) -> CdbResult {
        guard cdb.count >= 10 else { return CdbResult(data: [], sense: senseInvalidCDBField()) }
        if lun > 0x100 { return CdbResult(data: [], sense: senseLUNNotSupported()) }
        guard let capacity = maxBlockCount(lun: lun, state: state) else {
            return CdbResult(data: [], sense: senseLUNNotSupported())
        }
        let lba = UInt64(be32c(cdb, 2))
        let blocks = UInt64(be16c(cdb, 7))
        if blocks > 0 && payload.isEmpty {
            return CdbResult(data: [], sense: senseWriteFailure())
        }
        guard lba + blocks <= capacity else {
            return CdbResult(data: [], sense: senseWriteFailure())
        }
        if let diskStore {
            diskStore.write(lun: UInt8(lun), lba: lba, data: payload, capacityBytes: capacity * 512)
        }
        return CdbResult(data: [], sense: [])
    }

    static func read16(
        cdb: [UInt8],
        state: SimDeviceState,
        lun: UInt16,
        diskStore: VirtualDiskStore? = nil
    ) -> CdbResult {
        guard cdb.count >= 16 else { return CdbResult(data: [], sense: senseInvalidCDBField()) }
        if lun > 0x100 { return CdbResult(data: [], sense: senseLUNNotSupported()) }
        guard let capacity = maxBlockCount(lun: lun, state: state) else {
            return CdbResult(data: [], sense: senseLUNNotSupported())
        }
        let lba = be64c(cdb, 2)
        let blocks = UInt64(be32c(cdb, 10))
        guard lba + blocks <= capacity else {
            return CdbResult(data: [], sense: senseReadFailure())
        }
        if let diskStore {
            let data = diskStore.read(lun: UInt8(lun), lba: lba, blocks: Int(blocks), capacityBytes: capacity * 512)
            return CdbResult(data: data, sense: [])
        }
        return CdbResult(data: [UInt8](repeating: 0, count: Int(blocks * 512)), sense: [])
    }

    static func write16(
        cdb: [UInt8],
        payload: [UInt8],
        state: SimDeviceState,
        lun: UInt16,
        diskStore: VirtualDiskStore? = nil
    ) -> CdbResult {
        guard cdb.count >= 16 else { return CdbResult(data: [], sense: senseInvalidCDBField()) }
        if lun > 0x100 { return CdbResult(data: [], sense: senseLUNNotSupported()) }
        guard let capacity = maxBlockCount(lun: lun, state: state) else {
            return CdbResult(data: [], sense: senseLUNNotSupported())
        }
        let lba = be64c(cdb, 2)
        let blocks = UInt64(be32c(cdb, 10))
        if blocks > 0 && payload.isEmpty {
            return CdbResult(data: [], sense: senseWriteFailure())
        }
        guard lba + blocks <= capacity else {
            return CdbResult(data: [], sense: senseWriteFailure())
        }
        if let diskStore {
            diskStore.write(lun: UInt8(lun), lba: lba, data: payload, capacityBytes: capacity * 512)
        }
        return CdbResult(data: [], sense: [])
    }

    static func unmap16(
        cdb: [UInt8],
        payload: [UInt8],
        state: SimDeviceState,
        lun: UInt16,
        diskStore: VirtualDiskStore? = nil
    ) -> CdbResult {
        guard cdb.count >= 16 else { return CdbResult(data: [], sense: senseInvalidCDBField()) }
        if payload.isEmpty {
            return CdbResult(data: [], sense: sense(key: 0x05, asc: 0x20))
        }
        if (cdb[1] & 0x10) != 0 {
            return CdbResult(data: [], sense: sense(key: 0x05, asc: 0x24))
        }
        let transferLen = be32c(cdb, 10)
        if transferLen == 0 {
            return CdbResult(data: [], sense: sense(key: 0x05, asc: 0x24))
        }
        let capacity = maxBlockCount(lun: lun, state: state) ?? 0
        let endLBA = UInt64(be32c(cdb, 2)) &+ UInt64(be32c(cdb, 6)) &+ UInt64(transferLen)
        if endLBA > capacity {
            return CdbResult(data: [], sense: senseLBAOutOfRange())
        }
        if (cdb[1] & 0x08) == 0 {
            return CdbResult(data: [], sense: sense(key: 0x05, asc: 0x24))
        }
        if let diskStore, lun <= 0xff {
            let lba = be64c(cdb, 2)
            diskStore.unmap(lun: UInt8(lun), lba: lba, blocks: UInt64(transferLen), capacityBytes: capacity * 512)
        }
        return CdbResult(data: [], sense: [])
    }

    private static func updateUsedFromDiskStore(lun: UInt8, state: inout SimDeviceState, diskStore: VirtualDiskStore) {
        let alloc = diskStore.allocatedBytes(lun: lun)
        if let idx = state.volumes.firstIndex(where: { $0.lunID == lun }), alloc > state.volumes[idx].usedCapacityBytes {
            state.volumes[idx].usedCapacityBytes = min(state.volumes[idx].maxCapacityBytes, alloc)
        }
    }

    // MARK: - INQUIRY

    static func inquiry(cdb: [UInt8], state: SimDeviceState, lun: UInt16 = 0) -> CdbResult {
        let alloc = Int(UInt16(cdb[3]) << 8 | UInt16(cdb[4]))
        let evpd = cdb.count > 1 && (cdb[1] & 0x01) != 0
        if !evpd {
            var d = [UInt8](repeating: 0, count: 0x3c)
            d[0] = 0x00        // direct-access
            d[1] = 0x80        // RMB
            d[2] = 0x05        // SBC
            d[3] = 0x37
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
        case 0x00:
            let d: [UInt8] = [0x00, 0x00, 0x05, 0x00, 0x80, 0x83, 0xb0, 0xb1, 0xb2]
            return CdbResult(data: Array(d.prefix(alloc > 0 ? alloc : d.count)), sense: [])
        case 0x80:
            var d: [UInt8] = [0x00, 0x80, 0x00, 0x0f]
            let ser = serialUpperHex(state.serial)
            d.append(contentsOf: Array(ser.padding(toLength: 0x0f, withPad: "0", startingAt: 0).utf8))
            return CdbResult(data: Array(d.prefix(alloc > 0 ? alloc : d.count)), sense: [])
        case 0x83:
            var d = [UInt8](repeating: 0, count: 0x17)
            d[0] = 0x00; d[1] = 0x83; d[2] = 0x00; d[3] = 0x13
            d[4] = 0x01; d[5] = 0x03; d[6] = 0x00; d[7] = 0x10
            d[8] = 0x60; d[9] = 0x01; d[10] = 0xa6; d[11] = 0x20
            d[12] = UInt8((lun >> 8) & 0xff)
            d[13] = UInt8(lun & 0xff)
            let ser = Array(serialUpperHex(state.serial).utf8.prefix(9))
            d.replaceSubrange(14..<(14 + ser.count), with: ser)
            return CdbResult(data: Array(d.prefix(alloc > 0 ? alloc : d.count)), sense: [])
        case 0xb0:
            var d = [UInt8](repeating: 0, count: 64)
            d[1] = 0xb0; d[3] = 0x3c
            Wire.putBE16(&d, 6, 8)
            Wire.putBE32(&d, 8, 2048)
            Wire.putBE32(&d, 12, 512)
            Wire.putBE32(&d, 20, 65536)
            Wire.putBE32(&d, 24, 1)
            return CdbResult(data: Array(d.prefix(alloc > 0 ? alloc : d.count)), sense: [])
        case 0xb1:
            let d: [UInt8] = [0x00, 0xb1, 0x00, 0x04, 0x00, 0x00, 0x00, 0x00]
            return CdbResult(data: Array(d.prefix(alloc > 0 ? alloc : d.count)), sense: [])
        case 0xb2:
            let d: [UInt8] = [0x00, 0xb2, 0x00, 0x04, 0x00, 0x80, 0x02, 0x00]
            return CdbResult(data: Array(d.prefix(alloc > 0 ? alloc : d.count)), sense: [])
        default:
            return CdbResult(data: [], sense: senseInvalidCDBField())
        }
    }

    static func serialUpperHex(_ serial: String) -> String {
        String(serial.uppercased().map { c -> Character in
            let u = c.asciiValue ?? 0
            if (0x30...0x39).contains(u) || (0x41...0x46).contains(u) { return c }
            return "0"
        })
    }

    // MARK: - READ CAPACITY(10)/(16)

    static func readCapacity10(cdb: [UInt8], state: SimDeviceState, lunOverride: UInt16? = nil) -> CdbResult {
        let lun = lunOverride ?? UInt16(luno(cdb))
        guard let vol = state.volumes.first(where: { UInt16($0.lunID) == lun }) else {
            return CdbResult(data: [], sense: senseInvalidCDBField())
        }
        let blockSize: UInt64 = 512
        let lastLBA = min(UInt64(UInt32.max), vol.maxCapacityBytes / blockSize - 1)
        var d = [UInt8](repeating: 0, count: 8)
        Wire.putBE32(&d, 0, UInt32(lastLBA))
        Wire.putBE32(&d, 4, UInt32(blockSize))
        return CdbResult(data: d, sense: [])
    }

    static func readCapacity16(cdb: [UInt8], state: SimDeviceState, lunOverride: UInt16? = nil) -> CdbResult {
        let lun = lunOverride ?? UInt16(luno(cdb))
        guard let vol = state.volumes.first(where: { UInt16($0.lunID) == lun }) else {
            return CdbResult(data: [], sense: senseInvalidCDBField())
        }
        let blockSize: UInt64 = 512
        let lastLBA = vol.maxCapacityBytes / blockSize - 1
        var d = [UInt8](repeating: 0, count: 32)
        Wire.putBE64(&d, 0, lastLBA)
        Wire.putBE32(&d, 12, UInt32(blockSize))
        return CdbResult(data: d, sense: [])
    }

    static func modeSense6(cdb: [UInt8]) -> CdbResult {
        let page = cdb[2] & 0x3f
        let alloc = cdb.count > 4 ? Int(cdb[4]) : 0
        switch page {
        case 0x08:
            let p: [UInt8] = [0x0f, 0x00, 0x00, 0x00, 0x08, 0x0a, 0x04, 0x00, 0xff, 0xff, 0x00, 0x00, 0xff, 0xff, 0x00, 0x00]
            return CdbResult(data: Array(p.prefix(alloc > 0 ? alloc : p.count)), sense: [])
        case 0x3f:
            let p: [UInt8] = [0x03, 0x00, 0x00, 0x00]
            return CdbResult(data: Array(p.prefix(alloc > 0 ? alloc : p.count)), sense: [])
        default:
            return CdbResult(data: [], sense: senseIllegalCommand())
        }
    }

    // MARK: - MODE SENSE(10)

    static func modeSense10(cdb: [UInt8], state: SimDeviceState, lun: UInt16 = 0) -> CdbResult {
        let page = cdb[2] & 0x3f
        let subPage = cdb[3]
        let alloc = Int(UInt16(cdb[7]) << 8 | UInt16(cdb[8]))
        let dbd = (cdb[1] & 0x08) != 0

        if page == 0x3a {
            guard let p = buildESAPage(subPage: subPage, state: state, lun: lun) else {
                return CdbResult(data: [], sense: senseInvalidCDBField())
            }
            return CdbResult(data: Array(p.prefix(alloc > 0 ? alloc : p.count)), sense: [])
        }
        if page == 0x3f || page == 0x00 {
            var pages = [UInt8]([0x3a, 0x01, 0x3a, 0x02, 0x3a, 0x03, 0x3a, 0x04,
                                 0x3a, 0x05, 0x3a, 0x06, 0x3a, 0x08, 0x3a, 0x09,
                                 0x3a, 0x11, 0x3a, 0x15, 0x3a, 0x30, 0x3a, 0x31,
                                 0x3a, 0x32, 0x3a, 0x33, 0x3a, 0x34, 0x3a, 0x35,
                                 0x3a, 0x38])
            if !dbd && page == 0x00 {
                pages = [0x00, 0x00, 0x00, UInt8(pages.count / 2)] + pages
            }
            return CdbResult(data: Array(pages.prefix(alloc > 0 ? alloc : pages.count)), sense: [])
        }
        return standardModePage(page: page, dbd: dbd, alloc: alloc)
    }

    static func standardModePage(page: UInt8, dbd: Bool, alloc: Int) -> CdbResult {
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

    // MARK: - MODE SELECT(10) / (6) — FW 2.0.1 HAManager::modeSelect allowlist

    static func modeSelect10(cdb: [UInt8], payload: [UInt8], state: inout SimDeviceState) -> CdbResult {
        let slice = Array(ESAModePageCodec.extractModePageSlice(Data(payload)))
        let subPage = (slice.count >= 2 && (slice[0] & 0x3f) == 0x3a) ? slice[1] : cdb[3]
        return applyModeSelect(subPage: subPage, slice: slice, state: &state)
    }

    static func modeSelect6(cdb: [UInt8], payload: [UInt8], state: inout SimDeviceState) -> CdbResult {
        let slice = Array(ESAModePageCodec.extractModePageSlice(Data(payload)))
        let subPage = (slice.count >= 2 && (slice[0] & 0x3f) == 0x3a) ? slice[1] : (cdb[2] & 0x3f)
        return applyModeSelect(subPage: subPage, slice: slice, state: &state)
    }

    private static func applyModeSelect(
        subPage: UInt8,
        slice: [UInt8],
        state: inout SimDeviceState
    ) -> CdbResult {
        // Strict FW 2.0.1 allowlist: 0x05, 0x0a, 0x0b, 0x0c, 0x0d, 0x12, 0x14, 0x30, 0x31, 0x32.
        // 0x04, 0x07, 0x15, and all others return 0x11 -> Sense 0x05 / 0x24.
        switch subPage {
        case 0x05: // SetSystemInfo (time + GMT offset + device name when formatted)
            guard let parsed = try? ESAModePageCodec.parseSystemSettings(Data(slice)) else {
                return CdbResult(data: [], sense: senseInvalidCDBField())
            }
            state.gmtOffsetMinutes = Int(parsed.gmtOffsetMinutes)
            if state.diskPackFormatted && !parsed.name.isEmpty {
                state.name = parsed.name
                state.recordEvent(type: 0x06, state: 0x00)
            }
            return CdbResult(data: [], sense: [])

        case 0x0a: // SetCHAPPassword — requires diskPackFormatted + valid LUN; slice[5] is lunID!
            guard state.diskPackFormatted,
                  let parsed = try? ESAModePageCodec.parseSetCHAP(Data(slice)),
                  state.volumes.contains(where: { $0.lunID == parsed.flag }) else {
                return CdbResult(data: [], sense: senseInvalidCDBField())
            }
            let lunID = parsed.flag // byte [5] IS lunID on FW 2.0.1
            if parsed.secret.isEmpty {
                state.perLunChapSecrets.removeValue(forKey: lunID)
            } else {
                state.perLunChapSecrets[lunID] = parsed.secret
            }
            state.chapSecret = parsed.secret
            state.chapEnabled = !state.perLunChapSecrets.isEmpty
            state.recordEvent(type: 0x07, state: lunID)
            return CdbResult(data: [], sense: [])

        case 0x0b: // SetSingleInitiator — requires slice[4] == 1 (version); updates single slice[5] LUN
            guard slice.count >= 7,
                  (slice[0] & 0x3f) == 0x3a,
                  slice[1] == 0x0b,
                  slice[4] == 0x01 else {
                return CdbResult(data: [], sense: senseInvalidCDBField())
            }
            let lunID = slice[5]
            let enforce = slice[6] != 0
            guard let idx = state.volumes.firstIndex(where: { $0.lunID == lunID }) else {
                return CdbResult(data: [], sense: senseInvalidCDBField())
            }
            state.volumes[idx].singleInitiator = enforce
            state.recordEvent(type: 0x08, state: lunID)
            return CdbResult(data: [], sense: [])

        case 0x0c: // setPerLunCapacity — requires slice[4]==1, diskPackFormatted, verifies uniqueID, BE64 used @ off+3
            guard state.diskPackFormatted,
                  slice.count >= 6,
                  (slice[0] & 0x3f) == 0x3a,
                  slice[1] == 0x0c,
                  slice[4] == 0x01 else {
                return CdbResult(data: [], sense: senseInvalidCDBField())
            }
            let count = Int(slice[5])
            if count == 0 {
                return CdbResult(data: [], sense: [])
            }
            guard slice.count >= 6 + count * 0x0b else {
                return CdbResult(data: [], sense: senseInvalidCDBField())
            }
            for idx in 0..<count {
                let off = 6 + idx * 0x0b
                let lunID = slice[off]
                let uniqueID = slice.withUnsafeBufferPointer { Wire.be16($0, off + 1) }
                let used = slice.withUnsafeBufferPointer { Wire.be64($0, off + 3) }
                if let vIdx = state.volumes.firstIndex(where: { $0.lunID == lunID && $0.uniqueID == uniqueID }) {
                    state.volumes[vIdx].usedCapacityBytes = min(used, state.volumes[vIdx].maxCapacityBytes)
                }
            }
            return CdbResult(data: [], sense: [])

        case 0x0d: // volumeNameUpdate
            guard slice.count >= 7,
                  (slice[0] & 0x3f) == 0x3a,
                  slice[1] == 0x0d else {
                return CdbResult(data: [], sense: senseInvalidCDBField())
            }
            let lunID = slice[5]
            let name = decodeLUNName(Array(slice[6..<min(slice.count, 0x87)]))
            guard !name.isEmpty, state.renameVolume(lunID: lunID, name: name) else {
                return CdbResult(data: [], sense: senseInvalidCDBField())
            }
            return CdbResult(data: [], sense: [])

        case 0x12: // SetAdminAccount — requires diskPackFormatted; both non-empty or both empty
            guard state.diskPackFormatted,
                  let parsed = try? ESAModePageCodec.parseISCSIAdmin(Data(slice)) else {
                return CdbResult(data: [], sense: senseInvalidCDBField())
            }
            guard (parsed.fieldA.isEmpty && parsed.fieldB.isEmpty)
                    || (!parsed.fieldA.isEmpty && !parsed.fieldB.isEmpty) else {
                return CdbResult(data: [], sense: senseInvalidCDBField())
            }
            state.iscsiAdminUser = parsed.fieldA
            state.iscsiAdminPassword = parsed.fieldB
            return CdbResult(data: [], sense: [])

        case 0x14: // AdminLogin — verifies against stored admin credentials; fails if unformatted or mismatch
            guard state.diskPackFormatted,
                  let parsed = try? ESAModePageCodec.parseISCSIAdmin(Data(slice)) else {
                return CdbResult(data: [], sense: senseInvalidCDBField())
            }
            guard parsed.fieldA == state.iscsiAdminUser && parsed.fieldB == state.iscsiAdminPassword else {
                return CdbResult(data: [], sense: senseInvalidCDBField())
            }
            return CdbResult(data: [], sense: [])

        case 0x30: // SetOptions
            guard let parsed = try? ESAModePageCodec.parseOptions(Data(slice)) else {
                return CdbResult(data: [], sense: senseInvalidCDBField())
            }
            state.yellowThresholdPercent = parsed.yellowThresholdWhole
            state.redThresholdPercent = parsed.redThresholdWhole
            state.realtimeDataCheck = parsed.realtimeDataCheck
            state.scrubType = parsed.backgroundScrubType
            state.scrubParam = parsed.backgroundScrubParam
            state.recordEvent(type: 0x09, state: parsed.yellowThresholdWhole)
            return CdbResult(data: [], sense: [])

        case 0x31: // SetOptions2 — reads featureStatesMask & spinDown; IGNORES [0x0e..0x29] network bytes!
            guard let parsed = try? ESAModePageCodec.parseOptions2(Data(slice)) else {
                return CdbResult(data: [], sense: senseInvalidCDBField())
            }
            state.dualDiskRedundancy = parsed.dualDiskRedundancy
            let spinDownEnabled = (parsed.featureStatesMask & 0x2) != 0
            state.spinDownMinutes = spinDownEnabled ? parsed.spinDownDelayMinutes : 0
            state.recordEvent(type: 0x0a, state: state.dualDiskRedundancy ? 1 : 0)
            return CdbResult(data: [], sense: [])

        case 0x32: // SetNetworkInfoEx — authoritative per-port network configuration path
            guard let nets = try? ESAModePageCodec.parseNetworkInterfaces(Data(slice)) else {
                return CdbResult(data: [], sense: senseInvalidCDBField())
            }
            let active = nets.prefix(2).filter { !$0.ipAddress.isEmpty && $0.ipAddress != "0.0.0.0" }
            guard !active.isEmpty else {
                return CdbResult(data: [], sense: senseInvalidCDBField())
            }
            while state.networkPorts.count < 2 {
                state.networkPorts.append(SimNetworkPort())
            }
            for idx in 0..<2 where idx < nets.count {
                let nic = nets[idx]
                let ip = nic.ipAddress.trimmingCharacters(in: .whitespacesAndNewlines)
                if ip.isEmpty || ip == "0.0.0.0" {
                    state.networkPorts[idx] = SimNetworkPort(
                        ipAddress: "0.0.0.0",
                        subnetMask: "0.0.0.0",
                        gateway: "0.0.0.0",
                        mtu: 0,
                        label: ""
                    )
                } else {
                    guard ipv4Octets(ip) != nil else {
                        return CdbResult(data: [], sense: senseInvalidCDBField())
                    }
                    let prev = state.networkPorts[idx]
                    let mask = (nic.subnetMask != "0.0.0.0" && ipv4Octets(nic.subnetMask) != nil)
                        ? nic.subnetMask
                        : (prev.subnetMask == "0.0.0.0" ? "255.255.255.0" : prev.subnetMask)
                    let gw = ipv4Octets(nic.gateway) != nil ? nic.gateway : prev.gateway
                    let clampedMTU = UInt16(min(9000, max(1500, Int(nic.mtu))))
                    let lbl = nic.macOrName.isEmpty ? "iSCSI Port \(idx + 1)" : nic.macOrName
                    state.networkPorts[idx] = SimNetworkPort(
                        ipAddress: ip,
                        subnetMask: mask,
                        gateway: gw,
                        mtu: clampedMTU,
                        label: lbl
                    )
                }
            }
            return CdbResult(data: [], sense: [])

        default:
            return CdbResult(data: [], sense: senseInvalidCDBField())
        }
    }

    // MARK: - REPORT LUNS (SAM-2 8-byte header + 8-byte LUN entries)

    static func reportLuns(cdb: [UInt8], state: SimDeviceState, lunOverride: UInt16? = nil) -> CdbResult {
        let alloc = Int(be32c(cdb, 6))
        let luns: [UInt8] = lunOverride != nil ? [0] : state.volumes.map { $0.lunID }.sorted()
        var d = [UInt8](repeating: 0, count: 8)
        Wire.putBE32(&d, 0, UInt32(luns.count * 8))
        for l in luns {
            d.append(contentsOf: [0x00, l, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00])
        }
        return CdbResult(data: Array(d.prefix(alloc > 0 ? alloc : d.count)), sense: [])
    }

    // MARK: - Vendor system operation (0xea)

    static func vendorSysop(
        cdb: [UInt8],
        payload: [UInt8],
        state: inout SimDeviceState,
        diskStore: VirtualDiskStore? = nil
    ) -> CdbResult {
        let opcode = cdb[3]
        let len = Int(UInt16(cdb[7]) << 8 | UInt16(cdb[8]))
        switch opcode {
        case ESASysOp.uploadDiagnostics.rawValue:
            let firstChunk = (cdb[6] & 0x40) != 0
            guard firstChunk else { return CdbResult(data: [], sense: []) }
            let fileID = cdb.count > 9 ? cdb[9] : 0
            if fileID == 0xff {
                let catalog = "1=gortsim_diag.log\n"
                return CdbResult(data: Array(catalog.utf8.prefix(max(len, 1))), sense: [])
            }
            let report = buildDiagnosticsText(state: state)
            return CdbResult(data: Array(report.utf8.prefix(min(max(len, 1), 0x7ff))), sense: [])

        case ESASysOp.lockedDiags.rawValue:
            let firstChunk = (cdb[6] & 0x40) != 0
            guard firstChunk else { return CdbResult(data: [], sense: []) }
            let report = buildDiagnosticsText(state: state)
            return CdbResult(data: Array(report.utf8.prefix(min(max(len, 1), 0x7ff))), sense: [])

        case ESASysOp.identifyESA.rawValue:
            state.blinkCount += 1
            state.recordEvent(type: 0x10, state: UInt8(clamping: state.blinkCount))
            return CdbResult(data: [], sense: [])

        case ESASysOp.setDimLevel.rawValue:
            // Firmware reads ushort byte [1] or BE16, clamped <= 0x3c (60)
            if payload.count >= 2 {
                let lvl = payload.withUnsafeBufferPointer { Wire.be16($0, 0) }
                state.setDimming(UInt8(min(0x3c, lvl)))
            } else if let lvl = payload.first {
                state.setDimming(min(0x3c, lvl))
            }
            return CdbResult(data: [], sense: [])

        case ESASysOp.getDimLevel.rawValue:
            var d = [UInt8](repeating: 0, count: 2)
            Wire.putBE16(&d, 0, UInt16(state.dimmingLevel))
            return CdbResult(data: d, sense: [])

        case ESASysOp.resizeLUNs.rawValue:
            // DESTRUCTIVE FW `resizeLUNs` (`0xea 0x0f`): 4-byte BE32 TiB.
            // If `UInt64(tiB) << 40 != state.maxLUNSize`, updates maxLUNSize,
            // wipes all volumes/diskStore, sets unformatted, and reboots!
            guard payload.count >= 4 else { return CdbResult(data: [], sense: senseInvalidCDBField()) }
            let tiB = payload.withUnsafeBufferPointer { Wire.be32($0, 0) }
            guard tiB > 0 else { return CdbResult(data: [], sense: senseInvalidCDBField()) }
            let newBytes = UInt64(tiB) << 40
            if newBytes != state.maxLUNSize {
                for v in state.volumes {
                    diskStore?.wipe(lun: v.lunID)
                }
                state.maxLUNSize = newBytes
                state.volumes.removeAll()
                state.perLunChapSecrets.removeAll()
                state.activeInitiators.removeAll()
                state.diskPackFormatted = false
                state.bootDate = Date()
                state.uptimeBaseSeconds = 0
                state.rebootCount &+= 1
            }
            state.recordEvent(type: 0x0f, state: UInt8(clamping: tiB))
            return CdbResult(data: [], sense: [])

        case ESASysOp.getNextUniqueLUNID.rawValue:
            let id = state.nextUniqueLUNID
            state.nextUniqueLUNID = id &+ 1
            var d = [UInt8](repeating: 0, count: 2)
            Wire.putBE16(&d, 0, id)
            return CdbResult(data: d, sense: [])

        case ESASysOp.createLUN.rawValue:
            // 12-byte Data-Out payload:
            //   [0..7]   BE64 maxCapacityBytes
            //   [8]      IGNORED on FW 2.0.1 (host hint only; firmware auto-allocates lowest free 0..<256)
            //   [9]      0x00
            //   [10..11] BE16 uniqueID
            guard payload.count >= 12 else { return CdbResult(data: [], sense: senseInvalidCDBField()) }
            let maxCap = payload.withUnsafeBufferPointer { Wire.be64($0, 0) }
            let uniqueID = payload.withUnsafeBufferPointer { Wire.be16($0, 10) }
            guard maxCap > 0 else { return CdbResult(data: [], sense: senseInvalidCDBField()) }
            if uniqueID > 0, let idx = state.volumes.firstIndex(where: { $0.uniqueID == uniqueID }) {
                state.volumes[idx].maxCapacityBytes = maxCap
                state.diskPackFormatted = true
                state.recordEvent(type: 0x02, state: state.volumes[idx].lunID)
                return CdbResult(data: [], sense: [])
            }
            let usedIDs = Set(state.volumes.map(\.lunID))
            guard let chosenLUN = (0..<256).map({ UInt8($0) }).first(where: { !usedIDs.contains($0) }) else {
                return CdbResult(data: [], sense: senseInvalidCDBField())
            }
            _ = state.addVolume(
                lunID: chosenLUN,
                name: "Volume\(chosenLUN)",
                maxCapacityBytes: maxCap,
                uniqueID: uniqueID > 0 ? uniqueID : nil
            )
            return CdbResult(data: [], sense: [])

        case ESASysOp.deleteLUN.rawValue:
            // FW `DeleteUniqueLUN` reads `payload[2]` (`lunID`) strictly and ignores `payload[0..1]`.
            guard payload.count >= 3 else { return CdbResult(data: [], sense: senseInvalidCDBField()) }
            let lunID = payload[2]
            guard state.deleteVolume(lunID: lunID) else {
                return CdbResult(data: [], sense: senseInvalidCDBField())
            }
            diskStore?.wipe(lun: lunID)
            return CdbResult(data: [], sense: [])

        case ESASysOp.partitionFormatESA.rawValue:
            // FW `partitionFormatESA`:
            //   [0..3] BE32 lunID, [4..7] BE32 op (1=format, 3=label), [8..11] BE32 subOp,
            //   [0x0c..<0x8c] ASCII label
            guard payload.count >= 12 else { return CdbResult(data: [], sense: senseInvalidCDBField()) }
            let rawLun = payload.withUnsafeBufferPointer { Wire.be32($0, 0) }
            let op = payload.withUnsafeBufferPointer { Wire.be32($0, 4) }
            let subOp = payload.withUnsafeBufferPointer { Wire.be32($0, 8) }
            guard rawLun < 256 else { return CdbResult(data: [], sense: senseInvalidCDBField()) }
            let lunID = UInt8(rawLun)
            guard let idx = state.volumes.firstIndex(where: { $0.lunID == lunID }) else {
                return CdbResult(data: [], sense: senseInvalidCDBField())
            }
            let label: String
            if payload.count > 0x0c {
                label = payload.withUnsafeBufferPointer {
                    Wire.cString($0, 0x0c, maxLength: min(0x7f, payload.count - 0x0c))
                }.trimmingCharacters(in: .whitespacesAndNewlines)
            } else {
                label = ""
            }
            if op == 1 && subOp == 0 {
                diskStore?.wipe(lun: lunID)
                state.volumes[idx].usedCapacityBytes = 0
                if !label.isEmpty {
                    state.volumes[idx].name = label
                }
                state.diskPackFormatted = true
                state.recordEvent(type: 0x04, state: lunID)
                return CdbResult(data: [], sense: [])
            } else if op == 3 {
                if !label.isEmpty {
                    state.volumes[idx].name = label
                }
                state.recordEvent(type: 0x04, state: lunID)
                return CdbResult(data: [], sense: [])
            }
            return CdbResult(data: [], sense: senseInvalidCDBField())

        case ESASysOp.oldFormatFAT32.rawValue:
            if payload.count >= 8 {
                let lunID = payload[7]
                diskStore?.wipe(lun: lunID)
                if let idx = state.volumes.firstIndex(where: { $0.lunID == lunID }) {
                    state.volumes[idx].usedCapacityBytes = 0
                }
            }
            return CdbResult(data: [], sense: [])

        case ESASysOp.formatStatusQuery.rawValue:
            return CdbResult(data: [0x00, 0x00, 0x00, 0x00], sense: [])

        case ESASysOp.getLUNsInfoEx2.rawValue:
            let start = cdb.count > 4 ? cdb[4] : 0
            let versionSel = cdb.count > 9 ? cdb[9] : 0
            let p = buildLUNInfoEx2(state: state, start: start, versionSelector: versionSel)
            return CdbResult(data: p, sense: [])

        case ESASysOp.getLunInitiatorExtra.rawValue:
            let lunID = cdb.count > 4 ? cdb[4] : 0
            let p = buildLUNInitiatorExtra(state: state, lunID: lunID)
            return CdbResult(data: p, sense: [])

        case ESASysOp.formatESA.rawValue:
            // FW `cleardiskArray` (`0xea 0x02`): wipes all disks, factory-resets config & LUNs, reboots.
            for v in state.volumes {
                diskStore?.wipe(lun: v.lunID)
            }
            state.factoryReset()
            return CdbResult(data: [], sense: [])

        case ESASysOp.standbyESA.rawValue:
            state.inStandby = true
            state.recordEvent(type: 0x12, state: 0x01)
            return CdbResult(data: [], sense: [])

        case 0x01, ESASysOp.restartESA.rawValue:
            state.inStandby = false
            state.powerOffArmed = false
            state.bootDate = Date()
            state.uptimeBaseSeconds = 0
            state.activeInitiators.removeAll()
            state.rebootCount &+= 1
            state.recordEvent(type: 0x13, state: 0x00)
            return CdbResult(data: [], sense: [])

        case ESASysOp.powerOffESA.rawValue:
            // FW 2.0.1 sets power-off armed (`HAManager+0x46 = 1`) without calling
            // transportInactive() until `standbyESA` (0x0d) arrives 500 ms later.
            state.powerOffArmed = true
            state.recordEvent(type: 0x14, state: 0x00)
            return CdbResult(data: [], sense: [])

        case ESASysOp.setUsedCapacity.rawValue:
            if payload.count >= 12 {
                let used = payload.withUnsafeBufferPointer { Wire.be64($0, 0) }
                let lunID = UInt8(truncatingIfNeeded: payload.withUnsafeBufferPointer { Wire.be32($0, 8) })
                if let idx = state.volumes.firstIndex(where: { $0.lunID == lunID }) {
                    state.volumes[idx].usedCapacityBytes = min(used, state.volumes[idx].maxCapacityBytes)
                }
            } else if payload.count >= 9 {
                let lunID = payload[0]
                let used = payload.withUnsafeBufferPointer { Wire.be64($0, 1) }
                if let idx = state.volumes.firstIndex(where: { $0.lunID == lunID }) {
                    state.volumes[idx].usedCapacityBytes = min(used, state.volumes[idx].maxCapacityBytes)
                }
            }
            return CdbResult(data: [], sense: [])

        case ESASysOp.userEventLog.rawValue:
            let firstChunk = (cdb[6] & 0x20) != 0
            guard firstChunk, !state.eventLog.isEmpty else {
                return CdbResult(data: [0x04], sense: [])
            }
            let fmt = ISO8601DateFormatter()
            let nowStr = fmt.string(from: Date())
            var lines: [String] = [
                "Generated on: \(nowStr)",
                "Software: GortSim \(state.firmwareVersion)",
                "NumRecords: \(state.eventLog.count)"
            ]
            for e in state.eventLog {
                let code = 500 + Int(e.type)
                let msg = Self.describeEvent(type: e.type, state: e.state, id: e.eventID)
                lines.append("\(nowStr) : \(code) : \(msg)")
            }
            let text = lines.joined(separator: "\n") + "\n"
            let cap = min(max(len, 1), 0x7ff0)
            return CdbResult(data: Array(text.utf8.prefix(cap)), sense: [])

        default:
            return CdbResult(data: [], sense: senseInvalidCDBField())
        }
    }

    // MARK: - Helpers

    private static func decodeLUNName(_ raw: [UInt8]) -> String {
        guard !raw.isEmpty else { return "" }
        if raw.count >= 4 && raw[0] != 0 && raw[1] == 0 && raw[2] == 0 && raw[3] == 0 {
            var scalars: [UnicodeScalar] = []
            var off = 0
            while off + 3 < raw.count {
                let code = UInt32(raw[off]) | (UInt32(raw[off + 1]) << 8)
                    | (UInt32(raw[off + 2]) << 16) | (UInt32(raw[off + 3]) << 24)
                if code == 0 { break }
                if let sc = UnicodeScalar(code) { scalars.append(sc) }
                off += 4
            }
            return String(String.UnicodeScalarView(scalars))
        }
        if raw.count >= 2 && raw[0] == 0 && raw[1] != 0 {
            var units: [UInt16] = []
            var off = 0
            while off + 1 < raw.count {
                let u = (UInt16(raw[off]) << 8) | UInt16(raw[off + 1])
                if u == 0 { break }
                units.append(u)
                off += 2
            }
            return String(decoding: units, as: UTF16.self)
        }
        if raw.count >= 2 && raw[0] != 0 && raw[1] == 0 {
            var units: [UInt16] = []
            var off = 0
            while off + 1 < raw.count {
                let u = UInt16(raw[off]) | (UInt16(raw[off + 1]) << 8)
                if u == 0 { break }
                units.append(u)
                off += 2
            }
            return String(decoding: units, as: UTF16.self)
        }
        return raw.withUnsafeBufferPointer { Wire.cString($0, 0, maxLength: raw.count) }
    }

    private static func describeEvent(type: UInt8, state: UInt8, id: UInt32) -> String {
        switch type {
        case 0x01: return "LUN \(state) provisioned (event #\(id))"
        case 0x02: return "LUN \(state) capacity updated (event #\(id))"
        case 0x03: return "LUN \(state) deleted (event #\(id))"
        case 0x04: return "LUN \(state) formatted/renamed (event #\(id))"
        case 0x05: return "Front-panel LED brightness set to \(state)/10"
        case 0x06: return "System settings / device name updated"
        case 0x07: return "iSCSI CHAP configuration updated (lun=\(state))"
        case 0x08: return "Single-initiator access policy updated (lun=\(state))"
        case 0x09: return "Capacity alert thresholds updated (yellow=\(state)%)"
        case 0x0a: return "Protection / redundancy policy updated (dual=\(state))"
        case 0x10: return "Identify chassis LED blink triggered (#\(state))"
        case 0x11: return "All volumes formatted on disk pack"
        case 0x12: return "Controller entered standby"
        case 0x13: return "Controller restarted"
        case 0x14: return "Controller powered off"
        case 0x20: return "iSCSI initiator connected to LUN \(state)"
        case 0x21: return "iSCSI initiator disconnected from LUN \(state)"
        case 0x30: return "Drive fault injected in Bay \(Int(state) + 1)"
        case 0x31: return "Drive pulled from Bay \(Int(state) + 1)"
        case 0x32: return "Drive inserted into Bay \(Int(state) + 1)"
        case 0x33: return "Data protection relayout/rebuild started (Bay \(Int(state) + 1))"
        case 0x34: return "Bay \(Int(state) + 1) restored healthy"
        case 0x35: return "All bays and status restored healthy"
        case 0x36: return "Low-space capacity warning triggered"
        default:   return String(format: "System event type=0x%02x state=0x%02x (id=0x%08x)", type, state, id)
        }
    }

    private static func buildDiagnosticsText(state: SimDeviceState) -> String {
        var lines: [String] = []
        lines.append("=== GortSim Diagnostics ===")
        lines.append("Name: \(state.name) | Serial: \(state.serial) | Model: \(state.model) | FW: \(state.firmwareVersion)")
        lines.append("IPs: \(state.localIPs.joined(separator: ", ")) | Redundancy: \(state.dualDiskRedundancy ? "Dual" : "Single")")
        lines.append("StatusFlags: 0x\(String(format: "%08x", state.statusFlags)) | Relayout: \(state.relayoutCount)")
        lines.append("Bays:")
        for (idx, b) in state.bays.enumerated() {
            let desc = b.present ? "\(b.model) \(b.capacityBytes / 1_000_000_000)GB status=0x\(String(format: "%02x", b.statusByte))" : "Empty"
            lines.append("  Bay \(idx + 1): \(desc)")
        }
        lines.append("Volumes:")
        for v in state.volumes {
            lines.append("  LUN \(v.lunID) (uid=\(v.uniqueID)): '\(v.name)' max=\(v.maxCapacityBytes / 1_000_000_000)GB used=\(v.usedCapacityBytes / 1_000_000_000)GB")
        }
        lines.append("Recent Events (\(state.eventLog.count)):")
        for e in state.eventLog.suffix(16) {
            lines.append(String(format: "  id=0x%08x type=0x%02x state=0x%02x", e.eventID, e.type, e.state))
        }
        return lines.joined(separator: "\n") + "\n"
    }

    // MARK: - LUN id helper

    static func luno(_ cdb: [UInt8]) -> UInt8 {
        cdb.count > 4 ? cdb[4] : 0
    }
}
