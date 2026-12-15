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

    // MARK: - Fixed-format sense (14 bytes — the firmware's exact layout)
    //
    // iscsiFillStatusBlockInfo @ 0x10b1ff0 (VxWorks):
    //   70 00 key 00 00 00 00 06 00 00 00 00 asc ascq
    // Two quirks vs. the canonical 18-byte fixed format, both replicated here:
    //   * 14 bytes total; additional-sense-length [7] = 0x06, so a compliant
    //     host reads ASC/ASCQ at [0x0c]/[0x0d].
    //   * the sense key is stored RAW in [2] (e.g. 0x05, not 0x50 — low nibble).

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

    /// Mgmt-plane "invalid field / unknown page" — VxWorks mgmt handlers use
    /// key 5 / ASC 0x24 (`iscsiFillStatusBlockInfo(p, 0x05, '$', 0)`).
    static func senseInvalidCDBField() -> [UInt8] { sense(key: 0x05, asc: 0x24) }
    static func senseIllegalCommand()  -> [UInt8] { sense(key: 0x05, asc: 0x20) }

    // Storage-plane senses (VxWorks map, see storage_plane_spec.md):
    /// LUN NOT SUPPORTED — LUN > 0x100 on the read/write path (key 3 / 0x25).
    static func senseLUNNotSupported() -> [UInt8] { sense(key: 0x03, asc: 0x25) }
    /// LBA OUT OF RANGE — UNMAP range check (key 5 / 0x21).
    static func senseLBAOutOfRange()   -> [UInt8] { sense(key: 0x05, asc: 0x21) }
    /// READ failure — the read error map has a single outcome (key 3 / 0x11 / 0x01,
    /// MEDIUM ERROR / INTERNAL TARGET FAILURE).
    static func senseReadFailure()     -> [UInt8] { sense(key: 0x03, asc: 0x11, ascq: 0x01) }
    /// WRITE failure — generic bucket of the write error map (key 3 / 0x00,
    /// MEDIUM ERROR / NO ADDITIONAL INFORMATION; the offline errorCode=2 path).
    static func senseWriteFailure()    -> [UInt8] { sense(key: 0x03, asc: 0x00) }
    /// NOT READY — interface not active (key 2 / 0x04).
    static func senseNotReady()        -> [UInt8] { sense(key: 0x02, asc: 0x04) }

    // MARK: - Top-level dispatch

    public static func dispatch(
        cdb: [UInt8],
        payload: [UInt8] = [],
        state: inout SimDeviceState,
        diskStore: VirtualDiskStore? = nil,
        lunOverride: UInt16? = nil
    ) -> CdbResult {
        guard !cdb.isEmpty else { return CdbResult(data: [], sense: senseIllegalCommand()) }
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
    //
    // Ground truth: analysis/decompiled_sim/storage_plane_spec.md. The VxWorks
    // handlers validate LUN / LBA / size and build the 14-byte sense; iscsiTgt
    // ships it in the 0x83 frame. Block size is 512 everywhere (the firmware
    // computes dataLen = blocks << 9).

    /// The storage-plane LUN. (APPROX) The verified GORTMGMT client builder
    /// carries no dedicated LUN byte; the Dashboard operates the default LUN 0
    /// and the intercore `lun` field is filled by iscsiTgt from session state.
    /// Returns 0 until a live capture pins the wire byte.
    static func storageLUN(_ cdb: [UInt8]) -> UInt16 { 0 }

    /// `msGetMaxLBA`: the exclusive end (total 512-byte block count) of the
    /// volume backing `lun`; nil when no volume is provisioned there.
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

    /// READ(10) — 0x28. LBA cdb[2..5], block count cdb[7..8].
    ///
    /// Firmware (`HandleiSCSIReadRequest` @ 0x10b21a8) validates only the LUN
    /// (`< 0x101`, else 3/0x25) and, on the offline/no-backend path, a 0x9000
    /// byte buffer cap (else 3/0x11/0x01). It does NOT bounds-check the LBA —
    /// that happens in the async backend. The sim models the real (backed)
    /// device: LUN check (verified) + LBA OOR → read-failure 3/0x11/0x01
    /// (the only read error the firmware emits), else zeroed data.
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

    /// READ(16) — 0x88. LBA cdb[2..9] (64-bit), block count cdb[10..13].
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

    /// WRITE(16) — 0x8a. LBA cdb[2..9] (64-bit), block count cdb[10..13]; data = payload.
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
        // 1. no data / bad buffer
        if payload.isEmpty {
            return CdbResult(data: [], sense: sense(key: 0x05, asc: 0x20))
        }
        // 2. F bit (reserved bits 4..6 set)
        if (cdb[1] & 0x10) != 0 {
            return CdbResult(data: [], sense: sense(key: 0x05, asc: 0x24))
        }
        // 3. transfer length zero
        let transferLen = be32c(cdb, 10)
        if transferLen == 0 {
            return CdbResult(data: [], sense: sense(key: 0x05, asc: 0x24))
        }
        // 4. range end > maxLBA. The decompile computes the 64-bit end as
        //    cdb[2..5] + cdb[6..9] + cdb[10..13]; replicate that sum.
        let capacity = maxBlockCount(lun: lun, state: state) ?? 0
        let endLBA = UInt64(be32c(cdb, 2)) &+ UInt64(be32c(cdb, 6)) &+ UInt64(transferLen)
        if endLBA > capacity {
            return CdbResult(data: [], sense: senseLBAOutOfRange())
        }
        // 5. V bit clear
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
            let d: [UInt8] = [0x00, 0x00, 0x05, 0x00, 0x80, 0x83, 0xb0, 0xb1, 0xb2]
            return CdbResult(data: Array(d.prefix(alloc > 0 ? alloc : d.count)), sense: [])
        case 0x80: // unit serial — live B810i returns SPC-4 header [00, 80, 00, 0f] +
            // 15 hex-filtered serial chars @ +4 (ESADeviceSerial::parse @ 0x10009b600
            // reads from +4 and force-restores index 1 to 'R').
            var d: [UInt8] = [0x00, 0x80, 0x00, 0x0f]
            let ser = serialUpperHex(state.serial)
            d.append(contentsOf: Array(ser.padding(toLength: 0x0f, withPad: "0", startingAt: 0).utf8))
            return CdbResult(data: Array(d.prefix(alloc > 0 ? alloc : d.count)), sense: [])
        case 0x83: // Device Identification VPD — byte-exact match to handleiSCSIGeneralMgmt @ 0x010b3c20:
            // [0..3]  SPC-4 VPD header: 00 83 00 13 (or 0x14 total 23 bytes)
            // [4..7]  Designator header: 01 (binary) | 03 (NAA) | 00 | 10 (16-byte NAA-6)
            // [8..11] 60 01 a6 20 (Drobo IEEE OUI 00:1a:62)
            // [12..13] BE16 LUN id (used by initiators to distinguish LUN targets)
            // [14..23] trailing serial bytes
            var d = [UInt8](repeating: 0, count: 0x17)
            d[0] = 0x00
            d[1] = 0x83
            d[2] = 0x00
            d[3] = 0x13
            d[4] = 0x01
            d[5] = 0x03
            d[6] = 0x00
            d[7] = 0x10
            d[8] = 0x60
            d[9] = 0x01
            d[10] = 0xa6
            d[11] = 0x20
            d[12] = UInt8((lun >> 8) & 0xff)
            d[13] = UInt8(lun & 0xff)
            let ser = Array(serialUpperHex(state.serial).utf8.prefix(9))
            d.replaceSubrange(14..<(14 + ser.count), with: ser)
            return CdbResult(data: Array(d.prefix(alloc > 0 ? alloc : d.count)), sense: [])
        case 0xb0: // Block Limits VPD (UNMAP / optimal transfer)
            var d = [UInt8](repeating: 0, count: 64)
            d[1] = 0xb0; d[3] = 0x3c
            Wire.putBE16(&d, 6, 8)        // optimal transfer len granularity (4 KiB)
            Wire.putBE32(&d, 8, 2048)     // max transfer length (1 MiB)
            Wire.putBE32(&d, 12, 512)     // optimal transfer length (256 KiB)
            Wire.putBE32(&d, 20, 65536)   // max UNMAP LBA count
            Wire.putBE32(&d, 24, 1)       // max UNMAP block descriptor count
            return CdbResult(data: Array(d.prefix(alloc > 0 ? alloc : d.count)), sense: [])
        case 0xb1: // SCSI ports
            var d: [UInt8] = [0x00, 0xb1, 0x00, 0x04]
            d.append(contentsOf: [0x00, 0x00, 0x00, 0x00])
            return CdbResult(data: Array(d.prefix(alloc > 0 ? alloc : d.count)), sense: [])
        case 0xb2: // Logical Block Provisioning (LBPU=1 thin-provisioned)
            let d: [UInt8] = [0x00, 0xb2, 0x00, 0x04, 0x00, 0x80, 0x02, 0x00]
            return CdbResult(data: Array(d.prefix(alloc > 0 ? alloc : d.count)), sense: [])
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
        let dbd = (cdb[1] & 0x08) != 0 // disable block descriptors

        if page == 0x3a {
            guard let p = buildESAPage(subPage: subPage, state: state, lun: lun) else {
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
        let slice = Array(ESAModePageCodec.extractModePageSlice(Data(payload)))
        let subPage = (slice.count >= 2 && (slice[0] & 0x3f) == 0x3a) ? slice[1] : cdb[3]
        let sp = (cdb[1] & 0x01) != 0 // save page
        return applyModeSelect(subPage: subPage, slice: slice, rawPayload: payload, state: &state, saved: sp)
    }

    static func modeSelect6(cdb: [UInt8], payload: [UInt8], state: inout SimDeviceState) -> CdbResult {
        let slice = Array(ESAModePageCodec.extractModePageSlice(Data(payload)))
        let subPage = (slice.count >= 2 && (slice[0] & 0x3f) == 0x3a) ? slice[1] : (cdb[2] & 0x3f)
        return applyModeSelect(subPage: subPage, slice: slice, rawPayload: payload, state: &state, saved: true)
    }

    private static func applyModeSelect(
        subPage: UInt8,
        slice: [UInt8],
        rawPayload: [UInt8],
        state: inout SimDeviceState,
        saved: Bool
    ) -> CdbResult {
        switch subPage {
        case 0x04, 0x07:
            let ok = applyLUNWrite(payload: slice.isEmpty ? rawPayload : slice, state: &state, saved: saved)
            return ok ? CdbResult(data: [], sense: []) : CdbResult(data: [], sense: senseInvalidCDBField())
        case 0x05: // ESASystemSettings (rename device + GMT offset)
            if let parsed = try? ESAModePageCodec.parseSystemSettings(Data(slice)) {
                state.gmtOffsetMinutes = Int(parsed.gmtOffsetMinutes)
                if !parsed.name.isEmpty {
                    state.name = parsed.name
                    state.recordEvent(type: 0x06, state: 0x00)
                }
                return CdbResult(data: [], sense: [])
            }
            return CdbResult(data: [], sense: senseInvalidCDBField())
        case 0x0a: // ESASetCHAP
            if let parsed = try? ESAModePageCodec.parseSetCHAP(Data(slice)) {
                state.chapSecret = parsed.secret
                state.chapEnabled = parsed.flag != 0
                state.recordEvent(type: 0x07, state: parsed.flag)
                return CdbResult(data: [], sense: [])
            }
            return CdbResult(data: [], sense: senseInvalidCDBField())
        case 0x0b: // ESASetSingleInitiator
            if let entries = try? ESAModePageCodec.parseSetSingleInitiator(Data(slice)) {
                for entry in entries {
                    if let idx = state.volumes.firstIndex(where: { $0.lunID == entry.lunID }) {
                        state.volumes[idx].singleInitiator = entry.enforce
                    }
                }
                state.recordEvent(type: 0x08, state: UInt8(clamping: entries.count))
                return CdbResult(data: [], sense: [])
            }
            return CdbResult(data: [], sense: senseInvalidCDBField())
        case 0x0c: // ESASetUsedCapacity
            guard slice.count >= 6 else { return CdbResult(data: [], sense: senseInvalidCDBField()) }
            let count = Int(slice[5])
            for idx in 0..<count {
                let off = 6 + idx * 0x0b
                guard off + 0x0b <= slice.count else { break }
                let lunID = slice[off]
                let used = slice.withUnsafeBufferPointer { Wire.be64($0, off + 3) }
                if let vIdx = state.volumes.firstIndex(where: { $0.lunID == lunID }) {
                    state.volumes[vIdx].usedCapacityBytes = min(used, state.volumes[vIdx].maxCapacityBytes)
                }
            }
            return CdbResult(data: [], sense: [])
        case 0x0d: // ESASetLUNName
            guard slice.count >= 7 else { return CdbResult(data: [], sense: senseInvalidCDBField()) }
            let lunID = slice[5]
            let name = decodeLUNName(Array(slice[6..<min(slice.count, 0x87)]))
            _ = state.renameVolume(lunID: lunID, name: name)
            return CdbResult(data: [], sense: [])
        case 0x12, 0x14: // ESAiSCSIAdmin
            if let parsed = try? ESAModePageCodec.parseISCSIAdmin(Data(slice)) {
                state.iscsiAdminUser = parsed.fieldA
                state.iscsiAdminPassword = parsed.fieldB
                return CdbResult(data: [], sense: [])
            }
            return CdbResult(data: [], sense: senseInvalidCDBField())
        case 0x15: // ESALUNMappingInfo
            if let parsed = try? ESAModePageCodec.parseLUNMapping(Data(slice)) {
                _ = state.setVolumeMapping(lunID: parsed.lunID, uniqueID: parsed.index, name: parsed.name)
                return CdbResult(data: [], sense: [])
            }
            return CdbResult(data: [], sense: senseInvalidCDBField())
        case 0x30: // ESAOptions
            if let parsed = try? ESAModePageCodec.parseOptions(Data(slice)) {
                state.yellowThresholdPercent = parsed.yellowThresholdWhole
                state.redThresholdPercent = parsed.redThresholdWhole
                state.realtimeDataCheck = parsed.realtimeDataCheck
                state.scrubType = parsed.backgroundScrubType
                state.scrubParam = parsed.backgroundScrubParam
                state.recordEvent(type: 0x09, state: parsed.yellowThresholdWhole)
                return CdbResult(data: [], sense: [])
            }
            return CdbResult(data: [], sense: senseInvalidCDBField())
        case 0x31: // ESAOptions2
            if let parsed = try? ESAModePageCodec.parseOptions2(Data(slice)) {
                state.dualDiskRedundancy = parsed.dualDiskRedundancy
                state.spinDownMinutes = parsed.spinDownDelayMinutes
                var newIPs: [String] = []
                if parsed.port1IPAddress != "0.0.0.0" { newIPs.append(parsed.port1IPAddress) }
                if parsed.port2IPAddress != "0.0.0.0" { newIPs.append(parsed.port2IPAddress) }
                if !newIPs.isEmpty { state.localIPs = newIPs }
                if parsed.port1SubnetMask != "0.0.0.0" { state.subnetMask = parsed.port1SubnetMask }
                if parsed.port1Gateway != "0.0.0.0" { state.gateway = parsed.port1Gateway }
                if parsed.port1MTU > 0 { state.mtu = parsed.port1MTU }
                state.recordEvent(type: 0x0a, state: state.dualDiskRedundancy ? 1 : 0)
                return CdbResult(data: [], sense: [])
            }
            return CdbResult(data: [], sense: senseInvalidCDBField())
        case 0x32: // ESAModePageB1200NetworkInterfaces
            if let nets = try? ESAModePageCodec.parseNetworkInterfaces(Data(slice)) {
                let active = nets.filter { $0.ipAddress != "0.0.0.0" }
                if !active.isEmpty {
                    state.localIPs = active.prefix(2).map(\.ipAddress)
                    if active[0].subnetMask != "0.0.0.0" { state.subnetMask = active[0].subnetMask }
                    if active[0].gateway != "0.0.0.0" { state.gateway = active[0].gateway }
                    if active[0].mtu > 0 { state.mtu = UInt16(clamping: active[0].mtu) }
                }
                return CdbResult(data: [], sense: [])
            }
            return CdbResult(data: [], sense: senseInvalidCDBField())
        default:
            return CdbResult(data: [], sense: [])
        }
    }

    /// Accepts either:
    ///  - 5-byte `0x7a 0x04/0x07` page header + N * 0x13-byte records (DroboControl / DDService64d), or
    ///  - a raw 0x13-byte record starting with `[0x11, 0x00, lunID, ...]`.
    static func applyLUNWrite(payload: [UInt8], state: inout SimDeviceState, saved: Bool) -> Bool {
        _ = saved
        if payload.count >= 5 && (payload[0] & 0x3f) == 0x3a && (payload[1] == 0x04 || payload[1] == 0x07) {
            let count = Int(payload[4])
            let recordsPresent = (payload.count - 5) / 0x13
            let n = min(count, recordsPresent)
            guard n > 0 else { return false }
            var applied = false
            for i in 0..<n {
                let off = 5 + i * 0x13
                let rec = Array(payload[off..<(off + 0x13)])
                if applySingleLUNRecord(rec, state: &state) { applied = true }
            }
            return applied
        }
        return applySingleLUNRecord(payload, state: &state)
    }

    private static func applySingleLUNRecord(_ rec: [UInt8], state: inout SimDeviceState) -> Bool {
        guard rec.count >= 0x13 else { return false }
        guard rec[0] == 0x11 && rec[1] == 0x00 else { return false }
        let lunID = rec[2]
        let maxCap = rec.withUnsafeBufferPointer { Wire.be64($0, 3) }
        let freeFlag = rec[0x0c]
        if maxCap == 0 || freeFlag == 0x80 {
            return state.deleteVolume(lunID: lunID)
        }
        let existingName = state.volumes.first(where: { $0.lunID == lunID })?.name ?? "Volume\(lunID)"
        return state.addVolume(lunID: lunID, name: existingName, maxCapacityBytes: maxCap)
    }

    // MARK: - REPORT LUNS (SAM-2 8-byte header + 8-byte LUN entries)

    /// Per-target iSCSI sessions (`lunOverride != nil`) expose a single LUN 0 on
    /// that target IQN (matching `handleiSCSIGeneralMgmt` @ 0x010b3c20). On the
    /// TCP 5001 management channel (`lunOverride == nil`), return all provisioned LUN IDs.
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
        let dataIn = (cdb[2] & 0x80) != 0
        let opcode = cdb[3]
        let len = Int(UInt16(cdb[7]) << 8 | UInt16(cdb[8]))
        switch opcode {
        case ESASysOp.uploadDiagnostics.rawValue:
            // ESASCSISession::getDiagnosticsCatalog (cdb[9] == 0xff) and
            // ESASCSISession::uploadDiagnostics / getDiagnosticsFile (cdb[9] == fileID).
            // cdb[6] & 0x40 is set ONLY on the first chunk; subsequent chunks MUST
            // return 0 bytes so the DDService64d transfer loop terminates immediately.
            let firstChunk = (cdb[6] & 0x40) != 0
            guard firstChunk else { return CdbResult(data: [], sense: []) }
            let fileID = cdb.count > 9 ? cdb[9] : 0
            if fileID == 0xff {
                // Catalog format required by ESADevice::uploadMultiFileDiagnostics: "<num>=<name>\n"
                let catalog = "1=drobosim_diag.log\n"
                return CdbResult(data: Array(catalog.utf8.prefix(max(len, 1))), sense: [])
            }
            let report = buildDiagnosticsText(state: state)
            return CdbResult(data: Array(report.utf8.prefix(min(max(len, 1), 0x7ff))), sense: [])

        case ESASysOp.lockedDiags.rawValue:
            // ESASCSISession::doEsaLockedDiags — firstChunk in cdb[6] & 0x40.
            let firstChunk = (cdb[6] & 0x40) != 0
            guard firstChunk else { return CdbResult(data: [], sense: []) }
            let report = buildDiagnosticsText(state: state)
            return CdbResult(data: Array(report.utf8.prefix(min(max(len, 1), 0x7ff))), sense: [])

        case ESASysOp.identifyESA.rawValue:
            state.blinkCount += 1
            state.recordEvent(type: 0x10, state: UInt8(clamping: state.blinkCount))
            return CdbResult(data: [], sense: [])

        case ESASysOp.setDimLevel.rawValue:
            if payload.count >= 2 {
                let lvl = payload.withUnsafeBufferPointer { Wire.be16($0, 0) }
                state.setDimming(UInt8(clamping: lvl))
            } else if let lvl = payload.first {
                state.setDimming(lvl)
            }
            return CdbResult(data: [], sense: [])

        case ESASysOp.getDimLevel.rawValue:
            var d = [UInt8](repeating: 0, count: 2)
            Wire.putBE16(&d, 0, UInt16(state.dimmingLevel))
            return CdbResult(data: d, sense: [])

        case ESASysOp.resizeLUNs.rawValue:
            // ESASCSISession::resizeLUNS @ 0x1000a7f78: 4-byte BE32 Data-Out =
            // new uniform LUN size in TiB. OEM uses it to re-tile the pool,
            // then restarts ("RESIZING LUN SIZE. EXPECT DROBO RESTART").
            // Sim: apply the uniform size to every existing volume.
            guard payload.count >= 4 else { return CdbResult(data: [], sense: senseInvalidCDBField()) }
            let tiB = payload.withUnsafeBufferPointer { Wire.be32($0, 0) }
            let newBytes = UInt64(tiB) << 40
            guard newBytes > 0 else { return CdbResult(data: [], sense: senseInvalidCDBField()) }
            for i in state.volumes.indices {
                state.volumes[i].maxCapacityBytes = newBytes
            }
            state.recordEvent(type: 0x0f, state: UInt8(clamping: tiB))
            return CdbResult(data: [], sense: [])

        case ESASysOp.getNextUniqueLUNID.rawValue:
            // Client parses a 2-byte BE16 (DroboSession.nextUniqueLUNID / DDService64d).
            let id = state.nextUniqueLUNID
            state.nextUniqueLUNID = id &+ 1
            var d = [UInt8](repeating: 0, count: 2)
            Wire.putBE16(&d, 0, id)
            return CdbResult(data: d, sense: [])

        case ESASysOp.createLUN.rawValue:
            // ESAMPDevice::CreateLUN @ 0x1000846d6 / ESABlockDevice::CreateLUN @ 0x10006654e:
            // 12-byte Data-Out payload:
            //   [0..7]   BE64 maxCapacityBytes
            //   [8]      requested lunID (0 for ESAMPDevice auto-allocation)
            //   [9]      0x00
            //   [10..11] BE16 uniqueID (from prior 0xea 0x20 getNextUniqueLUNID)
            guard payload.count >= 12 else { return CdbResult(data: [], sense: senseInvalidCDBField()) }
            let maxCap = payload.withUnsafeBufferPointer { Wire.be64($0, 0) }
            let requestedLUN = payload[8]
            let uniqueID = payload.withUnsafeBufferPointer { Wire.be16($0, 10) }
            guard maxCap > 0 else { return CdbResult(data: [], sense: senseInvalidCDBField()) }
            if uniqueID > 0, let idx = state.volumes.firstIndex(where: { $0.uniqueID == uniqueID }) {
                state.volumes[idx].maxCapacityBytes = maxCap
                state.recordEvent(type: 0x02, state: state.volumes[idx].lunID)
            } else {
                let usedIDs = Set(state.volumes.map(\.lunID))
                let maxAllowed = max(state.maxLUNCount, 16)
                let chosenLUN: UInt8
                if requestedLUN != 0 && !usedIDs.contains(requestedLUN) {
                    chosenLUN = requestedLUN
                } else {
                    chosenLUN = (0..<maxAllowed).map { UInt8($0) }.first { !usedIDs.contains($0) }
                        ?? UInt8(clamping: state.volumes.count)
                }
                _ = state.addVolume(
                    lunID: chosenLUN,
                    name: "Volume\(chosenLUN)",
                    maxCapacityBytes: maxCap,
                    uniqueID: uniqueID > 0 ? uniqueID : nil
                )
            }
            return CdbResult(data: [], sense: [])

        case ESASysOp.deleteLUN.rawValue:
            // ESAMPDevice::DeleteUniqueLUN @ 0x10008246e / ESABlockDevice::DeleteUniqueLUN @ 0x100064008:
            // 4-byte Data-Out payload: [0..1] BE16 uniqueID, [2] lunID (or 0xff), [3] 0x00.
            guard payload.count >= 3 else { return CdbResult(data: [], sense: senseInvalidCDBField()) }
            let uniqueID = payload.withUnsafeBufferPointer { Wire.be16($0, 0) }
            let rawLunID = payload[2]
            var targetLUN: UInt8?
            if uniqueID > 0, let v = state.volumes.first(where: { $0.uniqueID == uniqueID }) {
                targetLUN = v.lunID
            } else if rawLunID != 0xff, state.volumes.contains(where: { $0.lunID == rawLunID }) {
                targetLUN = rawLunID
            }
            if let lunID = targetLUN {
                _ = state.deleteVolume(lunID: lunID)
                diskStore?.wipe(lun: lunID)
            }
            return CdbResult(data: [], sense: [])

        case ESASysOp.partitionFormatESA.rawValue:
            // ESABlockLUN::DoPartitionFormatLUN @ 0x100071cce (len 0x220):
            //   [0] = lunID, [4] = format flag, [0x0c..] = ASCII volume label C-string.
            guard let lunID = payload.first else { return CdbResult(data: [], sense: senseInvalidCDBField()) }
            diskStore?.wipe(lun: lunID)
            if let idx = state.volumes.firstIndex(where: { $0.lunID == lunID }) {
                state.volumes[idx].usedCapacityBytes = 0
                if payload.count > 0x0c {
                    let label = payload.withUnsafeBufferPointer {
                        Wire.cString($0, 0x0c, maxLength: min(0x7f, payload.count - 0x0c))
                    }.trimmingCharacters(in: .whitespacesAndNewlines)
                    if !label.isEmpty {
                        state.volumes[idx].name = label
                    }
                }
                state.recordEvent(type: 0x04, state: lunID)
            }
            return CdbResult(data: [], sense: [])

        case ESASysOp.oldFormatFAT32.rawValue:
            // Legacy FAT32 format command (len 0x10): lunID at byte [7].
            if payload.count >= 8 {
                let lunID = payload[7]
                diskStore?.wipe(lun: lunID)
                if let idx = state.volumes.firstIndex(where: { $0.lunID == lunID }) {
                    state.volumes[idx].usedCapacityBytes = 0
                }
            }
            return CdbResult(data: [], sense: [])

        case ESASysOp.formatStatusQuery.rawValue:
            // Poll async format status: 0x00000000 = completed (0x10 = still busy).
            return CdbResult(data: [0x00, 0x00, 0x00, 0x00], sense: [])

        case ESASysOp.getLUNsInfoEx2.rawValue:
            // Pager start travels in CDB[4] (the `sendSystemOperation` arg2 byte,
            // @ 0x1000a38b8) — NOT in CDB[9], which OEM sets to a constant 1 here.
            let start = cdb.count > 4 ? cdb[4] : 0
            let p = buildLUNInfoEx2(state: state, start: start)
            return CdbResult(data: p, sense: [])

        case ESASysOp.getLunInitiatorExtra.rawValue:
            return CdbResult(data: [UInt8](repeating: 0, count: min(len, 16)), sense: [])

        case ESASysOp.resizeLUNs.rawValue:
            // Accepts [lunID, be64 newCapacity], 4-byte BE32 (ESASCSISession::resizeLUNS), or 0x13 LUN record.
            if payload.count >= 9 && payload[0] != 0x11 {
                let lunID = payload[0]
                let newCap = payload.withUnsafeBufferPointer { Wire.be64($0, 1) }
                if let idx = state.volumes.firstIndex(where: { $0.lunID == lunID }), newCap > 0 {
                    state.volumes[idx].maxCapacityBytes = newCap
                    state.recordEvent(type: 0x02, state: lunID)
                }
            } else if payload.count >= 0x13 {
                _ = applyLUNWrite(payload: payload, state: &state, saved: true)
            }
            return CdbResult(data: [], sense: [])

        case ESASysOp.formatESA.rawValue:
            for v in state.volumes {
                diskStore?.wipe(lun: v.lunID)
            }
            for idx in state.volumes.indices {
                state.volumes[idx].usedCapacityBytes = 0
            }
            state.recordEvent(type: 0x11, state: 0x00)
            return CdbResult(data: [], sense: [])

        case ESASysOp.standbyESA.rawValue:
            state.inStandby = true
            state.recordEvent(type: 0x12, state: 0x01)
            return CdbResult(data: [], sense: [])

        case ESASysOp.restartESA.rawValue:
            state.inStandby = false
            state.bootDate = Date()
            state.uptimeBaseSeconds = 0
            state.recordEvent(type: 0x13, state: 0x00)
            return CdbResult(data: [], sense: [])

        case ESASysOp.powerOffESA.rawValue:
            state.inStandby = true
            state.recordEvent(type: 0x14, state: 0x00)
            return CdbResult(data: [], sense: [])

        case ESASysOp.setUsedCapacity.rawValue:
            // Supports both [lunID, be64 used] (9 bytes) and ESASCSISession::setUsedCapacity
            // ([be64 used, be32 lunID, ...], 16 bytes).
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
            // ESASCSISession::getUserEventLog @ 0x1000a83bc:
            // cdb[6] & 0x20 is set ONLY on the first chunk; subsequent chunks have bit 5 clear.
            // Returning [0x04] (EOT) on subsequent chunks or empty logs terminates the
            // DDService64d read loop cleanly without hanging when logs exceed 256 bytes.
            let firstChunk = (cdb[6] & 0x20) != 0
            guard firstChunk, !state.eventLog.isEmpty else {
                return CdbResult(data: [0x04], sense: [])
            }
            let fmt = ISO8601DateFormatter()
            let nowStr = fmt.string(from: Date())
            var lines: [String] = [
                "Generated on: \(nowStr)",
                "Software: DroboSim \(state.firmwareVersion)",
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
            if dataIn { return CdbResult(data: [UInt8](repeating: 0, count: min(len, 8)), sense: []) }
            return CdbResult(data: [], sense: [])
        }
    }

    // MARK: - Helpers

    /// Decodes a volume name from ESASetLUNName (sub-page 0x0d), supporting UTF-8 ASCII,
    /// UTF-16LE, UTF-16BE, and macOS 4-byte UTF-32LE (`wchar_t` from ESABlockLUN::renameVolume).
    private static func decodeLUNName(_ raw: [UInt8]) -> String {
        guard !raw.isEmpty else { return "" }
        // 4-byte UTF-32LE (`[ch, 0, 0, 0]`) sent by DDService64d `wcsncpy` on macOS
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
        // UTF-16BE (`[0, ch]`) sent when nameType == 4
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
        // UTF-16LE (`[ch, 0]`)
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

    /// Maps internal DroboSim event `(type, state)` codes to human-readable chassis log descriptions.
    private static func describeEvent(type: UInt8, state: UInt8, id: UInt32) -> String {
        switch type {
        case 0x01: return "LUN \(state) provisioned (event #\(id))"
        case 0x02: return "LUN \(state) capacity updated (event #\(id))"
        case 0x03: return "LUN \(state) deleted (event #\(id))"
        case 0x04: return "LUN \(state) formatted/renamed (event #\(id))"
        case 0x05: return "Front-panel LED brightness set to \(state)/10"
        case 0x06: return "System settings / device name updated"
        case 0x07: return "iSCSI CHAP configuration updated (enabled=\(state))"
        case 0x08: return "Single-initiator access policy updated (\(state) LUNs)"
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

    /// Generates a human-readable diagnostics summary for 0xea 0x04 / 0x07 requests.
    private static func buildDiagnosticsText(state: SimDeviceState) -> String {
        var lines: [String] = []
        lines.append("=== DroboSim Diagnostics ===")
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
