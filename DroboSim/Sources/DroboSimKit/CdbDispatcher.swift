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
        case 0x28:                     // READ(10) — storage plane
            return read10(cdb: cdb, state: state, lun: storageLUN(cdb))
        case 0x2a:                     // WRITE(10) — storage plane
            return write10(cdb: cdb, payload: payload, state: state, lun: storageLUN(cdb))
        case 0x88:                     // READ(16) — storage plane
            return read16(cdb: cdb, state: state, lun: storageLUN(cdb))
        case 0x8a:                     // WRITE(16) — storage plane
            return write16(cdb: cdb, payload: payload, state: state, lun: storageLUN(cdb))
        case 0x93:                     // WRITE UNMAP (16) — storage plane
            return unmap16(cdb: cdb, payload: payload, state: state, lun: storageLUN(cdb))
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
    static func read10(cdb: [UInt8], state: SimDeviceState, lun: UInt16) -> CdbResult {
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
        // No backing store yet → zeroed blocks (same on-the-wire bytes as the
        // firmware's offline-read emulation, which bzero's the buffer).
        return CdbResult(data: [UInt8](repeating: 0, count: Int(blocks * 512)), sense: [])
    }

    /// WRITE(10) — 0x2a. LBA cdb[2..5], block count cdb[7..8]; data = payload.
    ///
    /// Firmware (`HandleiSCSIWriteRequest` @ 0x10b2418) is called with
    /// numBlocks=0 for WRITE(10)/16, so the "Invalide request type" (numBlocks
    /// ≥ 3, silent) branch is unreachable here; it requires the data buffer to
    /// have bufSrc==0x16 (J1 SHM) and validates the LUN (`< 0x101`, else 3/0x25).
    /// Offline the backend is absent → errorCode 2 → 3/0x00; online a valid
    /// write is GOOD. The sim emulates the backed (online) device: LUN check +
    /// LBA OOR / missing data → write-failure 3/0x00 (the firmware's generic
    /// write-error bucket), else GOOD.
    static func write10(cdb: [UInt8], payload: [UInt8], state: SimDeviceState, lun: UInt16) -> CdbResult {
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
        // Store into the virtual disk once a backing store exists (TODO); GOOD.
        return CdbResult(data: [], sense: [])
    }

    /// READ(16) — 0x88. LBA cdb[2..9] (64-bit), block count cdb[10..13].
    static func read16(cdb: [UInt8], state: SimDeviceState, lun: UInt16) -> CdbResult {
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
        return CdbResult(data: [UInt8](repeating: 0, count: Int(blocks * 512)), sense: [])
    }

    /// WRITE(16) — 0x8a. LBA cdb[2..9] (64-bit), block count cdb[10..13]; data = payload.
    static func write16(cdb: [UInt8], payload: [UInt8], state: SimDeviceState, lun: UInt16) -> CdbResult {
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
        return CdbResult(data: [], sense: [])
    }

    /// WRITE UNMAP (16) — 0x93. Validated inline in `ProcessISCSIRequest`; the
    /// check order is byte-order-significant and replicated exactly (ARM-verified
    /// at 0x10b5fe8..0x10b60ec):
    ///   1. no data / bad buffer (bufSrc != 1)  → 5/0x20
    ///   2. cdb[1] F bit (bit 4) set            → 5/0x24
    ///   3. transfer length (cdb[10..13]) == 0  → 5/0x24
    ///   4. range end > maxLBA                  → 5/0x21
    ///   5. cdb[1] V bit (bit 3) clear          → 5/0x24
    ///   6. else GOOD (backend numBlocks=2)
    ///
    /// NOTE (ARM): there is NO 3/0x25 LUN check on the UNMAP path — the LUN
    /// (read from cdb[8..9]) only feeds `msGetMaxLBA`, which returns 0 for
    /// LUN ≥ 0x100 or an unprovisioned LUN; the OOR check above then catches it.
    /// So the sim uses `capacity = maxBlockCount(lun) ?? 0` instead of bailing
    /// early on the LUN.
    static func unmap16(cdb: [UInt8], payload: [UInt8], state: SimDeviceState, lun: UInt16) -> CdbResult {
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
        // 6. GOOD (unmap the range; TODO: zero the virtual disk).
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
