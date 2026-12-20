//
//  LiveFirmwareConformanceTests.swift
//  GortKitTests
//
//  Regression tests pinned to the live B810i (fw 2.0.1, serial DRA184801C00172)
//  capture verified against 192.168.2.3/.4:
//
//  * The LUN page is served as sub-page 0x04 (ESALUNInfo v1), 157 bytes total:
//    5-byte page header + 8 physical 0x13-byte records, while the header's
//    declared slot count byte [4] reads 0x0b (11). The parser must clamp to the
//    records physically present and drop the unprovisioned all-zero slots
//    instead of throwing on the apparent truncation.
//  * Observed live values: LUN 0 provisioned at 71.6 TB (decimal,
//    GortFormat.exactTerabytes divides by 1e12), ~30 TB used; the remaining
//    7 slots are zero-filled.
//  * This firmware generation rejects sub-pages 0x07 and 0x0b; live volume
//    creation/deletion uses 0xea sysops 0x12 / 0x13 (0x55 0x04 is rejected).
//
//  Note: the exact byte-for-byte capture was only observed in the live session
//  (no hexdump was retained on disk). These pages reconstruct that capture
//  shape with the verified values — any parser regression on this shape is
//  caught here.
//

import Foundation
import Testing
@testable import GortKit

private func hex(_ data: Data) -> String {
    data.map { String(format: "%02x", $0) }.joined()
}

/// Builds the 157-byte LUN v1 page exactly as the live B810i serves it:
/// header [0x7a, 0x04, len_hi, len_lo, declared=0x0b] + 8 x 0x13-byte records,
/// record 0 = LUN 0 (71.6 TB max / 30 TB used), records 1..7 = zero-filled.
private func makeLiveLUNv1Page() -> Data {
    var page = [UInt8](repeating: 0, count: 5 + 8 * 0x13)
    page[0] = 0x7a
    page[1] = 0x04
    Wire.putBE16(&page, 2, UInt16(8 * 0x13 + 1)) // SCSI additional length = pageLen - 4 = 153
    page[4] = 0x0b // declared slot count (device pads to its full slot capacity)
    let base = 5
    page[base + 0] = 0x11
    page[base + 1] = 0x00
    page[base + 2] = 0 // LUN 0
    Wire.putBE64(&page, base + 3, 71_600_000_000_000) // 71.6 TB (decimal) max
    Wire.putBE64(&page, base + 0x0b, 30_000_000_000_000) // ~30 TB used
    return Data(page)
}

struct LiveFirmwareConformanceTests {

    @Test("Live B810i LUN v1 page: 157 bytes, declared 11, 8 present -> parses 1 volume (clamp + zero filter)")
    func liveLUNv1PageClampAndZeroFilter() throws {
        let page = makeLiveLUNv1Page()
        #expect(page.count == 157)
        let luns = try ESAModePageCodec.parseLUNInfo(page)
        #expect(luns.count == 1)
        #expect(luns[0].lunID == 0)
        #expect(luns[0].maxCapacityBytes == 71_600_000_000_000)
        #expect(luns[0].usedCapacityBytes == 30_000_000_000_000)
    }

    @Test("LUN page shorter than its declared count: parses only physically present records")
    func truncatedLUNPageParsesPhysicalRecordsOnly() throws {
        var page = [UInt8](repeating: 0, count: 5 + 2 * 0x13)
        page[0] = 0x7a
        page[1] = 0x04
        Wire.putBE16(&page, 2, UInt16(2 * 0x13 + 1))
        page[4] = 0x0b // declares 11 slots, page physically holds 2
        let b = 5
        page[b + 2] = 1
        Wire.putBE64(&page, b + 3, 8_000_000_000_000)
        // record 1 (LUN 2) is zero-filled -> must be filtered out, not surfaced
        let luns = try ESAModePageCodec.parseLUNInfo(Data(page))
        #expect(luns.count == 1)
        #expect(luns[0].lunID == 1)
        #expect(luns[0].maxCapacityBytes == 8_000_000_000_000)
    }

    /// Builds a 0x35 ESASlotInfo2 page with the live geometry (0x0c header,
    /// count @ [8], stride 0x6c @ [9]) and the live record-0 shape observed on
    /// the B810i: status 0x03, life 100, rotational code 36.
    private func makeLiveSlotInfo2Page() -> Data {
        let tb: UInt64 = 1_000_000_000_000
        // (status, kind, rpmCode, model, physCap, mgdCap)
        let specs: [(UInt8, UInt8, UInt8, String, UInt64, UInt64)] = [
            (0x03, 1, 36, "Seagate ST12000NE0008", 12 * tb, 12 * tb), // 7200 RPM HDD
            (0x03, 1, 27, "WD Red WD120EFBX", 8 * tb, 8 * tb),          // 5400 RPM HDD
            (0x03, 1, 36, "Seagate ST12000NE0008", 0, 12 * tb),         // phys zero, managed reported
            (0x03, 2, 1, "Samsung SSD 870 EVO", 1 * tb, 1 * tb),        // SSD: non-rotating
            (0x07, 0, 0, "", 0, 0)                                      // empty bay
        ]
        var page = [UInt8](repeating: 0, count: 0x0c + specs.count * 0x6c)
        page[0] = 0x7a
        page[1] = 0x35
        Wire.putBE16(&page, 2, UInt16(page.count - 4))
        page[8] = UInt8(specs.count)
        page[9] = UInt8(0x6c)
        for (idx, sp) in specs.enumerated() {
            let off = 0x0c + idx * 0x6c
            page[off + 0] = UInt8(idx)
            page[off + 1] = sp.0
            page[off + 8] = sp.1
            page[off + 10] = sp.5 > 0 ? 100 : 0 // life remaining
            page[off + 11] = sp.2               // rotational-speed code
            let model = Array(sp.3.utf8.prefix(0x2b))
            page.replaceSubrange((off + 0x0c)..<(off + 0x0c + model.count), with: model)
            Wire.putBE64(&page, off + 0x5c, sp.4)
            Wire.putBE64(&page, off + 0x64, sp.5 == 0 ? sp.4 : sp.5)
        }
        return Data(page)
    }

    @Test("Live 0x35 slot page: RPM codes map ×200 (36 → 7200 RPM), SSD non-rotating, empty unknown")
    func liveSlotInfo2RPMMapping() throws {
        let bays = try ESAModePageCodec.parseSlotInfo2(makeLiveSlotInfo2Page())
        #expect(bays.count == 5)
        // Regression: the UI previously rendered code × 100, showing the live
        // 7200 RPM drives as 3600 RPM. OEM DDUtils::GetDriveRotationalSpeed
        // multiplies by 200 (`imull $0xc8`).
        #expect(bays[0].rotationalSpeedCode == 36)
        #expect(bays[0].rotationalSpeedText == "7200 RPM")
        #expect(bays[1].rotationalSpeedText == "5400 RPM")
        #expect(bays[3].rotationalSpeedText == "Non-rotating")
        #expect(bays[4].rotationalSpeedText == "Unknown")
    }

    @Test("Live 0x35 slot page: effectiveCapacity falls back to managed when physical is zero")
    func liveSlotInfo2EffectiveCapacityFallback() throws {
        let bays = try ESAModePageCodec.parseSlotInfo2(makeLiveSlotInfo2Page())
        #expect(bays[0].effectiveCapacity == 12_000_000_000_000)
        // Bay 2 reported physical 0 but managed 12 TB — pool math must use 12 TB.
        #expect(bays[2].physicalCapacity == 0)
        #expect(bays[2].effectiveCapacity == 12_000_000_000_000)
        #expect(bays[4].effectiveCapacity == 0)
    }

    /// Builds a 0x03 ESASlotInfo page at the given record stride with three
    /// distinguishable bays (distinct capacities/models catch stride drift).
    private func makeSlotInfoPage(stride: Int) -> Data {
        let tb: UInt64 = 1_000_000_000_000
        let specs: [(UInt64, String, String)] = [
            (12 * tb, "Seagate", "ST12000NE0008"),
            (8 * tb, "WD", "WD120EFBX"),
            (4 * tb, "GortSim", "SIMDISK-4TB")
        ]
        var page = [UInt8](repeating: 0, count: 5 + specs.count * stride)
        page[0] = 0x7a
        page[1] = 0x03
        Wire.putBE16(&page, 2, UInt16(page.count - 4))
        page[4] = UInt8(specs.count)
        for (idx, sp) in specs.enumerated() {
            let off = 5 + idx * stride
            page[off + 2] = UInt8(idx)
            Wire.putBE64(&page, off + 3, sp.0)
            Wire.putBE64(&page, off + 0x0b, sp.0)
            page[off + 0x13] = 0x03
            let vendor = Array(sp.1.utf8.prefix(0x20))
            page.replaceSubrange((off + 0x14)..<(off + 0x14 + vendor.count), with: vendor)
            let model = Array(sp.2.utf8.prefix(0x10))
            page.replaceSubrange((off + 0x34)..<(off + 0x34 + model.count), with: model)
        }
        return Data(page)
    }

    @Test("Live 0x03 slot page: OEM 0x48 stride — bays after the first keep their own capacity/model")
    func liveSlotInfoOEMStride() throws {
        // Regression: walking at the old 0x44 stride drifted 4 bytes/record,
        // corrupting every bay after bay 0 (wrong capacities → broken pool makeup).
        let bays = try ESAModePageCodec.parseSlotInfo(makeSlotInfoPage(stride: 0x48))
        #expect(bays.count == 3)
        #expect(bays[0].physicalCapacity == 12_000_000_000_000)
        #expect(bays[0].model == "ST12000NE0008")
        #expect(bays[1].physicalCapacity == 8_000_000_000_000)
        #expect(bays[1].model == "WD120EFBX")
        #expect(bays[1].manufacturer == "WD")
        #expect(bays[2].physicalCapacity == 4_000_000_000_000)
        #expect(bays[2].model == "SIMDISK-4TB")
    }

    @Test("Legacy 0x44-stride 0x03 page (exact-fit) still decodes via fallback")
    func legacySlotInfo44Fallback() throws {
        let bays = try ESAModePageCodec.parseSlotInfo(makeSlotInfoPage(stride: 0x44))
        #expect(bays.count == 3)
        #expect(bays[1].physicalCapacity == 8_000_000_000_000)
        #expect(bays[2].model == "SIMDISK-4TB")
    }

    @Test("v1 LUN write path: CDB targets sub-page 0x04 and the page round-trips through the parser")
    func v1LUNWritePageShape() throws {
        // Legacy v1 0x04 codec verification (live B810i FW 2.0.1 uses 0xea 0x12/0x13
        // for add/delete and rejects 0x55 0x04 with 0x05/0x24):
        let cdb = ESACDB.modeSelect10(subPage: 0x04, payloadLength: 0x18)
        #expect(hex(Data(cdb)) == "55013a04000000001800")

        let rec = ESAModePageCodec.generateLUNInfoRecord(lunID: 1, maxCapacity: 1_000_000_000_000, extra: 0)
        let page = ESAModePageCodec.generateLUNInfoPage(records: [rec], subPage: 0x04)
        #expect(page.count == 5 + 0x13)
        #expect(hex(page.prefix(5)) == "7a04001401") // 0x7a, 0x04, BE16(20), count=1
        let luns = try ESAModePageCodec.parseLUNInfo(page)
        #expect(luns.count == 1)
        #expect(luns[0].lunID == 1)
        #expect(luns[0].maxCapacityBytes == 1_000_000_000_000)
    }
}
