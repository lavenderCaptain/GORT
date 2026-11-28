//
//  LiveFirmwareConformanceTests.swift
//  DroboKitTests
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
//    DroboFormat.exactTerabytes divides by 1e12), ~30 TB used; the remaining
//    7 slots are zero-filled.
//  * This firmware generation hangs forever on sub-pages 0x07 and 0x0b; the
//    write path must target 0x04.
//
//  Note: the exact byte-for-byte capture was only observed in the live session
//  (no hexdump was retained on disk). These pages reconstruct that capture
//  shape with the verified values — any parser regression on this shape is
//  caught here.
//

import Foundation
import Testing
@testable import DroboKit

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

    @Test("v1 LUN write path: CDB targets sub-page 0x04 and the page round-trips through the parser")
    func v1LUNWritePageShape() throws {
        // The CDB DroboClient.addVolume/deleteVolume emit for this firmware generation
        // (1-record page: 5 + 0x13 = 0x18 bytes):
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
