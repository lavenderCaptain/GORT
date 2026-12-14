//
//  ExtendedPagesConformanceTests.swift
//  DroboKitTests
//
//  Byte-exact conformance tests for the B810i "extended telemetry" mode pages,
//  pinned to two live firmware 2.0.1 units at 192.168.2.3 / 192.168.2.4,
//  captured 2026-11-29 with:
//
//      droboctl probe --host 192.168.2.3 --pages 0x33,0x34
//      droboctl probe --host 192.168.2.4 --pages 0x33,0x34
//
//    0x33 ESASystemInfo        (parse @ 0x10009c07e)  — served 20 bytes (0x14)
//    0x34 ESASystemPerformance (parse @ 0x10009c182)  — served 28 bytes (0x1c)
//    0x80 ESAEventMessages     (parse @ 0x1000a0ea2)  — fw 2.0.1 hangs on this page
//                                                        (read timeout, live-verified),
//                                                        so it is pinned against the
//                                                        DDService64d generate path
//
//  Capture invariants, identical on both units across repeated captures:
//    * the 8-byte headers (7a 33 00 10 14 00 01 00 / 7a 34 00 18 1c 00 02 00),
//    * the served lengths (0x14 / 0x1c),
//    * the 0x34 metricCount 0x0200 = 512 (bytes [6..7] = 02 00 on the wire).
//
//  Volatile across captures (device state, not parser state):
//    * 0x33 uptimeSeconds (monotonic device uptime; 66 330 s on .3 and 66 673 s
//      on .4 at capture time),
//    * 0x34 metric blob / extendedValue (live gauges, near-zero while idle).
//
//  Offset conformance per the DDService64d decompilation:
//    0x33: BE32 @ [8] uptime, BE32 @ [12] counter2, BE32 @ [16] counter3
//          (ESASystemInfo::parse @ 0x10009c07e)
//    0x34: BE16 @ [6..7] metricCount, 16-byte blob @ [8..23],
//          BE32 @ [0x18] extendedValue — copied only when count > 1
//          (ESASystemPerformance::parse @ 0x10009c182)
//
//  The synthetic vectors use distinct non-zero values in every field so any
//  wrong offset or endianness in the parser fails the test.
//

import Foundation
import Testing
@testable import DroboKit

private func hex(_ data: Data) -> String {
    data.map { String(format: "%02x", $0) }.joined()
}

// MARK: - Raw live captures (verbatim, as served by firmware 2.0.1, 2026-11-29)

/// 0x33 from 192.168.2.3 — 20 bytes:
/// 7a 33 00 10 | 14 00 01 00 | 00 01 03 1a | 00 00 00 23 | 00 00 00 00
private let liveSysInfo_2_3 = Data([
    0x7a, 0x33, 0x00, 0x10, 0x14, 0x00, 0x01, 0x00,
    0x00, 0x01, 0x03, 0x1a, 0x00, 00, 00, 0x23,
    0x00, 0x00, 0x00, 0x00
])

/// 0x33 from 192.168.2.4 — 20 bytes (own uptime; same stable counters):
/// 7a 33 00 10 | 14 00 01 00 | 00 01 04 71 | 00 00 00 23 | 00 00 00 00
private let liveSysInfo_2_4 = Data([
    0x7a, 0x33, 0x00, 0x10, 0x14, 0x00, 0x01, 0x00,
    0x00, 0x01, 0x04, 0x71, 0x00, 0x00, 0x00, 0x23,
    0x00, 0x00, 0x00, 0x00
])

/// 0x34 from both units — 28 bytes, byte-identical while idle:
/// 7a 34 00 18 | 1c 00 02 00 | 00 00 00 00 00 00 00 00 |
/// 00 00 00 00 23 00 00 00 | 00 00 00 00
/// (metricCount 0x0200 = 512, blob[16..23] = 0x0000000023000000, extended 0)
private let liveSysPerfIdle = Data([
    0x7a, 0x34, 0x00, 0x18, 0x1c, 0x00, 0x02, 0x00,
    0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00,
    0x00, 0x00, 0x00, 0x00, 0x23, 0x00, 0x00, 0x00,
    0x00, 0x00, 0x00, 0x00
])

// MARK: - Synthetic vectors (distinct non-zero values in every decodable field)

/// 0x33 with BE32s 0xAABBCCDD / 0x11223344 / 0x55667788 at 8 / 12 / 16.
private let syntheticSysInfo = Data([
    0x7a, 0x33, 0x00, 0x10, 0x14, 0x00, 0x01, 0x00,
    0xaa, 0xbb, 0xcc, 0xdd,
    0x11, 0x22, 0x33, 0x44,
    0x55, 0x66, 0x77, 0x88
])

/// 0x34 with count = 2 @ [6..7], blob 0x0001020304050607 / 0x08090a0b0c0d0e0f,
/// extended 0x12345678 @ [0x18].
private let syntheticSysPerf = Data([
    0x7a, 0x34, 0x00, 0x18, 0x1c, 0x00, 0x00, 0x02,
    0x00, 0x01, 0x02, 0x03, 0x04, 0x05, 0x06, 0x07,
    0x08, 0x09, 0x0a, 0x0b, 0x0c, 0x0d, 0x0e, 0x0f,
    0x12, 0x34, 0x56, 0x78
])

struct ExtendedPagesConformanceTests {

    // MARK: 0x33 ESASystemInfo

    @Test("0x33 live 192.168.2.3: header/length exact, BE32 @ 8/12/16 decode to captured values")
    func liveSystemInfo2_3() throws {
        #expect(hex(liveSysInfo_2_3) == "7a330010140001000001031a0000002300000000")
        #expect(liveSysInfo_2_3.count == 0x14)
        let page = try ESAModePageCodec.parseSystemInfo(liveSysInfo_2_3)
        #expect(page.uptimeSeconds == 0x0001_031a)   // 66 330 s at capture time
        #expect(page.counter2 == 0x0000_0023)        // 35 — identical on both live units
        #expect(page.temperatureCelsius == 35)       // OEM <Temperature> node (GetSysInfo XML)
        #expect(page.counter3 == 0)
    }

    @Test("0x33 live 192.168.2.4: same structure, its own uptime counter")
    func liveSystemInfo2_4() throws {
        #expect(hex(liveSysInfo_2_4) == "7a33001014000100000104710000002300000000")
        let page = try ESAModePageCodec.parseSystemInfo(liveSysInfo_2_4)
        #expect(page.uptimeSeconds == 0x0001_0471)   // 66 673 s at capture time
        #expect(page.counter2 == 35)
        #expect(page.counter3 == 0)
    }

    @Test("0x33 synthetic: distinct BE32s at 8/12/16 each land in the right field")
    func systemInfoSyntheticOffsets() throws {
        #expect(hex(syntheticSysInfo) == "7a33001014000100aabbccdd1122334455667788")
        let page = try ESAModePageCodec.parseSystemInfo(syntheticSysInfo)
        #expect(page.uptimeSeconds == 0xaabb_ccdd)
        #expect(page.counter2 == 0x1122_3344)
        #expect(page.counter3 == 0x5566_7788)
    }

    @Test("0x33 rejects a page too short to hold the three BE32 counters")
    func systemInfoTruncatedThrows() {
        #expect(throws: (any Error).self) {
            _ = try ESAModePageCodec.parseSystemInfo(liveSysInfo_2_3.prefix(0xc))
        }
    }

    // MARK: 0x34 ESASystemPerformance

    @Test("0x34 live (idle .3/.4 identical): header/length/count exact, blob @ [8..23]")
    func liveSystemPerfIdle() throws {
        #expect(hex(liveSysPerfIdle) ==
                "7a3400181c0002000000000000000000000000002300000000000000")
        #expect(liveSysPerfIdle.count == 0x1c)
        let page = try ESAModePageCodec.parseSystemPerformance(liveSysPerfIdle)
        #expect(page.metricCount == 0x0200)                  // 512 — structural
        #expect(page.leadingUInt64 == 0)                     // idle: blob[8..15] all zero
        #expect(page.trailingUInt64 == 0x0000_0000_2300_0000)  // 587 202 560 (legacy BE64 view)
        #expect(page.extendedValue == 0)
        // OEM GetPerformance XML fields — all zero at idle. (The 0x23 byte at
        // wire +20 sits in the BE32 OEM never exports, hence trailing != 0.)
        #expect(page.iops == 0)
        #expect(page.readThroughput == 0)
        #expect(page.writeThroughput == 0)
        #expect(page.tierIops == 0)
        #expect(page.rawMetrics.count == 16)
    }

    @Test("0x34 synthetic: count @ [6..7], blob @ [8..23], BE32 ext @ 0x18 decode to the right fields")
    func systemPerfSyntheticOffsets() throws {
        #expect(hex(syntheticSysPerf) ==
                "7a3400181c000002000102030405060708090a0b0c0d0e0f12345678")
        let page = try ESAModePageCodec.parseSystemPerformance(syntheticSysPerf)
        #expect(page.metricCount == 2)
        #expect(page.leadingUInt64 == 0x0001_0203_0405_0607)
        #expect(page.trailingUInt64 == 0x0809_0a0b_0c0d_0e0f)
        #expect(page.extendedValue == 0x1234_5678)           // read because count = 2 > 1
        // Named BE32 fields per OEM GetPerformance XML (blob BE32s in order):
        #expect(page.iops == 0x0001_0203)                    // wire +8
        #expect(page.readThroughput == 0x0405_0607)          // wire +12
        #expect(page.writeThroughput == 0x0809_0a0b)         // wire +16
        #expect(page.tierIops == 0x1234_5678)                // wire +24 (extended)
        #expect(page.rawMetrics.count == 16)
    }

    @Test("0x34 firmware gate: metricCount <= 1 zeroes extendedValue even when the wire carries a value")
    func systemPerfExtendedValueGate() throws {
        var v = Array(syntheticSysPerf)
        v[6] = 0x00; v[7] = 0x01                              // count = 1
        let page = try ESAModePageCodec.parseSystemPerformance(Data(v))
        #expect(page.metricCount == 1)
        #expect(page.extendedValue == 0)                      // wire still holds 0x12345678 @ 0x18
        #expect(page.leadingUInt64 == 0x0001_0203_0405_0607) // blob copy is not gated
    }

    @Test("0x34 rejects a page too short to hold the extended value")
    func systemPerfTruncatedThrows() {
        #expect(throws: (any Error).self) {
            _ = try ESAModePageCodec.parseSystemPerformance(syntheticSysPerf.prefix(0x10))
        }
    }

    // MARK: 0x80 ESAEventMessages (fw 2.0.1 hangs on this page — pinned via the generate path)

    /// Builds a byte-exact 0x80 page per the DDService64d generate path
    /// (ESAEventMessages::generate @ 0x1000a1020 + ESAStateChange::generate @ 0x1000a0cf2):
    ///   [0]=0x7a [1]=0x80 [2..3]=BE16(total-4) [4..5]=messageIndex
    ///   then 7-byte StateChange records: [size-1] [0x01] BE32 eventID state
    private func makeEventLogPage(eventIDs: [UInt32], states: [UInt8], messageIndex: UInt16) -> Data {
        var out: [UInt8] = [0x7a, 0x80, 0x00, 0x00]
        out.append(UInt8(messageIndex >> 8)); out.append(UInt8(messageIndex & 0xFF))
        for (i, id) in eventIDs.enumerated() {
            out.append(6)            // size - 1
            out.append(0x01)         // StateChange
            out.append(UInt8((id >> 24) & 0xFF))
            out.append(UInt8((id >> 16) & 0xFF))
            out.append(UInt8((id >> 8) & 0xFF))
            out.append(UInt8(id & 0xFF))
            out.append(states[i])
        }
        let totalMinus4 = out.count - 4
        out[2] = UInt8((totalMinus4 >> 8) & 0xFF)
        out[3] = UInt8(totalMinus4 & 0xFF)
        return Data(out)
    }

    @Test("0x80 two StateChange records parse byte-exactly (type/eventID/state)")
    func eventLogTwoRecords() throws {
        let pageData = makeEventLogPage(eventIDs: [0x0000_000A, 0x0000_0011],
                                        states: [0x01, 0x03],
                                        messageIndex: 1)
        // 6 + 2*7 = 20 bytes total, declared total-4 = 16
        #expect(hex(pageData) == "7a800010000106010000000a0106010000001103")
        let page = try ESAModePageCodec.parseEventLog(pageData)
        #expect(page.messageIndex == 1)
        #expect(page.declaredPageBytes == 20)
        #expect(page.entries.count == 2)
        #expect(page.entries[0].type == 0x01)
        #expect(page.entries[0].eventID == 0x0000_000A)
        #expect(page.entries[0].state == 0x01)
        #expect(page.entries[0].byteSize == 7)
        #expect(page.entries[1].type == 0x01)
        #expect(page.entries[1].eventID == 0x0000_0011)
        #expect(page.entries[1].state == 0x03)
        #expect(page.stateChanges.count == 2)
    }

    @Test("0x80 generator round-trips through the parser (generateEventLog <-> parseEventLog)")
    func eventLogGenerateParseRoundTrip() throws {
        let entries = [
            ESAEventLogEntry(index: 0, recordSizeMinusOne: 6, type: 0x01, eventID: 0x0000_0014, state: 0x05),
            ESAEventLogEntry(index: 1, recordSizeMinusOne: 6, type: 0x01, eventID: 0x0000_001F, state: 0x07),
            ESAEventLogEntry(index: 2, recordSizeMinusOne: 6, type: 0x01, eventID: 0x0000_002A, state: 0x09)
        ]
        let wire = ESAModePageCodec.generateEventLog(entries: entries, messageIndex: 7)
        let parsed = try ESAModePageCodec.parseEventLog(wire)
        #expect(parsed.messageIndex == 7)
        #expect(parsed.entries.count == 3)
        for (i, e) in entries.enumerated() {
            #expect(parsed.entries[i].type == e.type)
            #expect(parsed.entries[i].eventID == e.eventID)
            #expect(parsed.entries[i].state == e.state)
        }
    }

    @Test("0x80 empty page (6 bytes, zero records) parses to zero entries")
    func eventLogEmptyPage() throws {
        // 7a 80 | 00 02 | 00 00  -> declared total = 6, no records
        let empty = Data([0x7a, 0x80, 0x00, 0x02, 0x00, 0x00])
        let page = try ESAModePageCodec.parseEventLog(empty)
        #expect(page.entries.isEmpty)
        #expect(page.declaredPageBytes == 6)
    }

    @Test("0x80 rejects a wrong sub-page header byte")
    func eventLogWrongHeaderThrows() {
        let bad = Data([0x7a, 0x81, 0x00, 0x02, 0x00, 0x00])  // sub-page 0x81, not 0x80
        #expect(throws: (any Error).self) {
            _ = try ESAModePageCodec.parseEventLog(bad)
        }
    }
}
