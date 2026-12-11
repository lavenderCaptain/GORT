//
//  StoragePlaneTests.swift
//  DroboSimTests
//
//  Byte-exact checks for the READ / WRITE / UNMAP storage plane, verified
//  against the VxWorks decompiles (analysis/decompiled_sim/storage_plane_spec.md):
//
//    * the 14-byte `iscsiFillStatusBlockInfo` sense layout (raw key in [2],
//      additional-sense-length [7]=0x06, ASC/ASCQ at [0x0c]/[0x0d]);
//    * the READ/WRITE LUN + error map (3/0x25, 3/0x11/1, 3/0x00);
//    * the UNMAP inline validation order (5/0x20, 5/0x24, 5/0x21);
//    * and the on-the-wire 0x83 framing of a 14-byte sense (via SimEngine).
//
//  Dispatch-level tests inject the LUN directly because the verified GORTMGMT
//  CDB carries no dedicated LUN byte yet (storageLUN currently returns 0);
//  round-trip tests exercise the full SimEngine path.
//
//  NOTE on LBA widths: the default LUN-0 volume is 71.6 TB = 139_843_750_000
//  blocks, which exceeds a 32-bit LBA. So the 10-byte (32-bit-LBA) OOR cases
//  use a small-volume state where an OOR LBA fits in 32 bits; the 16-byte
//  (64-bit-LBA) OOR cases use the default volume with LBA = LUN0_BLOCKS.
//

import Foundation
import Testing
@testable import DroboSimKit

private func hex(_ b: [UInt8]) -> String { b.map { String(format: "%02x", $0) }.joined() }

private func be32(_ a: [UInt8], _ o: Int) -> UInt32 {
    (UInt32(a[o]) << 24) | (UInt32(a[o + 1]) << 16) | (UInt32(a[o + 2]) << 8) | UInt32(a[o + 3])
}

private func putBE32(_ a: inout [UInt8], _ o: Int, _ v: UInt32) {
    a[o] = UInt8(v >> 24); a[o+1] = UInt8(v >> 16); a[o+2] = UInt8(v >> 8); a[o+3] = UInt8(v)
}
private func putBE64(_ a: inout [UInt8], _ o: Int, _ v: UInt64) {
    for i in 0..<8 { a[o + i] = UInt8((v >> (56 - 8 * i)) & 0xff) }
}

/// The default LUN-0 volume: 71.6 TB / 512 = 139_843_750_000 blocks (64-bit only).
private let LUN0_BLOCKS: UInt64 = 71_600_000_000_000 / 512

/// A LUN-0 volume of exactly `blocks` 512-byte blocks — small enough that an
/// out-of-range LBA fits in the 32-bit LBA field of READ(10)/WRITE(10).
private func smallState(blocks: UInt64 = 8) -> SimDeviceState {
    var s = SimDeviceState()
    s.volumes = [VolumeState(lunID: 0, name: "Volume0", maxCapacityBytes: blocks * 512)]
    return s
}

private func read10Cdb(lba: UInt32, blocks: UInt16) -> [UInt8] {
    var c = [UInt8](repeating: 0, count: 10)
    c[0] = 0x28; putBE32(&c, 2, lba); c[7] = UInt8(blocks >> 8); c[8] = UInt8(blocks)
    return c
}
private func write10Cdb(lba: UInt32, blocks: UInt16) -> [UInt8] {
    var c = [UInt8](repeating: 0, count: 10)
    c[0] = 0x2a; putBE32(&c, 2, lba); c[7] = UInt8(blocks >> 8); c[8] = UInt8(blocks)
    return c
}
private func read16Cdb(lba: UInt64, blocks: UInt32) -> [UInt8] {
    var c = [UInt8](repeating: 0, count: 16)
    c[0] = 0x88; putBE64(&c, 2, lba); putBE32(&c, 10, blocks)
    return c
}
private func write16Cdb(lba: UInt64, blocks: UInt32) -> [UInt8] {
    var c = [UInt8](repeating: 0, count: 16)
    c[0] = 0x8a; putBE64(&c, 2, lba); putBE32(&c, 10, blocks)
    return c
}
private func unmap16Cdb(flags: UInt8, startLBA: UInt32, blockCount: UInt32, transferLen: UInt32) -> [UInt8] {
    var c = [UInt8](repeating: 0, count: 16)
    c[0] = 0x93; c[1] = flags
    putBE32(&c, 2, startLBA); putBE32(&c, 6, blockCount); putBE32(&c, 10, transferLen)
    return c
}

// MARK: - 14-byte sense layout (iscsiFillStatusBlockInfo @ 0x10b1ff0)

struct SenseLayoutTests {

    @Test("sense(key:asc:ascq:) is the exact 14-byte firmware layout (raw key @ [2])")
    func senseLayout() {
        let s = CdbDispatcher.sense(key: 0x05, asc: 0x24, ascq: 0x01)
        #expect(s.count == 14)
        #expect(hex(s) == "7000050000000006000000002401")
        #expect(s[0] == 0x70 && s[2] == 0x05 && s[7] == 0x06 && s[0xc] == 0x24 && s[0xd] == 0x01)
    }

    @Test("each named storage-plane sense carries the verified key/asc/ascq")
    func namedSenses() {
        let table: [(String, [UInt8], UInt8, UInt8, UInt8)] = [
            ("LUN not supported", CdbDispatcher.senseLUNNotSupported(), 0x03, 0x25, 0x00),
            ("read failure",      CdbDispatcher.senseReadFailure(),      0x03, 0x11, 0x01),
            ("write failure",     CdbDispatcher.senseWriteFailure(),     0x03, 0x00, 0x00),
            ("LBA out of range",  CdbDispatcher.senseLBAOutOfRange(),    0x05, 0x21, 0x00),
            ("not ready",         CdbDispatcher.senseNotReady(),         0x02, 0x04, 0x00),
        ]
        for (name, s, key, asc, ascq) in table {
            #expect(s.count == 14, "\(name) is 14 bytes")
            #expect(s[0] == 0x70, "\(name) format code")
            #expect(s[2] == key, "\(name) key (raw in [2])")
            #expect(s[7] == 0x06, "\(name) additional-sense-length")
            #expect(s[0xc] == asc, "\(name) ASC @ [0x0c]")
            #expect(s[0xd] == ascq, "\(name) ASCQ @ [0x0d]")
        }
    }

    @Test("READ failure sense is byte-exact: 70 00 03 00 00 00 00 06 00 00 00 00 11 01")
    func readFailureBytes() {
        #expect(hex(CdbDispatcher.senseReadFailure()) == "7000030000000006000000001101")
    }
    @Test("LUN-not-supported sense is byte-exact: 70 00 03 00 00 00 00 06 00 00 00 00 25 00")
    func lunNotSupportedBytes() {
        #expect(hex(CdbDispatcher.senseLUNNotSupported()) == "7000030000000006000000002500")
    }
    @Test("UNMAP LBA-out-of-range sense is byte-exact: 70 00 05 00 00 00 00 06 00 00 00 00 21 00")
    func lbaOutOfRangeBytes() {
        #expect(hex(CdbDispatcher.senseLBAOutOfRange()) == "7000050000000006000000002100")
    }
}

// MARK: - READ(10)

struct StorageRead10Tests {

    @Test("in-range READ(10): GOOD, numBlocks*512 zeroed bytes, no sense")
    func good() {
        let r = CdbDispatcher.read10(cdb: read10Cdb(lba: 0, blocks: 4), state: SimDeviceState(), lun: 0)
        #expect(r.status == 0)
        #expect(r.sense.isEmpty)
        #expect(r.data.count == 4 * 512)
        #expect(Set(r.data) == [0])
    }

    @Test("LBA OOR READ(10): read-failure 3/0x11/0x01 (small volume, 32-bit OOR LBA)")
    func oor() {
        let r = CdbDispatcher.read10(cdb: read10Cdb(lba: 8, blocks: 1), state: smallState(blocks: 8), lun: 0)
        #expect(r.status == 2)
        #expect(hex(r.sense) == "7000030000000006000000001101")
        #expect(r.data.isEmpty)
    }

    @Test("LUN 0x101 READ(10): LUN-not-supported 3/0x25")
    func lunTooBig() {
        let r = CdbDispatcher.read10(cdb: read10Cdb(lba: 0, blocks: 1), state: SimDeviceState(), lun: 0x101)
        #expect(r.status == 2)
        #expect(hex(r.sense) == "7000030000000006000000002500")
    }

    @Test("round-trip READ(10) OOR: 0x83 frame, status 2, 14-byte sense precedes (empty) data")
    func roundTripOor() throws {
        let engine = SimEngine(state: smallState(blocks: 8))
        let cdb = read10Cdb(lba: 8, blocks: 1)
        let hdr = GortProtocol.makeDataInRequest(cdb: cdb, expectedDataLength: 512)
        let resp = Array(engine.handleCdb(header: hdr, payload: Data()))
        #expect(resp[8] == 0x83)
        #expect(resp[11] == 0x02)                                   // CHECK CONDITION
        #expect(be32(resp, 0x1b) == 14)                              // senseLength
        #expect(be32(resp, 0x0f) == 14)                              // total = sense + 0 data
        #expect(hex(Array(resp[47..<61])) == "7000030000000006000000001101")
        #expect(resp.count == 47 + 14)
    }
}

// MARK: - WRITE(10)

struct StorageWrite10Tests {

    @Test("in-range WRITE(10) with data: GOOD, no sense")
    func good() {
        let r = CdbDispatcher.write10(cdb: write10Cdb(lba: 0, blocks: 1),
                                      payload: [UInt8](repeating: 0xaa, count: 512),
                                      state: SimDeviceState(), lun: 0)
        #expect(r.status == 0)
        #expect(r.sense.isEmpty)
    }

    @Test("WRITE(10) with blocks>0 but no data: write-failure 3/0x00")
    func noData() {
        let r = CdbDispatcher.write10(cdb: write10Cdb(lba: 0, blocks: 1), payload: [],
                                      state: SimDeviceState(), lun: 0)
        #expect(r.status == 2)
        #expect(hex(r.sense) == "7000030000000006000000000000")
    }

    @Test("LBA OOR WRITE(10): write-failure 3/0x00 (small volume, 32-bit OOR LBA)")
    func oor() {
        let r = CdbDispatcher.write10(cdb: write10Cdb(lba: 8, blocks: 1),
                                      payload: [UInt8](repeating: 0, count: 512),
                                      state: smallState(blocks: 8), lun: 0)
        #expect(r.status == 2)
        #expect(hex(r.sense) == "7000030000000006000000000000")
    }

    @Test("LUN 0x101 WRITE(10): LUN-not-supported 3/0x25")
    func lunTooBig() {
        let r = CdbDispatcher.write10(cdb: write10Cdb(lba: 0, blocks: 1),
                                      payload: [UInt8](repeating: 0, count: 512),
                                      state: SimDeviceState(), lun: 0x101)
        #expect(r.status == 2)
        #expect(hex(r.sense) == "7000030000000006000000002500")
    }
}

// MARK: - READ(16) / WRITE(16) — 64-bit LBA (can reach the default volume's OOR)

struct Storage16Tests {
    private let state = SimDeviceState()

    @Test("in-range READ(16): GOOD, numBlocks*512 zeroed bytes")
    func read16Good() {
        let r = CdbDispatcher.read16(cdb: read16Cdb(lba: 0, blocks: 2), state: state, lun: 0)
        #expect(r.status == 0 && r.data.count == 1024 && Set(r.data) == [0])
    }
    @Test("LBA OOR READ(16): 3/0x11/0x01 (LBA = LUN0_BLOCKS, 64-bit)")
    func read16Oor() {
        let r = CdbDispatcher.read16(cdb: read16Cdb(lba: LUN0_BLOCKS, blocks: 1), state: state, lun: 0)
        #expect(r.status == 2 && hex(r.sense) == "7000030000000006000000001101")
    }
    @Test("in-range WRITE(16) with data: GOOD")
    func write16Good() {
        let r = CdbDispatcher.write16(cdb: write16Cdb(lba: 0, blocks: 1),
                                      payload: [UInt8](repeating: 0x5a, count: 512), state: state, lun: 0)
        #expect(r.status == 0)
    }
    @Test("LBA OOR WRITE(16): 3/0x00 (LBA = LUN0_BLOCKS, 64-bit)")
    func write16Oor() {
        let r = CdbDispatcher.write16(cdb: write16Cdb(lba: LUN0_BLOCKS, blocks: 1),
                                      payload: [UInt8](repeating: 0, count: 512), state: state, lun: 0)
        #expect(r.status == 2 && hex(r.sense) == "7000030000000006000000000000")
    }
}

// MARK: - WRITE UNMAP (16) — inline validation order

struct Unmap16Tests {
    private let data: [UInt8] = [0x00, 0x00, 0x00, 0x01]   // one non-empty descriptor byte

    @Test("no data-in: 5/0x20 (bad buffer)")
    func noData() {
        let r = CdbDispatcher.unmap16(cdb: unmap16Cdb(flags: 0x08, startLBA: 0, blockCount: 0, transferLen: 1),
                                      payload: [], state: SimDeviceState(), lun: 0)
        #expect(r.status == 2 && hex(r.sense) == "7000050000000006000000002000")
    }
    @Test("F bit (cdb[1] bit 4) set: 5/0x24")
    func fBit() {
        let r = CdbDispatcher.unmap16(cdb: unmap16Cdb(flags: 0x10, startLBA: 0, blockCount: 0, transferLen: 1),
                                      payload: data, state: SimDeviceState(), lun: 0)
        #expect(r.status == 2 && hex(r.sense) == "7000050000000006000000002400")
    }
    @Test("transfer length zero: 5/0x24")
    func zeroLength() {
        let r = CdbDispatcher.unmap16(cdb: unmap16Cdb(flags: 0x08, startLBA: 0, blockCount: 0, transferLen: 0),
                                      payload: data, state: SimDeviceState(), lun: 0)
        #expect(r.status == 2 && hex(r.sense) == "7000050000000006000000002400")
    }
    @Test("range end > maxLBA: 5/0x21 (LBA out of range, small volume)")
    func oor() {
        let r = CdbDispatcher.unmap16(cdb: unmap16Cdb(flags: 0x08, startLBA: 8, blockCount: 0, transferLen: 1),
                                      payload: data, state: smallState(blocks: 8), lun: 0)
        #expect(r.status == 2 && hex(r.sense) == "7000050000000006000000002100")
    }
    @Test("V bit (cdb[1] bit 3) clear: 5/0x24")
    func vClear() {
        let r = CdbDispatcher.unmap16(cdb: unmap16Cdb(flags: 0x00, startLBA: 0, blockCount: 0, transferLen: 1),
                                      payload: data, state: SimDeviceState(), lun: 0)
        #expect(r.status == 2 && hex(r.sense) == "7000050000000006000000002400")
    }
    @Test("valid UNMAP (V set, F clear, in range): GOOD")
    func good() {
        let r = CdbDispatcher.unmap16(cdb: unmap16Cdb(flags: 0x08, startLBA: 0, blockCount: 0, transferLen: 1),
                                      payload: data, state: SimDeviceState(), lun: 0)
        #expect(r.status == 0 && r.sense.isEmpty)
    }
    @Test("round-trip UNMAP OOR: 14-byte 5/0x21 sense on the wire in the 0x83 frame")
    func roundTripOor() throws {
        let engine = SimEngine(state: smallState(blocks: 8))
        let cdb = unmap16Cdb(flags: 0x08, startLBA: 8, blockCount: 0, transferLen: 1)
        let hdr = GortProtocol.makeDataOutRequest(cdb: cdb, payload: Data(data))
        let resp = Array(engine.handleCdb(header: hdr, payload: Data(data)))
        #expect(resp[8] == 0x83 && resp[11] == 0x02)
        #expect(be32(resp, 0x1b) == 14)
        #expect(hex(Array(resp[47..<61])) == "7000050000000006000000002100")
    }
}
