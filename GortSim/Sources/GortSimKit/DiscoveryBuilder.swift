//
//  DiscoveryBuilder.swift
//  GortSimKit
//
//  Builds the 310-byte (0x136) GORTMGMT device-info packet the B810i pushes
//  over a fresh TCP connection during discovery (FillServerInfo @ 0x978b8).
//
//  Byte layout anchored to the live capture analysis/captures/real_192.168.2.3.bin:
//
//    0x00..0x07  "GORTMGMT"
//    0x08        0x01
//    0x09        0x00
//    0x0a        0x00
//    0x0b        0x01
//    0x0c        0x29            (version)
//    0x0d..0x10c serial ASCII, NUL-padded (256 bytes, lowercase on the wire)
//    0x10d..0x110 BE32 flags     (0x04 — bit 2; host-LE word rev'd to BE,
//                                 so wire[0x110] holds the LSB)
//    0x111..0x114 BE32           (0x00 in the capture)
//    0x115       record count    (3)
//    0x116..0x118 0x00
//    0x119       0x18
//    0x11a..     records: [BE32 IP][BE16 port 5001] × count
//    0x132..0x135 03 03 02 00    (tail)
//

import Foundation

public enum DiscoveryBuilder {

    public static let packetSize = 0x136 // 310
    public static let port: UInt16 = 5001

    public static func build(state: SimDeviceState, maxRecords: Int = 3) -> Data {
        var p = [UInt8](repeating: 0, count: packetSize)
        p.replaceSubrange(0..<8, with: GortProtocol.magic)
        p[0x08] = 0x01
        p[0x09] = 0x00
        p[0x0a] = 0x00
        p[0x0b] = 0x01
        p[0x0c] = 0x29

        // serial (lowercase, NUL-padded into the 256-byte field)
        let ser = Array(state.serial.lowercased().utf8.prefix(0x100))
        p.replaceSubrange(0x0d..<(0x0d + ser.count), with: ser)

        // flags (BE32 @ 0x10d; host->wire rev puts the LSB at wire[0x110])
        Wire.putBE32(&p, 0x10d, state.infoFlags)
        // count
        p[0x115] = UInt8(truncatingIfNeeded: maxRecords)
        // reserved + constant
        p[0x116] = 0x00
        p[0x117] = 0x00
        p[0x118] = 0x00
        p[0x119] = 0x18

        // records: available IPs first, then zero-padded slots (port stays 5001)
        var rec = 0
        for ip in state.localIPs.prefix(maxRecords) {
            if rec >= maxRecords { break }
            let off = 0x11a + rec * 6
            if let octets = ipv4Octets(ip) {
                for (i, o) in octets.enumerated() { p[off + i] = o }
            }
            Wire.putBE16(&p, off + 4, port)
            rec += 1
        }
        while rec < maxRecords {
            let off = 0x11a + rec * 6
            // IP already zero
            Wire.putBE16(&p, off + 4, port)
            rec += 1
        }

        // tail
        p[0x132] = 0x03
        p[0x133] = 0x03
        p[0x134] = 0x02
        p[0x135] = 0x00
        return Data(p)
    }

    /// Overwrite the IP fields of records 0/1 with the probing host's own
    /// address before a discovery callback, so the daemon dials an address
    /// it can reach (the configured state IPs may belong to another machine).
    /// `ipValue` is the integer form of the address (e.g. 0xC0A80269 for
    /// 192.168.2.105); the records hold dotted-order octets on the wire.
    public static func overridePortalIPs(_ pkt: inout [UInt8], ipValue: UInt32) {
        guard ipValue != 0 else { return }
        let ip = [UInt8((ipValue >> 24) & 0xff), UInt8((ipValue >> 16) & 0xff),
                  UInt8((ipValue >> 8) & 0xff), UInt8(ipValue & 0xff)]
        for base in [0x11a, 0x120] {
            pkt.replaceSubrange(base..<base + 4, with: ip)
        }
    }
}
