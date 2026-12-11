//
//  ESAPageBuilders.swift
//  DroboSimKit
//
//  Byte-exact builders for the vendor (0x3a) ESA mode pages, keyed by sub-page.
//
//  Grounding per page:
//    * Field offsets — the codec's parse* (verified against DDService64d + live).
//    * Page SIZES — the getMaximumModePageSize values the client requests
//      (payloadSize in DroboSession.pollSnapshot): the firmware serves pages at
//      exactly these sizes, so the builders zero-fill to match:
//        0x01→0x1c  0x02→0x48  0x08→0x13a  0x09→0x18  0x30→0x0d
//        0x31→0x2a  0x32→0x148  0x33→0x14  0x34→0x1c  0x35→0x0c+n*0x6c
//    * (LIVE) marks a retained live byte sequence.
//

import Foundation

/// "1.2.3.4" → [1,2,3,4]; nil if not exactly four 0..255 octets.
@usableFromInline
func ipv4Octets(_ s: String) -> [UInt8]? {
    let parts = s.split(separator: ".").map(String.init)
    guard parts.count == 4 else { return nil }
    return parts.compactMap { UInt8($0) }.count == 4 ? parts.map { UInt8($0)! } : nil
}

extension CdbDispatcher {

    /// Build a single vendor ESA mode page (0x7a | sub-page) for the given sub-page.
    /// Returns nil for sub-pages the device does not serve (→ INVALID FIELD sense).
    static func buildESAPage(subPage: UInt8, state: SimDeviceState) -> [UInt8]? {
        switch subPage {
        case 0x01: return buildConfig(state)
        case 0x02: return buildCapacity(state)
        case 0x03: return buildSlotInfo(state)
        case 0x04: return buildLUN(state)
        case 0x05: return buildSystemSettings(state)
        case 0x06: return buildProtocolVersion()
        case 0x07: return buildLUN(state, subPage: 0x07) // live unit hangs here; client gates it
        case 0x08: return buildFirmware(state)
        case 0x09: return buildStatus(state)
        case 0x30: return buildOptions(state)
        case 0x31: return buildOptions2(state)
        case 0x32: return buildNetworkInterfaces(state)
        case 0x33: return buildSystemInfo(state)
        case 0x34: return buildSystemPerformance()
        case 0x35: return buildSlotInfo2(state)
        case 0x80: return buildEventLog(state)
        default:   return nil
        }
    }

    /// Standard 4-byte page header: [0]=0x7a, [1]=sub, [2..3]=BE16(total-4).
    static func pageHeader(subPage: UInt8, totalLength: Int) -> [UInt8] {
        var h = [UInt8](repeating: 0, count: 4)
        h[0] = ESACDB.modePageCode
        h[1] = subPage
        Wire.putBE16(&h, 2, UInt16(totalLength - 4))
        return h
    }

    // 0x01 ESAConfigurationInfo — served 0x1c.
    // (PARSE @ ESAModePageCodec.parseConfigurationInfo) [4]=maxSlot [6]=maxLUN
    //   [7..14]=be64 maxLUNSize [15]=reserved [16..19]=demo [20..23]=scale
    //   [24..27]=readOnly.
    static func buildConfig(_ s: SimDeviceState) -> [UInt8] {
        let total = 0x1c
        var p = pageHeader(subPage: 0x01, totalLength: total)
        p.append(UInt8(truncatingIfNeeded: s.maxSlotCount))  // [4]
        p.append(0x00)                                       // [5]
        p.append(UInt8(truncatingIfNeeded: s.maxLUNCount))   // [6]
        Wire.appendBE64(&p, s.maxLUNSize)                    // [7..14]
        p.append(0x00)                                       // [15] reserved
        Wire.appendBE32(&p, 0)                               // demo [16..19]
        Wire.appendBE32(&p, 1)                               // scale [20..23]
        Wire.appendBE32(&p, 0)                               // readOnly [24..27]
        return p
    }

    // 0x02 ESACapacityInfo — served 0x48.
    // (PARSE) [4..11] freeProt [12..19] usedProt [20..27] totalProt [28..35] totalUnprot
    //          [36..43] freePT [44..51] usedPT [52..59] totalPT.
    static func buildCapacity(_ s: SimDeviceState) -> [UInt8] {
        let total = 0x48
        var p = pageHeader(subPage: 0x02, totalLength: total)
        let provisioned = s.volumes.reduce(UInt64(0)) { $0 + $1.maxCapacityBytes }
        let used = s.volumes.reduce(UInt64(0)) { $0 + $1.usedCapacityBytes }
        let totalCap = UInt64(s.maxSlotCount) * (s.bays.first?.capacityBytes ?? 8_000_000_000_000)
        let free = totalCap > provisioned ? totalCap - provisioned : 0
        for v in [free, used, provisioned, free, free, used, provisioned] {
            Wire.appendBE64(&p, v)
        }
        // zero-fill to 0x48 (reserved tail)
        p.append(contentsOf: [UInt8](repeating: 0, count: total - p.count))
        return p
    }

    // 0x03 ESASlotInfo — count @ [4], records 0x44 (fallback page if 0x35 fails).
    // (PARSE) +2 slotID +3..10 physCap +0xb..0x12 mgdCap +0x13 status
    //          +0x14..0x33 vendor +0x34..0x43 model.
    static func buildSlotInfo(_ s: SimDeviceState) -> [UInt8] {
        let count = s.bays.count
        let recordLen = 0x44
        let total = 5 + count * recordLen
        var p = pageHeader(subPage: 0x03, totalLength: total)
        p.append(UInt8(truncatingIfNeeded: count))
        for (i, bay) in s.bays.enumerated() {
            var rec = [UInt8](repeating: 0, count: recordLen)
            rec[2] = UInt8(truncatingIfNeeded: i)
            Wire.putBE64(&rec, 3, bay.capacityBytes)
            Wire.putBE64(&rec, 0x0b, bay.capacityBytes)
            rec[0x13] = bay.present ? bay.statusByte : 0x07
            let vendor = "Seagate   "
            rec.replaceSubrange(0x14..<(0x14 + vendor.utf8.count), with: Array(vendor.utf8))
            let model = Array(bay.model.utf8.prefix(0x0f))
            rec.replaceSubrange(0x34..<(0x34 + model.count), with: model)
            p.append(contentsOf: rec)
        }
        return p
    }

    // 0x04 ESALUNInfo v1 — 5-byte header + 0x13-byte records.
    // (LIVE) declared slot count = maxLUNCount (0x0b), 8 physical records
    // (provisioned volumes first, zero-filled after). The client clamps
    // declared→present and drops all-zero records, so this parses to the real
    // volume set.
    static func buildLUN(_ s: SimDeviceState, subPage: UInt8 = 0x04) -> [UInt8] {
        let slotRecords = max(s.volumes.count, 8) // pad to the live record count
        let recordLen = 0x13
        let total = 5 + slotRecords * recordLen
        var p = pageHeader(subPage: subPage, totalLength: total)
        p.append(UInt8(truncatingIfNeeded: s.maxLUNCount)) // declared count
        for i in 0..<slotRecords {
            if i < s.volumes.count {
                let v = s.volumes[i]
                var rec = [UInt8](repeating: 0, count: recordLen)
                rec[0] = 0x11
                rec[1] = 0x00
                rec[2] = v.lunID
                Wire.putBE64(&rec, 3, v.maxCapacityBytes)
                Wire.putBE64(&rec, 0x0b, v.usedCapacityBytes)
                p.append(contentsOf: rec)
            } else {
                p.append(contentsOf: [UInt8](repeating: 0, count: recordLen))
            }
        }
        return p
    }

    // 0x05 ESASystemSettings — reuse the codec generator (0x2a).
    static func buildSystemSettings(_ s: SimDeviceState) -> [UInt8] {
        Array(ESAModePageCodec.generateSystemSettings(
            timestamp: UInt32(truncatingIfNeeded: UInt64(s.time.timeIntervalSince1970)),
            gmtOffsetMinutes: Int16(clamping: s.gmtOffsetMinutes),
            name: s.name
        ))
    }

    // 0x06 ESAProtocolVersion — [4]=major, [5]=minor (served 6).
    static func buildProtocolVersion() -> [UInt8] {
        let total = 6
        var p = pageHeader(subPage: 0x06, totalLength: total)
        p.append(contentsOf: [0x02, 0x01])
        return p
    }

    // 0x08 ESAFirmwareInfo — served 0x13a.
    // (PARSE) [4] major [5] minor [6..7] be16 build [10..0x29] release date,
    // optional feature words at 0xba+ (zero → not read).
    static func buildFirmware(_ s: SimDeviceState) -> [UInt8] {
        let total = 0x13a
        var p = pageHeader(subPage: 0x08, totalLength: total)
        let parts = s.firmwareVersion.split(separator: ".").map { Int($0) ?? 0 }
        p.append(parts.count > 0 ? UInt8(parts[0]) : 2)   // major [4]
        p.append(parts.count > 1 ? UInt8(parts[1]) : 0)   // minor [5]
        Wire.appendBE16(&p, 1)                      // build [6..7]
        let date = "2021-07-16".padding(toLength: 0x20, withPad: " ", startingAt: 0)
        p.append(contentsOf: Array(date.utf8))
        p.append(contentsOf: [UInt8](repeating: 0, count: total - p.count)) // reserved tail
        return p
    }

    // 0x09 ESAStatusInfo — served 0x18.
    // (PARSE @ parseStatusInfo) [4..7] status [8..11] relayout [12..15] diskPack
    //   [16..19] extra0 [20..23] extra1.
    static func buildStatus(_ s: SimDeviceState) -> [UInt8] {
        let total = 0x18
        var p = pageHeader(subPage: 0x09, totalLength: total)
        Wire.appendBE32(&p, 0) // status flags (0 = ready)   [4..7]
        Wire.appendBE32(&p, 0) // relayout count             [8..11]
        Wire.appendBE32(&p, 0) // diskPack                   [12..15]
        Wire.appendBE32(&p, 0) // extra0                     [16..19]
        Wire.appendBE32(&p, 0) // extra1                     [20..23]
        return p
    }

    // 0x30 ESAOptions — served 0x0d.
    // (PARSE) [4] yellowWhole [5] redWhole [6] flags [7..10] scrubParam
    //          [0xb] yellowHundredths [0xc] redHundredths.
    static func buildOptions(_ s: SimDeviceState) -> [UInt8] {
        let total = 0x0d
        var p = pageHeader(subPage: 0x30, totalLength: total)
        p.append(0x19) // yellow threshold whole (APPROX)
        p.append(0x19) // red threshold whole (APPROX)
        p.append(0x10) // flags: realtime data check (APPROX)
        Wire.appendBE32(&p, 0)  // scrub param [7..10]
        p.append(0x00)                // yellow hundredths [0xb]
        p.append(0x00)                // red hundredths [0xc]
        return p
    }

    // 0x31 ESAOptions2 — served 0x2a.
    // (PARSE) [4..11] be64 featureMask [0xc..0xd] be16 spinDownDelay
    //          [0xe..0x11] port1 IP [0x12..0x15] mask [0x16..0x19] gw [0x1a..0x1b] be16 MTU
    //          [0x1c..0x1f] port2 IP [0x20..0x23] mask [0x24..0x27] gw [0x28..0x29] be16 MTU.
    static func buildOptions2(_ s: SimDeviceState) -> [UInt8] {
        let total = 0x2a
        var p = pageHeader(subPage: 0x31, totalLength: total)
        Wire.appendBE64(&p, 0)               // feature mask
        Wire.appendBE16(&p, 30)              // spin-down delay minutes
        appendIPv4Triple(&p, ips: s.localIPs, mask: "255.255.255.0", gw: "192.168.2.1", mtu: 1500)
        p.append(contentsOf: [UInt8](repeating: 0, count: total - p.count))
        return p
    }

    /// port{1,2} IP/mask/gw/MTU blocks for 0x31 (one 0x14 block per port, zero-padded).
    private static func appendIPv4Triple(_ p: inout [UInt8], ips: [String], mask: String, gw: String, mtu: UInt16) {
        for port in 0..<2 {
            let ip = port < ips.count ? ips[port] : "0.0.0.0"
            for value in [ip, mask, gw] {
                if let o = ipv4Octets(value) {
                    p.append(contentsOf: o)
                } else {
                    p.append(contentsOf: [0, 0, 0, 0])
                }
            }
            Wire.appendBE16(&p, mtu)
        }
    }

    // 0x32 ESAModePageB1200NetworkInterfaces — served 0x148.
    // (PARSE) 4 records at 0x08 + i*0x50: +4 IP +8 mask +0xc gw +0x10 be32 MTU +0x20 label.
    static func buildNetworkInterfaces(_ s: SimDeviceState) -> [UInt8] {
        let total = 0x148
        var p = [UInt8](repeating: 0, count: total)
        p[0] = ESACDB.modePageCode
        p[1] = 0x32
        Wire.putBE16(&p, 2, UInt16(total - 4))
        for idx in 0..<4 {
            let base = 0x08 + idx * 0x50
            let ip = idx < s.localIPs.count ? s.localIPs[idx] : "0.0.0.0"
            if let o = ipv4Octets(ip) { p.replaceSubrange((base + 4)..<(base + 8), with: o) }
            if let m = ipv4Octets("255.255.255.0") { p.replaceSubrange((base + 8)..<(base + 0xc), with: m) }
            if let g = ipv4Octets("192.168.2.1") { p.replaceSubrange((base + 0xc)..<(base + 0x10), with: g) }
            Wire.putBE32(&p, base + 0x10, 1500)
            let label = idx < s.localIPs.count ? "iSCSI Port \(idx + 1)" : ""
            p.replaceSubrange((base + 0x20)..<(base + 0x20 + label.utf8.count), with: Array(label.utf8))
        }
        return p
    }

    // 0x33 ESASystemInfo — 20-byte live capture:
    // (LIVE) 7a 33 | 00 10 | 14 00 01 00 | <be32 uptime> | <be32 ctr2> | 00 00 00 00
    static func buildSystemInfo(_ s: SimDeviceState) -> [UInt8] {
        let total = 0x14
        var p = [UInt8](repeating: 0, count: total)
        p[0] = 0x7a
        p[1] = 0x33
        Wire.putBE16(&p, 2, 0x10)
        p[4] = 0x14
        p[6] = 0x01
        Wire.putBE32(&p, 8, 59_331) // uptime (live value)
        Wire.putBE32(&p, 12, 35)    // counter2 (live value)
        return p
    }

    // 0x34 ESASystemPerformance — 28-byte live capture:
    // (LIVE) 7a 34 | 00 18 | 1c 00 02 00 | 00 00 00 7f 00 00 00 00 00 00 00 07 23 | 00 00 00 05
    static func buildSystemPerformance() -> [UInt8] {
        let total = 0x1c
        var p = [UInt8](repeating: 0, count: total)
        p[0] = 0x7a
        p[1] = 0x34
        Wire.putBE16(&p, 2, 0x18)
        p[4] = 0x1c
        Wire.putBE16(&p, 6, 2)              // two BE64 metrics
        Wire.putBE64(&p, 8, 0x7f)           // metric 1 (live value)
        Wire.putBE64(&p, 16, 0x0723)        // metric 2 (live value)
        Wire.putBE32(&p, 0x18, 0x05)        // extended (live value)
        return p
    }

    // 0x35 ESASlotInfo2 — 0x0c header, count @ [8], stride @ [9], records @ 0x0c.
    // (PARSE) +0 slotID +1 status +2..3 be16 err +4..7 be32 diskState +8 kind
    //          +9 temp +0xa life +0xb rpm +0xc..0x37 vendor/model +0x38..0x43 fw
    //          +0x44..0x5b serial +0x5c..0x63 physCap +0x64..0x6b mgdCap.
    static func buildSlotInfo2(_ s: SimDeviceState) -> [UInt8] {
        let count = s.bays.count
        let stride = 0x6c
        let headerLen = 0x0c
        let total = headerLen + count * stride
        var p = [UInt8](repeating: 0, count: total)
        p[0] = ESACDB.modePageCode
        p[1] = 0x35
        Wire.putBE16(&p, 2, UInt16(total - 4))
        p[8] = UInt8(truncatingIfNeeded: count)
        p[9] = UInt8(stride)
        for (i, bay) in s.bays.enumerated() {
            let off = headerLen + i * stride
            p[off + 0] = UInt8(truncatingIfNeeded: i)
            p[off + 1] = bay.present ? bay.statusByte : 0x07
            Wire.putBE16(&p, off + 2, 0)               // errCount
            Wire.putBE32(&p, off + 4, 0)               // diskState
            p[off + 8] = 1                              // kind = hdd
            p[off + 9] = UInt8(truncatingIfNeeded: bay.temperatureC)
            p[off + 0x0a] = 100                          // life
            p[off + 0x0b] = 1                             // rpm code
            let vm = "Seagate \(bay.model)"
            p.replaceSubrange((off + 0x0c)..<(off + 0x0c + vm.utf8.count), with: Array(vm.utf8.prefix(0x2c)))
            let ser = bay.serial
            p.replaceSubrange((off + 0x44)..<(off + 0x44 + ser.utf8.count), with: Array(ser.utf8.prefix(0x18)))
            Wire.putBE64(&p, off + 0x5c, bay.capacityBytes)
            Wire.putBE64(&p, off + 0x64, bay.capacityBytes)
        }
        return p
    }

    // 0x80 ESAEventMessages — live unit HANGS on this page (client gates it);
    // serve an empty (valid) page instead of replicating the hang.
    static func buildEventLog(_ s: SimDeviceState) -> [UInt8] {
        Array(ESAModePageCodec.generateEventLog(entries: []))
    }

    // 0x83 sysop payload — getLUNsInfoEx2, exactly as the codec's generator
    // models the live fw 2.0.1 batch format.
    // (LIVE) IQN = "iqn.2005-06.com.drobo:b810i.<serial lower>.id<lunID>"
    static func buildLUNInfoEx2(state: SimDeviceState) -> [UInt8] {
        let records = state.volumes.map { v in
            (
                lunID: v.lunID,
                uniqueID: UInt16(truncatingIfNeeded: 1000 + Int(v.lunID)),
                iqn: "iqn.2005-06.com.drobo:b810i.\(state.serial.lowercased()).id\(v.lunID)",
                name: v.name,
                maxBytes: v.maxCapacityBytes
            )
        }
        return Array(ESAModePageCodec.generateLUNInfoEx2Batch(records: records, version: 1, moreFlag: 1))
    }
}
