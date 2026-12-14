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
    ///
    /// - Parameters:
    ///   - subPage: Vendor sub-page identifier from `CDB[3]`.
    ///   - state: Current device state snapshot.
    ///   - lun: Active LUN context (`0` on management TCP 5001, or target LUN on iSCSI TCP 3260).
    static func buildESAPage(subPage: UInt8, state: SimDeviceState, lun: UInt16 = 0) -> [UInt8]? {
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
        case 0x0a: return Array(ESAModePageCodec.generateSetCHAP(secret: state.chapSecret, flag: state.chapEnabled ? 1 : 0))
        case 0x0b: return buildSingleInitiator(state)
        case 0x12, 0x14: return Array(ESAModePageCodec.generateISCSIAdmin(fieldA: state.iscsiAdminUser, fieldB: state.iscsiAdminPassword, subPage: subPage))
        case 0x15: return buildLUNMapping(state, lun: lun)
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

    /// 0x15 ESALUNMappingInfo — returns `(lunID, uniqueID, name)` for the requested LUN.
    /// Called by `ESABlockLUN::CommonConstruction` when binding a newly logged-in iSCSI block device.
    static func buildLUNMapping(_ s: SimDeviceState, lun: UInt16) -> [UInt8]? {
        guard let vol = s.volumes.first(where: { UInt16($0.lunID) == lun }) ?? s.volumes.first else {
            return nil
        }
        return Array(ESAModePageCodec.generateLUNMapping(lunID: vol.lunID, index: vol.uniqueID, name: vol.name))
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
        let presentCap = s.bays.filter(\.present).reduce(UInt64(0)) { $0 + $1.capacityBytes }
        let poolTotal = max(provisioned, presentCap)
        let free: UInt64
        if presentCap > provisioned {
            free = poolTotal > used ? poolTotal - used : 0
        } else {
            let maxCap = UInt64(s.maxSlotCount) * (s.bays.first?.capacityBytes ?? 8_000_000_000_000)
            free = maxCap > provisioned ? maxCap - provisioned : 0
        }
        for v in [free, used, poolTotal, free, free, used, poolTotal] {
            Wire.appendBE64(&p, v)
        }
        // zero-fill to 0x48 (reserved tail)
        p.append(contentsOf: [UInt8](repeating: 0, count: total - p.count))
        return p
    }

    // 0x03 ESASlotInfo — count @ [4], records 0x48 (fallback page if 0x35 fails).
    // OEM stride is 0x48 (`ESASlotInfoStruct::calculateSize` in DDService64d):
    // (PARSE) +2 slotID +3..10 physCap +0xb..0x12 mgdCap +0x13 status
    //          +0x14..0x33 vendor +0x34..0x44 model (0x11 storage incl. NUL)
    //          +0x45..0x47 padding.
    static func buildSlotInfo(_ s: SimDeviceState) -> [UInt8] {
        let count = s.bays.count
        let recordLen = 0x48
        let total = 5 + count * recordLen
        var p = pageHeader(subPage: 0x03, totalLength: total)
        p.append(UInt8(truncatingIfNeeded: count))
        for (i, bay) in s.bays.enumerated() {
            var rec = [UInt8](repeating: 0, count: recordLen)
            rec[2] = UInt8(truncatingIfNeeded: i)
            if bay.present {
                Wire.putBE64(&rec, 3, bay.capacityBytes)
                Wire.putBE64(&rec, 0x0b, bay.capacityBytes)
                rec[0x13] = bay.statusByte
                let vendor = bay.model.hasPrefix("SIM") ? "DroboSim  " : "Seagate   "
                rec.replaceSubrange(0x14..<(0x14 + vendor.utf8.count), with: Array(vendor.utf8))
                let model = Array(bay.model.utf8.prefix(0x10))
                rec.replaceSubrange(0x34..<(0x34 + model.count), with: model)
            } else {
                rec[0x13] = 0x07
            }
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

    // 0x08 ESAFirmwareInfo — served 0x13a (live B810i fw 2.0.1 layout).
    // (PARSE @ 0x10009f1a0) [4] major [5] minor [6..7] be16 build [8..9] 0000
    // [10..0x29] release date (NUL-padded) [0x2a..0x39] arch [0x3a..] versionString
    // [0xba..0xbd] be32 featureTable (MUST be non-zero for DDService64d!)
    // [0xca..0xcd] be32 extraFeatures [0xce..0xd1] be32 build32.
    static func buildFirmware(_ s: SimDeviceState) -> [UInt8] {
        let total = 0x13a
        var p = pageHeader(subPage: 0x08, totalLength: total)
        let parts = s.firmwareVersion.split(separator: ".").map { Int($0) ?? 0 }
        p.append(parts.count > 0 ? UInt8(parts[0]) : 2)   // major [4]
        p.append(parts.count > 1 ? UInt8(parts[1]) : 0)   // minor [5]
        Wire.appendBE16(&p, 50_795)                       // build [6..7] (live 0xc66b)
        p.append(contentsOf: [0x00, 0x00])                // reserved [8..9]
        p.append(contentsOf: [UInt8](repeating: 0, count: total - p.count))

        let dateBytes = Array("Jul 15 2021,23:08:41".utf8.prefix(0x20))
        p.replaceSubrange(10..<(10 + dateBytes.count), with: dateBytes)
        let archBytes = Array("ArmMarvell     ".utf8.prefix(0x0f))
        p.replaceSubrange(0x2a..<(0x2a + archBytes.count), with: archBytes)
        let verBytes = Array(s.firmwareVersion.utf8.prefix(0x40))
        p.replaceSubrange(0x3a..<(0x3a + verBytes.count), with: verBytes)

        // Live B810i fw 2.0.1 feature words — includes 0x800000 (getLUNsInfoEx2),
        // 0x20000000 (getCapacityInfoPT), and 0x80000000 (extraFeatures).
        Wire.putBE32(&p, 0xba, 0xf8ef_fdff)
        Wire.putBE32(&p, 0xc2, 0x0000_0001)
        Wire.putBE32(&p, 0xca, 0x0000_098f)
        Wire.putBE32(&p, 0xce, 0x0001_c66b)
        return p
    }

    // 0x09 ESAStatusInfo — served 0x18.
    // (PARSE @ parseStatusInfo) [4..7] status [8..11] relayout [12..15] diskPack
    //   [16..19] extra0 [20..23] extra1.
    //
    // Flag bit definitions (verified against DroboDevice::SetStatusColor @ 0x100280ca8):
    //   0x0000_0002 (bit 1)  = redCapacityExceeded
    //   0x0000_0004 (bit 2)  = yellowCapacityExceeded
    //   0x0000_0008 (bit 3)  = noDisks
    //   0x0000_0010 (bit 4)  = badDisk (flashing red)
    //   0x0000_0200 (bit 9)  = relayoutInProgress (flashing yellow/green)
    static func buildStatus(_ s: SimDeviceState) -> [UInt8] {
        let total = 0x18
        var p = pageHeader(subPage: 0x09, totalLength: total)
        var flags = s.statusFlags
        let populatedBays = s.bays.filter(\.present)
        if populatedBays.isEmpty {
            flags |= 0x0000_0008 // noDisks
        }
        if populatedBays.contains(where: { $0.statusByte == 0x06 }) {
            flags |= 0x0000_0010 // badDisk
        }
        if s.relayoutCount > 0 || populatedBays.contains(where: { $0.statusByte == 0x04 }) {
            flags |= 0x0000_0200 // relayoutInProgress
        }
        let provisioned = s.volumes.reduce(UInt64(0)) { $0 + $1.maxCapacityBytes }
        let used = s.volumes.reduce(UInt64(0)) { $0 + $1.usedCapacityBytes }
        let totalCap = UInt64(s.maxSlotCount) * (populatedBays.first?.capacityBytes ?? 8_000_000_000_000)
        let poolTotal = max(provisioned, totalCap)
        if poolTotal > 0 {
            let pct = Double(used) * 100.0 / Double(poolTotal)
            if pct >= Double(s.redThresholdPercent) && s.redThresholdPercent > 30 {
                flags |= 0x0000_0002 // redCapacityExceeded
            } else if pct >= Double(s.yellowThresholdPercent) && s.yellowThresholdPercent > 30 {
                flags |= 0x0000_0004 // yellowCapacityExceeded
            }
        }
        Wire.appendBE32(&p, flags)              // status flags [4..7]
        Wire.appendBE32(&p, s.relayoutCount)    // relayout count [8..11]
        Wire.appendBE32(&p, s.diskPackStatus)   // diskPack [12..15]
        Wire.appendBE32(&p, 0)                  // extra0 [16..19]
        Wire.appendBE32(&p, 0)                  // extra1 [20..23]
        return p
    }

    // 0x0b ESASetSingleInitiator — [4]=count, [5+2i]=lunID, [6+2i]=enforce (1=single, 0=multi)
    static func buildSingleInitiator(_ s: SimDeviceState) -> [UInt8] {
        let count = s.volumes.count
        let total = max(0x10, 5 + count * 2)
        var p = pageHeader(subPage: 0x0b, totalLength: total)
        p.append(UInt8(truncatingIfNeeded: count))
        for v in s.volumes {
            p.append(v.lunID)
            p.append(v.singleInitiator ? 0x01 : 0x00)
        }
        if p.count < total {
            p.append(contentsOf: [UInt8](repeating: 0, count: total - p.count))
        }
        return p
    }

    // 0x30 ESAOptions — served 0x0d.
    // (PARSE) [4] yellowWhole [5] redWhole [6] flags [7..10] scrubParam
    //          [0xb] yellowHundredths [0xc] redHundredths.
    static func buildOptions(_ s: SimDeviceState) -> [UInt8] {
        let total = 0x0d
        var p = pageHeader(subPage: 0x30, totalLength: total)
        p.append(s.yellowThresholdPercent) // yellow threshold whole
        p.append(s.redThresholdPercent)    // red threshold whole
        let flags: UInt8 = (s.realtimeDataCheck ? 0x10 : 0x00) | (s.scrubType & 0x0f)
        p.append(flags)
        Wire.appendBE32(&p, s.scrubParam)  // scrub param [7..10]
        p.append(0x00)                     // yellow hundredths [0xb]
        p.append(0x00)                     // red hundredths [0xc]
        return p
    }

    // 0x31 ESAOptions2 — served 0x200 (ESAOptions2::calculateModePageSize = 0x200).
    // (PARSE @ 0x10009fb22) [4..11] be64 featureMask [0xc..0xd] be16 spinDownDelay
    //          [0xe..0x11] port1 IP [0x12..0x15] mask [0x16..0x19] gw [0x1a..0x1b] be16 MTU
    //          [0x1c..0x1f] port2 IP [0x20..0x23] mask [0x24..0x27] gw [0x28..0x29] be16 MTU.
    static func buildOptions2(_ s: SimDeviceState) -> [UInt8] {
        let total = 0x200
        var p = pageHeader(subPage: 0x31, totalLength: total)
        let mask: UInt64 = s.dualDiskRedundancy ? 0x1 : 0  // FeatureStates bit 0
        Wire.appendBE64(&p, mask)            // feature mask
        Wire.appendBE16(&p, s.spinDownMinutes) // spin-down delay minutes
        appendIPv4Triple(&p, ips: s.localIPs, mask: s.subnetMask, gw: s.gateway, mtu: s.mtu)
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
    // (PARSE @ 0x10009ff6a + getInterfaces @ 0x1000a017a + getConfigForB1200 @ 0x1000873c8):
    //   [4..7] be32 interface count
    //   4 records at 0x08 + i*0x50:
    //     +0x00 be32 flags (3 = up/active)   +0x04 be32 portIdx (1-based)
    //     +0x08 IP   +0x0c mask   +0x10 gw   +0x14 DNS1   +0x18 DNS2   +0x1c be32 MTU   +0x20 label/MAC.
    static func buildNetworkInterfaces(_ s: SimDeviceState) -> [UInt8] {
        let total = 0x148
        var p = [UInt8](repeating: 0, count: total)
        p[0] = ESACDB.modePageCode
        p[1] = 0x32
        Wire.putBE16(&p, 2, UInt16(total - 4))
        let activeIPs = s.localIPs.filter { !$0.isEmpty && $0 != "0.0.0.0" }
        Wire.putBE32(&p, 4, UInt32(min(4, max(1, activeIPs.count))))
        for idx in 0..<4 {
            let base = 0x08 + idx * 0x50
            let ip = idx < s.localIPs.count ? s.localIPs[idx] : "0.0.0.0"
            let active = ip != "0.0.0.0" && !ip.isEmpty
            Wire.putBE32(&p, base + 0x00, active ? 3 : 0)
            Wire.putBE32(&p, base + 0x04, active ? UInt32(idx + 1) : 0)
            if let o = ipv4Octets(ip) { p.replaceSubrange((base + 0x08)..<(base + 0x0c), with: o) }
            if active, let m = ipv4Octets(s.subnetMask) { p.replaceSubrange((base + 0x0c)..<(base + 0x10), with: m) }
            if active, let g = ipv4Octets(s.gateway) { p.replaceSubrange((base + 0x10)..<(base + 0x14), with: g) }
            Wire.putBE32(&p, base + 0x1c, active ? UInt32(s.mtu) : 0)
            let label = active ? "iSCSI Port \(idx + 1)" : ""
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
        let uptime: UInt32
        if let boot = s.bootDate {
            uptime = s.uptimeBaseSeconds &+ UInt32(max(0, Int(Date().timeIntervalSince(boot))))
        } else {
            uptime = s.uptimeBaseSeconds
        }
        Wire.putBE32(&p, 8, uptime)
        Wire.putBE32(&p, 12, 35)    // temperature °C (OEM <Temperature> node, live value)
        return p
    }

    // 0x34 ESASystemPerformance — byte-identical to the idle live capture on
    // both fw 2.0.1 units: 7a 34 | 00 18 | 1c 00 02 00 | 16-byte blob (all zero
    // except byte 20 = 0x23) | extended 0. Count bytes 02 00 read back as 512
    // through the BE parser (matching DDService64d + live device). Named fields
    // per OEM GetPerformance XML: iops/read/write/tierIops all read 0 at idle;
    // byte 20 sits in the BE32 OEM never exports — kept to mirror the wire.
    static func buildSystemPerformance() -> [UInt8] {
        let total = 0x1c
        var p = [UInt8](repeating: 0, count: total)
        p[0] = 0x7a
        p[1] = 0x34
        Wire.putBE16(&p, 2, 0x18)
        p[4] = 0x1c
        p[6] = 0x02                          // live wire bytes 02 00 (BE-read as 512)
        p[20] = 0x23                         // idle-live blob byte (gauge B high word)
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
            Wire.putBE16(&p, off + 2, bay.present ? bay.errorCount : 0)
            Wire.putBE32(&p, off + 4, 0)
            if bay.present {
                p[off + 8] = bay.isSSD ? 2 : 1          // 1 = hdd, 2 = ssd
                p[off + 9] = UInt8(truncatingIfNeeded: bay.temperatureC)
                p[off + 0x0a] = bay.lifeRemainingPercent
                // OEM rpm code: drives report 36 (7200 RPM = code × 200, per
                // DDUtils::GetDriveRotationalSpeed), SSDs report 1 (non-rotating).
                p[off + 0x0b] = bay.effectiveRotationalSpeedCode
                let vm = bay.model.hasPrefix("SIM") ? bay.model : "Seagate \(bay.model)"
                p.replaceSubrange((off + 0x0c)..<(off + 0x0c + min(0x2c, vm.utf8.count)), with: Array(vm.utf8.prefix(0x2c)))
                let fw = bay.firmwareRevision
                p.replaceSubrange((off + 0x38)..<(off + 0x38 + min(0x0c, fw.utf8.count)), with: Array(fw.utf8.prefix(0x0c)))
                let ser = bay.serial
                p.replaceSubrange((off + 0x44)..<(off + 0x44 + min(0x18, ser.utf8.count)), with: Array(ser.utf8.prefix(0x18)))
                Wire.putBE64(&p, off + 0x5c, bay.capacityBytes)
                Wire.putBE64(&p, off + 0x64, bay.capacityBytes)
            }
        }
        return p
    }

    // 0x80 ESAEventMessages — returns recorded device event entries.
    static func buildEventLog(_ s: SimDeviceState) -> [UInt8] {
        let entries = s.eventLog.enumerated().map { idx, e in
            ESAEventLogEntry(index: idx, recordSizeMinusOne: 6, type: 0x01, eventID: e.eventID, state: e.state)
        }
        return Array(ESAModePageCodec.generateEventLog(entries: entries))
    }

    // 0x83 sysop payload — getLUNsInfoEx2, including connected initiators when active.
    // (LIVE) IQN = "iqn.2005-06.com.drobo:b810i.<serial lower>.id<lunID>"
    //
    // Note on header version byte [0]:
    // `ESASCSISession::getLUNsInfoEx2` (@ 0x1000a4b7c) ONLY reads the trailing 4-byte
    // initiator IP array and `singleInitiator` bit (rec[0x108] & 4) when version >= 2.
    // Emitting version = 2 keeps DDService64d and DroboKit 100% aligned whenever
    // initiators are attached, and surfaces single-initiator state cleanly.
    static func buildLUNInfoEx2(state: SimDeviceState, start: UInt8 = 0) -> [UInt8] {
        // OEM pager semantics (`ESASCSISession::getLUNsInfoEx2` @ 0x1000a4b7c):
        // CDB[4] is the start LUN id; each response carries the next slice of
        // the LUN table (records at/after `start`, ~4 per batch on live
        // firmware) with header[2] bit0 clear until the final slice. A start
        // past the last LUN yields an empty final batch — exactly what real
        // firmware returns, and what exposed the client's old CDB[9] bug.
        let eligible = state.volumes.filter { $0.lunID >= start }
        let slice = Array(eligible.prefix(4))
        let isFinal: UInt8 = eligible.count <= slice.count ? 1 : 0
        let hasInitiators = slice.contains { !(state.activeInitiators[$0.lunID] ?? []).isEmpty }
        if !hasInitiators {
            let records = slice.map { v in
                (
                    lunID: v.lunID,
                    uniqueID: v.uniqueID,
                    iqn: "iqn.2005-06.com.drobo:b810i.\(state.serial.lowercased()).id\(v.lunID)",
                    name: v.name,
                    maxBytes: v.maxCapacityBytes,
                    usedBytes: v.usedCapacityBytes
                )
            }
            return Array(ESAModePageCodec.generateLUNInfoEx2Batch(records: records, version: 1, moreFlag: isFinal))
        }
        // Version 2 header: [version=2, recordCount, moreFlag (bit0 = final batch)]
        var out: [UInt8] = [2, UInt8(clamping: slice.count), isFinal]
        for v in slice {
            var rec = [UInt8](repeating: 0, count: 0x11d)
            rec[0] = v.lunID
            Wire.putBE16(&rec, 3, v.uniqueID)
            let iqn = "iqn.2005-06.com.drobo:b810i.\(state.serial.lowercased()).id\(v.lunID)"
            let iqnBytes = Array(iqn.utf8.prefix(0x2f))
            rec.replaceSubrange(5..<(5 + iqnBytes.count), with: iqnBytes)
            for (j, unit) in v.name.utf16.prefix(0x68).enumerated() {
                rec[0x35 + j * 2] = UInt8(unit & 0xFF)
                rec[0x36 + j * 2] = UInt8(unit >> 8)
            }
            let inits = Array((state.activeInitiators[v.lunID] ?? []).prefix(4))
            rec[0x107] = UInt8(inits.count)
            rec[0x108] = v.singleInitiator ? 0x04 : 0x00
            // +0x109 = provisioned max, +0x111 = used (live fw 2.0.1 leaves the
            // used field all-ones; the sim tracks real used bytes, so emit them).
            Wire.putBE64(&rec, 0x109, v.maxCapacityBytes)
            Wire.putBE64(&rec, 0x111, v.usedCapacityBytes)
            rec[0x11c] = 0x40
            out.append(contentsOf: rec)
            for ini in inits {
                var blk = [UInt8](repeating: 0, count: 0xe0)
                let b = Array(ini.iqn.utf8.prefix(0xdf))
                blk.replaceSubrange(0..<b.count, with: b)
                out.append(contentsOf: blk)
            }
            for ini in inits {
                let oct = ipv4Octets(ini.ip) ?? [127, 0, 0, 1]
                out.append(contentsOf: oct)
            }
        }
        return out
    }
}
