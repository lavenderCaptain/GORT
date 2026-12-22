//
//  ESAPageBuilders.swift
//  GortSimKit
//
//  Byte-exact builders for the vendor (0x3a) ESA mode pages and 0xea sysop
//  tables, grounded directly in B810i firmware 2.0.1 decompiles and live
//  captures.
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

    /// BeyondRAID protected pool capacity (N-1 for single redundancy, N-2 for dual redundancy).
    static func protectedPoolCapacity(_ s: SimDeviceState) -> (free: UInt64, used: UInt64, totalProt: UInt64, totalUnprot: UInt64) {
        let populatedCaps = s.bays.filter(\.present).map(\.capacityBytes).sorted(by: >)
        let redundancy = s.dualDiskRedundancy ? 2 : 1
        let totalUnprot = populatedCaps.reduce(UInt64(0), +)
        let totalProt: UInt64
        if !s.diskPackFormatted || populatedCaps.count <= redundancy {
            totalProt = 0
        } else {
            totalProt = populatedCaps.dropFirst(redundancy).reduce(UInt64(0), +)
        }
        let used = s.diskPackFormatted
            ? s.volumes.reduce(UInt64(0)) { $0 + $1.usedCapacityBytes }
            : 0
        let free = totalProt > used ? totalProt - used : 0
        return (free, used, totalProt, totalUnprot)
    }

    /// Build a single vendor ESA mode page (0x7a | sub-page) for the given sub-page.
    /// Returns nil for sub-pages the firmware rejects with 0x11 (→ INVALID FIELD sense).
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
        case 0x08: return buildFirmware(state)
        case 0x09: return buildStatus(state)
        case 0x11: return buildDiskPackInfo(state)
        case 0x15: return buildLUNMapping(state, lun: lun)
        case 0x30: return buildOptions(state)
        case 0x31: return buildOptions2(state)
        case 0x32: return buildNetworkInterfaces(state)
        case 0x33: return buildSystemInfo(state)
        case 0x34: return buildSystemPerformance()
        case 0x35: return buildSlotInfo2(state)
        case 0x38: return buildControllerInfo(state)
        case 0x82: return [] // FW HAManager::modeSense no-op returns GOOD empty
        // Phantom / write-only pages return 0x11 -> INVALID FIELD on FW 2.0.1:
        // 0x07 (ESALUNInfo2), 0x0a (CHAP), 0x0b (SingleInitiator),
        // 0x12/0x14 (Admin), 0x80 (legacy EventLog)
        default:   return nil
        }
    }

    /// 0x15 ESALUNMappingInfo (`HAManager::GetLunIdentity`) — 0x21 bytes:
    /// `[4]=1, [5]=lunID, [6..7]=BE16(uniqueID), [8..0x20]=0` (firmware does NOT emit name here).
    static func buildLUNMapping(_ s: SimDeviceState, lun: UInt16) -> [UInt8]? {
        guard let vol = s.volumes.first(where: { UInt16($0.lunID) == lun }) ?? s.volumes.first else {
            return nil
        }
        return Array(ESAModePageCodec.generateLUNMapping(lunID: vol.lunID, index: vol.uniqueID, name: ""))
    }

    /// Standard 4-byte page header: [0]=0x7a, [1]=sub, [2..3]=BE16(total-4).
    static func pageHeader(subPage: UInt8, totalLength: Int) -> [UInt8] {
        var h = [UInt8](repeating: 0, count: 4)
        h[0] = ESACDB.modePageCode
        h[1] = subPage
        Wire.putBE16(&h, 2, UInt16(totalLength - 4))
        return h
    }

    // 0x01 ESAConfigurationInfo (`HAManager::GetConfigInfo`) — served 0x1c.
    // [4]=maxSlot, [6]=(uchar)maxLUNCount (0x00 for 256), [7..14]=be64 maxLUNSize (0 if unformatted).
    static func buildConfig(_ s: SimDeviceState) -> [UInt8] {
        let total = 0x1c
        var p = pageHeader(subPage: 0x01, totalLength: total)
        p.append(UInt8(truncatingIfNeeded: s.maxSlotCount))  // [4]
        p.append(0x00)                                       // [5]
        p.append(UInt8(truncatingIfNeeded: s.maxLUNCount))   // [6] (256 -> 0x00)
        Wire.appendBE64(&p, s.diskPackFormatted ? s.maxLUNSize : 0) // [7..14]
        p.append(0x00)                                       // [15] reserved
        Wire.appendBE32(&p, 0)                               // demo [16..19]
        Wire.appendBE32(&p, 1)                               // scale [20..23]
        Wire.appendBE32(&p, 0)                               // readOnly [24..27]
        return p
    }

    // 0x02 ESACapacityInfo (`HAManager::GetCapacityInfo`) — served 0x48.
    static func buildCapacity(_ s: SimDeviceState) -> [UInt8] {
        let total = 0x48
        var p = pageHeader(subPage: 0x02, totalLength: total)
        let cap = protectedPoolCapacity(s)
        for v in [cap.free, cap.used, cap.totalProt, cap.totalUnprot, cap.free, cap.used, cap.totalProt] {
            Wire.appendBE64(&p, v)
        }
        p.append(contentsOf: [UInt8](repeating: 0, count: total - p.count))
        return p
    }

    // 0x03 ESASlotInfo (`HAManager::GetSlotInfo`) — count @ [4], records 0x48.
    // +2 slotID, +3..10 physCap, +0xb..0x12 mgdCap, +0x13 status (0x87 when empty/missing),
    // +0x14..0x33 vendor, +0x34..0x43 model, +0x44..0x45 LE16 errorCount, +0x46 tempC.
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
                let vendor = bay.model.hasPrefix("SIM") ? "GortSim   " : "Seagate   "
                rec.replaceSubrange(0x14..<(0x14 + vendor.utf8.count), with: Array(vendor.utf8))
                let model = Array(bay.model.utf8.prefix(0x10))
                rec.replaceSubrange(0x34..<(0x34 + model.count), with: model)
                rec[0x44] = UInt8(bay.errorCount & 0xff)         // LE16 low
                rec[0x45] = UInt8((bay.errorCount >> 8) & 0xff)  // LE16 high
                rec[0x46] = UInt8(truncatingIfNeeded: bay.temperatureC)
            } else {
                rec[0x13] = 0x87 // 0x07 | 0x80 missing bit
            }
            p.append(contentsOf: rec)
        }
        return p
    }

    // 0x04 ESALUNInfo v1 (`HAManager::GetLunInfo`) — fixed 0x9d bytes (5 + 8 * 0x13).
    // Firmware exposes only slot 0 with array protected capacity and used=0 when formatted
    // and provisioned; slots 1..<8 are zeroed.
    static func buildLUN(_ s: SimDeviceState) -> [UInt8] {
        let slotRecords = 8
        let recordLen = 0x13
        let total = 5 + slotRecords * recordLen // 0x9d
        var p = pageHeader(subPage: 0x04, totalLength: total)
        let active = s.diskPackFormatted && !s.volumes.isEmpty
        p.append(active ? 1 : 0)
        if active {
            let cap = protectedPoolCapacity(s)
            var rec = [UInt8](repeating: 0, count: recordLen)
            rec[0] = 0x00
            rec[1] = 0x11
            rec[2] = 0x00
            Wire.putBE64(&rec, 3, cap.totalProt)
            Wire.putBE64(&rec, 0x0b, 0)
            p.append(contentsOf: rec)
        } else {
            p.append(contentsOf: [UInt8](repeating: 0, count: recordLen))
        }
        for _ in 1..<slotRecords {
            p.append(contentsOf: [UInt8](repeating: 0, count: recordLen))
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

        Wire.putBE32(&p, 0xba, 0xf8ef_fdff)
        Wire.putBE32(&p, 0xc2, 0x0000_0001)
        Wire.putBE32(&p, 0xca, 0x0000_098f)
        Wire.putBE32(&p, 0xce, 0x0001_c66b)
        return p
    }

    // 0x09 ESAStatusInfo — served 0x18.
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
        let cap = protectedPoolCapacity(s)
        if s.diskPackFormatted && cap.totalProt > 0 {
            let pct = Double(cap.used) * 100.0 / Double(cap.totalProt)
            if s.redThresholdPercent > 0 && pct >= Double(s.redThresholdPercent) {
                flags |= 0x0000_0002 // redCapacityExceeded
            } else if s.yellowThresholdPercent > 0 && pct >= Double(s.yellowThresholdPercent) {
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

    // 0x11 ESADiskPackInfo (`HAManager::GetDiskPackInfo`) — 0x1cd bytes (5 + 8 * 0x39).
    static func buildDiskPackInfo(_ s: SimDeviceState) -> [UInt8] {
        let count = 8
        let stride = 0x39
        let total = 5 + count * stride // 0x1cd
        var p = pageHeader(subPage: 0x11, totalLength: total)
        p.append(UInt8(count))
        for i in 0..<count {
            var rec = [UInt8](repeating: 0, count: stride)
            let bay = i < s.bays.count ? s.bays[i] : BayState(present: false, statusByte: 0x07)
            if bay.present {
                rec[1] = 0x39
                rec[2] = 0x00
                let idBytes = Array("\(s.serial)-D\(i)".utf8.prefix(12))
                rec.replaceSubrange(3..<(3 + idBytes.count), with: idBytes)
                let msBytes = Array("\(bay.model) \(bay.serial)".utf8.prefix(0x20))
                rec.replaceSubrange(0x0f..<(0x0f + msBytes.count), with: msBytes)
                Wire.putBE64(&rec, 0x2f, bay.capacityBytes)
            } else {
                rec[2] = 0x80 | UInt8(i)
            }
            p.append(contentsOf: rec)
        }
        return p
    }

    // 0x30 ESAOptions — served 0x0d.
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

    // 0x31 ESAOptions2 (`HAManager::GetOptions2`) — served 0x200.
    // Unformatted array returns 512 zeros. Formatted array sets feature flags + spindown
    // and ALWAYS zeros [0x0e..0x29] (network lives in 0x32 only).
    static func buildOptions2(_ s: SimDeviceState) -> [UInt8] {
        let total = 0x200
        let populated = s.bays.contains(where: \.present)
        guard s.diskPackFormatted && (!s.volumes.isEmpty || populated) else {
            return [UInt8](repeating: 0, count: total)
        }
        var p = pageHeader(subPage: 0x31, totalLength: total)
        let mask: UInt64 = (s.dualDiskRedundancy ? 0x1 : 0) | (s.spinDownMinutes > 0 ? 0x2 : 0)
        Wire.appendBE64(&p, mask)
        Wire.appendBE16(&p, s.spinDownMinutes)
        p.append(contentsOf: [UInt8](repeating: 0, count: total - p.count))
        return p
    }

    // 0x32 ESAModePageB1200NetworkInterfaces — served 0x148.
    static func buildNetworkInterfaces(_ s: SimDeviceState) -> [UInt8] {
        let total = 0x148
        var p = [UInt8](repeating: 0, count: total)
        p[0] = ESACDB.modePageCode
        p[1] = 0x32
        Wire.putBE16(&p, 2, UInt16(total - 4))
        let activeCount = s.networkPorts.prefix(4).filter { !$0.ipAddress.isEmpty && $0.ipAddress != "0.0.0.0" }.count
        Wire.putBE32(&p, 4, UInt32(min(4, max(1, activeCount))))
        for idx in 0..<4 {
            let base = 0x08 + idx * 0x50
            guard idx < s.networkPorts.count else { continue }
            let port = s.networkPorts[idx]
            let active = port.ipAddress != "0.0.0.0" && !port.ipAddress.isEmpty
            Wire.putBE32(&p, base + 0x00, active ? 3 : 0)
            Wire.putBE32(&p, base + 0x04, active ? UInt32(idx + 1) : 0)
            if let o = ipv4Octets(port.ipAddress) { p.replaceSubrange((base + 0x08)..<(base + 0x0c), with: o) }
            if active, let m = ipv4Octets(port.subnetMask) { p.replaceSubrange((base + 0x0c)..<(base + 0x10), with: m) }
            if active, let g = ipv4Octets(port.gateway) { p.replaceSubrange((base + 0x10)..<(base + 0x14), with: g) }
            Wire.putBE32(&p, base + 0x1c, active ? UInt32(port.mtu) : 0)
            let labelText = active ? (port.label.isEmpty ? "iSCSI Port \(idx + 1)" : port.label) : ""
            let labelBytes = Array(labelText.utf8.prefix(0x1f))
            if !labelBytes.isEmpty {
                p.replaceSubrange((base + 0x20)..<(base + 0x20 + labelBytes.count), with: labelBytes)
            }
        }
        return p
    }

    // 0x33 ESASystemInfo — 20-byte live capture.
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
        Wire.putBE32(&p, 12, 35)    // temperature °C
        return p
    }

    // 0x34 ESASystemPerformance — 0x1c live capture.
    static func buildSystemPerformance() -> [UInt8] {
        let total = 0x1c
        var p = [UInt8](repeating: 0, count: total)
        p[0] = 0x7a
        p[1] = 0x34
        Wire.putBE16(&p, 2, 0x18)
        p[4] = 0x1c
        p[6] = 0x02
        p[20] = 0x23
        return p
    }

    // 0x35 ESASlotInfo2 — 0x0c header, count @ [8], stride @ [9], records @ 0x0c.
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

    // 0x38 ESAControllerInfo (`HAManager::GetControllerInfo`) — 0x55 bytes.
    static func buildControllerInfo(_ s: SimDeviceState) -> [UInt8] {
        let total = 0x55
        var p = [UInt8](repeating: 0, count: total)
        p[0] = 0x7a
        p[1] = 0x38
        p[2] = 0x00
        p[3] = 0x51
        p[4] = 0x55
        p[5] = 0x00
        p[6] = 0x01
        p[7] = 0x00
        p[8] = 0x01
        if !s.localIPs.isEmpty {
            p[0x4d] = 0x00
            p[0x4e] = 0x02 // GbE link
        }
        return p
    }

    // 0x83 sysop payload — `getLUNsInfoEx2` (CDB[4] = start LUN, CDB[9] = version selector).
    // CDB[9] == 0 -> version 1 (`0xe0` IQN only per initiator), CDB[9] != 0 -> version 2 (`0xe0` IQN + 4B IP).
    // IQN lives at `+0x05..<+0x86` (0x81B), UTF-16LE name lives at `+0x86..<+0x106`,
    // `rec[0x107]` = min(4, initiators.count), `rec[0x108]` bit 0 (`0x01`) = CHAP enabled, bit 1 (`0x02`) = singleInitiator, bit 2 (`0x04`) = `initiators.count > 4`.
    static func buildLUNInfoEx2(state: SimDeviceState, start: UInt8 = 0, versionSelector: UInt8 = 1) -> [UInt8] {
        let eligible = state.volumes.filter { $0.lunID >= start }
        let slice = Array(eligible.prefix(4))
        let isFinal: UInt8 = eligible.count <= slice.count ? 1 : 0
        let version: UInt8 = versionSelector == 0 ? 1 : 2
        var out: [UInt8] = [version, UInt8(clamping: slice.count), isFinal]
        for v in slice {
            var rec = [UInt8](repeating: 0, count: 0x11d)
            rec[0] = v.lunID
            Wire.putBE16(&rec, 3, v.uniqueID)
            let iqn = "iqn.2005-06.com.drobo:b810i.\(state.serial.lowercased()).id\(v.lunID)"
            let iqnBytes = Array(iqn.utf8.prefix(0x80))
            rec.replaceSubrange(5..<(5 + iqnBytes.count), with: iqnBytes)
            let fmt = ESALUNFormat(rawFirmwareCode: v.partitionFormat)
            if fmt.exposesVolumeName {
                for (j, unit) in v.name.utf16.prefix(0x3f).enumerated() {
                    if fmt.usesUTF16BEName {
                        rec[0x86 + j * 2] = UInt8(unit >> 8)
                        rec[0x87 + j * 2] = UInt8(unit & 0xFF)
                    } else {
                        rec[0x86 + j * 2] = UInt8(unit & 0xFF)
                        rec[0x87 + j * 2] = UInt8(unit >> 8)
                    }
                }
            }
            let allInits = state.activeInitiators[v.lunID] ?? []
            let inits = Array(allInits.prefix(4))
            rec[0x107] = UInt8(inits.count)
            let chapBit: UInt8 = (state.perLunChapSecrets[v.lunID]?.isEmpty == false) ? 0x01 : 0x00
            let singleBit: UInt8 = v.singleInitiator ? 0x02 : 0x00
            let extraBit: UInt8 = allInits.count > 4 ? 0x04 : 0x00
            rec[0x108] = chapBit | singleBit | extraBit
            Wire.putBE64(&rec, 0x109, v.maxCapacityBytes)
            Wire.putBE64(&rec, 0x111, v.usedCapacityBytes)
            Wire.putBE32(&rec, 0x119, v.partitionFormat)
            out.append(contentsOf: rec)
            for ini in inits {
                var blk = [UInt8](repeating: 0, count: 0xe0)
                let b = Array(ini.iqn.utf8.prefix(0xdf))
                blk.replaceSubrange(0..<b.count, with: b)
                out.append(contentsOf: blk)
            }
            if version >= 2 {
                for ini in inits {
                    let oct = ipv4Octets(ini.ip) ?? [127, 0, 0, 1]
                    out.append(contentsOf: oct)
                }
            }
        }
        return out
    }

    // 0x84 sysop payload — `getLunInitiatorExtra` (CDB[4] = lunID).
    // Returns `[1, 0, 0, 0, 8, 0, 0, 0]` when `inits.count <= 4`, otherwise
    // `[1, 0, 0, extraCount, LE32(8 + extraCount * 0xe4)]` + `extraCount` x 0xe0 IQNs + `extraCount` x 4B IPs.
    static func buildLUNInitiatorExtra(state: SimDeviceState, lunID: UInt8) -> [UInt8] {
        let allInits = state.activeInitiators[lunID] ?? []
        guard allInits.count > 4 else {
            return [1, 0, 0, 0, 8, 0, 0, 0]
        }
        let extra = Array(allInits.dropFirst(4).prefix(8))
        let totalSize = UInt32(8 + extra.count * 0xe4)
        var out: [UInt8] = [
            0x01, 0x00, 0x00, UInt8(extra.count),
            UInt8(totalSize & 0xff),
            UInt8((totalSize >> 8) & 0xff),
            UInt8((totalSize >> 16) & 0xff),
            UInt8((totalSize >> 24) & 0xff)
        ]
        for ini in extra {
            var blk = [UInt8](repeating: 0, count: 0xe0)
            let b = Array(ini.iqn.utf8.prefix(0xdf))
            blk.replaceSubrange(0..<b.count, with: b)
            out.append(contentsOf: blk)
        }
        for ini in extra {
            let oct = ipv4Octets(ini.ip) ?? [127, 0, 0, 1]
            out.append(contentsOf: oct)
        }
        return out
    }
}
