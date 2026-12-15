//
//  main.swift
//  droboctl
//
//  Fast read-only status & inspection CLI powered by DroboKit.
//  Usage:
//    droboctl                          # discovers a real B810i (UDP 5002) and prints status
//    droboctl status --host 10.0.0.5   # strictly read-only TCP 5001 GORTMGMT poll of one host
//    droboctl status --demo            # opt-in offline demo: simulated B810i (no hardware)
//    droboctl discover [--timeout 3]   # UDP 5002 DRINETTM broadcast scan
//    droboctl discover --hex           # additionally dump raw responder hex (protocol pinning)
//

import Foundation
import DroboKit

let args = Array(CommandLine.arguments.dropFirst())

var subcommand = "status"
var targetHost: String?
var timeout: Double = 2.0
var showHex = false
var asJSON = false
var demoMode = false
var probePages: [UInt8]?
var probeSysop: UInt8?
var probeLength: UInt16 = 0x1000
var resizeTiB: UInt32?
var resizeConfirmed = false

func printUsage() {
    print("""
    Usage:
      droboctl [status] [--host <B810i-IP>] [--json] [--demo]
                                                 Read-only status of a real B810i (discovered on the LAN); --demo = offline simulated B810i
      droboctl discover [--timeout <sec>] [--hex]
                                                 UDP 5002 DRINETTM broadcast scan
      droboctl probe [--host <B810i-IP>] [--demo] [--pages 0x33,0x34,0x80] [--sysop 0x83] [--length 0x1000]
                                                 Raw Mode Sense capture of extended pages (0x33/0x34/0x80) with hex dump
                                                 and decoded fields, for byte-exact conformance pinning;
                                                 --sysop = raw data-in 0xea vendor sysop capture (e.g. 0x83 getLUNsInfoEx2)

       droboctl resize --host <B810i-IP> --tib <N> [--yes]
                                                  OEM-native global LUN resize (sysop 0x0f): retiles ALL LUNs to N TiB;
                                                  the device RESTARTS. Without --yes this is a dry run.
    """)
}

var idx = 0
while idx < args.count {
    let a = args[idx]
    switch a {
    case "status":
        subcommand = "status"
    case "discover", "scan":
        subcommand = "discover"
    case "probe":
        subcommand = "probe"
    case "resize":
        subcommand = "resize"
    case "--host", "-h":
        guard idx + 1 < args.count else { printUsage(); exit(2) }
        targetHost = args[idx + 1]
        idx += 1
    case "--timeout":
        guard idx + 1 < args.count, let t = Double(args[idx + 1]) else { printUsage(); exit(2) }
        timeout = t
        idx += 1
    case "--hex":
        showHex = true
    case "--json":
        asJSON = true
    case "--demo":
        demoMode = true
    case "--pages":
        guard idx + 1 < args.count else { printUsage(); exit(2) }
        var pages: [UInt8] = []
        for token in args[idx + 1].split(separator: ",") {
            let t = token.trimmingCharacters(in: .whitespaces)
            let hex = t.lowercased().hasPrefix("0x") ? String(t.dropFirst(2)) : t
            guard let page = UInt8(hex, radix: 16) ?? UInt8(t, radix: 10) else {
                fputs("droboctl error: bad page id \(t)\n", stderr)
                exit(2)
            }
            pages.append(page)
        }
        probePages = pages
        idx += 1
    case "--sysop":
        guard idx + 1 < args.count else { printUsage(); exit(2) }
        let t = args[idx + 1].trimmingCharacters(in: .whitespaces)
        let hex = t.lowercased().hasPrefix("0x") ? String(t.dropFirst(2)) : t
        guard let op = UInt8(hex, radix: 16) ?? UInt8(t, radix: 10) else {
            fputs("droboctl error: bad sysop opcode \(t)\n", stderr)
            exit(2)
        }
        probeSysop = op
        idx += 1
    case "--length":
        guard idx + 1 < args.count else { printUsage(); exit(2) }
        let t = args[idx + 1].trimmingCharacters(in: .whitespaces)
        let hex = t.lowercased().hasPrefix("0x") ? String(t.dropFirst(2)) : t
        guard let n = UInt16(hex, radix: 16) ?? UInt16(t, radix: 10) else {
            fputs("droboctl error: bad length \(t)\n", stderr)
            exit(2)
        }
        probeLength = n
        idx += 1
    case "--tib":
        guard idx + 1 < args.count, let n = UInt32(args[idx + 1]) else { printUsage(); exit(2) }
        resizeTiB = n
        idx += 1
    case "--yes":
        resizeConfirmed = true

    case "--help", "-?":
        printUsage()
        exit(0)
    default:
        break
    }
    idx += 1
}

/// Machine-readable status (for scripting). Compact JSON, one object.
func jsonPayload(_ snap: DroboSnapshot) -> Data {
    var obj: [String: Any] = [
        "name": snap.settings.name,
        "model": snap.modelName,
        "host": snap.host,
        "serial": snap.serialNumber,
        "firmware": snap.firmware.displayVersion,
        "status": [
            "led": snap.status.overallLED.rawValue,
            "message": snap.status.summaryMessage
        ],
        "capacity": [
            "usedBytes": snap.capacity.usedProtected,
            "totalBytes": snap.capacity.totalProtected,
            "freeBytes": snap.capacity.freeProtected
        ],
        "bays": snap.bays.map { bay -> [String: Any] in
            [
                "bay": bay.id + 1,
                "led": bay.led.rawValue,
                "populated": bay.isPopulated,
                "capacityBytes": bay.physicalCapacity,
                "kind": bay.diskKind.label,
                "model": bay.manufacturer,
                "serial": bay.serialNumber,
                "tempC": bay.temperatureCelsius
            ]
        },
        "volumes": snap.volumes.map { vol -> [String: Any] in
            [
                "lun": vol.lunID,
                "uniqueID": vol.uniqueID,
                "maxCapacityBytes": vol.maxCapacityBytes,
                "usedBytes": vol.usedCapacityBytes,
                "singleInitiator": vol.singleInitiator
            ]
        }
    ]
    if let info = snap.systemInfo {
        obj["systemInfo"] = [
            "uptimeSeconds": info.uptimeSeconds,
            "counter2": info.counter2,
            "counter3": info.counter3
        ]
    }
    if let perf = snap.systemPerformance {
        var perfObj: [String: Any] = [
            "metricCount": perf.metricCount,
            "extendedValue": perf.extendedValue,
            "rawMetricsHex": perf.rawMetrics.map { String(format: "%02x", $0) }.joined()
        ]
        if let a = perf.leadingUInt64 { perfObj["metricBlob0"] = a }
        if let b = perf.trailingUInt64 { perfObj["metricBlob1"] = b }
        obj["systemPerformance"] = perfObj
    }
    if let page = snap.eventLog {
        obj["eventLog"] = [
            "messageIndex": page.messageIndex,
            "declaredPageBytes": page.declaredPageBytes,
            "entries": page.entries.map { e -> [String: Any] in
                var o: [String: Any] = [
                    "type": e.type,
                    "eventID": e.eventID
                ]
                if let s = e.state { o["state"] = s }
                return o
            }
        ]
    }
    let data = try! JSONSerialization.data(withJSONObject: obj, options: [.sortedKeys])
    return data
}

let semaphore = DispatchSemaphore(value: 0)

Task {
    defer { semaphore.signal() }

    if subcommand == "discover" {
        print("=== Drobo Network Discovery (UDP 5002 DRINETTM broadcast) ===")
        print("Listening for \(String(format: "%.1f", timeout))s…\n")
        let hits = await Task.detached(priority: .userInitiated) {
            DroboDiscovery.scan(timeout: timeout)
        }.value
        guard !hits.isEmpty else {
            print("No B810i responded on UDP 5002.")
            print("Tips: confirm the Drobo is on this LAN subnet, and that no firewall")
            print("      blocks inbound UDP 5002.")
            return
        }
        for (i, hit) in hits.enumerated() {
            print(String(format: "%d. %@  %@", i + 1, hit.sourceAddress, hit.serialOrName.isEmpty ? "(serial not parsed from payload)" : hit.serialOrName))
            print("   framing: \(hit.isDRINETTMFramed ? "DRINETTM, opcode 0x\(String(format: "%02x", hit.opcode))" : "raw (no DRINETTM header)")")
            if showHex {
                let hex = hit.rawHex
                var line = "   raw: "
                for (i, c) in hex.enumerated() {
                    line.append(c)
                    if (i + 1) % 64 == 0 {
                        line += "\n          "
                    }
                }
                print(line)
            }
        }
        print("\nConnect with: droboctl status --host <ip>")
        return
    }

    if subcommand == "probe" {
        let pages = probePages ?? [0x33, 0x34, 0x80]
        let sizes: [UInt8: UInt16] = [
            0x04: 0x135,
            0x15: 0x40,
            0x33: 0x18,
            0x34: 0x20,
            0x35: 0x0c + 8 * 0x6c,
            0x80: 0x1000
        ]
        let names: [UInt8: String] = [
            0x04: "ESALUNInfo (v1)",
            0x15: "ESALUNMappingInfo",
            0x33: "ESASystemInfo",
            0x34: "ESASystemPerformance",
            0x35: "ESASlotInfo2",
            0x80: "ESAEventMessages"
        ]

        func hexDump(_ data: Data) -> String {
            let bytes = Array(data)
            var lines: [String] = []
            for row in stride(from: 0, to: bytes.count, by: 16) {
                let chunk = bytes[row..<min(row + 16, bytes.count)]
                let hexPart = chunk.map { String(format: "%02x", $0) }.joined(separator: " ")
                let ascii = chunk.map { c in (c >= 0x20 && c < 0x7f) ? Character(UnicodeScalar(c)) : "." }.map(String.init).joined()
                lines.append(String(format: "  %04x  %-47@  |%@|", row, hexPart as NSString, ascii as NSString))
            }
            return lines.joined(separator: "\n")
        }

        func describe(_ subPage: UInt8, _ data: Data) -> String {
            switch subPage {
            case 0x33:
                if let pg = try? ESAModePageCodec.parseSystemInfo(data) {
                    let up = pg.uptimeSeconds
                    return "uptimeSeconds = \(up) (\(up / 86400)d \((up % 86400) / 3600)h \((up % 3600) / 60)m \(up % 60)s)\n"
                        + "  temperatureC = \(pg.temperatureCelsius)\n  counter3 (unexported by OEM, 0 on fw 2.0.1) = \(pg.counter3)"
                }
            case 0x34:
                if let pg = try? ESAModePageCodec.parseSystemPerformance(data) {
                    var out = "metricCount (BE16 @+6; live wire 02 00 reads 512) = \(pg.metricCount)"
                    out += "\n  iops = \(pg.iops)\n  readThroughput = \(pg.readThroughput)\n  writeThroughput = \(pg.writeThroughput)\n  tierIops (= extendedValue, valid when metricCount > 1) = \(pg.tierIops)"
                    return out
                }
            case 0x35:
                if let bays = try? ESAModePageCodec.parseSlotInfo2(data) {
                    return bays.map { bay in
                        "  bay \(bay.id + 1): \(bay.led.rawValue)  temp=\(bay.temperatureCelsius)\u{00b0}C  life=\(bay.lifeRemainingPercent)%  rpmCode=\(bay.rotationalSpeedCode)  \(bay.manufacturer)  \(bay.serialNumber)"
                    }.joined(separator: "\n")
                }
            case 0x80:
                if let pg = try? ESAModePageCodec.parseEventLog(data) {
                    var out = "messageIndex = \(pg.messageIndex), declared = \(pg.declaredPageBytes) bytes, entries = \(pg.entries.count)"
                    for e in pg.entries {
                        let state = e.state.map { " state=0x" + String(format: "%02x", $0) } ?? ""
                        out += "\n  [\(e.index)] type=0x\(String(format: "%02x", e.type))  eventID=0x\(String(format: "%08x", e.eventID))\(state)"
                    }
                    return out
                }
            default:
                break
            }
            return "(no decoder for 0x\(String(format: "%02x", subPage)))"
        }

        do {
            let client: DroboClient
            if demoMode {
                fputs("(probe: demo mode \u{2014} simulated B810i)\n", stderr)
                let sim = SimulatedB810iTransport(scenario: .healthy, readOnlyLocked: true)
                client = DroboClient(transport: sim)
            } else {
                guard let host = targetHost else {
                    fputs("droboctl error: probe needs --host <B810i-IP> (or --demo).\n", stderr)
                    exit(2)
                }
                let t = GortTCPTransport(host: host, port: GortProtocol.managementPort, readOnlyLocked: true)
                try await t.connect()
                client = DroboClient(transport: t)
            }

            if let op = probeSysop {
                do {
                    let batches = try await client.sysopDataInPaged(opcode: op, batchSize: probeLength)
                    print("=== sysop 0x\(String(format: "%02x", op)) paged: \(batches.count) batch(es), \(batches.map(\.count).reduce(0, +)) bytes total ===")
                    for (bi, raw) in batches.enumerated() {
                        print("  batch \(bi) (served \(raw.count) bytes):")
                        print(hexDump(raw))
                    }
                    if op == 0x83 {
                        do {
                            let vols = try ESAModePageCodec.parseLUNInfoEx2(batches)
                            print("  decoded \(vols.count) LUN(s):")
                            for v in vols {
                                print("    LUN \(v.lunID) \"\(v.name)\" uniqueID=\(v.uniqueID) max=\(v.maxCapacityBytes) target=\(v.iSCSITargetName)")
                            }
                        } catch {
                            print("  decode error: \(error.localizedDescription)")
                        }
                    }
                } catch {
                    print("=== sysop 0x\(String(format: "%02x", op)) ===\n  ERROR: \(error.localizedDescription)")
                }
                print()
            }
            for subPage in pages {
                let size = sizes[subPage] ?? 0x40
                let label = names[subPage] ?? "Unknown"
                print("=== 0x\(String(format: "%02x", subPage)) \(label) ===")
                do {
                    let raw = try await client.modeSense(subPage: ESASubPage(rawValue: subPage)!, payloadSize: size)
                    print("  length = \(raw.count) bytes")
                    print(hexDump(raw))
                    print("  decoded:")
                    for line in describe(subPage, raw).components(separatedBy: "\n") {
                        print("  " + line)
                    }
                } catch {
                    print("  ERROR: \(error.localizedDescription)")
                }
                print()
            }
        } catch {
            fputs("droboctl error: \(error.localizedDescription)\n", stderr)
            exit(1)
        }
        return
    }

    if subcommand == "resize" {
        // OEM-native global LUN resize (sysop 0x0f, ESASCSISession::resizeLUNS).
        // 4-byte BE32 Data-Out = new uniform LUN size in TiB. Firmware re-tiles
        // the protected pool and restarts ("RESIZING LUN SIZE. EXPECT DROBO RESTART").
        // This is the ONE write subcommand: it opens the session with writes enabled,
        // so it requires both an explicit size and --yes to actually send.
        guard let host = targetHost, !host.isEmpty else {
            fputs("droboctl error: resize needs --host <B810i-IP>.\n", stderr)
            exit(2)
        }
        guard let tib = resizeTiB, tib > 0 else {
            fputs("droboctl error: resize needs --tib <new uniform LUN size in TiB, 1...>.\n", stderr)
            exit(2)
        }
        let bytes = UInt64(tib) << 40
        print("OEM LUN resize (sysop 0x0f)")
        print("  host:            \(host)")
        print("  new uniform size:\(tib) TiB (\(bytes) bytes)")
        print("  effect:          re-tiles ALL LUNs to that size; device RESTARTS")
        print("                    (OEM: 'RESIZING LUN SIZE. EXPECT DROBO RESTART')")
        print("  OEM wire:        CDB ea 10 00 0f <seq> 00 21 00 04 …  Data-Out: \(String(format: "%02x%02x%02x%02x", (tib >> 24) & 0xff, (tib >> 16) & 0xff, (tib >> 8) & 0xff, tib & 0xff))")
        guard resizeConfirmed else {
            print("  DRY RUN — nothing sent. Add --yes to confirm the restart.")
            exit(0)
        }
        do {
            let t = GortTCPTransport(host: host, port: GortProtocol.managementPort, readOnlyLocked: false)
            try await t.connect()
            defer { await t.disconnect() }
            let client = DroboClient(transport: t)
            try await client.resizeLUNs(newSizeInTiB: tib)
            print("  SENT. The device will re-tile its LUNs and restart. Re-run `droboctl status --host \(host)` after it comes back.")
        } catch {
            fputs("droboctl error: \(error.localizedDescription)\n", stderr)
            exit(1)
        }
        return
    }

    do {
        let snap: DroboSnapshot
        if demoMode {
            // Opt-in offline demo: simulated B810i, no network traffic at all.
            if targetHost != nil {
                fputs("droboctl error: --demo and --host cannot be combined.\n", stderr)
                exit(2)
            }
            fputs("(demo mode: simulated B810i — no real hardware contacted)\n", stderr)
            let sim = SimulatedB810iTransport(scenario: .healthy, readOnlyLocked: true)
            let client = DroboClient(transport: sim, fetchEventLogPage: true) // simulator implements 0x80
            snap = try await client.pollSnapshot()
        } else {
            // Real-hardware-first: build a candidate list, then run a bounded read-only
            // TCP 5001 probe against each. Order = remembered host (if any) first, then
            // UDP 5002 responders. UDP discovery is unreliable on some firmware (the
            // B810i may not answer broadcasts), so the remembered host is the fast path.
            var candidates: [String] = []
            if let targetHost, !targetHost.isEmpty {
                candidates.append(targetHost)
            } else {
                if let saved = UserDefaults.standard.string(forKey: "drobo.savedHostAddress"),
                   !saved.isEmpty {
                    candidates.append(saved)
                    fputs("  remembered host: \(saved)\n", stderr)
                }
                fputs("Searching for a Drobo B810i on this LAN (UDP 5002)…\n", stderr)
                let hits = await Task.detached(priority: .userInitiated) {
                    DroboDiscovery.scan(timeout: timeout)
                }.value
                if hits.isEmpty {
                    fputs("  no UDP 5002 responder(s)\n", stderr)
                } else {
                    fputs("  responder(s): \(hits.map { $0.sourceAddress }.joined(separator: ", "))\n", stderr)
                }
                for hit in hits where !candidates.contains(hit.sourceAddress) {
                    candidates.append(hit.sourceAddress)
                }
            }

            var found: (DroboSnapshot, String)?
            for c in candidates.prefix(3) {
                fputs("  probing \(c) (TCP 5001, read-only)...\n", stderr)
                if let s = try? await DroboDiscovery.probeHost(c) {
                    found = (s, c)
                    break
                }
            }
            guard let (s, host) = found else {
                let tried = candidates.isEmpty ? "(none)" : candidates.joined(separator: ", ")
                fputs("droboctl error: could not reach a Drobo B810i (tried: \(tried)).\n", stderr)
                fputs("  - target it explicitly: droboctl status --host <B810i-IP>\n", stderr)
                fputs("  - offline demo (simulated, no hardware):  droboctl status --demo\n", stderr)
                exit(1)
            }
            snap = s
            // Remember the host that worked so a bare `droboctl status` succeeds next time.
            UserDefaults.standard.set(host, forKey: "drobo.savedHostAddress")
        }

        if asJSON {
            let data = jsonPayload(snap)
            print(String(decoding: data, as: UTF8.self))
            return
        }

        print("=== \(snap.settings.name) (\(snap.modelName)) ===")
        print("Host:       \(snap.host)")
        print("Serial:     \(snap.serialNumber)   Firmware: \(snap.firmware.displayVersion)")
        print("Status:     [\(snap.status.overallLED.rawValue.uppercased())] \(snap.status.summaryMessage)")
        print("Capacity:   \(DroboFormat.bytes(snap.capacity.usedProtected)) used / \(DroboFormat.bytes(snap.capacity.totalProtected)) (\(DroboFormat.bytes(snap.capacity.freeProtected)) free)")
        print("\nDrive Bays:")
        for bay in snap.bays {
            let desc = bay.isPopulated
                ? "\(DroboFormat.exactTerabytes(bay.physicalCapacity)) \(bay.diskKind.label)  \(bay.manufacturer)  (\(bay.temperatureCelsius)°C)"
                : "Empty"
            print(String(format: "  Bay %d  [%@]  %@", bay.id + 1, bay.led.rawValue.padding(toLength: 12, withPad: " ", startingAt: 0), desc))
        }
        print("\niSCSI Volumes:")
        for vol in snap.volumes {
            let cap = vol.maxCapacityBytes == 0 ? "thin (no fixed max)" : "\(DroboFormat.exactTerabytes(vol.maxCapacityBytes)) max"
            let name = vol.name.isEmpty ? "" : "  \"\(vol.name)\""
            print("  LUN \(vol.lunID) (ID \(vol.uniqueID))\(name): \(cap)")
        }

        if let info = snap.systemInfo {
            let up = info.uptimeSeconds
            print("\nSystem (0x33 ESASystemInfo):")
            print("  Uptime:     \(up / 86400)d \(up % 86400 / 3600)h \(up % 3600 / 60)m \(up % 60)s")
            print("  Temperature: \(info.temperatureCelsius) °C")
            print("  counter3 (unexported): \(info.counter3)")
            print("  LED brightness: raw \(snap.ledDimLevel) → position \(snap.ledDimPosition)/10")
            print("  Dual-disk redundancy: \(snap.options2.dualDiskRedundancy) (feature mask: 0x\(String(format: "%016x", snap.options2.featureStatesMask)))")
        }
        if let perf = snap.systemPerformance {
            print("\nSystem (0x34 ESASystemPerformance):")
            print("  metricCount: \(perf.metricCount)")
            print("  IOPS: \(perf.iops)   Read throughput: \(perf.readThroughput)   Write throughput: \(perf.writeThroughput)   Tier IOPS: \(perf.tierIops)")
        }
        if let page = snap.eventLog {
            print("\nEvent Log (0x80 ESAEventMessages): \(page.entries.count) entr\(page.entries.count == 1 ? "y" : "ies") (messageIndex \(page.messageIndex))")
            for e in page.entries {
                let state = e.state.map { " state=0x" + String(format: "%02x", $0) } ?? ""
                print(String(format: "  type=0x%02x  eventID=0x%08x%@  (record %d bytes)", e.type, e.eventID, state, e.byteSize))
            }
        }
    } catch {
        fputs("droboctl error: \(error.localizedDescription)\n", stderr)
        exit(1)
    }
}

semaphore.wait()
