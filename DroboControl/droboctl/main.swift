//
//  main.swift
//  droboctl
//
//  Fast read-only status & inspection CLI powered by DroboKit.
//  Usage:
//    droboctl                          # prints simulated B810i status (safe zero-hardware default)
//    droboctl status --host 10.0.0.5   # strictly read-only TCP 5001 GORTMGMT poll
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

func printUsage() {
    print("""
    Usage:
      droboctl [status] [--host <B810i-IP>]     Read-only status (simulated if no --host)
      droboctl discover [--timeout <sec>] [--hex]
                                                 UDP 5002 DRINETTM broadcast scan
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
    case "--help", "-?":
        printUsage()
        exit(0)
    default:
        break
    }
    idx += 1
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

    do {
        let snap: DroboSnapshot
        if let targetHost {
            snap = try await DroboDiscovery.probeHost(targetHost)
        } else {
            let sim = SimulatedB810iTransport(scenario: .healthy, readOnlyLocked: true)
            let client = DroboClient(transport: sim)
            snap = try await client.pollSnapshot()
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
            print("  LUN \(vol.lunID) (ID \(vol.uniqueID)): \(DroboFormat.exactTerabytes(vol.maxCapacityBytes)) max")
        }
    } catch {
        fputs("droboctl error: \(error.localizedDescription)\n", stderr)
        exit(1)
    }
}

semaphore.wait()
