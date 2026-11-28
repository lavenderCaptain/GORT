//
//  main.swift
//  droboctl
//
//  Fast read-only status & inspection CLI powered by DroboKit.
//  Usage:
//    droboctl                 # prints simulated B810i status (safe zero-hardware default)
//    droboctl --host 10.0.0.5 # performs a strictly read-only TCP 5001 GORTMGMT poll
//

import Foundation
import DroboKit

let args = Array(CommandLine.arguments.dropFirst())
var targetHost: String?
var idx = 0
while idx < args.count {
    if (args[idx] == "--host" || args[idx] == "-h"), idx + 1 < args.count {
        targetHost = args[idx + 1]
        idx += 2
    } else if args[idx] == "--help" {
        print("Usage: droboctl [--host <B810i-IP>]")
        exit(0)
    } else {
        idx += 1
    }
}

let semaphore = DispatchSemaphore(value: 0)
let chosenHost = targetHost

Task {
    defer { semaphore.signal() }
    do {
        let snap: DroboSnapshot
        if let chosenHost {
            snap = try await DroboDiscovery.probeHost(chosenHost)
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
