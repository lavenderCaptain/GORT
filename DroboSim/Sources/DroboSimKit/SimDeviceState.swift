//
//  SimDeviceState.swift
//  DroboSimKit
//
//  The simulated B810i's persistent state. The CDB dispatcher reads this to
//  compose mode-page bytes; MODE SELECT / 0xea sysops mutate it.
//
//  Defaults mirror the live unit verified in the sub-page matrix (fw 2.0.1,
//  serial DRA184801C00172): 8 bays, LUN 0 provisioned at 71.6 TB / ~30 TB used,
//  declared maxLUNCount 0x0b, two 192.168.2.x management portals.
//

import Foundation

public struct BayState: Equatable, Sendable {
    public var present: Bool
    public var model: String
    public var serial: String
    public var capacityBytes: UInt64
    /// Maps to `DroboLEDState.fromSlotStatusByte` in the codec.
    public var statusByte: UInt8
    public var temperatureC: Int

    public init(
        present: Bool = true,
        model: String = "ST8000NM0005",
        serial: String = "ZA123456",
        capacityBytes: UInt64 = 8_000_000_000_000,
        statusByte: UInt8 = 0x03,       // green = healthy
        temperatureC: Int = 34
    ) {
        self.present = present
        self.model = model
        self.serial = serial
        self.capacityBytes = capacityBytes
        self.statusByte = statusByte
        self.temperatureC = temperatureC
    }
}

public struct VolumeState: Equatable, Sendable {
    public var lunID: UInt8
    public var name: String
    public var maxCapacityBytes: UInt64
    public var usedCapacityBytes: UInt64

    public init(lunID: UInt8, name: String, maxCapacityBytes: UInt64, usedCapacityBytes: UInt64 = 0) {
        self.lunID = lunID
        self.name = name
        self.maxCapacityBytes = maxCapacityBytes
        self.usedCapacityBytes = usedCapacityBytes
    }
}

public struct SimDeviceState: Equatable, Sendable {

    // Identity
    public var serial: String = "DRA184801C00172"
    public var model: String = "B810i"
    public var firmwareVersion: String = "2.0.1"
    public var name: String = "Drobo"
    public var time: Date = Date(timeIntervalSince1970: 1_700_000_000)
    public var gmtOffsetMinutes: Int = 0

    // Topology
    public var localIPs: [String] = ["192.168.2.3", "192.168.2.4"]
    public var maxSlotCount: Int = 8          // physical bays
    public var maxLUNCount: Int = 0x0b        // declared LUN slot count (live observed)
    public var maxLUNSize: UInt64 = 71_600_000_000_000 // 71.6 TB

    // Storage
    public var bays: [BayState]
    public var volumes: [VolumeState]

    // Discovery info-packet flag word (BE32 at wire offset 0x10d; the
    // firmware ORs bit 2 (0x4) under certain conditions — the live capture
    // shows 0x04). wire[0x110] carries the LSB after the host->wire rev.
    public var infoFlags: UInt32 = 0x04

    // Policy / telemetry
    public var dimmingLevel: UInt8 = 0x64     // 100%
    public var nightMode: Bool = false
    public var nextUniqueLUNID: UInt16 = 1

    public init() {
        self.bays = (0..<8).map { i in
            BayState(
                present: true,
                serial: "ZA\(String(format: "%06d", 100000 + i))",
                statusByte: 0x03
            )
        }
        self.volumes = [
            VolumeState(
                lunID: 0,
                name: "Volume0",
                maxCapacityBytes: 71_600_000_000_000,
                usedCapacityBytes: 30_000_000_000_000
            )
        ]
    }

    // MARK: Mutators (used by MODE SELECT / 0xea)

    @discardableResult
    public mutating func addVolume(lunID: UInt8, name: String, maxCapacityBytes: UInt64) -> Bool {
        guard !volumes.contains(where: { $0.lunID == lunID }) else { return false }
        volumes.append(VolumeState(lunID: lunID, name: name, maxCapacityBytes: maxCapacityBytes))
        return true
    }

    @discardableResult
    public mutating func deleteVolume(lunID: UInt8) -> Bool {
        let before = volumes.count
        volumes.removeAll { $0.lunID == lunID }
        return volumes.count != before
    }

    public mutating func setDimming(_ level: UInt8) { self.dimmingLevel = level }
    public mutating func setNightMode(_ on: Bool) { self.nightMode = on }
}
