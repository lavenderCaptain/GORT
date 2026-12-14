//
//  SimDeviceState.swift
//  DroboSimKit
//
//  The simulated B810i's persistent state. The CDB dispatcher and iSCSI target
//  read this to compose mode-page bytes and execute storage I/O; MODE SELECT /
//  0xea sysops / control commands mutate it.
//
//  Defaults of `init()` mirror the live unit verified in the sub-page matrix
//  (fw 2.0.1, serial DRA184801C00172) for conformance tests.
//  `simulatorPreset()` configures a distinct simulator identity for live UI use.
//

import Foundation

/// Represents the physical and SMART telemetry state of one drive bay (0..7)
/// inside the simulated Drobo B810i chassis.
public struct BayState: Equatable, Sendable, Codable {
    /// Whether a physical HDD/SSD sled is currently inserted in this bay.
    public var present: Bool
    /// Drive model string reported in `0x03 ESASlotInfo` and `0x35 ESASlotInfo2`.
    public var model: String
    /// Drive serial number reported in `0x35 ESASlotInfo2`.
    public var serial: String
    /// Drive firmware revision string reported in `0x35 ESASlotInfo2`.
    public var firmwareRevision: String
    /// Raw drive capacity in decimal bytes.
    public var capacityBytes: UInt64
    /// Maps to `DroboLEDState.fromSlotStatusByte` in the codec.
    /// 0x03 = green, 0x04 = yellow/green rebuilding, 0x05 = yellow, 0x06 = red/failed, 0x07 = empty.
    public var statusByte: UInt8
    /// Reported drive temperature in degrees Celsius.
    public var temperatureC: Int
    /// Accumulated media / I/O error count reported in `0x35`.
    public var errorCount: UInt16
    /// `true` for 2.5" SSD tiering cache drives, `false` for 3.5" SATA HDDs.
    public var isSSD: Bool
    /// Remaining SSD endurance percentage (100 for HDDs).
    public var lifeRemainingPercent: UInt8
    /// OEM rotational-speed code reported at 0x35 record +0x0b. The Dashboard
    /// multiplies this code by 200 (`DDUtils::GetDriveRotationalSpeed`), so a
    /// 7200 RPM drive reports 36 and SSDs report 1 (non-rotating). Optional so
    /// state files written before this field existed still decode; `nil` means
    /// "derive from `isSSD`" (see `effectiveRotationalSpeedCode`).
    public var rotationalSpeedCode: UInt8?

    /// The code actually emitted on the wire: the explicit override when set,
    /// otherwise 36 (7200 RPM) for HDDs and 1 (non-rotating) for SSDs.
    public var effectiveRotationalSpeedCode: UInt8 {
        if let rotationalSpeedCode { return rotationalSpeedCode }
        return isSSD ? 1 : 36
    }

    public init(
        present: Bool = true,
        model: String = "ST8000NM0005",
        serial: String = "ZA123456",
        firmwareRevision: String = "SN04",
        capacityBytes: UInt64 = 8_000_000_000_000,
        statusByte: UInt8 = 0x03,       // green = healthy
        temperatureC: Int = 34,
        errorCount: UInt16 = 0,
        isSSD: Bool = false,
        lifeRemainingPercent: UInt8 = 100,
        rotationalSpeedCode: UInt8? = nil
    ) {
        self.present = present
        self.model = model
        self.serial = serial
        self.firmwareRevision = firmwareRevision
        self.capacityBytes = capacityBytes
        self.statusByte = statusByte
        self.temperatureC = temperatureC
        self.errorCount = errorCount
        self.isSSD = isSSD
        self.lifeRemainingPercent = lifeRemainingPercent
        self.rotationalSpeedCode = rotationalSpeedCode
    }
}

/// Represents one thin-provisioned iSCSI LUN volume hosted by the simulated B810i.
public struct VolumeState: Equatable, Sendable, Codable {
    /// 0-based SCSI LUN identifier (`0..<maxLUNCount`).
    public var lunID: UInt8
    /// Monotonically allocated 16-bit unique LUN ID returned by sysop `0x20` (`getNextUniqueLUNID`).
    public var uniqueID: UInt16
    /// Human-readable volume label (encoded as UTF-16LE in `0x83 getLUNsInfoEx2`).
    public var name: String
    /// Thin-provisioned virtual maximum capacity in bytes.
    public var maxCapacityBytes: UInt64
    /// Allocated / written bytes reported in `0x04 ESALUNInfo` and `0x02 ESACapacityInfo`.
    public var usedCapacityBytes: UInt64
    /// When `true`, enforces single-initiator access (`0x0b ESASetSingleInitiator` / `0x83` bit 2).
    public var singleInitiator: Bool

    public init(
        lunID: UInt8,
        uniqueID: UInt16? = nil,
        name: String,
        maxCapacityBytes: UInt64,
        usedCapacityBytes: UInt64 = 0,
        singleInitiator: Bool = true
    ) {
        self.lunID = lunID
        self.uniqueID = uniqueID ?? UInt16(truncatingIfNeeded: 1000 + Int(lunID))
        self.name = name
        self.maxCapacityBytes = maxCapacityBytes
        self.usedCapacityBytes = usedCapacityBytes
        self.singleInitiator = singleInitiator
    }
}

public struct SimEventEntry: Equatable, Sendable, Codable {
    public var type: UInt8
    public var eventID: UInt32
    public var state: UInt8

    public init(type: UInt8, eventID: UInt32, state: UInt8) {
        self.type = type
        self.eventID = eventID
        self.state = state
    }
}

public struct SimInitiatorSession: Equatable, Sendable, Hashable {
    public var iqn: String
    public var ip: String

    public init(iqn: String, ip: String) {
        self.iqn = iqn
        self.ip = ip
    }
}

public struct SimDeviceState: Equatable, Sendable, Codable {

    // Identity
    public var serial: String = "DRA184801C00172"
    public var model: String = "B810i"
    public var firmwareVersion: String = "2.0.1"
    public var name: String = "Drobo"
    public var time: Date = Date(timeIntervalSince1970: 1_700_000_000)
    public var gmtOffsetMinutes: Int = 0
    public var bootDate: Date? = nil
    public var uptimeBaseSeconds: UInt32 = 59_331

    // Topology
    public var localIPs: [String] = ["192.168.2.3", "192.168.2.4"]
    public var subnetMask: String = "255.255.255.0"
    public var gateway: String = "192.168.2.1"
    public var mtu: UInt16 = 1500
    public var maxSlotCount: Int = 8          // physical bays
    public var maxLUNCount: Int = 0x0b        // declared LUN slot count (live observed)
    public var maxLUNSize: UInt64 = 71_600_000_000_000 // 71.6 TB

    // Storage
    public var bays: [BayState]
    public var volumes: [VolumeState]

    // Discovery info-packet flag word (BE32 at wire offset 0x10d)
    public var infoFlags: UInt32 = 0x04

    // Options / Policy / Telemetry
    /// Raw sysop-0x21 value. Real B810i firmware uses the OEM dim scale
    /// (position 1–10 ↔ raw [1,2,5,7,9,11,15,25,40,59]); default 15 = position 7/10.
    public var dimmingLevel: UInt8 = 15
    public var nightMode: Bool = false
    public var nextUniqueLUNID: UInt16 = 1
    public var yellowThresholdPercent: UInt8 = 0x19 // 25% free (or 85% used in newer UI)
    public var redThresholdPercent: UInt8 = 0x19
    public var realtimeDataCheck: Bool = true
    public var scrubType: UInt8 = 0
    public var scrubParam: UInt32 = 0
    public var spinDownMinutes: UInt16 = 30
    public var dualDiskRedundancy: Bool = false

    // Status & Fault Injection
    public var statusFlags: UInt32 = 0
    public var relayoutCount: UInt32 = 0
    public var diskPackStatus: UInt32 = 0
    public var blinkCount: Int = 0
    public var inStandby: Bool = false

    // iSCSI Security / Admin
    public var chapEnabled: Bool = false
    public var chapSecret: String = ""
    public var iscsiAdminUser: String = ""
    public var iscsiAdminPassword: String = ""

    // Event log (0x80 ESAEventMessages)
    public var eventLog: [SimEventEntry] = []
    public var nextEventID: UInt32 = 1

    // Active iSCSI 3260 initiator sessions per LUN — transient runtime state
    public var activeInitiators: [UInt8: [SimInitiatorSession]] = [:]

    enum CodingKeys: String, CodingKey {
        case serial, model, firmwareVersion, name, time, gmtOffsetMinutes, bootDate, uptimeBaseSeconds
        case localIPs, subnetMask, gateway, mtu, maxSlotCount, maxLUNCount, maxLUNSize
        case bays, volumes, infoFlags
        case dimmingLevel, nightMode, nextUniqueLUNID
        case yellowThresholdPercent, redThresholdPercent, realtimeDataCheck, scrubType, scrubParam
        case spinDownMinutes, dualDiskRedundancy
        case statusFlags, relayoutCount, diskPackStatus, blinkCount, inStandby
        case chapEnabled, chapSecret, iscsiAdminUser, iscsiAdminPassword
        case eventLog, nextEventID
    }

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
                uniqueID: 1000,
                name: "Volume0",
                maxCapacityBytes: 71_600_000_000_000,
                usedCapacityBytes: 30_000_000_000_000
            )
        ]
    }

    /// Clearly distinct simulator identity & storage layout for live Dashboard
    /// testing alongside a real B810i — different serial, name, 4x 4 TB
    /// SIMDISKs (bays 4..7 empty), and two unmistakably named volumes.
    public static func simulatorPreset(
        serial: String = "DRB810E01C00001",
        name: String = "DroboSim"
    ) -> SimDeviceState {
        var s = SimDeviceState()
        s.serial = serial
        s.name = name
        s.bootDate = Date()
        s.uptimeBaseSeconds = 0
        s.maxLUNSize = 16_000_000_000_000 // 16 TB
        s.dimmingLevel = 7
        s.yellowThresholdPercent = 85
        s.redThresholdPercent = 95
        s.dualDiskRedundancy = true
        s.bays = (0..<8).map { i in
            if i < 4 {
                return BayState(
                    present: true,
                    model: "SIMDISK-4TB",
                    serial: "SIM\(String(format: "%06d", i))",
                    firmwareRevision: "SIM1",
                    capacityBytes: 4_000_000_000_000,
                    statusByte: 0x03,
                    temperatureC: 31 + i
                )
            }
            return BayState(
                present: false,
                model: "",
                serial: "",
                firmwareRevision: "",
                capacityBytes: 0,
                statusByte: 0x07,
                temperatureC: 0
            )
        }
        s.volumes = [
            VolumeState(
                lunID: 0,
                uniqueID: 1001,
                name: "SimVol-Alpha",
                maxCapacityBytes: 2_000_000_000_000,
                usedCapacityBytes: 400_000_000_000
            ),
            VolumeState(
                lunID: 1,
                uniqueID: 1002,
                name: "SimVol-Beta",
                maxCapacityBytes: 4_000_000_000_000,
                usedCapacityBytes: 1_200_000_000_000
            )
        ]
        s.nextUniqueLUNID = 1003
        s.recordEvent(type: 0x01, state: 0x00)
        s.recordEvent(type: 0x01, state: 0x01)
        s.recordEvent(type: 0x35, state: 0x00)
        return s
    }

    // MARK: Mutators (used by MODE SELECT / 0xea / Control API)

    @discardableResult
    public mutating func addVolume(
        lunID: UInt8,
        name: String,
        maxCapacityBytes: UInt64,
        uniqueID: UInt16? = nil,
        usedCapacityBytes: UInt64 = 0
    ) -> Bool {
        if let idx = volumes.firstIndex(where: { $0.lunID == lunID }) {
            volumes[idx].maxCapacityBytes = maxCapacityBytes
            if !name.isEmpty { volumes[idx].name = name }
            recordEvent(type: 0x02, state: lunID)
            return true
        }
        let uid = uniqueID ?? nextUniqueLUNID
        if uid >= nextUniqueLUNID { nextUniqueLUNID = uid &+ 1 }
        volumes.append(VolumeState(
            lunID: lunID,
            uniqueID: uid,
            name: name,
            maxCapacityBytes: maxCapacityBytes,
            usedCapacityBytes: usedCapacityBytes
        ))
        volumes.sort { $0.lunID < $1.lunID }
        recordEvent(type: 0x01, state: lunID)
        return true
    }

    @discardableResult
    public mutating func deleteVolume(lunID: UInt8) -> Bool {
        let before = volumes.count
        volumes.removeAll { $0.lunID == lunID }
        if volumes.count != before {
            activeInitiators.removeValue(forKey: lunID)
            recordEvent(type: 0x03, state: lunID)
            return true
        }
        return false
    }

    @discardableResult
    public mutating func renameVolume(lunID: UInt8, name: String) -> Bool {
        let trimmed = name.trimmingCharacters(in: .whitespacesAndNewlines)
        guard !trimmed.isEmpty,
              let idx = volumes.firstIndex(where: { $0.lunID == lunID }) else { return false }
        volumes[idx].name = trimmed
        recordEvent(type: 0x04, state: lunID)
        return true
    }

    @discardableResult
    public mutating func setVolumeMapping(lunID: UInt8, uniqueID: UInt16, name: String) -> Bool {
        guard let idx = volumes.firstIndex(where: { $0.lunID == lunID }) else { return false }
        if uniqueID > 0 { volumes[idx].uniqueID = uniqueID }
        let trimmed = name.trimmingCharacters(in: .whitespacesAndNewlines)
        if !trimmed.isEmpty { volumes[idx].name = trimmed }
        return true
    }

    public mutating func setDimming(_ level: UInt8) {
        self.dimmingLevel = level
        recordEvent(type: 0x05, state: level)
    }

    public mutating func setNightMode(_ on: Bool) { self.nightMode = on }

    public mutating func recordEvent(type: UInt8 = 0x01, state: UInt8 = 0x00) {
        let id = nextEventID
        nextEventID &+= 1
        eventLog.append(SimEventEntry(type: type, eventID: id, state: state))
        if eventLog.count > 64 {
            eventLog.removeFirst(eventLog.count - 64)
        }
    }

    // MARK: Persistence

    public func save(to url: URL) throws {
        let encoder = JSONEncoder()
        encoder.outputFormatting = [.prettyPrinted, .sortedKeys]
        encoder.dateEncodingStrategy = .iso8601
        let data = try encoder.encode(self)
        try FileManager.default.createDirectory(
            at: url.deletingLastPathComponent(),
            withIntermediateDirectories: true
        )
        try data.write(to: url, options: .atomic)
    }

    public static func load(from url: URL) throws -> SimDeviceState {
        let data = try Data(contentsOf: url)
        let decoder = JSONDecoder()
        decoder.dateDecodingStrategy = .iso8601
        return try decoder.decode(SimDeviceState.self, from: data)
    }
}
