//
//  SimDeviceState.swift
//  GortSimKit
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
/// inside the simulated B810i chassis.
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
    /// Maps to `GortLEDState.fromSlotStatusByte` in the codec.
    /// 0x03 = green, 0x04 = yellow/green rebuilding, 0x05 = yellow, 0x06 = red/failed, 0x07 = empty.
    public var statusByte: UInt8
    /// Reported drive temperature in degrees Celsius.
    public var temperatureC: Int
    /// Accumulated media / I/O error count reported in `0x35` and `0x03`.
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
    /// 0-based SCSI LUN identifier (`0..<maxLUNCount`, up to 255).
    public var lunID: UInt8
    /// Monotonically allocated 16-bit unique LUN ID returned by sysop `0x20` (`getNextUniqueLUNID`).
    public var uniqueID: UInt16
    /// Human-readable volume label (encoded as UTF-16BE for HFS+ or UTF-16LE otherwise in `0x83`).
    public var name: String
    /// Thin-provisioned virtual maximum capacity in bytes.
    public var maxCapacityBytes: UInt64
    /// Allocated / written bytes reported in `0x83` and `0x02 ESACapacityInfo`.
    public var usedCapacityBytes: UInt64
    /// When `true`, enforces single-initiator access (`0x0b ESASetSingleInitiator`).
    public var singleInitiator: Bool
    /// Raw BE32 `mPartitionFormat` emitted at `+0x119..+0x11c` of `0x83 getLUNsInfoEx2`.
    public var partitionFormat: UInt32

    enum CodingKeys: String, CodingKey {
        case lunID, uniqueID, name, maxCapacityBytes, usedCapacityBytes, singleInitiator, partitionFormat
    }

    public init(
        lunID: UInt8,
        uniqueID: UInt16? = nil,
        name: String,
        maxCapacityBytes: UInt64,
        usedCapacityBytes: UInt64 = 0,
        singleInitiator: Bool = true,
        partitionFormat: UInt32 = ESALUNFormat.ntfs.rawFirmwareCode
    ) {
        self.lunID = lunID
        self.uniqueID = uniqueID ?? UInt16(truncatingIfNeeded: 1000 + Int(lunID))
        self.name = name
        self.maxCapacityBytes = maxCapacityBytes
        self.usedCapacityBytes = usedCapacityBytes
        self.singleInitiator = singleInitiator
        self.partitionFormat = partitionFormat
    }

    public init(from decoder: Decoder) throws {
        let c = try decoder.container(keyedBy: CodingKeys.self)
        lunID = try c.decode(UInt8.self, forKey: .lunID)
        uniqueID = try c.decode(UInt16.self, forKey: .uniqueID)
        name = try c.decode(String.self, forKey: .name)
        maxCapacityBytes = try c.decode(UInt64.self, forKey: .maxCapacityBytes)
        usedCapacityBytes = try c.decode(UInt64.self, forKey: .usedCapacityBytes)
        singleInitiator = try c.decode(Bool.self, forKey: .singleInitiator)
        partitionFormat = try c.decodeIfPresent(UInt32.self, forKey: .partitionFormat) ?? ESALUNFormat.ntfs.rawFirmwareCode
    }

    public func encode(to encoder: Encoder) throws {
        var c = encoder.container(keyedBy: CodingKeys.self)
        try c.encode(lunID, forKey: .lunID)
        try c.encode(uniqueID, forKey: .uniqueID)
        try c.encode(name, forKey: .name)
        try c.encode(maxCapacityBytes, forKey: .maxCapacityBytes)
        try c.encode(usedCapacityBytes, forKey: .usedCapacityBytes)
        try c.encode(singleInitiator, forKey: .singleInitiator)
        try c.encode(partitionFormat, forKey: .partitionFormat)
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

public struct SimNetworkPort: Equatable, Sendable, Codable {
    public var ipAddress: String
    public var subnetMask: String
    public var gateway: String
    public var mtu: UInt16
    public var label: String

    public init(
        ipAddress: String = "0.0.0.0",
        subnetMask: String = "255.255.255.0",
        gateway: String = "0.0.0.0",
        mtu: UInt16 = 1500,
        label: String = ""
    ) {
        self.ipAddress = ipAddress
        self.subnetMask = subnetMask
        self.gateway = gateway
        self.mtu = mtu
        self.label = label
    }
}

public struct SimDeviceState: Equatable, Sendable, Codable {

    // Identity
    public var serial: String = "DRA184801C00172"
    public var model: String = "B810i"
    public var firmwareVersion: String = "2.0.1"
    public var name: String = "B810i"
    public var time: Date = Date(timeIntervalSince1970: 1_700_000_000)
    public var gmtOffsetMinutes: Int = 0
    public var bootDate: Date? = nil
    public var uptimeBaseSeconds: UInt32 = 59_331

    // Topology — per-port configs (2 physical Ethernet ports on B810i).
    // `init()` keeps 192.168.2.3/.4 strictly for live-capture unit test parity;
    // `simulatorPreset()` & `factoryReset()` use isolated RFC1918 test-net IPs.
    public var networkPorts: [SimNetworkPort] = [
        SimNetworkPort(ipAddress: "192.168.2.3", subnetMask: "255.255.255.0", gateway: "192.168.2.1", mtu: 1500, label: "iSCSI Port 1"),
        SimNetworkPort(ipAddress: "192.168.2.4", subnetMask: "255.255.255.0", gateway: "192.168.2.1", mtu: 1500, label: "iSCSI Port 2")
    ]
    public var localIPs: [String] {
        get { networkPorts.map(\.ipAddress) }
        set {
            for idx in 0..<2 {
                let ip = idx < newValue.count ? newValue[idx] : "0.0.0.0"
                if idx < networkPorts.count {
                    networkPorts[idx].ipAddress = ip
                } else {
                    networkPorts.append(SimNetworkPort(ipAddress: ip, subnetMask: "255.255.255.0", gateway: idx == 0 ? "192.168.10.1" : "0.0.0.0", mtu: 1500, label: "iSCSI Port \(idx + 1)"))
                }
            }
        }
    }
    public var subnetMask: String {
        get { networkPorts.first(where: { !$0.ipAddress.isEmpty && $0.ipAddress != "0.0.0.0" })?.subnetMask ?? networkPorts.first?.subnetMask ?? "255.255.255.0" }
        set { for idx in networkPorts.indices { networkPorts[idx].subnetMask = newValue } }
    }
    public var gateway: String {
        get { networkPorts.first(where: { !$0.ipAddress.isEmpty && $0.ipAddress != "0.0.0.0" })?.gateway ?? networkPorts.first?.gateway ?? "0.0.0.0" }
        set { if !networkPorts.isEmpty { networkPorts[0].gateway = newValue } }
    }
    public var mtu: UInt16 {
        get { networkPorts.first(where: { !$0.ipAddress.isEmpty && $0.ipAddress != "0.0.0.0" })?.mtu ?? networkPorts.first?.mtu ?? 1500 }
        set { for idx in networkPorts.indices { networkPorts[idx].mtu = newValue } }
    }
    public var maxSlotCount: Int = 8          // physical bays
    public var maxLUNCount: Int = 256         // SystemManager+0x1c4 = 0x100 (wire [6] = 0x00)
    public var maxLUNSize: UInt64 = 71_600_000_000_000 // 71.6 TB

    // Storage
    public var bays: [BayState]
    public var volumes: [VolumeState]
    public var diskPackFormatted: Bool = true

    // Discovery info-packet flag word (BE32 at wire offset 0x10d)
    public var infoFlags: UInt32 = 0x04

    // Options / Policy / Telemetry
    /// Raw sysop-0x21 value. Real B810i firmware uses the OEM dim scale
    /// (position 1–10 ↔ raw [1,2,5,7,9,11,15,25,40,59]), clamped <= 0x3c (60).
    public var dimmingLevel: UInt8 = 15
    public var nightMode: Bool = false
    public var nextUniqueLUNID: UInt16 = 1
    public var yellowThresholdPercent: UInt8 = 85
    public var redThresholdPercent: UInt8 = 95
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
    public var powerOffArmed: Bool = false

    // iSCSI Security / Admin
    public var chapEnabled: Bool = false
    public var chapSecret: String = ""
    public var perLunChapSecrets: [UInt8: String] = [:]
    public var iscsiAdminUser: String = ""
    public var iscsiAdminPassword: String = ""

    // Event log (0xea 0x22)
    public var eventLog: [SimEventEntry] = []
    public var nextEventID: UInt32 = 1

    // Transient runtime state (not persisted)
    public var activeInitiators: [UInt8: [SimInitiatorSession]] = [:]
    public var rebootCount: UInt64 = 0

    enum CodingKeys: String, CodingKey {
        case serial, model, firmwareVersion, name, time, gmtOffsetMinutes, bootDate, uptimeBaseSeconds
        case networkPorts, localIPs, subnetMask, gateway, mtu, maxSlotCount, maxLUNCount, maxLUNSize
        case bays, volumes, diskPackFormatted, infoFlags
        case dimmingLevel, nightMode, nextUniqueLUNID
        case yellowThresholdPercent, redThresholdPercent, realtimeDataCheck, scrubType, scrubParam
        case spinDownMinutes, dualDiskRedundancy
        case statusFlags, relayoutCount, diskPackStatus, blinkCount, inStandby, powerOffArmed
        case chapEnabled, chapSecret, perLunChapSecrets, iscsiAdminUser, iscsiAdminPassword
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

    public init(from decoder: Decoder) throws {
        let c = try decoder.container(keyedBy: CodingKeys.self)
        let def = SimDeviceState()
        serial = try c.decodeIfPresent(String.self, forKey: .serial) ?? def.serial
        model = try c.decodeIfPresent(String.self, forKey: .model) ?? def.model
        firmwareVersion = try c.decodeIfPresent(String.self, forKey: .firmwareVersion) ?? def.firmwareVersion
        name = try c.decodeIfPresent(String.self, forKey: .name) ?? def.name
        time = try c.decodeIfPresent(Date.self, forKey: .time) ?? def.time
        gmtOffsetMinutes = try c.decodeIfPresent(Int.self, forKey: .gmtOffsetMinutes) ?? def.gmtOffsetMinutes
        bootDate = try c.decodeIfPresent(Date?.self, forKey: .bootDate) ?? def.bootDate
        uptimeBaseSeconds = try c.decodeIfPresent(UInt32.self, forKey: .uptimeBaseSeconds) ?? def.uptimeBaseSeconds
        if let decodedPorts = try c.decodeIfPresent([SimNetworkPort].self, forKey: .networkPorts), !decodedPorts.isEmpty {
            var ports = Array(decodedPorts.prefix(2))
            while ports.count < 2 {
                ports.append(SimNetworkPort(ipAddress: "0.0.0.0", subnetMask: "0.0.0.0", gateway: "0.0.0.0", mtu: 0, label: ""))
            }
            networkPorts = ports
        } else {
            let legacyIPs = try c.decodeIfPresent([String].self, forKey: .localIPs) ?? def.localIPs
            let legacyMask = try c.decodeIfPresent(String.self, forKey: .subnetMask) ?? def.subnetMask
            let legacyGW = try c.decodeIfPresent(String.self, forKey: .gateway) ?? def.gateway
            let legacyMTU = try c.decodeIfPresent(UInt16.self, forKey: .mtu) ?? def.mtu
            networkPorts = (0..<2).map { idx in
                let ip = idx < legacyIPs.count ? legacyIPs[idx] : "0.0.0.0"
                let active = !ip.isEmpty && ip != "0.0.0.0"
                return SimNetworkPort(
                    ipAddress: ip,
                    subnetMask: active ? legacyMask : "0.0.0.0",
                    gateway: active && idx == 0 ? legacyGW : "0.0.0.0",
                    mtu: active ? legacyMTU : 0,
                    label: active ? "iSCSI Port \(idx + 1)" : ""
                )
            }
        }
        maxSlotCount = try c.decodeIfPresent(Int.self, forKey: .maxSlotCount) ?? def.maxSlotCount
        maxLUNCount = try c.decodeIfPresent(Int.self, forKey: .maxLUNCount) ?? def.maxLUNCount
        maxLUNSize = try c.decodeIfPresent(UInt64.self, forKey: .maxLUNSize) ?? def.maxLUNSize
        bays = try c.decodeIfPresent([BayState].self, forKey: .bays) ?? def.bays
        volumes = try c.decodeIfPresent([VolumeState].self, forKey: .volumes) ?? def.volumes
        diskPackFormatted = try c.decodeIfPresent(Bool.self, forKey: .diskPackFormatted) ?? def.diskPackFormatted
        infoFlags = try c.decodeIfPresent(UInt32.self, forKey: .infoFlags) ?? def.infoFlags
        dimmingLevel = try c.decodeIfPresent(UInt8.self, forKey: .dimmingLevel) ?? def.dimmingLevel
        nightMode = try c.decodeIfPresent(Bool.self, forKey: .nightMode) ?? def.nightMode
        nextUniqueLUNID = try c.decodeIfPresent(UInt16.self, forKey: .nextUniqueLUNID) ?? def.nextUniqueLUNID
        yellowThresholdPercent = try c.decodeIfPresent(UInt8.self, forKey: .yellowThresholdPercent) ?? def.yellowThresholdPercent
        redThresholdPercent = try c.decodeIfPresent(UInt8.self, forKey: .redThresholdPercent) ?? def.redThresholdPercent
        realtimeDataCheck = try c.decodeIfPresent(Bool.self, forKey: .realtimeDataCheck) ?? def.realtimeDataCheck
        scrubType = try c.decodeIfPresent(UInt8.self, forKey: .scrubType) ?? def.scrubType
        scrubParam = try c.decodeIfPresent(UInt32.self, forKey: .scrubParam) ?? def.scrubParam
        spinDownMinutes = try c.decodeIfPresent(UInt16.self, forKey: .spinDownMinutes) ?? def.spinDownMinutes
        dualDiskRedundancy = try c.decodeIfPresent(Bool.self, forKey: .dualDiskRedundancy) ?? def.dualDiskRedundancy
        statusFlags = try c.decodeIfPresent(UInt32.self, forKey: .statusFlags) ?? def.statusFlags
        relayoutCount = try c.decodeIfPresent(UInt32.self, forKey: .relayoutCount) ?? def.relayoutCount
        diskPackStatus = try c.decodeIfPresent(UInt32.self, forKey: .diskPackStatus) ?? def.diskPackStatus
        blinkCount = try c.decodeIfPresent(Int.self, forKey: .blinkCount) ?? def.blinkCount
        inStandby = try c.decodeIfPresent(Bool.self, forKey: .inStandby) ?? def.inStandby
        powerOffArmed = try c.decodeIfPresent(Bool.self, forKey: .powerOffArmed) ?? def.powerOffArmed
        chapEnabled = try c.decodeIfPresent(Bool.self, forKey: .chapEnabled) ?? def.chapEnabled
        chapSecret = try c.decodeIfPresent(String.self, forKey: .chapSecret) ?? def.chapSecret
        perLunChapSecrets = try c.decodeIfPresent([UInt8: String].self, forKey: .perLunChapSecrets) ?? def.perLunChapSecrets
        iscsiAdminUser = try c.decodeIfPresent(String.self, forKey: .iscsiAdminUser) ?? def.iscsiAdminUser
        iscsiAdminPassword = try c.decodeIfPresent(String.self, forKey: .iscsiAdminPassword) ?? def.iscsiAdminPassword
        eventLog = try c.decodeIfPresent([SimEventEntry].self, forKey: .eventLog) ?? def.eventLog
        nextEventID = try c.decodeIfPresent(UInt32.self, forKey: .nextEventID) ?? def.nextEventID
    }

    public func encode(to encoder: Encoder) throws {
        var c = encoder.container(keyedBy: CodingKeys.self)
        try c.encode(serial, forKey: .serial)
        try c.encode(model, forKey: .model)
        try c.encode(firmwareVersion, forKey: .firmwareVersion)
        try c.encode(name, forKey: .name)
        try c.encode(time, forKey: .time)
        try c.encode(gmtOffsetMinutes, forKey: .gmtOffsetMinutes)
        try c.encodeIfPresent(bootDate, forKey: .bootDate)
        try c.encode(uptimeBaseSeconds, forKey: .uptimeBaseSeconds)
        try c.encode(networkPorts, forKey: .networkPorts)
        try c.encode(localIPs, forKey: .localIPs)
        try c.encode(subnetMask, forKey: .subnetMask)
        try c.encode(gateway, forKey: .gateway)
        try c.encode(mtu, forKey: .mtu)
        try c.encode(maxSlotCount, forKey: .maxSlotCount)
        try c.encode(maxLUNCount, forKey: .maxLUNCount)
        try c.encode(maxLUNSize, forKey: .maxLUNSize)
        try c.encode(bays, forKey: .bays)
        try c.encode(volumes, forKey: .volumes)
        try c.encode(diskPackFormatted, forKey: .diskPackFormatted)
        try c.encode(infoFlags, forKey: .infoFlags)
        try c.encode(dimmingLevel, forKey: .dimmingLevel)
        try c.encode(nightMode, forKey: .nightMode)
        try c.encode(nextUniqueLUNID, forKey: .nextUniqueLUNID)
        try c.encode(yellowThresholdPercent, forKey: .yellowThresholdPercent)
        try c.encode(redThresholdPercent, forKey: .redThresholdPercent)
        try c.encode(realtimeDataCheck, forKey: .realtimeDataCheck)
        try c.encode(scrubType, forKey: .scrubType)
        try c.encode(scrubParam, forKey: .scrubParam)
        try c.encode(spinDownMinutes, forKey: .spinDownMinutes)
        try c.encode(dualDiskRedundancy, forKey: .dualDiskRedundancy)
        try c.encode(statusFlags, forKey: .statusFlags)
        try c.encode(relayoutCount, forKey: .relayoutCount)
        try c.encode(diskPackStatus, forKey: .diskPackStatus)
        try c.encode(blinkCount, forKey: .blinkCount)
        try c.encode(inStandby, forKey: .inStandby)
        try c.encode(powerOffArmed, forKey: .powerOffArmed)
        try c.encode(chapEnabled, forKey: .chapEnabled)
        try c.encode(chapSecret, forKey: .chapSecret)
        try c.encode(perLunChapSecrets, forKey: .perLunChapSecrets)
        try c.encode(iscsiAdminUser, forKey: .iscsiAdminUser)
        try c.encode(iscsiAdminPassword, forKey: .iscsiAdminPassword)
        try c.encode(eventLog, forKey: .eventLog)
        try c.encode(nextEventID, forKey: .nextEventID)
    }

    /// Clearly distinct simulator identity & storage layout for live Dashboard
    /// testing alongside a real B810i — different serial, name, 4x 4 TB
    /// SIMDISKs (bays 4..7 empty), and two unmistakably named volumes.
    public static func simulatorPreset(
        serial: String = "DRB810E01C00001",
        name: String = "GortSim"
    ) -> SimDeviceState {
        var s = SimDeviceState()
        s.serial = serial
        s.name = name
        s.networkPorts = [
            SimNetworkPort(ipAddress: "192.168.10.42", subnetMask: "255.255.255.0", gateway: "192.168.10.1", mtu: 1500, label: "iSCSI Port 1"),
            SimNetworkPort(ipAddress: "192.168.11.42", subnetMask: "255.255.255.0", gateway: "0.0.0.0", mtu: 1500, label: "iSCSI Port 2")
        ]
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
                usedCapacityBytes: 400_000_000_000,
                partitionFormat: ESALUNFormat.hfsPlus.rawFirmwareCode
            ),
            VolumeState(
                lunID: 1,
                uniqueID: 1002,
                name: "SimVol-Beta",
                maxCapacityBytes: 4_000_000_000_000,
                usedCapacityBytes: 1_200_000_000_000,
                partitionFormat: ESALUNFormat.ntfs.rawFirmwareCode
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
        usedCapacityBytes: UInt64 = 0,
        singleInitiator: Bool = true,
        partitionFormat: UInt32 = ESALUNFormat.ntfs.rawFirmwareCode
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
            usedCapacityBytes: usedCapacityBytes,
            singleInitiator: singleInitiator,
            partitionFormat: partitionFormat
        ))
        volumes.sort { $0.lunID < $1.lunID }
        diskPackFormatted = true
        recordEvent(type: 0x01, state: lunID)
        return true
    }

    @discardableResult
    public mutating func deleteVolume(lunID: UInt8) -> Bool {
        let before = volumes.count
        volumes.removeAll { $0.lunID == lunID }
        if volumes.count != before {
            activeInitiators.removeValue(forKey: lunID)
            perLunChapSecrets.removeValue(forKey: lunID)
            chapEnabled = !perLunChapSecrets.isEmpty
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
        self.dimmingLevel = min(0x3c, level)
        recordEvent(type: 0x05, state: self.dimmingLevel)
    }

    public mutating func setNightMode(_ on: Bool) { self.nightMode = on }

    /// Firmware `0xea 0x02` (`cleardiskArray` -> `ClearDiskReboot`): deletes FlashConfigData,
    /// clears all LUNs and host config, leaves an unformatted disk pack, and reboots.
    public mutating func factoryReset() {
        name = "B810i"
        gmtOffsetMinutes = 0
        bootDate = Date()
        uptimeBaseSeconds = 0
        networkPorts = [
            SimNetworkPort(ipAddress: "192.168.10.42", subnetMask: "255.255.255.0", gateway: "192.168.10.1", mtu: 1500, label: "iSCSI Port 1"),
            SimNetworkPort(ipAddress: "192.168.11.42", subnetMask: "255.255.255.0", gateway: "0.0.0.0", mtu: 1500, label: "iSCSI Port 2")
        ]
        volumes.removeAll()
        activeInitiators.removeAll()
        diskPackFormatted = false
        nextUniqueLUNID = 1
        dimmingLevel = 15
        nightMode = false
        yellowThresholdPercent = 85
        redThresholdPercent = 95
        realtimeDataCheck = true
        scrubType = 0
        scrubParam = 0
        spinDownMinutes = 30
        dualDiskRedundancy = false
        statusFlags = 0
        relayoutCount = 0
        diskPackStatus = 0
        inStandby = false
        powerOffArmed = false
        chapEnabled = false
        chapSecret = ""
        perLunChapSecrets.removeAll()
        iscsiAdminUser = ""
        iscsiAdminPassword = ""
        eventLog.removeAll()
        nextEventID = 1
        for i in bays.indices {
            bays[i].statusByte = bays[i].present ? 0x03 : 0x07
            bays[i].errorCount = 0
        }
        rebootCount &+= 1
    }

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
