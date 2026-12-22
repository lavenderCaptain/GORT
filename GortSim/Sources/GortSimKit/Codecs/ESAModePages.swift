//
//  ESAModePages.swift
//  GortKit (GortSim mirror)
//
//  Byte-exact codecs for ESA 0x7a mode pages, VPD pages, and 0xea sysops,
//  verified directly against Ghidra decompilation of DDService64d (v3.6.1).
//
//  NOTE(GortSim): this file is a verbatim mirror of
//  GortControl/GortKit/ESAModePages.swift so the simulator package builds
//  standalone. Keep the two in lockstep if either changes.
//

import Foundation

// MARK: - Sub-page Identifiers & Sysop Opcodes

public enum ESASubPage: UInt8, CaseIterable, Sendable {
    case configurationInfo = 0x01
    case capacityInfo      = 0x02
    case slotInfo          = 0x03
    case lunInfo           = 0x04
    case systemSettings    = 0x05
    case protocolVersion   = 0x06
    case lunInfo2          = 0x07
    case firmwareInfo      = 0x08
    case statusInfo        = 0x09
    case setCHAP           = 0x0a
    case setSingleInitiator = 0x0b
    case setUsedCapacity   = 0x0c
    case setLUNName        = 0x0d
    case snapshotInfo      = 0x10
    case diskPackInfo      = 0x11
    case deviceInquiryOrAdmin = 0x12
    case iscsiAdminAlt     = 0x14
    case lunMappingInfo    = 0x15
    case options           = 0x30
    case options2          = 0x31
    case networkInterfaces = 0x32
    case systemInfo        = 0x33
    case systemPerformance = 0x34
    case slotInfo2         = 0x35
    case powerSupply       = 0x36
    case fanInfo           = 0x37
    case controllerCard    = 0x38
    case expanderInfo      = 0x39
    case batteryInfo       = 0x3a
    case eventLogOrSerial  = 0x80
    case kernelInterface   = 0x82
}

/// Vendor-specific 0xea system operation opcodes (CDB[3]).
/// Grounded in DDService64d (`ESASCSISession::*` / `ESAMPDevice::*`) and VxWorks
/// `processESAManagementCommand`.
public enum ESASysOp: UInt8, Sendable {
    case formatESA             = 0x02 // DESTRUCTIVE — never exposed without explicit unlock + double confirmation
    case restartESA            = 0x03 // Soft restart of the controller
    case uploadDiagnostics     = 0x04 // Diagnostics catalog (cdb[9]=0xff) & per-file download
    case identifyESA           = 0x06 // Blink front-panel LEDs
    case lockedDiags           = 0x07 // Locked diagnostics dump (DO_ESA_LOCKEDDIAGS)
    case setCapacityLEDs       = 0x08 // Override front-panel blue LED bar count
    case setFlashOrDemoConfig  = 0x09 // Flash / demo mode configuration
    case runESACommand         = 0x0a // Diagnostic / shell command passthrough
    case setUsedCapacity       = 0x0b // Push OS-reported used bytes per LUN
    case oldFormatFAT32        = 0x0c // Legacy FAT32 partition format
    case standbyESA            = 0x0d // Graceful standby / spin-down
    case formatStatusQuery     = 0x0e // Poll async format completion (0 = done, 0x10 = busy)
    case resizeLUNs            = 0x0f // DESTRUCTIVE global LUN repartition: 4-byte BE32 Data-Out = new uniform LUN size (TiB). OEM fires it only inside eCmdFormatLUN, immediately followed by RemoveAllLUNs + reformat — every LUN is deleted and rebuilt, so data does not survive. Not exposed in the UI.
    case partitionFormatESA    = 0x10 // Partition + format + label LUN
    case createLUN             = 0x12 // Provision new LUN: [be64 cap, lunID, 0, be16 uniqueID]
    case deleteLUN             = 0x13 // De-provision LUN:  [be16 uniqueID, lunID, 0]
    case powerOffESA           = 0x17 // Full controller power off
    case setDimLevel           = 0x18 // Set front-panel LED brightness (1..10)
    case getNextUniqueLUNID    = 0x20 // Allocate next monotonically increasing unique LUN ID
    case getDimLevel           = 0x21 // Read front-panel LED brightness (BE16)
    case userEventLog          = 0x22 // Stream user event log
    case revertFirmware        = 0x80 // Revert to backup firmware bank
    case getLUNsInfoEx2        = 0x83 // Paged extended LUN table + active iSCSI initiators
    case getLunInitiatorExtra  = 0x84 // Extra initiator metadata per LUN
}

// MARK: - Decoded Domain Models

public struct ESAProtocolVersionPage: Equatable, Sendable {
    public let major: UInt8
    public let minor: UInt8

    public init(major: UInt8, minor: UInt8) {
        self.major = major
        self.minor = minor
    }
}

public struct ESAConfigurationPage: Equatable, Sendable {
    public let maxSlotCount: UInt8
    public let maxLUNCount: UInt8
    /// Wire byte `[6]` uses `0x00` to represent 256 (`0x100` in FW `SystemManager+0x1c4`).
    public var effectiveMaxLUNCount: Int { maxLUNCount == 0 ? 256 : Int(maxLUNCount) }
    public let maxLUNSize: UInt64
    public let demoMode: UInt32
    public let scaleFactor: UInt32
    public let readOnlyMode: UInt32

    public init(
        maxSlotCount: UInt8,
        maxLUNCount: UInt8,
        maxLUNSize: UInt64,
        demoMode: UInt32 = 0,
        scaleFactor: UInt32 = 1,
        readOnlyMode: UInt32 = 0
    ) {
        self.maxSlotCount = maxSlotCount
        self.maxLUNCount = maxLUNCount
        self.maxLUNSize = maxLUNSize
        self.demoMode = demoMode
        self.scaleFactor = scaleFactor
        self.readOnlyMode = readOnlyMode
    }
}

public struct ESACapacityPage: Equatable, Sendable {
    public let freeProtected: UInt64
    public let usedProtected: UInt64
    public let totalProtected: UInt64
    public let totalUnprotected: UInt64
    public let freePT: UInt64?
    public let usedPT: UInt64?
    public let totalPT: UInt64?

    public init(
        freeProtected: UInt64,
        usedProtected: UInt64,
        totalProtected: UInt64,
        totalUnprotected: UInt64,
        freePT: UInt64? = nil,
        usedPT: UInt64? = nil,
        totalPT: UInt64? = nil
    ) {
        self.freeProtected = freeProtected
        self.usedProtected = usedProtected
        self.totalProtected = totalProtected
        self.totalUnprotected = totalUnprotected
        self.freePT = freePT
        self.usedPT = usedPT
        self.totalPT = totalPT
    }

    public var usedFraction: Double {
        guard totalProtected > 0 else { return 0 }
        return min(1.0, max(0.0, Double(usedProtected) / Double(totalProtected)))
    }
}

/// Exact LED color semantics from SetStatusColor @ 0x100280ca8 & SlotStatusPriority @ 0x1002ea7d4.
public enum GortLEDState: String, Equatable, Sendable, CaseIterable {
    case empty = "Empty"
    case green = "Healthy"
    case yellow = "Attention"
    case yellowGreenFlash = "Rebuilding"
    case red = "Critical"
    case redFlash = "Drive Failed"
    case gray = "Inactive"

    /// Decodes the slot status nibble from ESASlotInfo / ESASlotInfo2.
    public static func fromSlotStatusByte(_ raw: UInt8) -> GortLEDState {
        switch raw & 0x0F {
        case 0x00: return .gray
        case 0x01: return .red
        case 0x02: return .yellow
        case 0x03: return .green
        case 0x04: return .yellowGreenFlash
        case 0x05: return .redFlash
        case 0x06: return .redFlash
        case 0x07: return .empty
        default:   return .empty
        }
    }
}

public enum GortHealthSeverity: Int, Comparable, Sendable {
    case healthy = 0
    case rebuilding = 1
    case warning = 2
    case critical = 3

    public static func < (lhs: GortHealthSeverity, rhs: GortHealthSeverity) -> Bool {
        lhs.rawValue < rhs.rawValue
    }
}

/// Bitflags decoded from SetStatusColor @ 0x100280ca8 & ESAStatusInfo::parse @ 0x10009be82.
public struct ESAStatusFlags: OptionSet, Equatable, Sendable {
    public let rawValue: UInt32
    public init(rawValue: UInt32) { self.rawValue = rawValue }

    public static let redCapacityExceeded    = ESAStatusFlags(rawValue: 1 << 1)   // 0x00000002
    public static let yellowCapacityExceeded = ESAStatusFlags(rawValue: 1 << 2)   // 0x00000004
    public static let noDisks                = ESAStatusFlags(rawValue: 1 << 3)   // 0x00000008
    public static let badDisk                = ESAStatusFlags(rawValue: 1 << 4)   // 0x00000010 (flashing red)
    public static let tooManyMissingDisks    = ESAStatusFlags(rawValue: 1 << 5)   // 0x00000020
    public static let noRedundancy           = ESAStatusFlags(rawValue: 1 << 6)   // 0x00000040
    public static let systemFull             = ESAStatusFlags(rawValue: 1 << 8)   // 0x00000100
    public static let relayoutInProgress     = ESAStatusFlags(rawValue: 1 << 9)   // 0x00000200 (flash yellow/green)
    public static let formatInProgress       = ESAStatusFlags(rawValue: 1 << 11)  // 0x00000800
    public static let mismatchedDisks        = ESAStatusFlags(rawValue: 1 << 12)  // 0x00001000
    public static let unknownDiskPackVersion = ESAStatusFlags(rawValue: 1 << 18)  // 0x00040000
    public static let yellowProtectedLow     = ESAStatusFlags(rawValue: 1 << 20)  // 0x00100000
    public static let dualDiskUpgrade        = ESAStatusFlags(rawValue: 1 << 21)  // 0x00200000
}

public struct ESAStatusPage: Equatable, Sendable {
    public let statusFlags: ESAStatusFlags
    public let relayoutCount: UInt32
    public let diskPackStatus: UInt32
    public let extraStatus0: UInt32
    public let extraStatus1: UInt32

    public init(
        statusFlags: ESAStatusFlags,
        relayoutCount: UInt32 = 0,
        diskPackStatus: UInt32 = 0,
        extraStatus0: UInt32 = 0,
        extraStatus1: UInt32 = 0
    ) {
        self.statusFlags = statusFlags
        self.relayoutCount = relayoutCount
        self.diskPackStatus = diskPackStatus
        self.extraStatus0 = extraStatus0
        self.extraStatus1 = extraStatus1
    }

    /// Mirrors SetStatusColor @ 0x100280ca8.
    public var overallLED: GortLEDState {
        let r = statusFlags.rawValue
        if (r & 0x10) != 0 { return .redFlash }
        if (r & 0x0102) != 0 { return .red }
        if (r & 0x10c41828) != 0 { return .red }
        if (r & 0x0200) != 0 { return .yellowGreenFlash }
        if (r & 0x00300004) != 0 { return .yellow }
        if (r & 0x0040) != 0 { return .yellow }
        return .green
    }

    public var severity: GortHealthSeverity {
        switch overallLED {
        case .red, .redFlash: return .critical
        case .yellow: return .warning
        case .yellowGreenFlash: return .rebuilding
        case .green, .empty, .gray: return .healthy
        }
    }

    public var summaryMessage: String {
        if statusFlags.contains(.badDisk) {
            return "Drive failure detected — replace the bay flashing red."
        }
        if statusFlags.contains(.tooManyMissingDisks) {
            return "Multiple drives removed — re-insert removed drives."
        }
        if statusFlags.contains(.mismatchedDisks) {
            return "Mismatched disk pack detected."
        }
        if statusFlags.contains(.systemFull) || statusFlags.contains(.redCapacityExceeded) {
            return "Critically low on free capacity — add or upsize a drive."
        }
        if statusFlags.contains(.noDisks) {
            return "No drives detected."
        }
        if statusFlags.contains(.relayoutInProgress) {
            return "Data protection rebuild in progress — do not remove drives."
        }
        if statusFlags.contains(.yellowCapacityExceeded) || statusFlags.contains(.yellowProtectedLow) {
            return "Running low on usable space."
        }
        if statusFlags.contains(.noRedundancy) {
            return "Single-drive mode — add a second drive to enable redundancy."
        }
        return "Healthy — data is protected."
    }
}

public struct ESADriveBay: Identifiable, Equatable, Sendable {
    public enum DiskKind: UInt8, Sendable {
        case unknown = 0
        case hdd = 1
        case ssd = 2

        public var label: String {
            switch self {
            case .hdd: return "HDD"
            case .ssd: return "SSD"
            case .unknown: return "Drive"
            }
        }
    }

    public var id: Int { Int(slotID) }
    public let slotID: UInt8
    public let rawStatus: UInt8
    public let led: GortLEDState
    public let errorCount: UInt16
    public let diskState: UInt32
    public let diskKind: DiskKind
    public let temperatureCelsius: UInt8
    public let lifeRemainingPercent: UInt8
    public let rotationalSpeedCode: UInt8
    public let manufacturer: String
    public let model: String
    public let firmwareRevision: String
    public let serialNumber: String
    public let physicalCapacity: UInt64
    public let managedCapacity: UInt64

    public var isPopulated: Bool {
        physicalCapacity > 0 || (rawStatus & 0x0F) != 0x07
    }

    /// Capacity to use for pool/display math. The physical-capacity field is the
    /// authoritative raw size, but some firmware paths legitimately leave it at
    /// zero on a populated bay while reporting the managed capacity — falling
    /// back keeps the pool-by-drives equation alive instead of showing "0 B raw".
    public var effectiveCapacity: UInt64 {
        physicalCapacity > 0 ? physicalCapacity : managedCapacity
    }

    /// Human-readable spindle speed, exactly as the OEM Dashboard renders it
    /// (`DDUtils::GetDriveRotationalSpeed` in OEM Dashboard): the wire
    /// code is multiplied by 200 (`imull $0xc8`), so the live B810i's code 36
    /// is a 7200 RPM drive — NOT 3600. Code 0 is reported as "Unknown" and
    /// code 1 (SSDs / non-rotating media) as "Non-rotating".
    public var rotationalSpeedText: String {
        switch rotationalSpeedCode {
        case 0:
            return "Unknown"
        case 1:
            return "Non-rotating"
        default:
            return "\(Int(rotationalSpeedCode) * 200) RPM"
        }
    }

    public init(
        slotID: UInt8,
        rawStatus: UInt8,
        errorCount: UInt16 = 0,
        diskState: UInt32 = 0,
        diskKind: DiskKind = .hdd,
        temperatureCelsius: UInt8 = 0,
        lifeRemainingPercent: UInt8 = 100,
        rotationalSpeedCode: UInt8 = 0,
        manufacturer: String = "",
        model: String = "",
        firmwareRevision: String = "",
        serialNumber: String = "",
        physicalCapacity: UInt64 = 0,
        managedCapacity: UInt64 = 0
    ) {
        self.slotID = slotID
        self.rawStatus = rawStatus
        self.led = GortLEDState.fromSlotStatusByte(rawStatus)
        self.errorCount = errorCount
        self.diskState = diskState
        self.diskKind = diskKind
        self.temperatureCelsius = temperatureCelsius
        self.lifeRemainingPercent = lifeRemainingPercent
        self.rotationalSpeedCode = rotationalSpeedCode
        self.manufacturer = manufacturer
        self.model = model
        self.firmwareRevision = firmwareRevision
        self.serialNumber = serialNumber
        self.physicalCapacity = physicalCapacity
        self.managedCapacity = managedCapacity
    }
}

/// 0x33 ESASystemInfo (parse @ 0x10009c07e): three BE32 values at offsets 8/12/16.
/// Semantics are pinned by DDService64d's diagnostics formatter
/// `ESADevice::GetSysInfo` (@ 0x10007b5fc), which exports exactly two XML
/// nodes from this page: `<UpTime>` (wire +8) and `<Temperature>` (wire +12).
/// The third BE32 (wire +16) is never exported by any OEM tool and reads 0
/// on fw 2.0.1 — retained here for wire fidelity, hidden in the UI.
public struct ESASystemInfoPage: Equatable, Sendable {
    /// [8..11] BE32 — controller uptime in seconds since last boot.
    public let uptimeSeconds: UInt32
    /// [12..15] BE32 — controller temperature in °C (OEM `<Temperature>` node;
    /// live: 35 on both units Nov 2026, 38 on 192.168.2.3 a month later).
    public let counter2: UInt32
    /// [16..19] BE32 — unexported by OEM tooling; 0 on fw 2.0.1 live captures.
    public let counter3: UInt32

    /// Temperature in °C (alias of `counter2`, OEM `<Temperature>` node).
    public var temperatureCelsius: UInt32 { counter2 }

    public init(uptimeSeconds: UInt32, counter2: UInt32, counter3: UInt32) {
        self.uptimeSeconds = uptimeSeconds
        self.counter2 = counter2
        self.counter3 = counter3
    }
}

/// 0x34 ESASystemPerformance (parse @ 0x10009c182).
///
/// Wire layout pinned by the decompiled parse:
///   [0..1]   0x7a / 0x34
///   [6..7]   BE16 metric count — when > 1 the extended value below is populated
///   [8..23]  16-byte metric payload blob
///   [0x18..0x1b] BE32 extended value (only meaningful when the count is > 1)
///
/// The firmware's `generate()` is a stub (returns DRIError 3), so this page is
/// device-served, read-only; the client only parses. Semantics are pinned by
/// DDService64d's diagnostics formatter `ESADevice::GetPerformance`
/// (@ 0x10007b82a; identical in `ESAMPDevice::GetPerformance`), which exports
/// four XML nodes from this page. The 16-byte payload is four BE32s (the OEM
/// parse byte-swaps each BE32 in place via pshufb mask
/// [3,2,1,0, 7,6,5,4, 11,10,9,8, 15,14,13,12]):
///   wire +8  `<Iops>`           -> `iops`
///   wire +12 `<ReadThroughout>` -> `readThroughput`
///   wire +16 `<WriteThroughout>` -> `writeThroughput`
///   wire +20 (struct +0x16) — never exported by OEM tooling; the idle live
///            value 0x23000000 sits here. Retained in `rawMetrics`, hidden.
///   wire +24 `<TierIOps>`       -> `tierIops` (= `extendedValue`, SSD tier ops)
/// Live idle values are all zero for the four exported fields. Units are as
/// reported by the firmware (OEM XML carries no unit scaling either).
public struct ESASystemPerformancePage: Equatable, Sendable {
    /// BE16 at [6..7]. Live firmware writes bytes 02 00, which the OEM BE
    /// parser (and this codec) reads as 512; also gates `extendedValue`.
    public let metricCount: UInt16
    /// The raw 16-byte metric payload at [8..23] (four BE32s; see above).
    public let rawMetrics: [UInt8]
    /// BE32 at [0x18..0x1b] — SSD tier IOPS (`<TierIOps>`); populated only
    /// when `metricCount > 1`, else 0.
    public let extendedValue: UInt32

    /// IOPS `<Iops>` — BE32 at wire +8 (rawMetrics[0..3]).
    public var iops: UInt32 { Self.be32(rawMetrics, 0) }
    /// Read throughput `<ReadThroughout>` — BE32 at wire +12 (rawMetrics[4..7]),
    /// in firmware-reported units.
    public var readThroughput: UInt32 { Self.be32(rawMetrics, 4) }
    /// Write throughput `<WriteThroughout>` — BE32 at wire +16 (rawMetrics[8..11]),
    /// in firmware-reported units.
    public var writeThroughput: UInt32 { Self.be32(rawMetrics, 8) }
    /// Tier IOPS `<TierIOps>` — the extended BE32 at wire +24.
    public var tierIops: UInt32 { extendedValue }

    private static func be32(_ bytes: [UInt8], _ offset: Int) -> UInt32 {
        guard bytes.count >= offset + 4 else { return 0 }
        return UInt32(bytes[offset]) << 24 | UInt32(bytes[offset + 1]) << 16
            | UInt32(bytes[offset + 2]) << 8 | UInt32(bytes[offset + 3])
    }

    public init(metricCount: UInt16, rawMetrics: [UInt8], extendedValue: UInt32) {
        self.metricCount = metricCount
        self.rawMetrics = rawMetrics
        self.extendedValue = extendedValue
    }

    /// First 8 bytes of the metric blob as a BE64. Legacy view kept for
    /// gortctl/raw diagnostics; prefer the named BE32 fields above
    /// (`iops`/`readThroughput`) — this spans two unrelated BE32 counters.
    public var leadingUInt64: UInt64? {
        rawMetrics.count >= 8 ? rawMetrics.prefix(8).reduce(UInt64(0)) { ($0 << 8) | UInt64($1) } : nil
    }

    /// Second 8 bytes of the metric blob as a BE64. Legacy view; prefer
    /// `writeThroughput`/`tierIops`. (Idle live value 0x0000000023000000 comes
    /// from the unexported BE32 at wire +20 plus writeThroughput = 0.)
    public var trailingUInt64: UInt64? {
        rawMetrics.count >= 16 ? rawMetrics.suffix(8).reduce(UInt64(0)) { ($0 << 8) | UInt64($1) } : nil
    }
}

/// One record inside a 0x80 ESAEventMessages page.
///
/// Record layout (ESAEventMessage::generate @ 0x1000a0bfe, ESAStateChange @ 0x1000a0cf2):
///   [0]   record size - 1 (6 for a StateChange record, i.e. 7 bytes total)
///   [1]   record type — 0x01 = StateChange (the only type the DDService64d parser accepts)
///   [2..5] BE32 event/message ID
///   [6]   state-change byte (StateChange records only)
public struct ESAEventLogEntry: Identifiable, Equatable, Sendable {
    /// Position in the page (0-based), used as a stable identity.
    public let index: Int
    /// record[0] = size - 1 as served on the wire.
    public let recordSizeMinusOne: UInt8
    /// record[1]; `0x01` for a StateChange record.
    public let type: UInt8
    /// record[2..5] BE32 event/message ID.
    public let eventID: UInt32
    /// record[6] — present only on StateChange records (type 0x01, size >= 7).
    public let state: UInt8?

    public init(index: Int, recordSizeMinusOne: UInt8, type: UInt8, eventID: UInt32, state: UInt8?) {
        self.index = index
        self.recordSizeMinusOne = recordSizeMinusOne
        self.type = type
        self.eventID = eventID
        self.state = state
    }

    public var id: Int { index }

    /// Byte size of this record as served on the wire.
    public var byteSize: Int { Int(recordSizeMinusOne) + 1 }

    public var isStateChange: Bool { type == 0x01 }
}

/// 0x80 ESAEventMessages page (parse @ 0x1000a0ea2, generate @ 0x1000a1020).
///
///   [0..1]   0x7a / 0x80
///   [2..3]   BE16 = total page size - 4 (the parser adds 4 back to get the record area end)
///   [4..5]   BE16 message index/sequence field
///   [6..]    concatenated event records
public struct ESAEventLogPage: Equatable, Sendable {
    public let messageIndex: UInt16
    /// Declared total page size from the [2..3] length field (+ 4).
    public let declaredPageBytes: UInt16
    public let entries: [ESAEventLogEntry]

    public init(messageIndex: UInt16, declaredPageBytes: UInt16, entries: [ESAEventLogEntry]) {
        self.messageIndex = messageIndex
        self.declaredPageBytes = declaredPageBytes
        self.entries = entries
    }

    /// Entries of type 0x01 (StateChange) — the only kind DDService64d accepts.
    public var stateChanges: [ESAEventLogEntry] {
        entries.filter { $0.isStateChange }
    }
}

public struct ESASystemSettingsPage: Equatable, Sendable {
    public let deviceTimestamp: UInt32
    public let gmtOffsetMinutes: Int16
    public let name: String

    public init(deviceTimestamp: UInt32, gmtOffsetMinutes: Int16, name: String) {
        self.deviceTimestamp = deviceTimestamp
        self.gmtOffsetMinutes = gmtOffsetMinutes
        self.name = name
    }
}

public struct ESAFirmwarePage: Equatable, Sendable {
    public let major: UInt8
    public let minor: UInt8
    public let buildNumber: UInt32
    public let releaseDate: String
    public let architecture: String
    public let versionString: String
    public let featureFlags: UInt32
    public let extraFeatures: UInt32

    public init(
        major: UInt8,
        minor: UInt8,
        buildNumber: UInt32,
        releaseDate: String,
        architecture: String,
        versionString: String,
        featureFlags: UInt32 = 0,
        extraFeatures: UInt32 = 0
    ) {
        self.major = major
        self.minor = minor
        self.buildNumber = buildNumber
        self.releaseDate = releaseDate
        self.architecture = architecture
        self.versionString = versionString
        self.featureFlags = featureFlags
        self.extraFeatures = extraFeatures
    }

    public var displayVersion: String {
        versionString.isEmpty ? "\(major).\(minor).\(buildNumber)" : versionString
    }
}

public struct ESAOptionsPage: Equatable, Sendable {
    public let yellowThresholdWhole: UInt8
    public let yellowThresholdHundredths: UInt8
    public let redThresholdWhole: UInt8
    public let redThresholdHundredths: UInt8
    public let useUnprotectedCapacity: Bool
    public let realtimeDataCheck: Bool
    public let backgroundScrubType: UInt8
    public let backgroundScrubParam: UInt32

    public var yellowThresholdPercent: Double {
        Double(yellowThresholdWhole) + Double(yellowThresholdHundredths) / 100.0
    }

    public var redThresholdPercent: Double {
        Double(redThresholdWhole) + Double(redThresholdHundredths) / 100.0
    }

    public init(
        yellowThresholdWhole: UInt8 = 85,
        yellowThresholdHundredths: UInt8 = 0,
        redThresholdWhole: UInt8 = 95,
        redThresholdHundredths: UInt8 = 0,
        useUnprotectedCapacity: Bool = false,
        realtimeDataCheck: Bool = true,
        backgroundScrubType: UInt8 = 0,
        backgroundScrubParam: UInt32 = 0
    ) {
        self.yellowThresholdWhole = yellowThresholdWhole
        self.yellowThresholdHundredths = yellowThresholdHundredths
        self.redThresholdWhole = redThresholdWhole
        self.redThresholdHundredths = redThresholdHundredths
        self.useUnprotectedCapacity = useUnprotectedCapacity
        self.realtimeDataCheck = realtimeDataCheck
        self.backgroundScrubType = backgroundScrubType
        self.backgroundScrubParam = backgroundScrubParam
    }
}

public struct ESAOptions2Page: Equatable, Sendable {
    public let featureStatesMask: UInt64
    public let spinDownDelayMinutes: UInt16
    public let port1IPAddress: String
    public let port1SubnetMask: String
    public let port1Gateway: String
    public let port1MTU: UInt16
    public let port2IPAddress: String
    public let port2SubnetMask: String
    public let port2Gateway: String
    public let port2MTU: UInt16

    /// Dual-disk redundancy is **bit 0** of the FeatureStates mask.
    /// Verified against `GeneralSettingsPresenter::GetUpdatedXml` in the OEM
    /// Dashboard, which ORs the DualRedundancy checkbox into the mask with
    /// `orl $0x1` / `andl $-0x2` (SpinDown checkbox is bit 1, `orl $0x2`).
    /// Live B810i firmware confirms: mask 0x17 with dual-disk enabled.
    public var dualDiskRedundancy: Bool {
        (featureStatesMask & 0x1) != 0
    }

    public init(
        featureStatesMask: UInt64 = 0,
        spinDownDelayMinutes: UInt16 = 0,
        port1IPAddress: String = "0.0.0.0",
        port1SubnetMask: String = "255.255.255.0",
        port1Gateway: String = "0.0.0.0",
        port1MTU: UInt16 = 1500,
        port2IPAddress: String = "0.0.0.0",
        port2SubnetMask: String = "255.255.255.0",
        port2Gateway: String = "0.0.0.0",
        port2MTU: UInt16 = 1500
    ) {
        self.featureStatesMask = featureStatesMask
        self.spinDownDelayMinutes = spinDownDelayMinutes
        self.port1IPAddress = port1IPAddress
        self.port1SubnetMask = port1SubnetMask
        self.port1Gateway = port1Gateway
        self.port1MTU = port1MTU
        self.port2IPAddress = port2IPAddress
        self.port2SubnetMask = port2SubnetMask
        self.port2Gateway = port2Gateway
        self.port2MTU = port2MTU
    }
}

/// OEM bezel-dimming scale. Sysop 0x21 (getDimLevel/setDimLevel) does NOT use
/// a 1–10 value on B810i firmware: the Dashboard's `kDimmingInfo` table
/// (static data in GeneralSettingsPresenter.cpp, verified by disassembly)
/// maps its 10 tick positions to non-linear raw values:
///
///   position:  1  2  3  4  5  6  7  8  9  10
///   raw:       1  2  5  7  9 11 15 25 40 59
///
/// A B810i with the bezel at position 7 reports raw 15, which is why a naive
/// 1–10 clamp showed "10".
public enum ESADimScale {
    /// Raw sysop-0x21 values for slider positions 1…10 (index 0 = position 1).
    public static let rawForPosition: [UInt16] = [1, 2, 5, 7, 9, 11, 15, 25, 40, 59]

    /// Raw value to send to the device for a 1…10 slider position.
    public static func raw(forPosition position: UInt16) -> UInt16 {
        let i = min(rawForPosition.count - 1, max(0, Int(position) - 1))
        return rawForPosition[i]
    }

    /// Slider position (1…10) nearest to an arbitrary raw device value.
    public static func position(forRaw raw: UInt16) -> UInt16 {
        var bestIndex = 0
        var bestDelta = rawForPosition[0] > raw ? rawForPosition[0] - raw : raw - rawForPosition[0]
        for (i, r) in rawForPosition.enumerated() where i > 0 {
            let d = r > raw ? r - raw : raw - r
            if d < bestDelta { bestDelta = d; bestIndex = i }
        }
        return UInt16(bestIndex + 1)
    }
}

/// Filesystem / partition format bitmask reported by B810i fw 2.0.1 in
/// `0xea 0x83 getLUNsInfoEx2` at record offset `+0x119..+0x11c` (BE32
/// `mPartitionFormat`). Determines whether `+0x86` is populated and which
/// UTF-16 byte order fw 2.0.1 + DDService64d use for the volume name.
public enum ESALUNFormat: Equatable, Hashable, Sendable {
    case fat32
    case unformatted
    case ntfs
    case hfsPlus
    case ext2
    case multiVolume
    case unrecognized
    case coreStorage
    case unknown(UInt32)

    public init(rawFirmwareCode: UInt32) {
        switch rawFirmwareCode {
        case 0x0000_0000: self = .fat32
        case 0x0000_0001: self = .unformatted
        case 0x0000_0002: self = .ntfs
        case 0x0000_0004: self = .hfsPlus
        case 0x0000_0008: self = .ext2
        case 0x0000_0010: self = .multiVolume
        case 0x0000_0040: self = .unrecognized
        case 0x0300_0000: self = .coreStorage
        default:          self = .unknown(rawFirmwareCode)
        }
    }

    public var rawFirmwareCode: UInt32 {
        switch self {
        case .fat32:             return 0x0000_0000
        case .unformatted:       return 0x0000_0001
        case .ntfs:              return 0x0000_0002
        case .hfsPlus:           return 0x0000_0004
        case .ext2:              return 0x0000_0008
        case .multiVolume:       return 0x0000_0010
        case .unrecognized:      return 0x0000_0040
        case .coreStorage:       return 0x0300_0000
        case .unknown(let code): return code
        }
    }

    public var displayName: String {
        switch self {
        case .fat32:             return "FAT32"
        case .unformatted:       return "Unformatted"
        case .ntfs:              return "NTFS"
        case .hfsPlus:           return "HFS+"
        case .ext2:              return "Ext2"
        case .multiVolume:       return "Multi-Volume"
        case .unrecognized:      return "Unrecognized"
        case .coreStorage:       return "CoreStorage"
        case .unknown(let code): return String(format: "Unknown (0x%08x)", code)
        }
    }

    /// True only for HFS+ (`0x04`), which firmware (`GetHfsPlusVolName`) and
    /// `DDService64d` (`rolw $8`) encode/decode as big-endian UTF-16. All other
    /// named formats use little-endian UTF-16.
    public var usesUTF16BEName: Bool {
        self == .hfsPlus
    }

    /// True when firmware preserves a volume name in `+0x86..<+0x106`.
    /// Unformatted, Multi-Volume, Unrecognized (APFS/exFAT/ext4), and CoreStorage
    /// LUNs always leave `+0x86` zeroed.
    public var exposesVolumeName: Bool {
        switch self {
        case .fat32, .ntfs, .hfsPlus, .ext2:
            return true
        case .unformatted, .multiVolume, .unrecognized, .coreStorage, .unknown:
            return false
        }
    }
}

/// On-device volume initialization options implemented by B810i fw 2.0.1.
/// (`0xea 0x12` provisions an unformatted LUN; `0xea 0x10` formats only FAT32 on-device.)
public enum ESACreationFormat: String, CaseIterable, Identifiable, Sendable {
    case unformatted
    case fat32

    public var id: String { rawValue }

    public var displayName: String {
        switch self {
        case .unformatted: return "Unformatted (Format in Host OS)"
        case .fat32:       return "FAT32 (Format on Drobo)"
        }
    }
}

public struct ESALUNVolume: Identifiable, Equatable, Sendable {
    public var id: Int { Int(lunID) }
    public let lunID: UInt8
    /// Overlaid with sysop 0x83 (getLUNsInfoEx2) data when the 0x04 mode page omits it.
    public var uniqueID: UInt16
    /// Overlaid with sysop 0x83 (getLUNsInfoEx2) data when the 0x04 mode page omits it.
    public var maxCapacityBytes: UInt64
    public let usedCapacityBytes: UInt64
    public let partitionScheme: UInt8
    public let partitionCount: UInt8
    public let formatType: UInt8
    /// Raw BE32 `mPartitionFormat` from `0xea 0x83 getLUNsInfoEx2` (`+0x119..+0x11c`).
    public let partitionFormatRaw: UInt32
    public var partitionFormat: ESALUNFormat { ESALUNFormat(rawFirmwareCode: partitionFormatRaw) }
    public var name: String
    public var iSCSITargetName: String
    public var connectedInitiators: [String]
    public var chapEnabled: Bool

    /// When `true`, the volume is restricted to a single iSCSI initiator (the safe B810i
    /// default). When `false`, the volume is exposed to a clustered / multi-host array.
    /// Decoded from the 0x0b ESASetSingleInitiator mode page.
    public var singleInitiator: Bool

    public init(
        lunID: UInt8,
        uniqueID: UInt16 = 0,
        maxCapacityBytes: UInt64,
        usedCapacityBytes: UInt64 = 0,
        partitionScheme: UInt8 = 2,
        partitionCount: UInt8 = 1,
        formatType: UInt8 = 0x80,
        partitionFormatRaw: UInt32 = ESALUNFormat.unrecognized.rawFirmwareCode,
        name: String = "",
        iSCSITargetName: String = "",
        connectedInitiators: [String] = [],
        chapEnabled: Bool = false,
        singleInitiator: Bool = true
    ) {
        self.lunID = lunID
        self.uniqueID = uniqueID
        self.maxCapacityBytes = maxCapacityBytes
        self.usedCapacityBytes = usedCapacityBytes
        self.partitionScheme = partitionScheme
        self.partitionCount = partitionCount
        self.formatType = formatType
        self.partitionFormatRaw = partitionFormatRaw
        self.name = name
        self.iSCSITargetName = iSCSITargetName
        self.connectedInitiators = connectedInitiators
        self.chapEnabled = chapEnabled
        self.singleInitiator = singleInitiator
    }
}

public struct ESANetworkInterfaceInfo: Identifiable, Equatable, Sendable {
    public let id: Int
    public let ipAddress: String
    public let subnetMask: String
    public let gateway: String
    public let mtu: UInt32
    public let macOrName: String

    public init(
        id: Int,
        ipAddress: String,
        subnetMask: String,
        gateway: String = "0.0.0.0",
        mtu: UInt32 = 1500,
        macOrName: String = ""
    ) {
        self.id = id
        self.ipAddress = ipAddress
        self.subnetMask = subnetMask
        self.gateway = gateway
        self.mtu = mtu
        self.macOrName = macOrName
    }
}

public struct UsedCapacityEntry: Equatable, Sendable {
    public let lunID: UInt8
    public let uniqueID: UInt16
    public let usedBytes: UInt64

    public init(lunID: UInt8, uniqueID: UInt16, usedBytes: UInt64) {
        self.lunID = lunID
        self.uniqueID = uniqueID
        self.usedBytes = usedBytes
    }
}

// MARK: - Byte-Exact Parsers & Generators

public enum ESAModePageCodec {

    /// Strips the 8-byte SCSI MODE SENSE(10) parameter header if present so all parsers
    /// operate on `[0] == 0x7a` (or `0x3a`), `[1] == subPage`.
    public static func extractModePageSlice(_ raw: Data) -> Data {
        guard raw.count >= 2 else { return raw }
        let b0 = raw[raw.startIndex]
        if (b0 & 0x3F) == 0x3A {
            return raw
        }
        if raw.count >= 10 {
            let b8 = raw[raw.startIndex + 8]
            if (b8 & 0x3F) == 0x3A {
                return raw.subdata(in: (raw.startIndex + 8)..<raw.endIndex)
            }
        }
        return raw
    }

    private static func validateHeader(
        _ b: UnsafeBufferPointer<UInt8>,
        expectedSubPage: UInt8,
        minLength: Int,
        context: String
    ) throws {
        guard b.count >= minLength else {
            throw ESAError.truncatedData(expected: minLength, actual: b.count, context: context)
        }
        guard (b[0] & 0x3F) == 0x3A && b[1] == expectedSubPage else {
            throw ESAError.invalidHeader(pageCode: b[0], subPage: b[1], expectedSubPage: expectedSubPage)
        }
    }

    // MARK: 0x06 ESAProtocolVersion (parse @ 0x10009b76c)

    public static func parseProtocolVersion(_ raw: Data) throws -> ESAProtocolVersionPage {
        let page = extractModePageSlice(raw)
        return try page.withUnsafeBytes { rawBuf in
            let b = rawBuf.bindMemory(to: UInt8.self)
            try validateHeader(b, expectedSubPage: 0x06, minLength: 6, context: "ESAProtocolVersion")
            return ESAProtocolVersionPage(major: b[4], minor: b[5])
        }
    }

    // MARK: 0x01 ESAConfigurationInfo (parse @ 0x10009bc4c)

    public static func parseConfigurationInfo(_ raw: Data) throws -> ESAConfigurationPage {
        let page = extractModePageSlice(raw)
        return try page.withUnsafeBytes { rawBuf in
            let b = rawBuf.bindMemory(to: UInt8.self)
            try validateHeader(b, expectedSubPage: 0x01, minLength: 0x0f, context: "ESAConfigurationInfo")
            let demo = b.count >= 0x14 ? Wire.be32(b, 0x10) : 0
            let scale = b.count >= 0x18 ? Wire.be32(b, 0x14) : 1
            let ro = b.count >= 0x1c ? Wire.be32(b, 0x18) : 0
            return ESAConfigurationPage(
                maxSlotCount: b[4],
                maxLUNCount: b[6],
                maxLUNSize: Wire.be64(b, 7),
                demoMode: demo,
                scaleFactor: scale,
                readOnlyMode: ro
            )
        }
    }

    // MARK: 0x02 ESACapacityInfo / ESACapacityInfoPT (parse @ 0x10009c8e6 / 0x10009caf4)

    public static func parseCapacityInfo(_ raw: Data) throws -> ESACapacityPage {
        let page = extractModePageSlice(raw)
        return try page.withUnsafeBytes { rawBuf in
            let b = rawBuf.bindMemory(to: UInt8.self)
            try validateHeader(b, expectedSubPage: 0x02, minLength: 0x24, context: "ESACapacityInfo")
            let freeProt = Wire.be64(b, 0x04)
            let usedProt = Wire.be64(b, 0x0c)
            let totalProt = Wire.be64(b, 0x14)
            let totalUnprot = Wire.be64(b, 0x1c)
            if b.count >= 0x3c {
                return ESACapacityPage(
                    freeProtected: freeProt,
                    usedProtected: usedProt,
                    totalProtected: totalProt,
                    totalUnprotected: totalUnprot,
                    freePT: Wire.be64(b, 0x24),
                    usedPT: Wire.be64(b, 0x2c),
                    totalPT: Wire.be64(b, 0x34)
                )
            }
            return ESACapacityPage(
                freeProtected: freeProt,
                usedProtected: usedProt,
                totalProtected: totalProt,
                totalUnprotected: totalUnprot
            )
        }
    }

    // MARK: 0x09 ESAStatusInfo (parse @ 0x10009be82)

    public static func parseStatusInfo(_ raw: Data) throws -> ESAStatusPage {
        let page = extractModePageSlice(raw)
        return try page.withUnsafeBytes { rawBuf in
            let b = rawBuf.bindMemory(to: UInt8.self)
            try validateHeader(b, expectedSubPage: 0x09, minLength: 0x0c, context: "ESAStatusInfo")
            let status = Wire.be32(b, 0x04)
            let relayout = Wire.be32(b, 0x08)
            let diskPack = b.count >= 0x10 ? Wire.be32(b, 0x0c) : 0
            let extra0 = b.count >= 0x14 ? Wire.be32(b, 0x10) : 0
            let extra1 = b.count >= 0x18 ? Wire.be32(b, 0x14) : 0
            return ESAStatusPage(
                statusFlags: ESAStatusFlags(rawValue: status),
                relayoutCount: relayout,
                diskPackStatus: diskPack,
                extraStatus0: extra0,
                extraStatus1: extra1
            )
        }
    }

    // MARK: 0x05 ESASystemSettings (parse @ 0x10009b8ea, generate @ 0x10009baa0)

    public static func parseSystemSettings(_ raw: Data) throws -> ESASystemSettingsPage {
        let page = extractModePageSlice(raw)
        return try page.withUnsafeBytes { rawBuf in
            let b = rawBuf.bindMemory(to: UInt8.self)
            try validateHeader(b, expectedSubPage: 0x05, minLength: 0x2a, context: "ESASystemSettings")
            let ts = Wire.be32(b, 0x04)
            let gmt = Wire.be16Signed(b, 0x08)
            let name = Wire.cString(b, 0x0a, maxLength: 0x20)
            return ESASystemSettingsPage(deviceTimestamp: ts, gmtOffsetMinutes: gmt, name: name)
        }
    }

    public static func generateSystemSettings(
        timestamp: UInt32,
        gmtOffsetMinutes: Int16,
        name: String
    ) -> Data {
        let total = 0x2a
        var buf = [UInt8](repeating: 0, count: total)
        buf[0] = ESACDB.modePageCode
        buf[1] = ESASubPage.systemSettings.rawValue
        Wire.putBE16(&buf, 2, UInt16(total - 4))
        Wire.putBE32(&buf, 4, timestamp)
        Wire.putBE16(&buf, 8, UInt16(bitPattern: gmtOffsetMinutes))
        let utf8 = Array(name.utf8.prefix(0x1f))
        buf.replaceSubrange(10..<(10 + utf8.count), with: utf8)
        return Data(buf)
    }

    // MARK: 0x08 ESAFirmwareInfo (parse @ 0x10009f1a0)

    public static func parseFirmwareInfo(_ raw: Data) throws -> ESAFirmwarePage {
        let page = extractModePageSlice(raw)
        return try page.withUnsafeBytes { rawBuf in
            let b = rawBuf.bindMemory(to: UInt8.self)
            try validateHeader(b, expectedSubPage: 0x08, minLength: 0x2a, context: "ESAFirmwareInfo")
            let major = b[4]
            let minor = b[5]
            var build = UInt32(Wire.be16(b, 6))
            let releaseDate = Wire.cString(b, 10, maxLength: 0x20)
            let arch = b.count >= 0x3a ? Wire.cString(b, 0x2a, maxLength: 0x10) : ""
            let verStr = b.count > 0x3a ? Wire.cString(b, 0x3a, maxLength: min(0x80, b.count - 0x3a)) : ""

            var features: UInt32 = 0
            var extraFeat: UInt32 = 0
            if b.count >= 0xbe {
                features = Wire.be32(b, 0xba)
            }
            if b.count >= 0xd0 && (features & 0x8000_0000) != 0 {
                extraFeat = Wire.be32(b, 0xca)
                if (extraFeat & 0x0000_0100) != 0 && b.count >= 0xd2 {
                    build = Wire.be32(b, 0xce)
                }
            }
            return ESAFirmwarePage(
                major: major,
                minor: minor,
                buildNumber: build,
                releaseDate: releaseDate,
                architecture: arch,
                versionString: verStr,
                featureFlags: features,
                extraFeatures: extraFeat
            )
        }
    }

    // MARK: 0x03 ESASlotInfo (parse @ 0x10009cfb0 + ESASlotInfoStruct::parse @ 0x10009cce4)

    /// OEM record stride is 0x48, not 0x44: `ESASlotInfoStruct::calculateSize`
    /// in DDService64d lays out slotID @ +2, BE64 capacities @ +3/+0x0b, status
    /// @ +0x13, vendor @ +0x14 (0x20 bytes), model @ +0x34 (0x11 bytes of
    /// storage incl. the NUL terminator at +0x44), then padding to 0x48.
    /// Walking at 0x44 drifts by 4 bytes per record, so every bay after the
    /// first read garbage capacities/models. A buffer that exactly fits the
    /// legacy 0x44 layout (and cannot fit 0x48) still decodes via the fallback.
    public static func parseSlotInfo(_ raw: Data, recordStride: Int = 0x48) throws -> [ESADriveBay] {
        let page = extractModePageSlice(raw)
        return try page.withUnsafeBytes { rawBuf in
            let b = rawBuf.bindMemory(to: UInt8.self)
            try validateHeader(b, expectedSubPage: 0x03, minLength: 5, context: "ESASlotInfo")
            let count = Int(b[4])
            guard count > 0, b.count > 5 else { return [] }
            // Legacy exact-fit fallback: only when the page physically holds
            // `count` × 0x44 records but not `count` × 0x48 records.
            let stride: Int
            if recordStride == 0x48, b.count < 5 + count * 0x48, b.count >= 5 + count * 0x44 {
                stride = 0x44
            } else {
                stride = recordStride
            }
            var bays: [ESADriveBay] = []
            var offset = 5
            for _ in 0..<count {
                // Fields end at the model field (+0x34 + 0x10 chars = +0x44);
                // the trailing pad bytes of the final record may be absent.
                guard offset + 0x44 <= b.count else { break }
                let slotID = b[offset + 2]
                let physCap = Wire.be64(b, offset + 3)
                let mgdCap = Wire.be64(b, offset + 0x0b)
                let status = b[offset + 0x13]
                let vendor = Wire.cString(b, offset + 0x14, maxLength: 0x20)
                let model = Wire.cString(b, offset + 0x34, maxLength: 0x10)
                bays.append(ESADriveBay(
                    slotID: slotID,
                    rawStatus: status,
                    manufacturer: vendor,
                    model: model,
                    physicalCapacity: physCap,
                    managedCapacity: mgdCap
                ))
                offset += stride
            }
            return bays
        }
    }

    // MARK: 0x35 ESASlotInfo2 (parse @ 0x10009d8c4 + ESASlotInfoStruct2::parse @ 0x10009d534)

    public static func parseSlotInfo2(_ raw: Data) throws -> [ESADriveBay] {
        let page = extractModePageSlice(raw)
        return try page.withUnsafeBytes { rawBuf in
            let b = rawBuf.bindMemory(to: UInt8.self)
            try validateHeader(b, expectedSubPage: 0x35, minLength: 0x0c, context: "ESASlotInfo2")
            let count = Int(b[8])
            let stride = max(0x6c, Int(b[9]))
            guard count > 0, b.count >= 0x0c + 0x6c else { return [] }
            var bays: [ESADriveBay] = []
            var offset = 0x0c
            for _ in 0..<count {
                guard offset + 0x6c <= b.count else { break }
                let slotID = b[offset + 0]
                let status = b[offset + 1]
                let errCount = Wire.be16(b, offset + 2)
                let diskState = Wire.be32(b, offset + 4)
                let kind = ESADriveBay.DiskKind(rawValue: b[offset + 8]) ?? .unknown
                let temp = b[offset + 9]
                let life = b[offset + 10]
                let rpm = b[offset + 11]
                let vendorModel = Wire.cString(b, offset + 0x0c, maxLength: 0x2c)
                let fwRev = Wire.cString(b, offset + 0x38, maxLength: 0x0c)
                let serial = Wire.cString(b, offset + 0x44, maxLength: 0x18)
                let physCap = Wire.be64(b, offset + 0x5c)
                let mgdCap = Wire.be64(b, offset + 0x64)

                bays.append(ESADriveBay(
                    slotID: slotID,
                    rawStatus: status,
                    errorCount: errCount,
                    diskState: diskState,
                    diskKind: kind,
                    temperatureCelsius: temp,
                    lifeRemainingPercent: life,
                    rotationalSpeedCode: rpm,
                    manufacturer: vendorModel,
                    model: vendorModel,
                    firmwareRevision: fwRev,
                    serialNumber: serial,
                    physicalCapacity: physCap,
                    managedCapacity: mgdCap
                ))
                offset += stride
            }
            return bays
        }
    }

    // MARK: 0x33 ESASystemInfo (parse @ 0x10009c07e; calculateModePageSize @ 0x10009c164 = 0x18)
    //
    // The DDService64d parse checks its *buffer* size against 0x18, but the B810i firmware
    // serves the page at exactly getMaximumModePageSize (0x14, live capture 192.168.2.3/.4):
    //   7a 33 | 00 10 | 14 00 01 00 | 00 00 e7 c3 | 00 00 00 23 | 00 00 00 00
    // i.e. a 20-byte page: [4..5]=BE16 total size (0x14), [6]=0x01, three BE32 counters
    // at 8/12/16 (uptime ≈ 59,331 s on capture; counter2 = 35 on both live units).

    public static func parseSystemInfo(_ raw: Data) throws -> ESASystemInfoPage {
        let page = extractModePageSlice(raw)
        return try page.withUnsafeBytes { rawBuf in
            let b = rawBuf.bindMemory(to: UInt8.self)
            // B810i firmware serves 0x14 bytes; accept the full data extent.
            try validateHeader(b, expectedSubPage: 0x33, minLength: 0x14, context: "ESASystemInfo")
            return ESASystemInfoPage(
                uptimeSeconds: Wire.be32(b, 8),
                counter2: Wire.be32(b, 0x0c),
                counter3: Wire.be32(b, 0x10)
            )
        }
    }

    // MARK: 0x34 ESASystemPerformance (parse @ 0x10009c182; calculateModePageSize @ 0x10009c25c = 0x20)
    //
    // B810i firmware serves the page at exactly getMaximumModePageSize (0x1c, live capture):
    //   7a 34 | 00 18 | 1c 00 02 00 | 00 00 00 7f 00 00 00 00 00 00 00 07 23 | 00 00 00 05
    // [4]=0x1c total size, [6]=0x02 (two 64-bit metrics in the blob), [8..23] = two BE64
    // metrics, [0x18..0x1b] = BE32 extended value (gated by [6] > 1 in the decompiled parse).

    public static func parseSystemPerformance(_ raw: Data) throws -> ESASystemPerformancePage {
        let page = extractModePageSlice(raw)
        return try page.withUnsafeBytes { rawBuf in
            let b = rawBuf.bindMemory(to: UInt8.self)
            // B810i firmware serves 0x1c bytes; accept the full data extent.
            try validateHeader(b, expectedSubPage: 0x34, minLength: 0x1c, context: "ESASystemPerformance")
            let metricCount = Wire.be16(b, 6)
            // Firmware: if (count > 1) copy the BE32 at 0x18, else leave zero.
            let extendedValue = (metricCount > 1 && b.count >= 0x1c) ? Wire.be32(b, 0x18) : 0
            let blob = Array(b[8..<min(24, b.count)])
            return ESASystemPerformancePage(
                metricCount: metricCount,
                rawMetrics: blob,
                extendedValue: extendedValue
            )
        }
    }

    // MARK: 0x80 ESAEventMessages (parse @ 0x1000a0ea2, generate @ 0x1000a1020)

    public static func parseEventLog(_ raw: Data) throws -> ESAEventLogPage {
        let page = extractModePageSlice(raw)
        return try page.withUnsafeBytes { rawBuf in
            let b = rawBuf.bindMemory(to: UInt8.self)
            // Firmware check: param_3 < 6 → DRIError 0xd.
            guard b.count >= 6 else {
                throw ESAError.truncatedData(expected: 6, actual: b.count, context: "ESAEventMessages")
            }
            guard (b[0] & 0x3F) == 0x3A && b[1] == 0x80 else {
                throw ESAError.invalidHeader(pageCode: b[0], subPage: b[1], expectedSubPage: 0x80)
            }
            let declaredTotal = UInt16(Wire.be16(b, 2) &+ 4)
            let messageIndex = Wire.be16(b, 4)

            var entries: [ESAEventLogEntry] = []
            if b.count > 6 {
                // Firmware loop: offset starts at 6, advances by (record[0] + 1), and stops
                // when the offset reaches min(declaredTotal, param_3). Records with type !=
                // 0x01 are skipped by the DDService64d parser; we keep them for visibility.
                let upper = min(declaredTotal, UInt16(b.count))
                var offset = 6
                while UInt16(offset) < upper {
                    let size = Int(b[offset]) &+ 1
                    guard size > 0, offset + size <= b.count else { break }
                    let recordType = b[offset + 1]
                    let entryIndex = entries.count
                    let eventID: UInt32 = size >= 6 ? Wire.be32(b, offset + 2) : 0
                    let state: UInt8? = (recordType == 0x01 && size >= 7) ? b[offset + 6] : nil
                    entries.append(ESAEventLogEntry(
                        index: entryIndex,
                        recordSizeMinusOne: b[offset],
                        type: recordType,
                        eventID: eventID,
                        state: state
                    ))
                    offset += size
                }
            }
            return ESAEventLogPage(
                messageIndex: messageIndex,
                declaredPageBytes: declaredTotal,
                entries: entries
            )
        }
    }

    /// Byte-exact generator for the 0x80 ESAEventMessages page, mirroring
    /// ESAEventMessages::generate @ 0x1000a1020 + ESAStateChange::generate @ 0x1000a0cf2:
    /// zeroed page, [0]=0x7a, [1]=0x80, [2..3]=BE16(total-4), [4..5]=messageIndex,
    /// then 7-byte StateChange records [6, 0x01, BE32 eventID, state].
    public static func generateEventLog(entries: [ESAEventLogEntry], messageIndex: UInt16 = 0) -> Data {
        var out: [UInt8] = [0x7a, 0x80]
        // Reserve the two length bytes; patch after the records are laid out.
        out.append(contentsOf: [0x00, 0x00])
        out.append(contentsOf: [UInt8(messageIndex >> 8), UInt8(messageIndex & 0xFF)])
        for entry in entries {
            out.append(6)                            // size - 1
            out.append(0x01)                         // StateChange
            let id = entry.eventID
            out.append(contentsOf: [
                UInt8((id >> 24) & 0xFF),
                UInt8((id >> 16) & 0xFF),
                UInt8((id >> 8) & 0xFF),
                UInt8(id & 0xFF)
            ])
            out.append(entry.state ?? 0)
        }
        let totalMinus4 = out.count - 4
        out[2] = UInt8((totalMinus4 >> 8) & 0xFF)
        out[3] = UInt8(totalMinus4 & 0xFF)
        return Data(out)
    }

    // MARK: 0x04 / 0x07 ESALUNInfo & ESALUNInfo2 (parse @ 0x10009df6e / 0x10009e11c)

    public static func parseLUNInfo(_ raw: Data) throws -> [ESALUNVolume] {
        let page = extractModePageSlice(raw)
        return try page.withUnsafeBytes { rawBuf in
            let b = rawBuf.bindMemory(to: UInt8.self)
            guard b.count >= 5 else {
                throw ESAError.truncatedData(expected: 5, actual: b.count, context: "ESALUNInfo")
            }
            let subPage = b[1]
            guard (b[0] & 0x3F) == 0x3A && (subPage == 0x04 || subPage == 0x07) else {
                throw ESAError.invalidHeader(pageCode: b[0], subPage: subPage, expectedSubPage: 0x04)
            }
            // The device zero-pads the page to its full LUN slot capacity, and the
            // declared slot count (b[4]) can exceed the records physically present
            // (verified on live B810i: b[4]=0x0b but the page holds only 8 records).
            // Clamp to what fits, then drop unprovisioned (all-zero) slots below.
            let declaredCount = Int(b[4])
            let recordsPresent = (b.count - 5) / 0x13
            let count = min(declaredCount, recordsPresent)
            var luns: [ESALUNVolume] = []
            for i in 0..<count {
                let base = 5 + i * 0x13
                let lunID = b[base + 2]
                let maxCap = Wire.be64(b, base + 3)
                guard maxCap > 0 else { continue } // unprovisioned slot (zeros)
                if subPage == 0x07 {
                    let partScheme = b[base + 0x0b]
                    let partCount = b[base + 0x0c]
                    let fmtType = b[base + 0x0d]
                    let uniqueID = Wire.be16(b, base + 0x0e)
                    luns.append(ESALUNVolume(
                        lunID: lunID,
                        uniqueID: uniqueID,
                        maxCapacityBytes: maxCap,
                        partitionScheme: partScheme,
                        partitionCount: partCount,
                        formatType: fmtType
                    ))
                } else {
                    let usedCap = Wire.be64(b, base + 0x0b)
                    luns.append(ESALUNVolume(
                        lunID: lunID,
                        maxCapacityBytes: maxCap,
                        usedCapacityBytes: usedCap
                    ))
                }
            }
            return luns
        }
    }

    public static func generateLUNInfoRecord(lunID: UInt8, maxCapacity: UInt64, extra: UInt64) -> [UInt8] {
        var rec = [UInt8](repeating: 0, count: 0x13)
        rec[0] = 0x11
        rec[1] = 0x00
        rec[2] = lunID
        Wire.putBE64(&rec, 3, maxCapacity)
        Wire.putBE64(&rec, 0x0b, extra)
        return rec
    }

    public static func generateLUNInfoPage(records: [[UInt8]], subPage: UInt8 = 0x04) -> Data {
        let count = records.count
        var buf = [UInt8](repeating: 0, count: 5 + count * 0x13)
        buf[0] = ESACDB.modePageCode
        buf[1] = subPage
        Wire.putBE16(&buf, 2, UInt16(count * 0x13 + 1))
        buf[4] = UInt8(clamping: count)
        for (idx, rec) in records.enumerated() {
            let off = 5 + idx * 0x13
            buf.replaceSubrange(off..<(off + 0x13), with: rec.prefix(0x13))
        }
        return Data(buf)
    }

    // MARK: 0x30 ESAOptions (parse @ 0x10009f89e)

    public static func parseOptions(_ raw: Data) throws -> ESAOptionsPage {
        let page = extractModePageSlice(raw)
        return try page.withUnsafeBytes { rawBuf in
            let b = rawBuf.bindMemory(to: UInt8.self)
            try validateHeader(b, expectedSubPage: 0x30, minLength: 0x0d, context: "ESAOptions")
            let flags = b[6]
            return ESAOptionsPage(
                yellowThresholdWhole: b[4],
                yellowThresholdHundredths: b[0x0b],
                redThresholdWhole: b[5],
                redThresholdHundredths: b[0x0c],
                useUnprotectedCapacity: flags > 0x3f,
                realtimeDataCheck: (flags & 0x30) != 0,
                backgroundScrubType: flags & 0x0f,
                backgroundScrubParam: Wire.be32(b, 7)
            )
        }
    }

    public static func generateOptions(
        yellowWhole: UInt8,
        redWhole: UInt8,
        realtimeDataCheck: Bool,
        scrubType: UInt8 = 0,
        scrubParam: UInt32 = 0
    ) -> Data {
        let total = 0x0d
        var buf = [UInt8](repeating: 0, count: total)
        buf[0] = ESACDB.modePageCode
        buf[1] = ESASubPage.options.rawValue
        Wire.putBE16(&buf, 2, UInt16(total - 4))
        buf[4] = yellowWhole
        buf[5] = redWhole
        buf[6] = (realtimeDataCheck ? 0x10 : 0x00) | (scrubType & 0x0f)
        Wire.putBE32(&buf, 7, scrubParam)
        return Data(buf)
    }

    // MARK: 0x31 ESAOptions2 (parse @ 0x10009fb22)

    public static func parseOptions2(_ raw: Data) throws -> ESAOptions2Page {
        let page = extractModePageSlice(raw)
        return try page.withUnsafeBytes { rawBuf in
            let b = rawBuf.bindMemory(to: UInt8.self)
            try validateHeader(b, expectedSubPage: 0x31, minLength: 0x2a, context: "ESAOptions2")
            return ESAOptions2Page(
                featureStatesMask: Wire.be64(b, 4),
                spinDownDelayMinutes: Wire.be16(b, 0x0c),
                port1IPAddress: Wire.ipv4String(Wire.be32(b, 0x0e)),
                port1SubnetMask: Wire.ipv4String(Wire.be32(b, 0x12)),
                port1Gateway: Wire.ipv4String(Wire.be32(b, 0x16)),
                port1MTU: Wire.be16(b, 0x1a),
                port2IPAddress: Wire.ipv4String(Wire.be32(b, 0x1c)),
                port2SubnetMask: Wire.ipv4String(Wire.be32(b, 0x20)),
                port2Gateway: Wire.ipv4String(Wire.be32(b, 0x24)),
                port2MTU: Wire.be16(b, 0x28)
            )
        }
    }

    public static func generateOptions2(
        featureStatesMask: UInt64,
        spinDownDelayMinutes: UInt16,
        port1IP: String,
        port1Mask: String,
        port1Gateway: String,
        port1MTU: UInt16,
        port2IP: String,
        port2Mask: String,
        port2Gateway: String,
        port2MTU: UInt16
    ) -> Data {
        let total = 0x200
        var buf = [UInt8](repeating: 0, count: total)
        buf[0] = ESACDB.modePageCode
        buf[1] = ESASubPage.options2.rawValue
        Wire.putBE16(&buf, 2, UInt16(total - 4))
        Wire.putBE64(&buf, 4, featureStatesMask)
        Wire.putBE16(&buf, 0x0c, spinDownDelayMinutes)
        func putIP(_ s: String, _ off: Int) {
            let parts = s.split(separator: ".").compactMap { UInt8($0) }
            guard parts.count == 4 else { return }
            buf.replaceSubrange(off..<(off + 4), with: parts)
        }
        putIP(port1IP, 0x0e); putIP(port1Mask, 0x12); putIP(port1Gateway, 0x16)
        Wire.putBE16(&buf, 0x1a, port1MTU)
        putIP(port2IP, 0x1c); putIP(port2Mask, 0x20); putIP(port2Gateway, 0x24)
        Wire.putBE16(&buf, 0x28, port2MTU)
        return Data(buf)
    }

    // MARK: 0x32 ESAModePageB1200NetworkInterfaces (parse @ 0x10009ff6a, getConfigForB1200 @ 0x1000873c8)
    //
    // Record layout (4 x 0x50 bytes starting at offset 0x08):
    //   +0x00  BE32  featureSupported / flags
    //   +0x04  BE32  featureStates / port index
    //   +0x08  IPv4  address
    //   +0x0c  IPv4  subnet mask
    //   +0x10  IPv4  gateway
    //   +0x14  IPv4  DNS1
    //   +0x18  IPv4  DNS2
    //   +0x1c  BE32  MTUSize (verified from ESAMPDevice::getConfigForB1200)
    //   +0x20  char[0x20] MAC address / interface label

    public static func parseNetworkInterfaces(_ raw: Data) throws -> [ESANetworkInterfaceInfo] {
        let page = extractModePageSlice(raw)
        return try page.withUnsafeBytes { rawBuf in
            let b = rawBuf.bindMemory(to: UInt8.self)
            try validateHeader(b, expectedSubPage: 0x32, minLength: 0x148, context: "ESAB1200NetworkInterfaces")
            var out: [ESANetworkInterfaceInfo] = []
            for idx in 0..<4 {
                let base = 0x08 + idx * 0x50
                let ip = Wire.ipv4String(Wire.be32(b, base + 0x08))
                let mask = Wire.ipv4String(Wire.be32(b, base + 0x0c))
                let gw = Wire.ipv4String(Wire.be32(b, base + 0x10))
                let mtu = Wire.be32(b, base + 0x1c)
                let label = Wire.cString(b, base + 0x20, maxLength: 0x20)
                out.append(ESANetworkInterfaceInfo(
                    id: idx,
                    ipAddress: ip,
                    subnetMask: mask,
                    gateway: gw,
                    mtu: mtu,
                    macOrName: label
                ))
            }
            return out
        }
    }

    public static func generateNetworkInterfaces(_ interfaces: [ESANetworkInterfaceInfo]) -> Data {
        let total = 0x148
        var buf = [UInt8](repeating: 0, count: total)
        buf[0] = ESACDB.modePageCode
        buf[1] = ESASubPage.networkInterfaces.rawValue
        Wire.putBE16(&buf, 2, UInt16(total - 4))
        let activeCount = interfaces.prefix(4).filter { !$0.ipAddress.isEmpty && $0.ipAddress != "0.0.0.0" }.count
        Wire.putBE32(&buf, 4, UInt32(max(1, min(4, activeCount))))
        func putIP(_ s: String, _ off: Int) {
            let parts = s.split(separator: ".").compactMap { UInt8($0) }
            guard parts.count == 4 else { return }
            buf.replaceSubrange(off..<(off + 4), with: parts)
        }
        for idx in 0..<4 {
            let base = 0x08 + idx * 0x50
            guard idx < interfaces.count else { continue }
            let item = interfaces[idx]
            let active = !item.ipAddress.isEmpty && item.ipAddress != "0.0.0.0"
            Wire.putBE32(&buf, base + 0x00, active ? 3 : 0)
            Wire.putBE32(&buf, base + 0x04, active ? UInt32(idx + 1) : 0)
            putIP(item.ipAddress, base + 0x08)
            putIP(item.subnetMask, base + 0x0c)
            putIP(item.gateway, base + 0x10)
            Wire.putBE32(&buf, base + 0x1c, active ? max(1500, min(9000, item.mtu)) : 0)
            let lbl = Array(item.macOrName.utf8.prefix(0x1f))
            if !lbl.isEmpty {
                buf.replaceSubrange((base + 0x20)..<(base + 0x20 + lbl.count), with: lbl)
            }
        }
        return Data(buf)
    }

    // MARK: 0x12 / 0x14 ESAiSCSIAdmin (generate @ 0x1000a12d6, parse @ 0x1000a1246)

    public static func generateISCSIAdmin(
        fieldA: String,
        fieldB: String,
        subPage: UInt8 = 0x12
    ) -> Data {
        let total = 0x208
        var buf = [UInt8](repeating: 0, count: total)
        buf[0] = ESACDB.modePageCode
        buf[1] = subPage
        Wire.putBE16(&buf, 2, UInt16(total))
        buf[4] = 0x01
        let aBytes = Array(fieldA.utf8.prefix(0x50))
        let bBytes = Array(fieldB.utf8.prefix(0x50))
        buf.replaceSubrange(5..<(5 + aBytes.count), with: aBytes)
        buf.replaceSubrange(0x56..<(0x56 + bBytes.count), with: bBytes)
        ESACipher.xorInPlace(&buf, range: 5..<(5 + 0x51))
        ESACipher.xorInPlace(&buf, range: 0x56..<(0x56 + 0x51))
        return Data(buf)
    }

    public static func parseISCSIAdmin(_ raw: Data) throws -> (fieldA: String, fieldB: String) {
        let page = extractModePageSlice(raw)
        guard page.count >= 0xa7 else {
            throw ESAError.truncatedData(expected: 0xa7, actual: page.count, context: "ESAiSCSIAdmin")
        }
        let aDec = ESACipher.xor(Array(page[5..<(5 + 0x51)]))
        let bDec = ESACipher.xor(Array(page[0x56..<(0x56 + 0x51)]))
        let strA = aDec.withUnsafeBufferPointer { Wire.cString($0, 0, maxLength: 0x51) }
        let strB = bDec.withUnsafeBufferPointer { Wire.cString($0, 0, maxLength: 0x51) }
        return (strA, strB)
    }

    // MARK: 0x0a ESASetCHAP (generate @ 0x1000a166a, parse @ 0x1000a1602; [5]=lunID on B810i fw 2.0.1)

    /// Firmware `HAManager::SetCHAPPassword` NUL-terminates the decrypted 17-byte buffer at index 16 (`0x10`).
    public static let maxCHAPSecretUTF8Bytes = 16

    public static func generateSetCHAP(lunID: UInt8, secret: String) -> Data {
        generateSetCHAP(secret: secret, flag: lunID)
    }

    public static func generateSetCHAP(secret: String, flag: UInt8 = 1) -> Data {
        let total = 0x20
        var buf = [UInt8](repeating: 0, count: total)
        buf[0] = ESACDB.modePageCode
        buf[1] = ESASubPage.setCHAP.rawValue
        Wire.putBE16(&buf, 2, UInt16(total))
        buf[4] = 0x01
        buf[5] = flag
        let sBytes = Array(secret.utf8.prefix(0x10))
        buf.replaceSubrange(6..<(6 + sBytes.count), with: sBytes)
        ESACipher.xorInPlace(&buf, range: 6..<(6 + 0x11))
        return Data(buf)
    }

    public static func parseSetCHAP(_ raw: Data) throws -> (secret: String, flag: UInt8) {
        let page = extractModePageSlice(raw)
        guard page.count >= 0x17 else {
            throw ESAError.truncatedData(expected: 0x17, actual: page.count, context: "ESASetCHAP")
        }
        let dec = ESACipher.xor(Array(page[6..<(6 + 0x11)]))
        let secret = dec.withUnsafeBufferPointer { Wire.cString($0, 0, maxLength: 0x11) }
        return (secret, page[5])
    }

    // MARK: 0x15 ESALUNMappingInfo (generate @ 0x1000a14fc, parse @ 0x1000a1468)

    public static func generateLUNMapping(lunID: UInt8, index: UInt16, name: String) -> Data {
        let total = 0x21
        var buf = [UInt8](repeating: 0, count: total)
        buf[0] = ESACDB.modePageCode
        buf[1] = ESASubPage.lunMappingInfo.rawValue
        Wire.putBE16(&buf, 2, UInt16(total))
        buf[4] = 0x01
        buf[5] = lunID
        Wire.putBE16(&buf, 6, index)
        let nBytes = Array(name.utf8.prefix(0x18))
        buf.replaceSubrange(8..<(8 + nBytes.count), with: nBytes)
        return Data(buf)
    }

    public static func parseLUNMapping(_ raw: Data) throws -> (lunID: UInt8, index: UInt16, name: String) {
        let page = extractModePageSlice(raw)
        return try page.withUnsafeBytes { rawBuf in
            let b = rawBuf.bindMemory(to: UInt8.self)
            try validateHeader(b, expectedSubPage: 0x15, minLength: 0x21, context: "ESALUNMappingInfo")
            return (b[5], Wire.be16(b, 6), Wire.cString(b, 8, maxLength: 0x19))
        }
    }

    // MARK: 0x83 sysop — getLUNsInfoEx2 (ESASCSISession::getLUNsInfoEx2 @ 0x1000a4b7c)
    //
    // Wire layout (live-verified B810i fw 2.0.1, 1143-byte batch = 3-byte header + 4 x 0x11d records):
    //   [0]    version (1 on this generation)
    //   [1]    record count in this batch
    //   [2]    more-flag; bit0 == 1 on the FINAL batch (the vendor pager re-requests from
    //          the last record's first byte + 1 until bit0 is set — see getLUNsInfoEx2 cVar12)
    //   record @ 3 + i*0x11d:
    //     [0x000]      LUN id (first byte — the pager resumes from this + 1)
    //     [0x003..0x04] BE16 unique LUN id
    //     [0x005..]    IQN target name (ASCII, NUL-terminated)
    //     [0x086..]    volume name (UTF-16BE for HFS+ 0x04; UTF-16LE for FAT32/NTFS/Ext2; zeroed on other formats)
    //     [0x108]      flags (bit 0 = chapEnabled, bit 1 = singleInitiator, bit 2 = >4 initiators via 0x84)
    //     [0x109..0x110] BE64 provisioned max capacity (exact TiB multiples live)
    //     [0x111..0x118] BE64 used capacity (all-ones = not reported on fw 2.0.1)
    //     [0x119..0x11c] BE32 `mPartitionFormat` (`ESALUNFormat`)

    /// Batch size the vendor client allocates for 0x83 (0x7c00 at 0x1000a4bbd).
    public static let lunInfoEx2BatchBytes: UInt16 = 0x7c00

    /// Parses one or more concatenated `getLUNsInfoEx2` batches (each: 3-byte header + N
    /// variable-size records — 0x11d fixed part + n*(0xe0 name block + 4-byte IP) trailing
    /// region, exactly as served by B810i fw 2.0.1) into volume descriptors.
    public static func parseLUNInfoEx2(_ batches: [Data]) throws -> [ESALUNVolume] {
        var volumes: [ESALUNVolume] = []
        var seenIDs: Set<UInt8> = []
        for batch in batches {
            try batch.withUnsafeBytes { rawBuf in
                let b = rawBuf.bindMemory(to: UInt8.self)
                guard b.count >= 3 else {
                    throw ESAError.truncatedData(expected: 3, actual: b.count, context: "LUNInfoEx2 batch")
                }
                let version = b[0]
                let count = Int(b[1])
                // Version >= 2 includes trailing 4-byte IP per initiator (0xe0 IQN + 4 IP = 0xe4);
                // version < 2 normally omits the IP array (0xe0 per initiator), though some
                // firmware batches with initiators still emit 0xe4 — auto-detect if needed.
                func computeStrides(perInitiator: Int) -> (end: Int, strides: [(base: Int, blocks: Int)])? {
                    var pos = 3
                    var list: [(base: Int, blocks: Int)] = []
                    list.reserveCapacity(count)
                    for _ in 0..<count {
                        guard pos + 0x11d <= b.count else { return nil }
                        let blocks = min(4, Int(b[pos + 0x107]))
                        list.append((pos, blocks))
                        pos += 0x11d + blocks * perInitiator
                    }
                    guard pos <= b.count else { return nil }
                    return (pos, list)
                }

                let preferredBytes = version >= 2 ? 0xe4 : 0xe0
                let altBytes = version >= 2 ? 0xe0 : 0xe4
                let chosen: (end: Int, strides: [(base: Int, blocks: Int)], hasIP: Bool)
                if let primary = computeStrides(perInitiator: preferredBytes),
                   primary.end == b.count || version >= 2 {
                    chosen = (primary.end, primary.strides, preferredBytes == 0xe4)
                } else if let alt = computeStrides(perInitiator: altBytes), alt.end == b.count {
                    chosen = (alt.end, alt.strides, altBytes == 0xe4)
                } else if let primary = computeStrides(perInitiator: preferredBytes) {
                    chosen = (primary.end, primary.strides, preferredBytes == 0xe4)
                } else {
                    throw ESAError.truncatedData(
                        expected: 3 + count * 0x11d, actual: b.count, context: "LUNInfoEx2 batch"
                    )
                }

                let hasIPArray = chosen.hasIP
                // Batches overlap at slot boundaries (the firmware resumes from a slot index,
                // not a LUN id), so a LUN can appear in two consecutive batches. First seen wins.
                for (base, blocks) in chosen.strides {
                    let lunID = b[base]
                    if seenIDs.contains(lunID) { continue }
                    seenIDs.insert(lunID)
                    let uniqueID = Wire.be16(b, base + 3)
                    let iqn = Wire.cString(b, base + 5, maxLength: 0x80)
                    // Connected initiators: one 0xe0-wide ASCII IQN block per initiator at
                    // base+0x11d, then (when version >= 2) a packed array of 4-byte IP octets.
                    var initiators: [String] = []
                    let ipArray = base + 0x11d + blocks * 0xe0
                    for k in 0..<blocks {
                        let name = Wire.cString(b, base + 0x11d + k * 0xe0, maxLength: 0xdf)
                        if hasIPArray && ipArray + k * 4 + 3 < b.count {
                            let ip = "\(b[ipArray + k * 4]).\(b[ipArray + k * 4 + 1]).\(b[ipArray + k * 4 + 2]).\(b[ipArray + k * 4 + 3])"
                            initiators.append("\(name) @ \(ip)")
                        } else {
                            initiators.append(name)
                        }
                    }
                    let partitionFormatRaw = Wire.be32(b, base + 0x119)
                    let partitionFormat = ESALUNFormat(rawFirmwareCode: partitionFormatRaw)

                    // Volume name at fixed window +0x86..<+0x106 (IQN occupies +0x05..<+0x86).
                    // Per fw 2.0.1 (`FillLunInfoEx2` + `HAManager::modeSelect` 0x0d) and DDService64d:
                    // HFS+ (`0x04`) uses UTF-16BE (`rolw $8`), while FAT32/NTFS/Ext2 use UTF-16LE.
                    var name = ""
                    let nameStart = base + 0x86
                    let nameEnd = base + 0x106
                    if !(b[nameStart] == 0 && b[nameStart + 1] == 0) {
                        var units: [UInt16] = []
                        var k = nameStart
                        while k + 1 < nameEnd, !(b[k] == 0 && b[k + 1] == 0) {
                            let unit: UInt16 = partitionFormat.usesUTF16BEName
                                ? ((UInt16(b[k]) << 8) | UInt16(b[k + 1]))
                                : (UInt16(b[k]) | (UInt16(b[k + 1]) << 8))
                            units.append(unit)
                            k += 2
                        }
                        name = String(decoding: units, as: UTF16.self)
                    }
                    // Capacity fields (both BE64, byte-swapped by HToN in OEM):
                    //   +0x109 = provisioned max capacity — live values are exact
                    //            TiB multiples (8/16/2 TiB…) summing *under* the
                    //            pool total but *over* pool used, so this cannot
                    //            be the used figure.
                    //   +0x111 = used capacity — all-ones on every live record
                    //            observed (fw 2.0.1 does not report per-LUN used
                    //            here; the host pushes it via sysop 0x0b instead),
                    //            so all-ones maps to 0 = unknown.
                    // (This pair was previously read swapped — +0x111 as max —
                    // which made every ex2 volume report max 0 and let the 0x04
                    // page's pool-aggregate slot-0 numbers leak into LUN 0.)
                    let provMax = Wire.be64(b, base + 0x109)
                    let rawUsed = Wire.be64(b, base + 0x111)
                    let flags = b[base + 0x108]
                    volumes.append(ESALUNVolume(
                        lunID: lunID,
                        uniqueID: uniqueID,
                        maxCapacityBytes: provMax == UInt64.max ? 0 : provMax,
                        usedCapacityBytes: rawUsed == UInt64.max ? 0 : rawUsed,
                        formatType: UInt8(truncatingIfNeeded: partitionFormatRaw),
                        partitionFormatRaw: partitionFormatRaw,
                        name: name,
                        iSCSITargetName: iqn,
                        connectedInitiators: initiators,
                        chapEnabled: (flags & 0x01) != 0,
                        singleInitiator: (flags & 0x02) != 0
                    ))
                }
            }
        }
        return volumes
    }

    /// Generates one 0x83 batch exactly as B810i fw 2.0.1 serves it: 3-byte header +
    /// N x 0x11d fixed records (IQN ASCII at +5, UTF-16 name at +0x86,
    /// provisioned BE64 at +0x109, used BE64 at +0x111, `mPartitionFormat` BE32 at +0x119).
    public static func generateLUNInfoEx2Batch(
        records: [(lunID: UInt8, uniqueID: UInt16, iqn: String, name: String, maxBytes: UInt64?, usedBytes: UInt64?)],
        version: UInt8 = 1,
        moreFlag: UInt8 = 1
    ) -> Data {
        generateLUNInfoEx2Batch(
            records: records.map {
                (
                    lunID: $0.lunID,
                    uniqueID: $0.uniqueID,
                    iqn: $0.iqn,
                    name: $0.name,
                    maxBytes: $0.maxBytes,
                    usedBytes: $0.usedBytes,
                    chapEnabled: false,
                    singleInitiator: true,
                    partitionFormat: ESALUNFormat.ntfs.rawFirmwareCode
                )
            },
            version: version,
            moreFlag: moreFlag
        )
    }

    /// Overload with explicit per-LUN flags (`bit 0 = chapEnabled`, `bit 1 = singleInitiator`).
    public static func generateLUNInfoEx2Batch(
        records: [(lunID: UInt8, uniqueID: UInt16, iqn: String, name: String, maxBytes: UInt64?, usedBytes: UInt64?, chapEnabled: Bool, singleInitiator: Bool)],
        version: UInt8 = 1,
        moreFlag: UInt8 = 1
    ) -> Data {
        generateLUNInfoEx2Batch(
            records: records.map {
                (
                    lunID: $0.lunID,
                    uniqueID: $0.uniqueID,
                    iqn: $0.iqn,
                    name: $0.name,
                    maxBytes: $0.maxBytes,
                    usedBytes: $0.usedBytes,
                    chapEnabled: $0.chapEnabled,
                    singleInitiator: $0.singleInitiator,
                    partitionFormat: ESALUNFormat.ntfs.rawFirmwareCode
                )
            },
            version: version,
            moreFlag: moreFlag
        )
    }

    /// Full overload with explicit `partitionFormat` (`mPartitionFormat` BE32 at `+0x119..+0x11c`).
    /// Encodes `+0x86` as UTF-16BE for `.hfsPlus` (`0x04`), UTF-16LE for FAT32/NTFS/Ext2, and
    /// zeroes `+0x86` when `!fmt.exposesVolumeName`.
    public static func generateLUNInfoEx2Batch(
        records: [(lunID: UInt8, uniqueID: UInt16, iqn: String, name: String, maxBytes: UInt64?, usedBytes: UInt64?, chapEnabled: Bool, singleInitiator: Bool, partitionFormat: UInt32)],
        version: UInt8 = 1,
        moreFlag: UInt8 = 1
    ) -> Data {
        var out = [UInt8](repeating: 0, count: 3 + records.count * 0x11d)
        out[0] = version
        out[1] = UInt8(records.count)
        out[2] = moreFlag
        for (i, rec) in records.enumerated() {
            let base = 3 + i * 0x11d
            out[base] = rec.lunID
            Wire.putBE16(&out, base + 3, rec.uniqueID)
            let iqnBytes = Array(rec.iqn.utf8.prefix(0x80))
            out.replaceSubrange((base + 5)..<(base + 5 + iqnBytes.count), with: iqnBytes)
            let fmt = ESALUNFormat(rawFirmwareCode: rec.partitionFormat)
            if fmt.exposesVolumeName {
                let nameBytes = Array(rec.name.utf16.prefix(0x3f))
                for (j, unit) in nameBytes.enumerated() {
                    if fmt.usesUTF16BEName {
                        out[base + 0x86 + j * 2] = UInt8(unit >> 8)
                        out[base + 0x87 + j * 2] = UInt8(unit & 0xFF)
                    } else {
                        out[base + 0x86 + j * 2] = UInt8(unit & 0xFF)
                        out[base + 0x87 + j * 2] = UInt8(unit >> 8)
                    }
                }
            }
            out[base + 0x108] = (rec.chapEnabled ? 0x01 : 0x00) | (rec.singleInitiator ? 0x02 : 0x00)
            Wire.putBE64(&out, base + 0x109, rec.maxBytes ?? UInt64.max) // provisioned; nil = sentinel
            Wire.putBE64(&out, base + 0x111, rec.usedBytes ?? UInt64.max) // used; nil = sentinel (live fw)
            Wire.putBE32(&out, base + 0x119, rec.partitionFormat)
        }
        return Data(out)
    }

    // MARK: 0x0b ESASetSingleInitiator (parse @ 0x1000a177a, generate @ 0x1000a17b4,
    //        calculateModePageSize @ 0x1000a17fc → 0x10). Per-LUN host access mode.
    //        Page layout: [0]=0x7a [1]=0x0b [2..3]=BE16(len) [4]=version (0x01)
    //                     [5]=lunID [6]=enforceSingleInitiator (1=single, 0=multi-host)

    public static func generateSetSingleInitiator(lunID: UInt8, enforce: Bool) -> Data {
        // calculateModePageSize returns 0x10; one entry.
        let total = 0x10
        var buf = [UInt8](repeating: 0, count: total)
        buf[0] = ESACDB.modePageCode
        buf[1] = ESASubPage.setSingleInitiator.rawValue
        Wire.putBE16(&buf, 2, UInt16(total))
        buf[4] = 0x01
        buf[5] = lunID
        buf[6] = enforce ? 0x01 : 0x00
        return Data(buf)
    }

    public static func parseSetSingleInitiator(_ raw: Data) throws -> [(lunID: UInt8, enforce: Bool)] {
        let page = extractModePageSlice(raw)
        return try page.withUnsafeBytes { rawBuf in
            let b = rawBuf.bindMemory(to: UInt8.self)
            try validateHeader(b, expectedSubPage: 0x0b, minLength: 7, context: "ESASetSingleInitiator")
            guard b[4] == 0x01 else {
                throw ESAError.invalidHeader(pageCode: b[0], subPage: b[1], expectedSubPage: 0x0b)
            }
            return [(b[5], b[6] != 0)]
        }
    }

    // MARK: 0x0c ESASetUsedCapacity (generate @ 0x1000a18c2; [off+3..off+10] = BE64 usedBytes) — updates physical blue capacity LEDs

    public static func generateSetUsedCapacity(_ entries: [UsedCapacityEntry]) -> Data {
        let total = max(8, 6 + entries.count * 0x0b)
        var buf = [UInt8](repeating: 0, count: total)
        buf[0] = ESACDB.modePageCode
        buf[1] = ESASubPage.setUsedCapacity.rawValue
        Wire.putBE16(&buf, 2, UInt16(total - 4))
        buf[4] = 0x01
        buf[5] = UInt8(clamping: entries.count)
        for (idx, item) in entries.enumerated() {
            let off = 6 + idx * 0x0b
            buf[off] = item.lunID
            Wire.putBE16(&buf, off + 1, item.uniqueID)
            Wire.putBE64(&buf, off + 3, item.usedBytes)
        }
        return Data(buf)
    }

    // MARK: 0x0d ESASetLUNName (generate @ 0x1000a1ab2)

    public static func generateSetLUNName(
        lunID: UInt8,
        name: String,
        format: ESALUNFormat = .fat32
    ) -> Data {
        let total = 0x87
        var buf = [UInt8](repeating: 0, count: total)
        buf[0] = ESACDB.modePageCode
        buf[1] = ESASubPage.setLUNName.rawValue
        Wire.putBE16(&buf, 2, UInt16(total - 4))
        buf[4] = 0x01
        buf[5] = lunID
        let units = Array(name.utf16.prefix(0x3f))
        for (idx, unit) in units.enumerated() {
            let off = 6 + idx * 2
            if format.usesUTF16BEName {
                buf[off] = UInt8(unit >> 8)
                buf[off + 1] = UInt8(unit & 0xff)
            } else {
                buf[off] = UInt8(unit & 0xff)
                buf[off + 1] = UInt8(unit >> 8)
            }
        }
        return Data(buf)
    }

    // MARK: VPD 0x80 Device Serial (ESADeviceSerial::parse @ 0x10009b600)

    public static func parseVPDSerial(_ raw: Data) throws -> String {
        guard raw.count >= 0x10 else {
            throw ESAError.truncatedData(expected: 0x10, actual: raw.count, context: "ESADeviceSerial")
        }
        return raw.withUnsafeBytes { rawBuf in
            let b = rawBuf.bindMemory(to: UInt8.self)
            if b[4] == UInt8(ascii: "D") && b[5] != 0 && b.count >= 0x13 {
                var chars = Array(b[4..<min(b.count, 0x13)])
                chars[1] = UInt8(ascii: "R")
                return chars.withUnsafeBufferPointer { Wire.cString($0, 0, maxLength: chars.count) }
            }
            return Wire.cString(b, 4, maxLength: min(0x14, b.count - 4))
        }
    }
}
