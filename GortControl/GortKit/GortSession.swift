//
//  GortSession.swift
//  GortKit
//
//  Abstract transport door + Read-Only Safe Mode gate + TCP 5001 GORTMGMT client
//  + byte-accurate B810i wire simulator (for zero-hardware development, SwiftUI
//  Previews, and unit testing).
//

import Foundation
import Network

// MARK: - Device User Event Log (0xea Sysop 0x22)

/// Event LED severity matching OEM `uel::severities::get` (@ `0x1002b02b0`)
/// and `GetEventLogTypeLED` (@ `0x10024da7c`) in OEM Dashboard.
public enum UserEventSeverity: String, Sendable, Equatable, Codable {
    case green
    case yellow
    case red
}

/// Translates raw `0xea 0x22` User Event Log records into human-readable messages,
/// Dashboard-formatted timestamps (`yyyy-MM-dd hh:mm:ss a`), and exact severity LEDs
/// using the 84 official English templates from `uel::UEL_English` (`0x100302410`).
public enum UserEventTranslator {
    public static let yellowCodes: Set<Int> = [
        101, 201, 204, 216, 500, 522, 540, 670, 1504,
        1604, 1605, 1606, 1608, 1614, 1616, 1618, 1619, 1620, 1621, 1622, 1623, 1624
    ]

    public static let redCodes: Set<Int> = [
        103, 104, 210, 211, 212, 217, 218, 219, 221, 224,
        227, 228, 229, 232, 233, 502, 504, 655, 1641, 1642, 1643
    ]

    public static let templates: [Int: String] = [
        0: "Message not translatable due to GORT Control or the firmware being out of date.",
        100: "The storage array has been powered on. Firmware version: {VERSION}",
        101: "The storage array has been powered off via switch.",
        102: "The storage array has been rebooted.",
        103: "The storage array has unexpectedly lost power.",
        104: "An internal error has been detected.",
        105: "The storage array was on battery backup for {TIME} (hhh:mm), Max={MAX_TIME}, Total={TOTAL_TIME}, Cycles={CYCLES}",
        106: "The storage array has been shutdown safely via GORT Control.",
        125: "Uptime: {UPTIME}, Free Space: {FREE_SPACE} ({FREE_PERC}%), Used Space: {USED_SPACE} ({USED_PERC}%)",
        200: "Drive inserted into bay {SLOT_NUMBER}.",
        201: "Drive removed from bay {SLOT_NUMBER}.",
        204: "Drive in bay {SLOT_NUMBER} has been power-cycled by the controller.",
        210: "Drive in bay {SLOT_NUMBER} encountered an error during insertion.",
        211: "Drive in bay {SLOT_NUMBER} encountered an error. (channel failure)",
        212: "Drive in bay {SLOT_NUMBER} not detected and there are too many drives missing from the storage array.",
        216: "Drive in bay {SLOT_NUMBER} reached a critical temperature. ({DISK_TEMP}C)",
        217: "Drive in bay {SLOT_NUMBER} is unusable due to bad blocks.",
        218: "Drive in bay {SLOT_NUMBER} failed qualification and cannot be used.",
        219: "Critical drive missing, unable to load.",
        221: "Unable to load disk pack due to drives from more than one disk pack being present.",
        222: "Bay {SLOT_NUMBER} contains serial number: {SERIAL_NUMBER}, capacity: {CAPACITY}",
        223: "Adding {SERIAL_NUMBER} in bay {SLOT_NUMBER} to the disk pack. Capacity: {CAPACITY}",
        224: "Failed to add {SERIAL_NUMBER} in bay {SLOT_NUMBER} to the disk pack.",
        225: "Drive in bay {SLOT_NUMBER} with serial number {SERIAL_NUMBER} is being used as a cache drive.",
        227: "The disk pack layout is incompatible with this array or firmware version.",
        228: "Rebooted because a required drive is missing.",
        229: "Drive in bay {SLOT_NUMBER} with serial number {SERIAL_NUMBER} has failed.",
        230: "User has disabled drive spin-down.",
        231: "User has set drive spin-down to {MINUTES} minutes.",
        232: "Drive in bay {SLOT_NUMBER} has been power-cycled and was critical to array functionality. This action required a reboot.",
        233: "Drive in bay {SLOT_NUMBER} caused a significant drop in system write performance.",
        500: "Volume {LUN_NUMBER} deleted.",
        501: "Space reclamation for volume {LUN_NUMBER} completed successfully.",
        502: "Volume {LUN_NUMBER} has an unsupported block size of {BLOCK_SIZE}.",
        503: "Volume {LUN_NUMBER} is being created with a size of {SIZE}.",
        504: "Failed to create volume {LUN_NUMBER} with a size of {SIZE}.",
        505: "Volume {LUN_NUMBER} created with a size of {SIZE}.",
        506: "Backup volume {LUN_NUMBER} created with a size of {SIZE}.",
        520: "A file system ({FS_TYPE}) created on volume {LUN_NUMBER}.",
        521: "A file system ({FS_TYPE}) found on volume {LUN_NUMBER}.",
        522: "A file system ({FS_TYPE}) deleted on volume {LUN_NUMBER}.",
        540: "A {PARTITION_TYPE} partition on volume {LUN_NUMBER} at {LBA} is unhealthy and being ignored.",
        610: "Starting metadata health-check scan.",
        611: "Resuming metadata health-check scan.",
        612: "Completed metadata health-check scan successfully.",
        650: "Creating or recreating a new disk pack by user request.",
        651: "Renamed disk pack from {PREVIOUS_NAME} to {NEW_NAME}.",
        652: "Uploading diagnostics.",
        653: "Updating firmware.",
        654: "Dual disk redundancy enabled.",
        655: "Shutting down the storage array to protect your data due to very high temperatures!",
        656: "Dual disk redundancy disabled.",
        657: "Creating or recreating a new disk pack automatically.",
        670: "Data protection started.",
        671: "Data protection finished.",
        1500: "The {APP} app has been installed.",
        1501: "The {APP} app has been updated.",
        1502: "The {APP} app has been uninstalled.",
        1503: "The {APP} app has been started.",
        1504: "The {APP} app has been stopped.",
        1603: "Admin account has been created as {USER}.",
        1604: "Your storage array is now in read-only mode.",
        1605: "Attempting to repair your file system.",
        1606: "Forcing an attempt to repair your file system.",
        1608: "Domain configuration updated: Domain={DOMAIN}, User={USER}, Type={CONFIGTYPE}",
        1611: "Share updated: Share={SHARE}, User={USER}, Access={ACCESS}",
        1612: "Share '{FROM}' renamed to '{TO}'.",
        1613: "Share '{SHARE}' created.",
        1614: "Share '{SHARE}' deleted.",
        1615: "Share '{SHARE}' size changed from {FROM} to {TO}.",
        1616: "User '{USER}' password changed.",
        1617: "User '{USER}' created.",
        1618: "User '{USER}' deleted.",
        1619: "Domain type changed from '{FROM}' to '{TO}'.",
        1620: "Domain name changed from '{FROM}' to '{TO}'.",
        1621: "Domain user changed from '{FROM}' to '{TO}'.",
        1622: "Domain user password changed.",
        1623: "Admin user name changed from '{FROM}' to '{TO}'.",
        1624: "Admin user password changed.",
        1625: "Time machine enabled for share '{SHARE}'.",
        1626: "Time machine disabled for share '{SHARE}'.",
        1641: "The device failed to start. Storage startup failed.",
        1642: "The device failed to start. Storage initialization failed.",
        1643: "The device failed to start. File sharing configuration failed."
    ]

    /// Parses comma-separated `KEY="VALUE"` pairs emitted by B810i firmware.
    public static func parseAttributes(_ payload: String) -> [String: String] {
        let trimmed = payload.trimmingCharacters(in: .whitespacesAndNewlines)
        guard !trimmed.isEmpty, trimmed.contains("=") else { return [:] }

        var parts: [String] = []
        var current = ""
        var inQuotes = false
        for ch in trimmed {
            if ch == "\"" {
                inQuotes.toggle()
                current.append(ch)
            } else if ch == "," && !inQuotes {
                parts.append(current)
                current = ""
            } else {
                current.append(ch)
            }
        }
        if !current.isEmpty {
            parts.append(current)
        }

        var dict: [String: String] = [:]
        for part in parts {
            guard let eq = part.firstIndex(of: "=") else { continue }
            let key = part[..<eq].trimmingCharacters(in: .whitespaces)
            guard !key.isEmpty else { continue }
            var val = part[part.index(after: eq)...].trimmingCharacters(in: .whitespaces)
            if val.count >= 2, val.hasPrefix("\""), val.hasSuffix("\"") {
                val = String(val.dropFirst().dropLast())
            }
            dict[key] = val
        }
        return dict
    }

    private static let sizeUnitRegex = try? NSRegularExpression(
        pattern: #"^(\d+(?:\.\d+)?)\s*([KMGTPE]i?B|Bytes?)$"#,
        options: .caseInsensitive
    )

    private static let uptimePartRegex = try? NSRegularExpression(
        pattern: #"^(\d+)\s*([A-Za-z]+)$"#
    )

    public static func formattedAttributeValue(key: String, value: String) -> String {
        let trimmed = value.trimmingCharacters(in: .whitespacesAndNewlines)
        guard !trimmed.isEmpty else { return value }

        if key == "UPTIME" {
            let parts = trimmed.split(separator: ":").map(String.init)
            if !parts.isEmpty {
                let formattedParts = parts.map { part -> String in
                    let range = NSRange(part.startIndex..., in: part)
                    if let re = uptimePartRegex,
                       let m = re.firstMatch(in: part, range: range),
                       let numRange = Range(m.range(at: 1), in: part),
                       let unitRange = Range(m.range(at: 2), in: part),
                       let num = Int(part[numRange]) {
                        var unit = String(part[unitRange]).lowercased()
                        if num == 1 && unit.hasSuffix("s") && unit.count > 1 {
                            unit.removeLast()
                        }
                        return "\(num) \(unit)"
                    }
                    return part
                }
                return formattedParts.joined(separator: ", ")
            }
        }

        let range = NSRange(trimmed.startIndex..., in: trimmed)
        if let re = sizeUnitRegex,
           let m = re.firstMatch(in: trimmed, range: range),
           let numRange = Range(m.range(at: 1), in: trimmed),
           let unitRange = Range(m.range(at: 2), in: trimmed) {
            return "\(trimmed[numRange]) \(trimmed[unitRange])"
        }

        return trimmed
    }

    public static func translate(code: Int?, rawPayload: String) -> (message: String, attributes: [String: String]) {
        let trimmed = rawPayload.trimmingCharacters(in: .whitespacesAndNewlines)
        let attrs = parseAttributes(trimmed)
        guard let code, let template = templates[code] else {
            return (trimmed.isEmpty ? (code.map { "Event #\($0)" } ?? "") : trimmed, attrs)
        }

        let hasPlaceholders = template.contains("{") && template.contains("}")
        if hasPlaceholders {
            // Preserve pre-formatted prose (e.g., GortSim 500 prose) if no KEY=VALUE tokens exist.
            if attrs.isEmpty && !trimmed.isEmpty {
                return (trimmed, [:])
            }
            var out = template
            var replacedAny = false
            for (k, v) in attrs {
                let token = "{\(k)}"
                if out.contains(token) {
                    out = out.replacingOccurrences(of: token, with: formattedAttributeValue(key: k, value: v))
                    replacedAny = true
                }
            }
            if replacedAny || trimmed.isEmpty {
                return (out, attrs)
            }
            return (trimmed, attrs)
        } else {
            if trimmed.isEmpty || !attrs.isEmpty {
                return (template, attrs)
            }
            return (trimmed, attrs)
        }
    }

    public static func severity(forCode code: Int?, message: String) -> UserEventSeverity {
        if let code {
            if redCodes.contains(code) { return .red }
            if yellowCodes.contains(code) { return .yellow }
            if templates[code] != nil { return .green }
        }
        let lower = message.lowercased()
        let tokens = Set(lower.split(whereSeparator: { !$0.isLetter && !$0.isNumber }).map(String.init))
        if !tokens.isDisjoint(with: ["failed", "fail", "critical", "fault", "removed", "pulled", "offline"]) {
            return .red
        }
        if (tokens.contains("error") || tokens.contains("errors")) && !lower.contains("0 error") && !lower.contains("no error") {
            return .red
        }
        if !tokens.isDisjoint(with: ["warn", "warning", "low", "rebuild", "rebuilding", "relayout", "standby", "degraded"]) {
            return .yellow
        }
        return .green
    }

    private static let inputDateFormats = [
        "EEE MMM d HH:mm:ss yyyy",
        "yyyy-MM-dd HH:mm:ss",
        "yyyy-MM-dd hh:mm:ss a",
        "yyyy-MM-dd'T'HH:mm:ssZ"
    ]

    public static func parseTimestamp(_ raw: String) -> Date? {
        let collapsed = raw
            .split(whereSeparator: \.isWhitespace)
            .joined(separator: " ")
            .trimmingCharacters(in: .whitespacesAndNewlines)
        guard !collapsed.isEmpty else { return nil }
        let df = DateFormatter()
        df.locale = Locale(identifier: "en_US_POSIX")
        df.timeZone = TimeZone.current
        for fmt in inputDateFormats {
            df.dateFormat = fmt
            if let date = df.date(from: collapsed) {
                return date
            }
        }
        return nil
    }

    public static func formatDisplayTimestamp(_ raw: String) -> (display: String, date: Date?) {
        guard let date = parseTimestamp(raw) else {
            return (raw, nil)
        }
        let out = DateFormatter()
        out.locale = Locale(identifier: "en_US_POSIX")
        out.timeZone = TimeZone.current
        out.dateFormat = "yyyy-MM-dd hh:mm:ss a"
        return (out.string(from: date), date)
    }
}

/// One parsed record from the device's persistent user event log (`0xea` `0x22`).
public struct UserEventRecord: Identifiable, Equatable, Sendable {
    public let id: Int
    public let timestamp: String
    public let displayTimestamp: String
    public let timestampDate: Date?
    public let code: Int?
    public let severity: UserEventSeverity
    public let message: String
    public let attributes: [String: String]
    public let rawPayload: String
    public let raw: String

    public init(
        id: Int,
        timestamp: String,
        displayTimestamp: String? = nil,
        timestampDate: Date? = nil,
        code: Int?,
        severity: UserEventSeverity? = nil,
        message: String,
        attributes: [String: String] = [:],
        rawPayload: String? = nil,
        raw: String
    ) {
        self.id = id
        self.timestamp = timestamp
        if let displayTimestamp, timestampDate != nil || raw.isEmpty {
            self.displayTimestamp = displayTimestamp
            self.timestampDate = timestampDate
        } else {
            let formatted = UserEventTranslator.formatDisplayTimestamp(timestamp)
            self.displayTimestamp = displayTimestamp ?? formatted.display
            self.timestampDate = timestampDate ?? formatted.date
        }
        self.code = code
        self.severity = severity ?? UserEventTranslator.severity(forCode: code, message: message)
        self.message = message
        self.attributes = attributes
        self.rawPayload = rawPayload ?? message
        self.raw = raw
    }
}

/// Complete user event log response fetched via `ESASysOp.userEventLog` (`0x22`).
public struct UserEventLog: Equatable, Sendable {
    public let generatedOn: String?
    public let software: String?
    public let declaredNumRecords: Int?
    public let totalBytes: Int
    public let records: [UserEventRecord]

    public var isEmpty: Bool { records.isEmpty }

    public init(
        generatedOn: String? = nil,
        software: String? = nil,
        declaredNumRecords: Int? = nil,
        totalBytes: Int = 0,
        records: [UserEventRecord]
    ) {
        self.generatedOn = generatedOn
        self.software = software
        self.declaredNumRecords = declaredNumRecords
        self.totalBytes = totalBytes
        self.records = records
    }
}

/// Parses raw text streamed from `0xea` `0x22` (`ESA_SYSOPID_USER_EVENT_LOG`).
/// Handles live B810i firmware logs (`Wed Dec 16 09:47:34 2026: 125:FREE_PERC="54.34",...`,
/// `Event Log Generated on ...`, `EventLog CREATED with s/w version : ...`, `Num records: ...`)
/// as well as GortSim / diagnostic log entries.
public enum UserEventLogParser {
    private static let recordPrefix: NSRegularExpression? = {
        try? NSRegularExpression(pattern: #"^(.+?)(?:\s+:\s*|\s*:\s+|(?<=\b\d{4}):)(\d+)\s*:\s*(.*)$"#)
    }()

    public static func parse(_ rawText: String) -> UserEventLog {
        let cleaned = rawText
            .replacingOccurrences(of: "\r\n", with: "\n")
            .replacingOccurrences(of: "\u{0004}", with: "")
            .replacingOccurrences(of: "\0", with: "")
        let lines = cleaned
            .split(separator: "\n", omittingEmptySubsequences: true)
            .map { $0.trimmingCharacters(in: .whitespacesAndNewlines) }
            .filter { !$0.isEmpty }

        var generatedOn: String?
        var software: String?
        var declaredCount: Int?
        var records: [UserEventRecord] = []

        func grab(_ prefix: String, from line: String) -> String? {
            guard line.lowercased().hasPrefix(prefix.lowercased()) else { return nil }
            let rest = line.dropFirst(prefix.count)
                .trimmingCharacters(in: CharacterSet(charactersIn: ":= \t"))
            return rest.isEmpty ? nil : rest
        }

        for line in lines {
            // B810i divider lines (e.g., "=====================================")
            if line.count >= 3 && line.allSatisfy({ $0 == "=" || $0 == "-" }) {
                continue
            }
            // Real B810i header/footer: "<vendor> Event Log Generated on Wed Dec 16 20:15:49 2026"
            if let range = line.range(of: "Event Log Generated on", options: .caseInsensitive) {
                let v = line[range.upperBound...].trimmingCharacters(in: CharacterSet(charactersIn: ":= \t"))
                if !v.isEmpty, generatedOn == nil {
                    generatedOn = v
                }
                continue
            }
            if let v = grab("Generated on", from: line) {
                if generatedOn == nil {
                    generatedOn = v
                }
                continue
            }
            // Real B810i header: "EventLog CREATED with s/w version : 10.43.116331(2.0.1) with disk pack version : 1/8"
            if let v = grab("EventLog CREATED with s/w version", from: line) ?? grab("Software", from: line) {
                if software == nil {
                    software = v
                }
                continue
            }
            // Real B810i header: "Num records: 774" or "NumRecords: 2"
            if let v = grab("Num records", from: line) ?? grab("NumRecords", from: line),
               let n = Int(v) {
                declaredCount = n
                continue
            }

            if let re = recordPrefix,
               let m = re.firstMatch(in: line, range: NSRange(line.startIndex..., in: line)),
               let tsRange = Range(m.range(at: 1), in: line),
               let codeRange = Range(m.range(at: 2), in: line),
               let msgRange = Range(m.range(at: 3), in: line) {
                let ts = String(line[tsRange]).trimmingCharacters(in: .whitespaces)
                let code = Int(line[codeRange])
                let rawPayload = String(line[msgRange]).trimmingCharacters(in: .whitespaces)
                let translated = UserEventTranslator.translate(code: code, rawPayload: rawPayload)
                let tsFmt = UserEventTranslator.formatDisplayTimestamp(ts)
                let sev = UserEventTranslator.severity(forCode: code, message: translated.message)
                records.append(UserEventRecord(
                    id: records.count,
                    timestamp: ts,
                    displayTimestamp: tsFmt.display,
                    timestampDate: tsFmt.date,
                    code: code,
                    severity: sev,
                    message: translated.message,
                    attributes: translated.attributes,
                    rawPayload: rawPayload,
                    raw: line
                ))
            } else {
                // Fallback for unlabeled or GortSim lines
                records.append(UserEventRecord(
                    id: records.count,
                    timestamp: "",
                    displayTimestamp: "",
                    timestampDate: nil,
                    code: nil,
                    severity: UserEventTranslator.severity(forCode: nil, message: line),
                    message: line,
                    attributes: [:],
                    rawPayload: line,
                    raw: line
                ))
            }
        }

        return UserEventLog(
            generatedOn: generatedOn,
            software: software,
            declaredNumRecords: declaredCount,
            totalBytes: rawText.utf8.count,
            records: records
        )
    }
}

// MARK: - Complete Snapshot of a B810i Device

public struct GortSnapshot: Equatable, Sendable {
    public var host: String
    public var serialNumber: String
    public var modelName: String
    public var settings: ESASystemSettingsPage
    public var protocolVersion: ESAProtocolVersionPage
    public var configuration: ESAConfigurationPage
    public var firmware: ESAFirmwarePage
    public var status: ESAStatusPage
    public var capacity: ESACapacityPage
    public var options: ESAOptionsPage
    public var options2: ESAOptions2Page
    public var bays: [ESADriveBay]
    public var volumes: [ESALUNVolume]
    public var networkInterfaces: [ESANetworkInterfaceInfo]
    /// Raw sysop 0x21 value reported by the device. NOT a 1–10 slider value:
    /// B810i firmware uses the OEM dim scale (see `ESADimScale`), e.g. a
    /// bezel at position 7 reports raw 15.
    public var ledDimLevel: UInt16
    public var systemInfo: ESASystemInfoPage?
    public var systemPerformance: ESASystemPerformancePage?
    public var eventLog: ESAEventLogPage?
    public var fetchedAt: Date

    public init(
        host: String,
        serialNumber: String,
        modelName: String = "B810i",
        settings: ESASystemSettingsPage,
        protocolVersion: ESAProtocolVersionPage,
        configuration: ESAConfigurationPage,
        firmware: ESAFirmwarePage,
        status: ESAStatusPage,
        capacity: ESACapacityPage,
        options: ESAOptionsPage,
        options2: ESAOptions2Page,
        bays: [ESADriveBay],
        volumes: [ESALUNVolume],
        networkInterfaces: [ESANetworkInterfaceInfo],
        ledDimLevel: UInt16 = 15, // raw scale; = position 7/10 on the OEM dim curve
        systemInfo: ESASystemInfoPage? = nil,
        systemPerformance: ESASystemPerformancePage? = nil,
        eventLog: ESAEventLogPage? = nil,
        fetchedAt: Date = Date()
    ) {
        self.host = host
        self.serialNumber = serialNumber
        self.modelName = modelName
        self.settings = settings
        self.protocolVersion = protocolVersion
        self.configuration = configuration
        self.firmware = firmware
        self.status = status
        self.capacity = capacity
        self.options = options
        self.options2 = options2
        self.bays = bays
        self.volumes = volumes
        self.networkInterfaces = networkInterfaces
        self.ledDimLevel = ledDimLevel
        self.systemInfo = systemInfo
        self.systemPerformance = systemPerformance
        self.eventLog = eventLog
        self.fetchedAt = fetchedAt
    }

    /// Number of blue front-panel capacity LEDs lit (0...10), matching DDService64d's 10-LED bar.
    public var litCapacityLEDCount: Int {
        Int((capacity.usedFraction * 10.0).rounded(.toNearestOrAwayFromZero))
    }

    /// Bezel brightness as a 1…10 slider position (see `ESADimScale`),
    /// derived from the raw `ledDimLevel` reported by the device.
    public var ledDimPosition: UInt16 {
        ESADimScale.position(forRaw: ledDimLevel)
    }
}

// MARK: - Abstract SCSI Door (Transport-Agnostic)

public protocol GortTransport: Actor {
    var hostDescription: String { get }
    var isReadOnlyLocked: Bool { get }
    func setReadOnlyLocked(_ locked: Bool)

    func connect() async throws
    func disconnect() async

    /// Issues a Data-In SCSI CDB (INQUIRY 0x12, MODE SENSE 0x5a, or read-only 0xea sysop).
    func dataIn(cdb: [UInt8], expectedLength: UInt32) async throws -> Data

    /// Issues a Data-Out SCSI CDB (MODE SELECT 0x55 or mutating 0xea sysop).
    /// Implementations MUST throw `.writeBlockedInReadOnlyMode` when `isReadOnlyLocked == true`.
    func dataOut(cdb: [UInt8], payload: Data, operationName: String) async throws
}

// MARK: - High-Level B810i Client Built on GortTransport

public actor GortClient {
    public let transport: any GortTransport
    private var sequenceNumber: UInt8 = 1

    /// B810i firmware does NOT implement the 0x0b ESASetSingleInitiator page — requesting it
    /// hangs with no response, so a poll would pay a read-timeout every cycle. The volume default
    /// (single-initiator `true`) is already the safe/correct state, so the overlay is OFF by default.
    /// Enable it for firmware generations that do implement the page.
    public var fetchSingleInitiatorOverlay: Bool = false

    /// B810i firmware (observed 2.0.1) hangs with no response on the 0x80 ESAEventMessages
    /// mode page — verified live on 192.168.2.3/.4 (5 s read timeout, same behaviour as the
    /// unimplemented 0x07 / 0x0b pages). A 10 s polling cycle would stall half a cycle on it,
    /// so the fetch is OFF by default. The device event history is still reachable via the
    /// 0x22 `userEventLog` sysop path. Enable for firmware generations that serve the page.
    public var fetchEventLogPage: Bool = false

    /// Last valid `0x83 getLUNsInfoEx2` volume list, preserved across transient batch/timeout
    /// failures so a temporary hiccup on a real B810i never hides existing LUNs in the UI.
    private var cachedLUNInfoEx2: [ESALUNVolume]?
    /// Last valid merged volume list (0x83 + 0x04), preserved if a poll experiences
    /// transient errors on both 0x83 and 0x04.
    private var cachedVolumes: [ESALUNVolume]?
    /// Number of consecutive polls that completed with *no* transport or parse error yet
    /// still produced an empty volume list. The cache is only discarded once this reaches
    /// 2, so a single “empty but successful” poll (e.g. a device briefly returning a
    /// zero-length LUN page while the iSCSI target restarts) cannot make the UI drop the
    /// list, while a genuine delete-everything result is still honoured after ~2 cycles.
    private var consecutiveEmptyVolumePolls = 0
    /// Consecutive polls whose 0x83 enumeration *succeeded* but returned zero
    /// volumes while a non-empty list was cached. The empty table is only
    /// accepted (and the cache dropped) once this reaches 2.
    private var consecutiveEmptyEx2Polls = 0
    /// Most recent `0x83` fetch or parse error message (surfaced to the activity log).
    public private(set) var lastLUNInfoEx2Error: String?
    /// Last fully-assembled snapshot. `pollSnapshot()` falls back to its fields
    /// page-by-page when an individual mode page fails on live hardware, so one
    /// hiccupping page (firmware, capacity, slots, …) can never abort the whole
    /// poll and blank the LUN list / pool card / bays in the UI.
    private var lastGoodSnapshot: GortSnapshot?
    /// Most recent core-page failure that was absorbed by the fallback above
    /// (surfaced to the activity log by the store, like `lastLUNInfoEx2Error`).
    public private(set) var lastPollPageError: String?

    public init(transport: any GortTransport, fetchEventLogPage: Bool = false) {
        self.transport = transport
        self.fetchEventLogPage = fetchEventLogPage
    }

    public func configure(fetchEventLogPage: Bool, fetchSingleInitiatorOverlay: Bool) {
        self.fetchEventLogPage = fetchEventLogPage
        self.fetchSingleInitiatorOverlay = fetchSingleInitiatorOverlay
    }

    private func nextSequence() -> UInt8 {
        sequenceNumber &+= 1
        return sequenceNumber
    }

    public func pollSnapshot() async throws -> GortSnapshot {
        // Partial-success polling: every core page below is fetched/parsed
        // independently. A failure falls back to the same field from the last
        // good snapshot (or a sane B810i default on the very first poll) and is
        // recorded in `lastPollPageError` instead of throwing. Previously each
        // page used bare `try`, so a single ancillary page hiccup on live
        // hardware aborted the entire snapshot — the store kept the previous
        // snapshot on throw, but on first connect (nothing cached yet) the UI
        // sat blank, LUN list included.
        lastPollPageError = nil

        let proto: ESAProtocolVersionPage
        do {
            proto = try ESAModePageCodec.parseProtocolVersion(
                try await modeSense(subPage: .protocolVersion, payloadSize: 0x06))
        } catch {
            lastPollPageError = "0x06 protocol version unavailable: \(error.localizedDescription)"
            proto = lastGoodSnapshot?.protocolVersion ?? ESAProtocolVersionPage(major: 2, minor: 1)
        }

        let cfg: ESAConfigurationPage
        do {
            cfg = try ESAModePageCodec.parseConfigurationInfo(
                try await modeSense(subPage: .configurationInfo, payloadSize: 0x1c))
        } catch {
            lastPollPageError = "0x01 configuration unavailable: \(error.localizedDescription)"
            cfg = lastGoodSnapshot?.configuration
                ?? ESAConfigurationPage(maxSlotCount: 8, maxLUNCount: 0, maxLUNSize: 0)
        }

        let fw: ESAFirmwarePage
        do {
            fw = try ESAModePageCodec.parseFirmwareInfo(
                try await modeSense(subPage: .firmwareInfo, payloadSize: 0x13a))
        } catch {
            lastPollPageError = "0x08 firmware info unavailable: \(error.localizedDescription)"
            fw = lastGoodSnapshot?.firmware
                ?? ESAFirmwarePage(major: 0, minor: 0, buildNumber: 0, releaseDate: "", architecture: "", versionString: "")
        }

        let sys: ESASystemSettingsPage
        do {
            sys = try ESAModePageCodec.parseSystemSettings(
                try await modeSense(subPage: .systemSettings, payloadSize: 0x2a))
        } catch {
            lastPollPageError = "0x05 system settings unavailable: \(error.localizedDescription)"
            sys = lastGoodSnapshot?.settings
                ?? ESASystemSettingsPage(deviceTimestamp: 0, gmtOffsetMinutes: 0, name: "B810i")
        }

        let status: ESAStatusPage
        do {
            status = try ESAModePageCodec.parseStatusInfo(
                try await modeSense(subPage: .statusInfo, payloadSize: 0x18))
        } catch {
            lastPollPageError = "0x09 status unavailable: \(error.localizedDescription)"
            status = lastGoodSnapshot?.status ?? ESAStatusPage(statusFlags: [])
        }

        let cap: ESACapacityPage
        do {
            cap = try ESAModePageCodec.parseCapacityInfo(
                try await modeSense(subPage: .capacityInfo, payloadSize: 0x48))
        } catch {
            lastPollPageError = "0x02 capacity unavailable: \(error.localizedDescription)"
            // Preserve the last known pool numbers rather than zeroing the card.
            cap = lastGoodSnapshot?.capacity
                ?? ESACapacityPage(freeProtected: 0, usedProtected: 0, totalProtected: 0, totalUnprotected: 0)
        }

        let opt: ESAOptionsPage
        do {
            opt = try ESAModePageCodec.parseOptions(
                try await modeSense(subPage: .options, payloadSize: 0x0d))
        } catch {
            lastPollPageError = "0x30 options unavailable: \(error.localizedDescription)"
            opt = lastGoodSnapshot?.options ?? ESAOptionsPage()
        }

        let opt2: ESAOptions2Page
        do {
            opt2 = try ESAModePageCodec.parseOptions2(
                try await modeSense(subPage: .options2, payloadSize: 0x200))
        } catch {
            lastPollPageError = "0x31 options2 unavailable: \(error.localizedDescription)"
            opt2 = lastGoodSnapshot?.options2 ?? ESAOptions2Page()
        }

        // Bays: prefer the rich 0x35 page, fall back to 0x03, then to the last
        // good bay list. Allocation lengths stay within the OEM maximum page
        // sizes (`ESASlotInfo2::getMaximumModePageSize` = 0x51c,
        // `ESASlotInfo::getMaximumModePageSize` = 0x360); the old 0x03 request
        // of 0x365 exceeded the firmware maximum.
        let slot2Alloc = UInt16(min(0x0c + Int(max(8, cfg.maxSlotCount)) * 0x6c, 0x51c))
        // 0x03 page geometry: 5-byte header + count × 0x48-byte records.
        let slot1Alloc = UInt16(min(5 + Int(max(8, cfg.maxSlotCount)) * 0x48, 0x360))
        var bays: [ESADriveBay] = []
        if let slot2Raw = try? await modeSense(subPage: .slotInfo2, payloadSize: slot2Alloc),
           let parsed2 = try? ESAModePageCodec.parseSlotInfo2(slot2Raw),
           !parsed2.isEmpty {
            bays = parsed2
        }
        if bays.isEmpty,
           let slotRaw = try? await modeSense(subPage: .slotInfo, payloadSize: slot1Alloc),
           let parsed1 = try? ESAModePageCodec.parseSlotInfo(slotRaw),
           !parsed1.isEmpty {
            bays = parsed1
        }
        // Defensive merge: if 0x35 reported bays but left every physical
        // capacity at zero, backfill capacities from 0x03 (matched by slot)
        // so the pool-by-drives makeup survives firmware variants that only
        // populate capacities on one of the two pages.
        if !bays.isEmpty, bays.allSatisfy({ $0.physicalCapacity == 0 }),
           let slotRaw = try? await modeSense(subPage: .slotInfo, payloadSize: slot1Alloc),
           let parsed1 = try? ESAModePageCodec.parseSlotInfo(slotRaw),
           !parsed1.isEmpty {
            bays = bays.map { bay in
                guard let fb = parsed1.first(where: { $0.slotID == bay.slotID }),
                      fb.effectiveCapacity > 0 else { return bay }
                return ESADriveBay(
                    slotID: bay.slotID,
                    rawStatus: bay.rawStatus,
                    errorCount: bay.errorCount,
                    diskState: bay.diskState,
                    diskKind: bay.diskKind,
                    temperatureCelsius: bay.temperatureCelsius,
                    lifeRemainingPercent: bay.lifeRemainingPercent,
                    rotationalSpeedCode: bay.rotationalSpeedCode,
                    manufacturer: bay.manufacturer,
                    model: bay.model,
                    firmwareRevision: bay.firmwareRevision,
                    serialNumber: bay.serialNumber,
                    physicalCapacity: fb.physicalCapacity,
                    managedCapacity: fb.managedCapacity
                )
            }
        }
        if bays.isEmpty, let cachedBays = lastGoodSnapshot?.bays, !cachedBays.isEmpty {
            // Both slot pages failed: keep showing the last known chassis.
            if lastPollPageError == nil {
                lastPollPageError = "0x35/0x03 slot info unavailable — showing last known bays"
            }
            bays = cachedBays
        }

        // Authoritative volume list: sysop 0x83 getLUNsInfoEx2, paged until the final batch.
        // (The 0x04 mode page below only carries capacity for protected-pool LUNs.)
        // Keep a cached copy of the last good 0x83 volume list so a transient failure across
        // the 8-batch exchange on live hardware never makes volumes disappear.
        lastLUNInfoEx2Error = nil
        var ex2Vols: [ESALUNVolume]?
        /// Set when this poll's empty 0x83 enumeration was *accepted* (second
        /// consecutive clean empty). The volume-cache guard below then treats a
        /// clean-empty merged result as genuine immediately, instead of stacking
        /// a second two-poll grace period on top (which would need 4 polls ≈40 s
        /// to honour a real delete-everything).
        var acceptedEmptyEx2ThisPoll = false
        do {
            let ex2Raw = try await sysopDataInPaged(
                opcode: 0x83, batchSize: ESAModePageCodec.lunInfoEx2BatchBytes)
            do {
                let parsed = try ESAModePageCodec.parseLUNInfoEx2(ex2Raw)
                if parsed.isEmpty, let cached = cachedLUNInfoEx2, !cached.isEmpty {
                    // A *successful but empty* 0x83 enumeration must not wipe the
                    // list either: with ex2Vols empty the merge below is skipped,
                    // the 0x04 page contributes just LUN 0, and the (non-empty)
                    // result would poison the cache with [LUN 0]. Fall back to
                    // the cache and only accept an empty table after it repeats
                    // on two consecutive clean polls (mirrors the rule below).
                    consecutiveEmptyEx2Polls += 1
                    if consecutiveEmptyEx2Polls >= 2 {
                        ex2Vols = parsed
                        cachedLUNInfoEx2 = nil
                        consecutiveEmptyEx2Polls = 0
                        acceptedEmptyEx2ThisPoll = true
                    } else {
                        ex2Vols = cached
                    }
                } else {
                    ex2Vols = parsed
                    if !parsed.isEmpty {
                        cachedLUNInfoEx2 = parsed
                        consecutiveEmptyEx2Polls = 0
                    }
                }
            } catch {
                lastLUNInfoEx2Error = "0x83 getLUNsInfoEx2 parse failed: \(error.localizedDescription)"
                ex2Vols = cachedLUNInfoEx2
            }
        } catch {
            lastLUNInfoEx2Error = "0x83 getLUNsInfoEx2 fetch failed: \(error.localizedDescription)"
            ex2Vols = cachedLUNInfoEx2
        }

        var lunInfoError: Error?
        var legacyVolumes: [ESALUNVolume] = []
        do {
            let lunRaw = try await modeSense(subPage: .lunInfo, payloadSize: 0x135)
            do {
                legacyVolumes = try ESAModePageCodec.parseLUNInfo(lunRaw)
            } catch {
                // Record the parse failure too: with `try?` here a malformed/short 0x04 page
                // would silently yield `legacyVolumes == []` *without* setting an error, defeating
                // the cache guard below and letting one bad poll wipe the list.
                lunInfoError = error
            }
        } catch {
            lunInfoError = error
        }

        var volumes: [ESALUNVolume]
        if let ex2Vols {
            // 0x83 (getLUNsInfoEx2) is the authoritative LUN inventory on B810i fw 2.0.1.
            // Never seed `volumes` with leftover 0x04 records not present in `ex2Vols`:
            // 0x04 always emits a pool-aggregate dummy record at slot 0 (lunID=0, uniqueID=0,
            // maxCapacity=totalProtected) whenever any volume exists, so retaining unmatched
            // 0x04 records synthesizes a phantom "LUN 0" whenever real LUN 0 has been deleted.
            volumes = ex2Vols.map { v in
                guard let legacy = legacyVolumes.first(where: { $0.lunID == v.lunID }) else {
                    return v
                }
                var merged = v
                if merged.maxCapacityBytes == 0 { merged.maxCapacityBytes = legacy.maxCapacityBytes }
                if merged.uniqueID == 0 { merged.uniqueID = legacy.uniqueID }
                if merged.name.isEmpty { merged.name = legacy.name }
                if merged.iSCSITargetName.isEmpty { merged.iSCSITargetName = legacy.iSCSITargetName }
                if merged.connectedInitiators.isEmpty { merged.connectedInitiators = legacy.connectedInitiators }
                return merged
            }
            volumes.sort { $0.lunID < $1.lunID }
        } else {
            volumes = legacyVolumes
        }

        // Guard against transient poll hiccups wiping out known volumes.
        //
        // The UI previously lost its iSCSI list a few seconds after connecting because a
        // poll that returned no volumes “successfully” (see above) replaced the cache with
        // an empty array. Rules now:
        //   1. A non-empty result always refreshes the cache (and resets the empty counter).
        //   2. An empty result with *any* transport/parse error falls back to the cache.
        //   3. An empty result with no error at all is only trusted after it repeats on two
        //      consecutive polls (≈20 s at the default interval); before that we keep
        //      showing the cached list so a single hiccup is invisible to the user.
        if !volumes.isEmpty {
            cachedVolumes = volumes
            consecutiveEmptyVolumePolls = 0
        } else if lastLUNInfoEx2Error != nil || lunInfoError != nil {
            // Transient failure: never let it clear the cache.
            volumes = cachedVolumes ?? []
            consecutiveEmptyVolumePolls = 0
        } else if let cached = cachedVolumes, !cached.isEmpty {
            consecutiveEmptyVolumePolls += 1
            if consecutiveEmptyVolumePolls >= 2 || acceptedEmptyEx2ThisPoll {
                // Two clean empty polls in a row: this is a real "no LUNs" state.
                cachedVolumes = []
                consecutiveEmptyVolumePolls = 0
            } else {
                volumes = cached
            }
        } else {
            cachedVolumes = []
            consecutiveEmptyVolumePolls = 0
        }

        // Overlay each LUN's host access mode from the 0x0b ESASetSingleInitiator page.
        // Disabled by default: B810i firmware does not implement this page and hangs on it.
        if fetchSingleInitiatorOverlay,
           let siRaw = try? await modeSense(subPage: .setSingleInitiator, payloadSize: 0x10),
           let siEntries = try? ESAModePageCodec.parseSetSingleInitiator(siRaw) {
            for entry in siEntries {
                if let idx = volumes.firstIndex(where: { $0.lunID == entry.lunID }) {
                    volumes[idx].singleInitiator = entry.enforce
                }
            }
        }

        let netIfs: [ESANetworkInterfaceInfo]
        if let netRaw = try? await modeSense(subPage: .networkInterfaces, payloadSize: 0x148),
           let parsedNet = try? ESAModePageCodec.parseNetworkInterfaces(netRaw) {
            netIfs = parsedNet
        } else {
            netIfs = [
                ESANetworkInterfaceInfo(
                    id: 0,
                    ipAddress: opt2.port1IPAddress,
                    subnetMask: opt2.port1SubnetMask,
                    gateway: opt2.port1Gateway,
                    mtu: UInt32(opt2.port1MTU),
                    macOrName: "iSCSI Port 1"
                ),
                ESANetworkInterfaceInfo(
                    id: 1,
                    ipAddress: opt2.port2IPAddress,
                    subnetMask: opt2.port2SubnetMask,
                    gateway: opt2.port2Gateway,
                    mtu: UInt32(opt2.port2MTU),
                    macOrName: "iSCSI Port 2"
                )
            ]
        }

        let serial: String
        if let vpdRaw = try? await transport.dataIn(cdb: ESACDB.inquiry6(vpdPage: 0x80, allocationLength: 0x24), expectedLength: 0x24),
           let parsedSerial = try? ESAModePageCodec.parseVPDSerial(vpdRaw),
           !parsedSerial.isEmpty {
            serial = parsedSerial
        } else {
            // Prefer the serial from the last good poll over the placeholder so
            // simulator detection / identity survives a transient VPD failure.
            serial = lastGoodSnapshot?.serialNumber ?? "DRB810I000000"
        }

        let dim = (try? await getDimLevel()) ?? 7

        // Extended telemetry pages (B810i generation): 0x33 ESASystemInfo (served 0x14),
        // 0x34 ESASystemPerformance (served 0x1c) — best-effort, polling must never
        // hard-fail on them. The 0x80 ESAEventMessages page hangs B810i firmware
        // (2.0.1, live-verified), so it is gated behind `fetchEventLogPage`.
        let sysInfo = (try? await modeSense(subPage: .systemInfo, payloadSize: 0x14))
            .flatMap { try? ESAModePageCodec.parseSystemInfo($0) }
        let perf = (try? await modeSense(subPage: .systemPerformance, payloadSize: 0x1c))
            .flatMap { try? ESAModePageCodec.parseSystemPerformance($0) }
        let events: ESAEventLogPage?
        if fetchEventLogPage {
            events = (try? await modeSense(subPage: .eventLogOrSerial, payloadSize: 0x1000))
                .flatMap { try? ESAModePageCodec.parseEventLog($0) }
        } else {
            events = nil
        }

        let snapshot = GortSnapshot(
            host: await transport.hostDescription,
            serialNumber: serial,
            settings: sys,
            protocolVersion: proto,
            configuration: cfg,
            firmware: fw,
            status: status,
            capacity: cap,
            options: opt,
            options2: opt2,
            bays: bays,
            volumes: volumes,
            networkInterfaces: netIfs,
            ledDimLevel: dim,
            systemInfo: sysInfo,
            systemPerformance: perf,
            eventLog: events
        )
        // Remember this assembly as the fallback source for the next poll's
        // per-page failures (see the partial-success comment at the top).
        lastGoodSnapshot = snapshot
        return snapshot
    }

    public func modeSense(subPage: ESASubPage, payloadSize: UInt16) async throws -> Data {
        // Matches getESAModePageObject @ 0x1000a312c: allocLen = maxPageSize + 0x10
        let alloc = payloadSize &+ 0x10
        let cdb = ESACDB.modeSense10(subPage: subPage.rawValue, allocationLength: alloc)
        return try await transport.dataIn(cdb: cdb, expectedLength: UInt32(alloc))
    }

    /// Raw data-in 0xea sysop capture (read-only; allowed by the safe-mode gate).
    /// Used to inspect vendor sysop payloads (e.g. 0x83 getLUNsInfoEx2) before writing decoders.
    ///
    /// CDB byte semantics (per `ESASystemOperationCDB` @ 0x1000c57d6): [3]=opcode,
    /// [4]=the caller-supplied parameter byte, [6]=flags, [9]=trailing parameter.
    /// For most sysops [4] carries the session sequence (auto-incremented in
    /// DDService64d); for paged 0x83 it carries the pager start instead — see
    /// `sysopDataInPaged`. `subParam` therefore lands at CDB[4], NOT CDB[9].
    public func sysopDataIn(opcode: UInt8, length: UInt16, subParam: UInt8 = 0, byte9: UInt8 = 0) async throws -> Data {
        let cdb = ESACDB.systemOperation(
            opcode: opcode, sequence: subParam, length: length, isDataIn: true,
            controlByte: byte9
        )
        return try await transport.dataIn(cdb: cdb, expectedLength: UInt32(length))
    }

    /// Paged data-in sysop fetch (ESASCSISession::getLUNsInfoEx2 @ 0x1000a4b7c model):
    /// batch 0 starts at pager-start 0; each subsequent batch starts at (last record's
    /// first byte) + 1; the batch header's [2] bit0 set means "final batch". Records are
    /// variable-size: 0x11d fixed part + n*(0xe0 name block [+ 4 IP when version >= 2]),
    /// so the pager walks each record with its real stride rather than assuming a constant one.
    ///
    /// Wire layout (verified in the 6-arg `sendSystemOperation` overload
    /// @ 0x1000a38b8 that getLUNsInfoEx2 calls): the pager start goes in CDB[4]
    /// (the byte most sysops use for their sequence number) and a constant 1 in
    /// CDB[9]. Putting an ever-increasing sequence in CDB[4] instead — as this
    /// client previously did — makes the firmware page from that sequence value:
    /// poll 1 (sequence 2,3,4…) accidentally enumerates the whole table, but by
    /// poll 2 the sequence exceeds the maximum LUN id, the firmware returns an
    /// empty final batch, and the volume list collapses to the 0x04-only LUN 0.
    public func sysopDataInPaged(opcode: UInt8, batchSize: UInt16) async throws -> [Data] {
        var batches: [Data] = []
        var start: UInt8 = 0
        for _ in 0..<64 {
            let raw = try await sysopDataIn(opcode: opcode, length: batchSize, subParam: start, byte9: 1)
            batches.append(raw)
            let bytes = [UInt8](raw)
            guard bytes.count >= 3, bytes[2] & 1 == 0 else { break }   // bit0 set == final batch
            let version = bytes[0]
            let count = Int(bytes[1])
            guard count > 0 else { break }

            func walk(perInitiator: Int) -> (off: Int, lastFirst: UInt8)? {
                var off = 3
                var lastFirst: UInt8 = 0
                for _ in 0..<count {
                    guard off + 0x11d <= bytes.count else { return nil }
                    let n = min(4, Int(bytes[off + 0x107]))
                    lastFirst = bytes[off]
                    off += 0x11d + n * perInitiator
                }
                guard off <= bytes.count else { return nil }
                return (off, lastFirst)
            }

            let preferred = version >= 2 ? 0xe4 : 0xe0
            let alt = version >= 2 ? 0xe0 : 0xe4
            if let w = walk(perInitiator: preferred), w.off == bytes.count || version >= 2 {
                start = w.lastFirst &+ 1
            } else if let w = walk(perInitiator: alt), w.off == bytes.count {
                start = w.lastFirst &+ 1
            } else if let w = walk(perInitiator: preferred) {
                start = w.lastFirst &+ 1
            } else {
                throw ESAError.truncatedData(expected: 3 + count * 0x11d, actual: bytes.count, context: "sysop batch total")
            }
        }
        return batches
    }

    /// Streams the chassis User Event Log via `0xea` `0x22` (`ESA_SYSOPID_USER_EVENT_LOG`),
    /// matching `ESASCSISession::getUserEventLog` (@ `0x1000a83bc`):
    /// - Chunk 1 sends `flags = 0x20` (`b6 = 1`), `length = 0x8000`.
    /// - Subsequent chunks send `flags = 0x00` until EOT (`0x04`), empty data, or a shorter chunk.
    /// Read-only safe (`CDB[2] & 0x80 != 0`).
    public func fetchUserEventLog() async throws -> String {
        var combined = Data()
        var firstChunk = true
        var prevLen = 0
        let seq = nextSequence()
        for _ in 0..<64 {
            let cdb = ESACDB.systemOperation(
                opcode: ESASysOp.userEventLog.rawValue,
                sequence: seq,
                length: 0x8000,
                isDataIn: true,
                flags: firstChunk ? 0x20 : 0x00
            )
            let chunk = try await transport.dataIn(cdb: cdb, expectedLength: 0x8000)
            if chunk.isEmpty || chunk.first == 0x04 {
                break
            }
            combined.append(chunk)
            let len = chunk.count
            // Stop immediately if a chunk is shorter than the previous chunk, or if
            // the first chunk returned a small/non-block-aligned payload (entire log fit).
            let isBlockAligned = (len == 0x1000 || len == 0x2000 || len == 0x4000 || len >= 0x7000)
            if len < prevLen || (firstChunk && !isBlockAligned) {
                break
            }
            prevLen = len
            firstChunk = false
        }
        return String(decoding: combined, as: UTF8.self)
    }

    // MARK: Read-Only Safe Sysops

    public func getDimLevel() async throws -> UInt16 {
        let cdb = ESACDB.systemOperation(
            opcode: ESASysOp.getDimLevel.rawValue,
            sequence: nextSequence(),
            length: 2,
            isDataIn: true
        )
        let resp = try await transport.dataIn(cdb: cdb, expectedLength: 2)
        guard resp.count >= 2 else {
            throw ESAError.truncatedData(expected: 2, actual: resp.count, context: "getDimLevel")
        }
        return resp.withUnsafeBytes { Wire.be16($0.bindMemory(to: UInt8.self), 0) }
    }

    // MARK: Mutating Operations (Protected by Read-Only Safe Mode Gate)

    public func identifyBlinkLEDs() async throws {
        let cdb = ESACDB.systemOperation(
            opcode: ESASysOp.identifyESA.rawValue,
            sequence: nextSequence(),
            length: 1,
            isDataIn: false
        )
        try await transport.dataOut(cdb: cdb, payload: Data([0x00]), operationName: "Identify (Blink LEDs)")
    }

    /// Sets bezel brightness. `position` is a 1…10 slider value (the same
    /// scale the OEM Dashboard slider uses); it is converted to the raw
    /// sysop-0x21 value via `ESADimScale` — firmware does not accept the
    /// 1–10 values directly (e.g. position 7 must send 15).
    public func setDimLevel(_ position: UInt16) async throws {
        let clamped = min(10, max(1, position))
        var payload = [UInt8](repeating: 0, count: 2)
        Wire.putBE16(&payload, 0, ESADimScale.raw(forPosition: clamped))
        let cdb = ESACDB.systemOperation(
            opcode: ESASysOp.setDimLevel.rawValue,
            sequence: nextSequence(),
            length: 2,
            isDataIn: false
        )
        try await transport.dataOut(cdb: cdb, payload: Data(payload), operationName: "Set LED Brightness")
    }

    public func renameArray(_ newName: String, currentSettings: ESASystemSettingsPage) async throws {
        let page = ESAModePageCodec.generateSystemSettings(
            timestamp: UInt32(Date().timeIntervalSince1970),
            gmtOffsetMinutes: currentSettings.gmtOffsetMinutes,
            name: newName
        )
        let cdb = ESACDB.modeSelect10(subPage: ESASubPage.systemSettings.rawValue, payloadLength: UInt16(page.count))
        try await transport.dataOut(cdb: cdb, payload: page, operationName: "Rename Array")
    }

    public func pushOSUsedCapacity(_ entries: [UsedCapacityEntry]) async throws {
        let page = ESAModePageCodec.generateSetUsedCapacity(entries)
        let cdb = ESACDB.modeSelect10(subPage: ESASubPage.setUsedCapacity.rawValue, payloadLength: UInt16(page.count))
        try await transport.dataOut(cdb: cdb, payload: page, operationName: "Sync Used Capacity LEDs")
    }

    public func standby() async throws {
        let cdb = ESACDB.systemOperation(
            opcode: ESASysOp.standbyESA.rawValue,
            sequence: nextSequence(),
            length: 1,
            isDataIn: false
        )
        try await transport.dataOut(cdb: cdb, payload: Data([0x00]), operationName: "Standby Array")
    }

    /// Power off the controller exclusively: sysop 0x17 (`ESA_SYSOPID_POWER_OFF_ESA`,
    /// per `ESASCSISession::powerOffESA` @ 0x1000a7d70 in DDService64d).
    public func powerOff() async throws {
        let cdb = ESACDB.systemOperation(
            opcode: ESASysOp.powerOffESA.rawValue,
            sequence: nextSequence(),
            length: 1,
            isDataIn: false
        )
        try await transport.dataOut(cdb: cdb, payload: Data([0x00]), operationName: "Power Off Array")
    }

    /// Full OEM shutdown sequence for MP/B810i devices, mirroring
    /// `ESAMPDevice::shutdownESA` (@ 0x10008c74c): power-off sysop 0x17, a
    /// 500 ms pause, then standby sysop 0x0d. (OEM also unmounts volumes and
    /// logs out iSCSI sessions host-side first; this client cannot do that —
    /// the UI confirm dialog instructs the user to eject volumes first.)
    /// This is what the OEM Dashboard's "Shutdown" command sends; sending
    /// standby (0x0d) alone only spins the chassis down without power-off.
    public func shutdown() async throws {
        try await powerOff()
        try? await Task.sleep(for: .milliseconds(500))
        try await standby()
    }

    public func restartArray() async throws {
        let cdb = ESACDB.systemOperation(
            opcode: ESASysOp.restartESA.rawValue,
            sequence: nextSequence(),
            length: 1,
            isDataIn: false
        )
        try await transport.dataOut(cdb: cdb, payload: Data([0x00]), operationName: "Restart Array")
        await transport.disconnect()
    }

    public func formatAllVolumes() async throws {
        let cdb = ESACDB.systemOperation(
            opcode: ESASysOp.formatESA.rawValue,
            sequence: nextSequence(),
            length: 1,
            isDataIn: false
        )
        try await transport.dataOut(cdb: cdb, payload: Data([0x00]), operationName: "Format Volumes")
        cachedLUNInfoEx2 = nil
        cachedVolumes = nil
        consecutiveEmptyEx2Polls = 0
        consecutiveEmptyVolumePolls = 0
        await transport.disconnect()
    }

    public func setOptions(
        yellowPercent: UInt8,
        redPercent: UInt8,
        realtimeDataCheck: Bool,
        current: ESAOptionsPage
    ) async throws {
        let page = ESAModePageCodec.generateOptions(
            yellowWhole: yellowPercent,
            redWhole: redPercent,
            realtimeDataCheck: realtimeDataCheck,
            scrubType: current.backgroundScrubType,
            scrubParam: current.backgroundScrubParam
        )
        let cdb = ESACDB.modeSelect10(subPage: ESASubPage.options.rawValue, payloadLength: UInt16(page.count))
        try await transport.dataOut(cdb: cdb, payload: page, operationName: "Update Alert Thresholds")
    }

    public func setOptions2(
        dualDiskRedundancy: Bool,
        spinDownMinutes: UInt16,
        current: ESAOptions2Page
    ) async throws {
        // Bit 0 (0x1) = dual-disk redundancy; bit 1 (0x2) = spin-down enabled.
        var mask: UInt64 = dualDiskRedundancy
            ? (current.featureStatesMask | 0x1)
            : (current.featureStatesMask & ~0x1)
        if spinDownMinutes > 0 {
            mask |= 0x2
        } else {
            mask &= ~0x2
        }
        let page = ESAModePageCodec.generateOptions2(
            featureStatesMask: mask,
            spinDownDelayMinutes: spinDownMinutes,
            port1IP: current.port1IPAddress,
            port1Mask: current.port1SubnetMask,
            port1Gateway: current.port1Gateway,
            port1MTU: current.port1MTU,
            port2IP: current.port2IPAddress,
            port2Mask: current.port2SubnetMask,
            port2Gateway: current.port2Gateway,
            port2MTU: current.port2MTU
        )
        let cdb = ESACDB.modeSelect10(subPage: ESASubPage.options2.rawValue, payloadLength: UInt16(page.count))
        try await transport.dataOut(cdb: cdb, payload: page, operationName: "Update Redundancy & Power")
    }

    public func setOptions2(_ updated: ESAOptions2Page) async throws {
        let page = ESAModePageCodec.generateOptions2(
            featureStatesMask: updated.featureStatesMask,
            spinDownDelayMinutes: updated.spinDownDelayMinutes,
            port1IP: updated.port1IPAddress,
            port1Mask: updated.port1SubnetMask,
            port1Gateway: updated.port1Gateway,
            port1MTU: updated.port1MTU,
            port2IP: updated.port2IPAddress,
            port2Mask: updated.port2SubnetMask,
            port2Gateway: updated.port2Gateway,
            port2MTU: updated.port2MTU
        )
        let cdb = ESACDB.modeSelect10(subPage: ESASubPage.options2.rawValue, payloadLength: UInt16(page.count))
        try await transport.dataOut(cdb: cdb, payload: page, operationName: "Update Redundancy & Power")
    }

    /// Writes the `0x32` ESAModePageB1200NetworkInterfaces page — the authoritative
    /// network configuration path on B810i firmware 2.0.1 (`SetNetworkInfoEx`).
    public func updateNetworkInterfaces(_ interfaces: [ESANetworkInterfaceInfo]) async throws {
        let page = ESAModePageCodec.generateNetworkInterfaces(interfaces)
        let cdb = ESACDB.modeSelect10(subPage: ESASubPage.networkInterfaces.rawValue, payloadLength: UInt16(page.count))
        try await transport.dataOut(cdb: cdb, payload: page, operationName: "Update Network Configuration")
    }

    public func setSingleInitiator(lunID: UInt8, enforce: Bool) async throws {
        let page = ESAModePageCodec.generateSetSingleInitiator(lunID: lunID, enforce: enforce)
        let cdb = ESACDB.modeSelect10(subPage: ESASubPage.setSingleInitiator.rawValue, payloadLength: UInt16(page.count))
        try await transport.dataOut(cdb: cdb, payload: page, operationName: enforce ? "Enforce Single Initiator" : "Allow Multi-Host")
    }

    /// Configures or clears per-LUN iSCSI CHAP authentication (`0x55 0x0a ESASetCHAP`).
    /// Passing an empty `secret` disables CHAP on the target LUN.
    public func setCHAP(lunID: UInt8, secret: String) async throws {
        guard secret.utf8.count <= ESAModePageCodec.maxCHAPSecretUTF8Bytes else {
            throw ESAError.invalidArgument(
                "CHAP secret must be at most \(ESAModePageCodec.maxCHAPSecretUTF8Bytes) UTF-8 bytes."
            )
        }
        let page = ESAModePageCodec.generateSetCHAP(lunID: lunID, secret: secret)
        let cdb = ESACDB.modeSelect10(subPage: ESASubPage.setCHAP.rawValue, payloadLength: UInt16(page.count))
        try await transport.dataOut(
            cdb: cdb,
            payload: page,
            operationName: secret.isEmpty ? "Disable LUN CHAP" : "Set LUN CHAP Secret"
        )
    }

    /// OEM sysop 0x0f — `ESASCSISession::resizeLUNS` (DDService64d @ 0x1000a7f78):
    /// a **global** LUN repartition. The 4-byte Data-Out payload is the new
    /// uniform LUN size in **TiB (2^40 bytes)** as BE32 — the same unit the OEM
    /// eCmdFormatLUN (0x22) XML `LunSize` parameter uses; the service's
    /// `ResizePartitionFormat` @ 0x10006b7a2 logs "NEW LUN SIZE: %d TB" for it.
    ///
    /// **DESTRUCTIVE.** The OEM's only call site (`ResizePartitionFormat` @
    /// 0x10006ba63) runs it as step 2 of Format LUN: unmount volumes → 0x0f
    /// re-tile → `RemoveAllLUNs` @ 0x10006ba8f (deletes **every** LUN) → poll
    /// for the re-tiled LUNs → `DoPartitionFormat` @ 0x10006bb69. No formatted
    /// LUN survives, and the device restarts ("RESIZING LUN SIZE. EXPECT ARRAY
    /// RESTART" @ 0x100401d9a). It is kept here only as byte-verified protocol
    /// knowledge (see `resizeLUNsWireFormat` test) — no UI calls it. For
    /// per-LUN size changes use delete (0x13) + create (0x12) instead.
    public func resizeLUNs(newSizeInTiB: UInt32) async throws {
        var payload = [UInt8](repeating: 0, count: 4)
        Wire.putBE32(&payload, 0, newSizeInTiB)
        let cdb = ESACDB.systemOperation(
            opcode: ESASysOp.resizeLUNs.rawValue,
            sequence: nextSequence(),
            length: 4,
            isDataIn: false
        )
        try await transport.dataOut(cdb: cdb, payload: Data(payload), operationName: "Resize LUNs")
        cachedLUNInfoEx2 = nil
        cachedVolumes = nil
        consecutiveEmptyEx2Polls = 0
        consecutiveEmptyVolumePolls = 0
        await transport.disconnect()
    }

    // MARK: - Volume (LUN) Management

    /// Fetches the next free unique LUN ID the firmware is willing to assign.
    /// Backed by sysop 0x20 (`getNextUniqueLUNID`), returning a 2-byte big-endian ID.
    public func nextUniqueLUNID() async throws -> UInt16 {
        let cdb = ESACDB.systemOperation(
            opcode: ESASysOp.getNextUniqueLUNID.rawValue,
            sequence: nextSequence(),
            length: 2,
            isDataIn: true
        )
        let resp = try await transport.dataIn(cdb: cdb, expectedLength: 2)
        guard resp.count >= 2 else {
            throw ESAError.truncatedData(expected: 2, actual: resp.count, context: "getNextUniqueLUNID")
        }
        return resp.withUnsafeBytes { Wire.be16($0.bindMemory(to: UInt8.self), 0) }
    }

    /// Adds a new thin-provisioned iSCSI volume (LUN) of the given `maxCapacityBytes`
    /// using the B810i FW 2.0.1 creation pipeline:
    ///   1. `0xea 0x20` (`getNextUniqueLUNID`) to allocate a monotonic unique ID.
    ///   2. `0xea 0x12` (`createLUN`) with `[be64 maxCapacityBytes, 0, 0, be16 uniqueID]`,
    ///      which creates an unformatted LUN (`mPartitionFormat = 0x01`, initially Multi-Host).
    ///   3. `0xea 0x83` (`getLUNsInfoEx2`) to discover the firmware-assigned LUN id.
    ///   4. `0x55 0x0b` (`setSingleInitiator`) so new volumes default to Single Initiator (`enforce = true`)
    ///      rather than firmware's initial Multi-Host state.
    ///   5. When `format == .fat32`, runs `0xea 0x10` (`partitionFormatESA` op=1, subOp=0)
    ///      and optional UTF-16LE `0x55 0x0d` (`setLUNName`).
    @discardableResult
    public func addVolume(
        name: String = "",
        maxCapacityBytes: UInt64,
        format: ESACreationFormat = .unformatted,
        singleInitiator: Bool = true
    ) async throws -> UInt8 {
        let uniqueID = try await nextUniqueLUNID()

        var createPayload = [UInt8](repeating: 0, count: 12)
        Wire.putBE64(&createPayload, 0, maxCapacityBytes)
        Wire.putBE16(&createPayload, 10, uniqueID)
        let createCdb = ESACDB.systemOperation(
            opcode: ESASysOp.createLUN.rawValue,
            sequence: nextSequence(),
            length: 12,
            isDataIn: false
        )
        try await transport.dataOut(
            cdb: createCdb,
            payload: Data(createPayload),
            operationName: "Add Volume (Create LUN)"
        )

        let batches = try await sysopDataInPaged(
            opcode: ESASysOp.getLUNsInfoEx2.rawValue,
            batchSize: ESAModePageCodec.lunInfoEx2BatchBytes
        )
        let volumes = try ESAModePageCodec.parseLUNInfoEx2(batches)
        guard let created = volumes.first(where: { $0.uniqueID == uniqueID }) else {
            throw ESAError.networkError("Created LUN (uniqueID=\(uniqueID)) did not appear in 0x83 enumeration")
        }
        let assignedLUN = created.lunID

        try await setSingleInitiator(lunID: assignedLUN, enforce: singleInitiator)

        if format == .fat32 {
            let cleanName = name.trimmingCharacters(in: .whitespacesAndNewlines)
            let labelText = cleanName.isEmpty ? "Volume\(assignedLUN)" : cleanName
            var formatPayload = [UInt8](repeating: 0, count: 0x220)
            Wire.putBE32(&formatPayload, 0, UInt32(assignedLUN))
            Wire.putBE32(&formatPayload, 4, 1)
            Wire.putBE32(&formatPayload, 8, 0)
            let labelBytes = Array(labelText.utf8.prefix(0x7f))
            formatPayload.replaceSubrange(0x0c..<(0x0c + labelBytes.count), with: labelBytes)
            let formatCdb = ESACDB.systemOperation(
                opcode: ESASysOp.partitionFormatESA.rawValue,
                sequence: nextSequence(),
                length: UInt16(formatPayload.count),
                isDataIn: false
            )
            try await transport.dataOut(
                cdb: formatCdb,
                payload: Data(formatPayload),
                operationName: "Add Volume (Format FAT32 LUN)"
            )

            if !cleanName.isEmpty {
                let namePage = ESAModePageCodec.generateSetLUNName(
                    lunID: assignedLUN,
                    name: cleanName,
                    format: .fat32
                )
                let nameCdb = ESACDB.modeSelect10(
                    subPage: ESASubPage.setLUNName.rawValue,
                    payloadLength: UInt16(namePage.count)
                )
                try await transport.dataOut(cdb: nameCdb, payload: namePage, operationName: "Add Volume (LUN Name)")
            }
        }

        return assignedLUN
    }

    /// Renames an existing volume (MODE SELECT sub-page 0x0d, ESASetLUNName).
    /// Encodes as UTF-16BE when `format` is `.hfsPlus` (`0x04`) and UTF-16LE otherwise.
    public func renameVolume(
        _ newLunID: UInt8,
        to newName: String,
        format: ESALUNFormat = .fat32
    ) async throws {
        let trimmed = newName.trimmingCharacters(in: .whitespacesAndNewlines)
        guard !trimmed.isEmpty else { return }
        let page = ESAModePageCodec.generateSetLUNName(lunID: newLunID, name: trimmed, format: format)
        let cdb = ESACDB.modeSelect10(subPage: ESASubPage.setLUNName.rawValue, payloadLength: UInt16(page.count))
        try await transport.dataOut(cdb: cdb, payload: page, operationName: "Rename Volume")
    }

    /// Deletes a volume via sysop `0xea 0x13` (`deleteLUN`): `[be16(uniqueID), lunID, 0x00]`.
    public func deleteVolume(_ lunID: UInt8, uniqueID: UInt16 = 0) async throws {
        var payload = [UInt8](repeating: 0, count: 4)
        Wire.putBE16(&payload, 0, uniqueID)
        payload[2] = lunID
        payload[3] = 0x00
        let cdb = ESACDB.systemOperation(
            opcode: ESASysOp.deleteLUN.rawValue,
            sequence: nextSequence(),
            length: 4,
            isDataIn: false
        )
        try await transport.dataOut(cdb: cdb, payload: Data(payload), operationName: "Delete Volume")
        cachedLUNInfoEx2?.removeAll { $0.lunID == lunID }
        cachedVolumes?.removeAll { $0.lunID == lunID }
        if cachedVolumes?.isEmpty == true {
            cachedVolumes = nil
            cachedLUNInfoEx2 = nil
        }
    }

    private func currentSerialPrefix() async -> String {
        "b810i000000"
    }
}

// MARK: - Live TCP 5001 GORTMGMT Transport (Locked Read-Only by Default)

/// File-scope stderr tracer (nonisolated, safe to call from NWConnection queue closures).
/// Only emits when the GORTCTL_TRACE=1 environment variable is set.
func gortTrace(_ msg: String) {
    if ProcessInfo.processInfo.environment["GORTCTL_TRACE"] == "1" {
        FileHandle.standardError.write(Data("[gort-trace] \(msg)\n".utf8))
    }
}

/// Shared "resumed exactly once" guard for the network-queue closures that race with a
/// timeout watchdog. Kept file-scoped so the closures can share it without capturing the
/// continuation inside a nested class (which Swift disallows).
final class OnceFlag: @unchecked Sendable {
    private let lock = NSLock()
    private var done = false
    /// Returns `true` to the first caller only; `false` to every later caller.
    /// Safe to race from network-queue and watchdog dispatch threads.
    func claim() -> Bool {
        lock.lock()
        defer { lock.unlock() }
        if done { return false }
        done = true
        return true
    }
}

public actor GortTCPTransport: GortTransport {
    public let host: String
    public let port: UInt16
    public private(set) var isReadOnlyLocked: Bool
    private var connection: NWConnection?
    private var inFlight: Bool = false
    private var waiters: [CheckedContinuation<Bool, Never>] = []

    /// Serializes TCP send/receive transactions across actor suspension points so
    /// concurrent tasks (e.g. background 10s poll + `0xea 0x22` user event log)
    /// can never interleave GORTMGMT frames on the same socket.
    ///
    /// Ownership is *transferred* to the next waiter on release: `inFlight`
    /// stays true while the resumed waiter is still waking up. (The previous
    /// clear-then-resume version let a brand-new caller barge in during that
    /// window — it saw `inFlight == false` and ran its body concurrently with
    /// the resumed waiter, interleaving frames on the wire.)
    private func withTransaction<T: Sendable>(_ body: () async throws -> T) async throws -> T {
        if inFlight {
            // Suspend until the current holder hands ownership directly to us;
            // `inFlight` remains true throughout, so no other caller can barge in.
            await withCheckedContinuation { (cont: CheckedContinuation<Bool, Never>) in
                waiters.append(cont)
            }
        } else {
            inFlight = true
        }
        defer {
            if !waiters.isEmpty {
                // Hand ownership to the oldest waiter without clearing inFlight.
                let next = waiters.removeFirst()
                next.resume(returning: true)
            } else {
                inFlight = false
            }
        }
        return try await body()
    }

    public var hostDescription: String { "\(host):\(port)" }
    public var isConnected: Bool { connection != nil }

    /// Defaults to `readOnlyLocked: true` so connecting to a real B810i cannot send
    /// MODE SELECT (0x55) or Data-Out 0xea sysops unless explicitly unlocked by the user.
    public init(host: String, port: UInt16 = GortProtocol.managementPort, readOnlyLocked: Bool = true) {
        self.host = host
        self.port = port
        self.isReadOnlyLocked = readOnlyLocked
    }

    public func setReadOnlyLocked(_ locked: Bool) {
        self.isReadOnlyLocked = locked
    }

    /// Lightweight stderr trace (only when GORTCTL_TRACE=1) to diagnose live-connection hangs.
    private func trace(_ msg: String) {
        gortTrace(msg)
    }

    /// Bounded connect: `NWConnection` can sit in `.waiting` for tens of seconds
    /// against a non-routable IP, so a watchdog cancels the connection and fails
    /// the probe after `timeout` seconds (default 4 s — enough for a same-subnet
    /// B810i, short enough to keep launch discovery snappy).
    public func connect() async throws {
        try await connect(timeout: 4.0)
    }

    public func connect(timeout: TimeInterval) async throws {
        try await withTransaction {
            guard let nwPort = NWEndpoint.Port(rawValue: port) else {
                throw ESAError.networkError("Invalid TCP port \(port)")
            }
            connection?.cancel()
            connection = nil
            let conn = NWConnection(host: NWEndpoint.Host(host), port: nwPort, using: .tcp)
            self.connection = conn
            let hostStr = host
            let portStr = port
            trace("connect: started NWConnection to \(hostStr):\(portStr)")

            try await withCheckedThrowingContinuation { (cont: CheckedContinuation<Void, Error>) in
                let gate = OnceFlag()
                let watchdog = DispatchWorkItem {
                    if gate.claim() {
                        conn.cancel()
                        cont.resume(throwing: ESAError.networkError("Connection to \(hostStr):\(portStr) timed out after \(Int(timeout))s"))
                    }
                }
                DispatchQueue.global(qos: .userInitiated).asyncAfter(deadline: .now() + timeout, execute: watchdog)
                conn.stateUpdateHandler = { state in
                    gortTrace("state: \(state)")
                    // Non-terminal transitions (preparing/waiting) must NOT consume
                    // the once-flag — only terminal states resume the continuation.
                    switch state {
                    case .ready where gate.claim():
                        watchdog.cancel()
                        cont.resume()
                    case let .failed(err) where gate.claim():
                        watchdog.cancel()
                        cont.resume(throwing: ESAError.networkError(err.localizedDescription))
                    case .cancelled where gate.claim():
                        watchdog.cancel()
                        cont.resume(throwing: ESAError.networkError("Connection cancelled"))
                    default:
                        break
                    }
                }
                conn.start(queue: .global(qos: .userInitiated))
            }
            trace("connect: NWConnection ready")

            // Perform GORTMGMT Login handshake (ESAMgmtServer::Login @ 0x100080832):
            let loginPacket = GortProtocol.makeLoginRequest(clientID: GortProtocol.makeClientID())
            trace("connect: sending login (\(loginPacket.count) bytes) hex=\(loginPacket.map { String(format: "%02x", $0) }.joined())")
            try await sendAll(loginPacket, on: conn)
            trace("connect: login sent, waiting for 47-byte response header")
            let respHeader = try await receiveExact(GortProtocol.headerSize, on: conn)
            trace("connect: got response header hex=\(respHeader.map { String(format: "%02x", $0) }.joined())")
            _ = try GortProtocol.parseLoginResponse(respHeader)
            trace("connect: login response parsed OK")
        }
    }

    public func disconnect() async {
        connection?.cancel()
        connection = nil
    }

    public func dataIn(cdb: [UInt8], expectedLength: UInt32) async throws -> Data {
        // Hard CDB-level safety check: only INQUIRY (0x12), MODE SENSE (0x5a), or Data-In 0xea allowed here.
        guard let op = cdb.first,
              op == 0x12 || op == 0x5a || (op == 0xea && cdb.count >= 3 && (cdb[2] & 0x80) != 0) else {
            throw ESAError.writeBlockedInReadOnlyMode(operation: String(format: "Non-DataIn CDB 0x%02x", cdb.first ?? 0))
        }
        return try await withTransaction {
            guard let conn = connection else {
                throw ESAError.networkError("Not connected")
            }
            let req = GortProtocol.makeDataInRequest(cdb: cdb, expectedDataLength: expectedLength)
            trace("dataIn: sending CDB hex=\(cdb.map { String(format: "%02x", $0) }.joined()) expectedLen=\(expectedLength)")
            do {
                try await sendAll(req, on: conn)
                trace("dataIn: request sent, waiting for response header")
                let rawHdr = try await receiveExact(GortProtocol.headerSize, on: conn)
                trace("dataIn: got response header status=\(rawHdr.count >= 12 ? String(format: "%02x", rawHdr[8] == 0x83 ? rawHdr[11] : rawHdr[10]) : "?")")
                let hdr = try GortProtocol.parseResponseHeader(rawHdr)
                var sense: [UInt8] = []
                if hdr.senseLength > 0 {
                    let senseData = try await receiveExact(Int(hdr.senseLength), on: conn)
                    sense = Array(senseData)
                }
                let payloadLen = hdr.dataLength
                let payload = payloadLen > 0 ? try await receiveExact(payloadLen, on: conn) : Data()

                guard hdr.status == 0 else {
                    throw ESAError.gortStatusError(status: hdr.status, sense: sense)
                }
                return payload
            } catch let err as ESAError {
                if case .networkError = err {
                    connection?.cancel()
                    connection = nil
                }
                throw err
            } catch {
                connection?.cancel()
                connection = nil
                throw error
            }
        }
    }

    public func dataOut(cdb: [UInt8], payload: Data, operationName: String) async throws {
        if isReadOnlyLocked {
            throw ESAError.writeBlockedInReadOnlyMode(operation: operationName)
        }
        try await withTransaction {
            guard let conn = connection else {
                throw ESAError.networkError("Not connected")
            }
            let req = GortProtocol.makeDataOutRequest(cdb: cdb, payload: payload)
            do {
                try await sendAll(req, on: conn)

                let rawHdr = try await receiveExact(GortProtocol.headerSize, on: conn)
                let hdr = try GortProtocol.parseResponseHeader(rawHdr)
                var sense: [UInt8] = []
                if hdr.senseLength > 0 {
                    let senseData = try await receiveExact(Int(hdr.senseLength), on: conn)
                    sense = Array(senseData)
                }
                if hdr.dataLength > 0 {
                    _ = try await receiveExact(hdr.dataLength, on: conn)
                }
                guard hdr.status == 0 else {
                    throw ESAError.gortStatusError(status: hdr.status, sense: sense)
                }
            } catch let err as ESAError {
                if case .networkError = err {
                    connection?.cancel()
                    connection = nil
                }
                throw err
            } catch {
                connection?.cancel()
                connection = nil
                throw error
            }
        }
    }

    private func sendAll(_ data: Data, on conn: NWConnection) async throws {
        try await withCheckedThrowingContinuation { (cont: CheckedContinuation<Void, Error>) in
            conn.send(content: data, completion: .contentProcessed { err in
                if let err {
                    cont.resume(throwing: ESAError.networkError(err.localizedDescription))
                } else {
                    cont.resume()
                }
            })
        }
    }

    private func receiveExact(_ length: Int, on conn: NWConnection, timeout: TimeInterval = 5.0) async throws -> Data {
        var accumulated = Data()
        accumulated.reserveCapacity(length)
        while accumulated.count < length {
            let remaining = length - accumulated.count
            let chunk: Data = try await withCheckedThrowingContinuation { cont in
                // Exactly one of the receive-completion or the timeout watchdog may resume
                // the continuation (NWConnection.receive is not cancellable, so a late
                // completion after a timeout must be ignored).
                let flag = OnceFlag()
                let watchdog = DispatchWorkItem {
                    if flag.claim() {
                        cont.resume(throwing: ESAError.networkError("Read timed out after \(Int(timeout))s (page not implemented by firmware?)"))
                    }
                }
                DispatchQueue.global(qos: .userInitiated).asyncAfter(deadline: .now() + timeout, execute: watchdog)
                conn.receive(minimumIncompleteLength: 1, maximumLength: remaining) { data, _, isComplete, err in
                    guard flag.claim() else { return }
                    if let err {
                        cont.resume(throwing: ESAError.networkError(err.localizedDescription))
                    } else if let data, !data.isEmpty {
                        cont.resume(returning: data)
                    } else if isComplete {
                        cont.resume(throwing: ESAError.networkError("Connection closed by remote array"))
                    } else {
                        cont.resume(returning: Data())
                    }
                }
            }
            accumulated.append(chunk)
        }
        return accumulated
    }
}

// MARK: - Byte-Accurate B810i Wire Simulator (Zero-Hardware Fixture Door)

/// Generates real binary 0x7a mode pages, 0xea sysop responses, and VPD responses
/// matching B810i firmware 2.0.1 so the full parser/CDB pipeline is exercised cleanly.
public actor SimulatedB810iTransport: GortTransport {
    public enum Scenario: String, CaseIterable, Sendable {
        case healthy = "Healthy (Dual Redundancy)"
        case rebuilding = "Rebuilding Data Protection"
        case lowSpaceWarning = "Low Space Warning (Yellow)"
        case driveFailedCritical = "Drive Bay 5 Failed (Critical)"
    }

    private static let senseInvalidCDBField: [UInt8] = [
        0x70, 0x00, 0x05, 0x00, 0x00, 0x00, 0x00, 0x06, 0x00, 0x00, 0x00, 0x00, 0x24, 0x00
    ]
    private static let senseNotReady: [UInt8] = [
        0x70, 0x00, 0x02, 0x00, 0x00, 0x00, 0x00, 0x06, 0x00, 0x00, 0x00, 0x00, 0x04, 0x00
    ]

    private static func isBlockedInStandby(_ cdb: [UInt8]) -> Bool {
        guard let op = cdb.first else { return false }
        switch op {
        case 0x28, 0x2a, 0x88, 0x8a, 0xea, 0xeb:
            return true
        case 0x55, 0x5a:
            return cdb.count > 2 && (cdb[2] & 0x3f) == 0x3a
        default:
            return false
        }
    }

    public let hostDescription: String = "192.168.10.42:5001 (Simulated B810i)"
    public private(set) var isReadOnlyLocked: Bool
    public private(set) var scenario: Scenario
    public private(set) var deviceName: String = "Studio-B810i"
    public private(set) var gmtOffsetMinutes: Int = 0
    /// Raw sysop-0x21 value (= position 7/10 on the OEM dim scale).
    public private(set) var dimLevel: UInt16 = 15
    public private(set) var blinkCount: Int = 0
    public private(set) var nextUniqueID: UInt16 = 1003
    public private(set) var maxLUNSize: UInt64 = 64 * 1_000_000_000_000
    public private(set) var diskPackFormatted: Bool = true
    public private(set) var inStandby: Bool = false
    public private(set) var powerOffArmed: Bool = false

    // Options / Policy
    public private(set) var yellowThresholdPercent: UInt8 = 85
    public private(set) var redThresholdPercent: UInt8 = 95
    public private(set) var realtimeDataCheck: Bool = true
    public private(set) var scrubType: UInt8 = 0
    public private(set) var scrubParam: UInt32 = 0
    public private(set) var dualDiskRedundancy: Bool = true
    public private(set) var spinDownMinutes: UInt16 = 0

    // Network (0x32 only on FW 2.0.1) — independent 2-port config
    public struct SimPortConfig: Equatable, Sendable {
        public var ipAddress: String
        public var subnetMask: String
        public var gateway: String
        public var mtu: UInt16
        public var label: String

        public init(ipAddress: String, subnetMask: String, gateway: String, mtu: UInt16, label: String) {
            self.ipAddress = ipAddress
            self.subnetMask = subnetMask
            self.gateway = gateway
            self.mtu = mtu
            self.label = label
        }
    }

    public private(set) var networkPorts: [SimPortConfig] = [
        SimPortConfig(ipAddress: "192.168.10.42", subnetMask: "255.255.255.0", gateway: "192.168.10.1", mtu: 9000, label: "Port 1 (iSCSI / Mgmt)"),
        SimPortConfig(ipAddress: "192.168.11.42", subnetMask: "255.255.255.0", gateway: "0.0.0.0", mtu: 9000, label: "Port 2 (iSCSI Data)")
    ]
    public var localIPs: [String] { networkPorts.map(\.ipAddress) }
    public var subnetMask: String {
        networkPorts.first(where: { !$0.ipAddress.isEmpty && $0.ipAddress != "0.0.0.0" })?.subnetMask ?? "255.255.255.0"
    }
    public var gateway: String {
        networkPorts.first(where: { !$0.ipAddress.isEmpty && $0.ipAddress != "0.0.0.0" })?.gateway ?? "0.0.0.0"
    }
    public var mtu: UInt16 {
        networkPorts.first(where: { !$0.ipAddress.isEmpty && $0.ipAddress != "0.0.0.0" })?.mtu ?? 1500
    }

    // iSCSI Admin / CHAP
    public private(set) var perLunChapSecrets: [UInt8: String] = [:]
    public private(set) var iscsiAdminUser: String = ""
    public private(set) var iscsiAdminPassword: String = ""

    public private(set) var volumes: [(lunID: UInt8, uniqueID: UInt16, name: String, maxBytes: UInt64, usedBytes: UInt64, singleInitiator: Bool, partitionFormat: UInt32)] = [
        (0, 1001, "Media Vault", 16 * 1_000_000_000_000, 9_200_000_000_000, true, ESALUNFormat.hfsPlus.rawFirmwareCode),
        (1, 1002, "Archive & Backups", 32 * 1_000_000_000_000, 9_200_000_000_000, true, ESALUNFormat.ntfs.rawFirmwareCode)
    ]

    public init(scenario: Scenario = .healthy, readOnlyLocked: Bool = false) {
        self.scenario = scenario
        self.isReadOnlyLocked = readOnlyLocked
    }

    public func setReadOnlyLocked(_ locked: Bool) {
        self.isReadOnlyLocked = locked
    }

    public func setScenario(_ scenario: Scenario) {
        self.scenario = scenario
    }

    public func wakeFromStandby() {
        self.inStandby = false
    }

    public func connect() async throws {}
    public func disconnect() async {}

    public func dataIn(cdb: [UInt8], expectedLength: UInt32) async throws -> Data {
        guard let opcode = cdb.first else {
            throw ESAError.truncatedData(expected: 1, actual: 0, context: "Simulated CDB")
        }
        if inStandby && Self.isBlockedInStandby(cdb) {
            throw ESAError.gortStatusError(status: 2, sense: Self.senseNotReady)
        }
        switch opcode {
        case 0x12: // VPD 0x80 Serial
            var vpd = [UInt8](repeating: 0, count: 0x20)
            vpd[1] = 0x80
            vpd[3] = 0x10
            let s = Array("DRB162801A00429".utf8)
            vpd.replaceSubrange(4..<(4 + s.count), with: s)
            return Data(vpd)

        case 0x5a: // MODE SENSE(10) — prepend 8-byte SCSI mode parameter header
            guard cdb.count >= 4 else {
                throw ESAError.gortStatusError(status: 2, sense: Self.senseInvalidCDBField)
            }
            let body = try buildModePage(cdb[3])
            var framed = [UInt8](repeating: 0, count: 8)
            Wire.putBE16(&framed, 0, UInt16(body.count + 6))
            framed.append(contentsOf: body)
            return Data(framed)

        case 0xea: // SYSTEM OPERATION Data-In
            guard cdb.count >= 4 else {
                throw ESAError.gortStatusError(status: 2, sense: Self.senseInvalidCDBField)
            }
            let opRaw = cdb[3]
            switch opRaw {
            case ESASysOp.getLUNsInfoEx2.rawValue:
                let startID = cdb.count > 4 ? cdb[4] : 0
                let versionSel = cdb.count > 9 ? cdb[9] : 1
                let version: UInt8 = versionSel == 0 ? 1 : 2
                let eligible = volumes.filter { $0.lunID >= startID }
                let slice = Array(eligible.prefix(4))
                let isFinal: UInt8 = eligible.count <= slice.count ? 1 : 0
                return ESAModePageCodec.generateLUNInfoEx2Batch(
                    records: slice.map {
                        (
                            lunID: $0.lunID,
                            uniqueID: $0.uniqueID,
                            iqn: "iqn.2026-11.com.gortcontrol:b810i.sim.lun\($0.lunID)",
                            name: $0.name,
                            maxBytes: $0.maxBytes,
                            usedBytes: $0.usedBytes > 0 ? $0.usedBytes : nil,
                            chapEnabled: !(perLunChapSecrets[$0.lunID]?.isEmpty ?? true),
                            singleInitiator: $0.singleInitiator,
                            partitionFormat: $0.partitionFormat
                        )
                    },
                    version: version,
                    moreFlag: isFinal
                )

            case ESASysOp.getLunInitiatorExtra.rawValue:
                return Data([0x01, 0x00, 0x00, 0x00, 0x08, 0x00, 0x00, 0x00])

            case ESASysOp.getDimLevel.rawValue:
                var out = [UInt8](repeating: 0, count: 2)
                Wire.putBE16(&out, 0, dimLevel)
                return Data(out)

            case ESASysOp.getNextUniqueLUNID.rawValue:
                let id = nextUniqueID
                nextUniqueID &+= 1
                var out = [UInt8](repeating: 0, count: 2)
                Wire.putBE16(&out, 0, id)
                return Data(out)

            case ESASysOp.formatStatusQuery.rawValue:
                return Data([0x00, 0x00, 0x00, 0x00])

            case ESASysOp.userEventLog.rawValue:
                let firstChunk = cdb.count > 6 && (cdb[6] & 0x20) != 0
                guard firstChunk else { return Data([0x04]) }
                let sample = """
                Generated on: 2026-12-12 20:00:00
                Software: 2.0.1
                NumRecords: 4
                2026-12-12 19:50:12 : 500 : LUN 0 (Media Vault) mounted on host
                2026-12-12 19:52:40 : 610 : Capacity check complete — data is protected
                2026-12-12 19:55:04 : 500 : LUN 1 (Archive & Backups) ready on 192.168.10.42:3260
                2026-12-12 19:58:19 : 700 : Background data verification completed cleanly
                """
                return Data(sample.utf8)

            case ESASysOp.uploadDiagnostics.rawValue, ESASysOp.lockedDiags.rawValue:
                let firstChunk = cdb.count > 6 && (cdb[6] & 0x40) != 0
                guard firstChunk else { return Data() }
                let fileID = cdb.count > 9 ? cdb[9] : 0
                if opRaw == ESASysOp.uploadDiagnostics.rawValue && fileID == 0xff {
                    return Data("1=gortsim_diag.log\n".utf8)
                }
                return Data("=== Simulated B810i Diagnostics (FW 2.0.1) ===\n".utf8)

            default:
                throw ESAError.gortStatusError(status: 2, sense: Self.senseInvalidCDBField)
            }

        default:
            throw ESAError.networkError("Unsupported simulated DataIn opcode \(opcode)")
        }
    }

    public func dataOut(cdb: [UInt8], payload: Data, operationName: String) async throws {
        if isReadOnlyLocked {
            throw ESAError.writeBlockedInReadOnlyMode(operation: operationName)
        }
        if inStandby && Self.isBlockedInStandby(cdb) {
            throw ESAError.gortStatusError(status: 2, sense: Self.senseNotReady)
        }
        guard let opcode = cdb.first else { return }
        if opcode == 0x55, cdb.count >= 4 {
            let slice = Array(ESAModePageCodec.extractModePageSlice(payload))
            let subRaw = (slice.count >= 2 && (slice[0] & 0x3f) == 0x3a) ? slice[1] : cdb[3]
            switch subRaw {
            case 0x05: // systemSettings
                guard let parsed = try? ESAModePageCodec.parseSystemSettings(Data(slice)) else {
                    throw ESAError.gortStatusError(status: 2, sense: Self.senseInvalidCDBField)
                }
                gmtOffsetMinutes = Int(parsed.gmtOffsetMinutes)
                if diskPackFormatted && !parsed.name.isEmpty {
                    deviceName = parsed.name
                }

            case 0x0a: // setCHAP — requires diskPackFormatted + valid LUN; slice[5] is lunID
                guard diskPackFormatted,
                      let parsed = try? ESAModePageCodec.parseSetCHAP(Data(slice)),
                      volumes.contains(where: { $0.lunID == parsed.flag }) else {
                    throw ESAError.gortStatusError(status: 2, sense: Self.senseInvalidCDBField)
                }
                if parsed.secret.isEmpty {
                    perLunChapSecrets.removeValue(forKey: parsed.flag)
                } else {
                    perLunChapSecrets[parsed.flag] = parsed.secret
                }

            case 0x0b: // setSingleInitiator
                guard slice.count >= 7,
                      (slice[0] & 0x3f) == 0x3a,
                      slice[1] == 0x0b,
                      slice[4] == 0x01,
                      let idx = volumes.firstIndex(where: { $0.lunID == slice[5] }) else {
                    throw ESAError.gortStatusError(status: 2, sense: Self.senseInvalidCDBField)
                }
                volumes[idx].singleInitiator = slice[6] != 0

            case 0x0c: // setUsedCapacity — requires slice[4]==1, diskPackFormatted, verifies uniqueID, BE64 used @ off+3
                guard diskPackFormatted,
                      slice.count >= 6,
                      (slice[0] & 0x3f) == 0x3a,
                      slice[1] == 0x0c,
                      slice[4] == 0x01 else {
                    throw ESAError.gortStatusError(status: 2, sense: Self.senseInvalidCDBField)
                }
                let count = Int(slice[5])
                guard count == 0 || slice.count >= 6 + count * 0x0b else {
                    throw ESAError.gortStatusError(status: 2, sense: Self.senseInvalidCDBField)
                }
                for i in 0..<count {
                    let off = 6 + i * 0x0b
                    let lunID = slice[off]
                    let uid = slice.withUnsafeBufferPointer { Wire.be16($0, off + 1) }
                    let used = slice.withUnsafeBufferPointer { Wire.be64($0, off + 3) }
                    if let vIdx = volumes.firstIndex(where: { $0.lunID == lunID && $0.uniqueID == uid }) {
                        volumes[vIdx].usedBytes = min(used, volumes[vIdx].maxBytes)
                    }
                }

            case 0x0d: // setLUNName
                guard slice.count >= 7,
                      (slice[0] & 0x3f) == 0x3a,
                      slice[1] == 0x0d else {
                    throw ESAError.gortStatusError(status: 2, sense: Self.senseInvalidCDBField)
                }
                let lunID = slice[5]
                guard let idx = volumes.firstIndex(where: { $0.lunID == lunID }) else {
                    throw ESAError.gortStatusError(status: 2, sense: Self.senseInvalidCDBField)
                }
                let fmt = ESALUNFormat(rawFirmwareCode: volumes[idx].partitionFormat)
                let name = Self.decodeLUNName(Array(slice[6..<min(slice.count, 0x87)]), format: fmt)
                    .trimmingCharacters(in: .whitespacesAndNewlines)
                guard !name.isEmpty else {
                    throw ESAError.gortStatusError(status: 2, sense: Self.senseInvalidCDBField)
                }
                volumes[idx].name = name

            case 0x12: // setAdminAccount
                guard diskPackFormatted,
                      let parsed = try? ESAModePageCodec.parseISCSIAdmin(Data(slice)),
                      (parsed.fieldA.isEmpty && parsed.fieldB.isEmpty)
                        || (!parsed.fieldA.isEmpty && !parsed.fieldB.isEmpty) else {
                    throw ESAError.gortStatusError(status: 2, sense: Self.senseInvalidCDBField)
                }
                iscsiAdminUser = parsed.fieldA
                iscsiAdminPassword = parsed.fieldB

            case 0x14: // adminLogin
                guard diskPackFormatted,
                      let parsed = try? ESAModePageCodec.parseISCSIAdmin(Data(slice)),
                      parsed.fieldA == iscsiAdminUser && parsed.fieldB == iscsiAdminPassword else {
                    throw ESAError.gortStatusError(status: 2, sense: Self.senseInvalidCDBField)
                }

            case 0x30: // options
                guard let parsed = try? ESAModePageCodec.parseOptions(Data(slice)) else {
                    throw ESAError.gortStatusError(status: 2, sense: Self.senseInvalidCDBField)
                }
                yellowThresholdPercent = parsed.yellowThresholdWhole
                redThresholdPercent = parsed.redThresholdWhole
                realtimeDataCheck = parsed.realtimeDataCheck
                scrubType = parsed.backgroundScrubType
                scrubParam = parsed.backgroundScrubParam

            case 0x31: // options2 — reads featureStatesMask & spinDown; ignores [0x0e..0x29] network bytes
                guard let parsed = try? ESAModePageCodec.parseOptions2(Data(slice)) else {
                    throw ESAError.gortStatusError(status: 2, sense: Self.senseInvalidCDBField)
                }
                dualDiskRedundancy = parsed.dualDiskRedundancy
                let spinEnabled = (parsed.featureStatesMask & 0x2) != 0
                spinDownMinutes = spinEnabled ? parsed.spinDownDelayMinutes : 0

            case 0x32: // networkInterfaces — authoritative per-port network config path
                guard let nets = try? ESAModePageCodec.parseNetworkInterfaces(Data(slice)) else {
                    throw ESAError.gortStatusError(status: 2, sense: Self.senseInvalidCDBField)
                }
                let active = nets.prefix(2).filter { !$0.ipAddress.isEmpty && $0.ipAddress != "0.0.0.0" }
                guard !active.isEmpty else {
                    throw ESAError.gortStatusError(status: 2, sense: Self.senseInvalidCDBField)
                }
                for idx in 0..<2 where idx < nets.count {
                    let nic = nets[idx]
                    let ip = nic.ipAddress.trimmingCharacters(in: .whitespacesAndNewlines)
                    if ip.isEmpty || ip == "0.0.0.0" {
                        networkPorts[idx] = SimPortConfig(
                            ipAddress: "0.0.0.0",
                            subnetMask: "0.0.0.0",
                            gateway: "0.0.0.0",
                            mtu: 0,
                            label: ""
                        )
                    } else {
                        guard Self.ipv4Octets(ip) != nil else {
                            throw ESAError.gortStatusError(status: 2, sense: Self.senseInvalidCDBField)
                        }
                        let prev = networkPorts[idx]
                        let mask = (nic.subnetMask != "0.0.0.0" && Self.ipv4Octets(nic.subnetMask) != nil)
                            ? nic.subnetMask
                            : (prev.subnetMask == "0.0.0.0" ? "255.255.255.0" : prev.subnetMask)
                        let gw = Self.ipv4Octets(nic.gateway) != nil ? nic.gateway : prev.gateway
                        let clampedMTU = UInt16(min(9000, max(1500, Int(nic.mtu))))
                        let lbl = nic.macOrName.isEmpty ? "Port \(idx + 1)" : nic.macOrName
                        networkPorts[idx] = SimPortConfig(ipAddress: ip, subnetMask: mask, gateway: gw, mtu: clampedMTU, label: lbl)
                    }
                }

            default:
                throw ESAError.gortStatusError(status: 2, sense: Self.senseInvalidCDBField)
            }
        } else if opcode == 0xea, cdb.count >= 4 {
            let sysRaw = cdb[3]
            switch sysRaw {
            case ESASysOp.setDimLevel.rawValue:
                if payload.count >= 2 {
                    let raw = payload.withUnsafeBytes { Wire.be16($0.bindMemory(to: UInt8.self), 0) }
                    dimLevel = min(0x3c, raw)
                } else if let b = payload.first {
                    dimLevel = UInt16(min(0x3c, b))
                }

            case ESASysOp.identifyESA.rawValue:
                blinkCount += 1

            case ESASysOp.resizeLUNs.rawValue:
                guard payload.count >= 4 else {
                    throw ESAError.gortStatusError(status: 2, sense: Self.senseInvalidCDBField)
                }
                let tiB = payload.withUnsafeBytes { Wire.be32($0.bindMemory(to: UInt8.self), 0) }
                guard tiB > 0 else {
                    throw ESAError.gortStatusError(status: 2, sense: Self.senseInvalidCDBField)
                }
                let newBytes = UInt64(tiB) << 40
                if newBytes != maxLUNSize {
                    maxLUNSize = newBytes
                    volumes.removeAll()
                    diskPackFormatted = false
                }

            case ESASysOp.formatESA.rawValue:
                deviceName = "B810i"
                gmtOffsetMinutes = 0
                volumes.removeAll()
                diskPackFormatted = false
                networkPorts = [
                    SimPortConfig(ipAddress: "192.168.10.42", subnetMask: "255.255.255.0", gateway: "192.168.10.1", mtu: 1500, label: "Port 1 (iSCSI / Mgmt)"),
                    SimPortConfig(ipAddress: "192.168.11.42", subnetMask: "255.255.255.0", gateway: "0.0.0.0", mtu: 1500, label: "Port 2 (iSCSI Data)")
                ]
                dualDiskRedundancy = false
                spinDownMinutes = 30
                yellowThresholdPercent = 85
                redThresholdPercent = 95
                realtimeDataCheck = true
                scrubType = 0
                scrubParam = 0
                dimLevel = 15
                nextUniqueID = 1
                perLunChapSecrets.removeAll()
                iscsiAdminUser = ""
                iscsiAdminPassword = ""
                inStandby = false
                powerOffArmed = false

            case ESASysOp.createLUN.rawValue:
                guard payload.count >= 12 else {
                    throw ESAError.gortStatusError(status: 2, sense: Self.senseInvalidCDBField)
                }
                let maxCap = payload.withUnsafeBytes { Wire.be64($0.bindMemory(to: UInt8.self), 0) }
                let uid = payload.withUnsafeBytes { Wire.be16($0.bindMemory(to: UInt8.self), 10) }
                guard maxCap > 0 else {
                    throw ESAError.gortStatusError(status: 2, sense: Self.senseInvalidCDBField)
                }
                if uid > 0, let idx = volumes.firstIndex(where: { $0.uniqueID == uid }) {
                    volumes[idx].maxBytes = maxCap
                    diskPackFormatted = true
                    return
                }
                let usedIDs = Set(volumes.map(\.lunID))
                guard let chosenLUN = (0..<256).map({ UInt8($0) }).first(where: { !usedIDs.contains($0) }) else {
                    throw ESAError.gortStatusError(status: 2, sense: Self.senseInvalidCDBField)
                }
                let allocatedUID: UInt16
                if uid > 0 {
                    allocatedUID = uid
                    if uid >= nextUniqueID { nextUniqueID = uid &+ 1 }
                } else {
                    allocatedUID = nextUniqueID
                    nextUniqueID &+= 1
                }
                volumes.append((
                    lunID: chosenLUN,
                    uniqueID: allocatedUID,
                    name: "",
                    maxBytes: maxCap,
                    usedBytes: 0,
                    singleInitiator: false,
                    partitionFormat: ESALUNFormat.unformatted.rawFirmwareCode
                ))
                volumes.sort { $0.lunID < $1.lunID }
                diskPackFormatted = true

            case ESASysOp.deleteLUN.rawValue:
                guard payload.count >= 3 else {
                    throw ESAError.gortStatusError(status: 2, sense: Self.senseInvalidCDBField)
                }
                let lunID = payload[2]
                let before = volumes.count
                volumes.removeAll { $0.lunID == lunID }
                guard volumes.count != before else {
                    throw ESAError.gortStatusError(status: 2, sense: Self.senseInvalidCDBField)
                }
                perLunChapSecrets.removeValue(forKey: lunID)

            case ESASysOp.partitionFormatESA.rawValue:
                guard payload.count >= 12 else {
                    throw ESAError.gortStatusError(status: 2, sense: Self.senseInvalidCDBField)
                }
                let rawLun = payload.withUnsafeBytes { Wire.be32($0.bindMemory(to: UInt8.self), 0) }
                let op = payload.withUnsafeBytes { Wire.be32($0.bindMemory(to: UInt8.self), 4) }
                let subOp = payload.withUnsafeBytes { Wire.be32($0.bindMemory(to: UInt8.self), 8) }
                guard rawLun < 256,
                      let idx = volumes.firstIndex(where: { $0.lunID == UInt8(rawLun) }) else {
                    throw ESAError.gortStatusError(status: 2, sense: Self.senseInvalidCDBField)
                }
                let label: String
                if payload.count > 0x0c {
                    label = payload.withUnsafeBytes {
                        Wire.cString($0.bindMemory(to: UInt8.self), 0x0c, maxLength: min(0x7f, payload.count - 0x0c))
                    }.trimmingCharacters(in: .whitespacesAndNewlines)
                } else {
                    label = ""
                }
                if op == 1 && subOp == 0 {
                    volumes[idx].usedBytes = 0
                    volumes[idx].partitionFormat = ESALUNFormat.fat32.rawFirmwareCode
                    volumes[idx].name = label
                    diskPackFormatted = true
                } else if op == 3 {
                    if !label.isEmpty { volumes[idx].name = label }
                } else {
                    throw ESAError.gortStatusError(status: 2, sense: Self.senseInvalidCDBField)
                }

            case ESASysOp.standbyESA.rawValue:
                inStandby = true

            case ESASysOp.powerOffESA.rawValue:
                // FW 2.0.1 sets power-off armed (`HAManager+0x46 = 1`) without calling
                // transportInactive() until `standbyESA` (0x0d) arrives 500 ms later.
                powerOffArmed = true

            case 0x01, ESASysOp.restartESA.rawValue:
                inStandby = false
                powerOffArmed = false

            case ESASysOp.setUsedCapacity.rawValue:
                if payload.count >= 12 {
                    let used = payload.withUnsafeBytes { Wire.be64($0.bindMemory(to: UInt8.self), 0) }
                    let lunID = UInt8(truncatingIfNeeded: payload.withUnsafeBytes { Wire.be32($0.bindMemory(to: UInt8.self), 8) })
                    if let idx = volumes.firstIndex(where: { $0.lunID == lunID }) {
                        volumes[idx].usedBytes = min(used, volumes[idx].maxBytes)
                    }
                } else if payload.count >= 9 {
                    let lunID = payload[0]
                    let used = payload.withUnsafeBytes { Wire.be64($0.bindMemory(to: UInt8.self), 1) }
                    if let idx = volumes.firstIndex(where: { $0.lunID == lunID }) {
                        volumes[idx].usedBytes = min(used, volumes[idx].maxBytes)
                    }
                }

            case ESASysOp.getNextUniqueLUNID.rawValue:
                break

            default:
                throw ESAError.gortStatusError(status: 2, sense: Self.senseInvalidCDBField)
            }
        } else {
            throw ESAError.gortStatusError(status: 2, sense: Self.senseInvalidCDBField)
        }
    }

    /// Decodes a `0x55 0x0d ESASetLUNName` buffer strictly using the LUN's format byte order
    /// (UTF-16BE for HFS+ `0x04`, UTF-16LE for FAT32/NTFS/Ext2) matching B810i fw 2.0.1.
    private static func decodeLUNName(_ raw: [UInt8], format: ESALUNFormat) -> String {
        guard !raw.isEmpty else { return "" }
        var units: [UInt16] = []
        var off = 0
        while off + 1 < raw.count {
            let u: UInt16 = format.usesUTF16BEName
                ? ((UInt16(raw[off]) << 8) | UInt16(raw[off + 1]))
                : (UInt16(raw[off]) | (UInt16(raw[off + 1]) << 8))
            if u == 0 { break }
            units.append(u)
            off += 2
        }
        return String(decoding: units, as: UTF16.self)
    }

    private static func ipv4Octets(_ s: String) -> [UInt8]? {
        let parts = s.split(separator: ".").map(String.init)
        guard parts.count == 4 else { return nil }
        let octets = parts.compactMap { UInt8($0) }
        return octets.count == 4 ? octets : nil
    }

    private func buildModePage(_ subRaw: UInt8) throws -> [UInt8] {
        let tb: UInt64 = 1_000_000_000_000
        let totalProt: UInt64 = diskPackFormatted ? 40 * tb : 0
        let usedProt: UInt64 = !diskPackFormatted
            ? 0
            : (scenario == .lowSpaceWarning ? 35 * tb : min(totalProt, volumes.reduce(0) { $0 + $1.usedBytes }))
        let freeProt: UInt64 = totalProt > usedProt ? totalProt - usedProt : 0

        switch subRaw {
        case 0x06: // protocolVersion (2.1)
            return [0x7a, 0x06, 0x00, 0x02, 0x02, 0x01]

        case 0x01: // configurationInfo ([6] = 0x00 -> 256 max LUNs)
            var b = [UInt8](repeating: 0, count: 0x1c)
            b[0] = 0x7a; b[1] = 0x01; Wire.putBE16(&b, 2, 0x18)
            b[4] = 8  // 8 bays on B810i
            b[6] = 0x00 // 256 max LUNs (SystemManager+0x1c4 = 0x100)
            Wire.putBE64(&b, 7, diskPackFormatted ? maxLUNSize : 0)
            Wire.putBE32(&b, 0x14, 1)
            return b

        case 0x08: // firmwareInfo (FW 2.0.1)
            var b = [UInt8](repeating: 0, count: 0x13a)
            b[0] = 0x7a; b[1] = 0x08; Wire.putBE16(&b, 2, 0x136)
            b[4] = 2; b[5] = 0; Wire.putBE16(&b, 6, 50_795) // 0xc66b
            let date = Array("Jul 15 2021,23:08:41".utf8)
            b.replaceSubrange(10..<(10 + date.count), with: date)
            let arch = Array("ArmMarvell     ".utf8)
            b.replaceSubrange(0x2a..<(0x2a + arch.count), with: arch)
            let ver = Array("2.0.1".utf8)
            b.replaceSubrange(0x3a..<(0x3a + ver.count), with: ver)
            Wire.putBE32(&b, 0xba, 0xf8ef_fdff)
            Wire.putBE32(&b, 0xc2, 0x0000_0001)
            Wire.putBE32(&b, 0xca, 0x0000_098f)
            Wire.putBE32(&b, 0xce, 0x0001_c66b)
            return b

        case 0x05: // systemSettings
            return Array(ESAModePageCodec.generateSystemSettings(
                timestamp: UInt32(Date().timeIntervalSince1970),
                gmtOffsetMinutes: Int16(clamping: gmtOffsetMinutes),
                name: deviceName
            ))

        case 0x09: // statusInfo
            var b = [UInt8](repeating: 0, count: 0x18)
            b[0] = 0x7a; b[1] = 0x09; Wire.putBE16(&b, 2, 0x14)
            var flags: ESAStatusFlags
            let relayout: UInt32
            switch scenario {
            case .healthy:
                flags = []; relayout = 0
            case .rebuilding:
                flags = [.relayoutInProgress]; relayout = 1480
            case .lowSpaceWarning:
                flags = [.yellowCapacityExceeded]; relayout = 0
            case .driveFailedCritical:
                flags = [.badDisk]; relayout = 0
            }
            if diskPackFormatted && totalProt > 0 {
                let pct = Double(usedProt) * 100.0 / Double(totalProt)
                if redThresholdPercent > 0 && pct >= Double(redThresholdPercent) {
                    flags.insert(.redCapacityExceeded)
                } else if yellowThresholdPercent > 0 && pct >= Double(yellowThresholdPercent) {
                    flags.insert(.yellowCapacityExceeded)
                }
            }
            Wire.putBE32(&b, 4, flags.rawValue)
            Wire.putBE32(&b, 8, relayout)
            return b

        case 0x02: // capacityInfo
            var b = [UInt8](repeating: 0, count: 0x48)
            b[0] = 0x7a; b[1] = 0x02; Wire.putBE16(&b, 2, 0x44)
            Wire.putBE64(&b, 0x04, freeProt)
            Wire.putBE64(&b, 0x0c, usedProt)
            Wire.putBE64(&b, 0x14, totalProt)
            Wire.putBE64(&b, 0x1c, 16 * tb)
            Wire.putBE64(&b, 0x24, freeProt)
            Wire.putBE64(&b, 0x2c, usedProt)
            Wire.putBE64(&b, 0x34, totalProt)
            return b

        case 0x30: // options
            return Array(ESAModePageCodec.generateOptions(
                yellowWhole: yellowThresholdPercent,
                redWhole: redThresholdPercent,
                realtimeDataCheck: realtimeDataCheck,
                scrubType: scrubType,
                scrubParam: scrubParam
            ))

        case 0x31: // options2 — unformatted returns 512 zeros; formatted ALWAYS zeros [0x0e..0x29]
            var b = [UInt8](repeating: 0, count: 0x200)
            guard diskPackFormatted else { return b }
            b[0] = 0x7a; b[1] = 0x31; Wire.putBE16(&b, 2, 0x1fc)
            let mask: UInt64 = (dualDiskRedundancy ? 0x1 : 0) | (spinDownMinutes > 0 ? 0x2 : 0)
            Wire.putBE64(&b, 4, mask)
            Wire.putBE16(&b, 0x0c, spinDownMinutes)
            return b

        case 0x03: // slotInfo (legacy 0x48 stride)
            let count = 8
            let stride = 0x48
            var b = [UInt8](repeating: 0, count: 5 + count * stride)
            b[0] = 0x7a; b[1] = 0x03; Wire.putBE16(&b, 2, UInt16(b.count - 4))
            b[4] = UInt8(count)
            let specs: [(UInt8, UInt16, String, UInt64)] = [
                (0x03, 34, "WD Red Plus WD120EFBX", 12 * tb),
                (0x03, 35, "WD Red Plus WD120EFBX", 12 * tb),
                (0x03, 36, "WD Red Plus WD120EFBX", 12 * tb),
                (0x03, 35, "Seagate IronWolf ST12000VN", 12 * tb),
                (scenario == .driveFailedCritical ? 0x06 : (scenario == .rebuilding ? 0x04 : 0x03), 38, "Seagate IronWolf ST8000VN", 8 * tb),
                (0x87, 0, "", 0),
                (0x03, 31, "Samsung SSD 870 EVO 1TB", 1 * tb),
                (0x03, 32, "Samsung SSD 870 EVO 1TB", 1 * tb)
            ]
            for (idx, sp) in specs.enumerated() {
                let off = 5 + idx * stride
                b[off + 2] = UInt8(idx)
                b[off + 0x13] = sp.0
                if sp.3 > 0 {
                    Wire.putBE64(&b, off + 3, sp.3)
                    Wire.putBE64(&b, off + 0x0b, sp.3)
                    let m = Array(sp.2.utf8.prefix(0x10))
                    b.replaceSubrange((off + 0x34)..<(off + 0x34 + m.count), with: m)
                    b[off + 0x46] = UInt8(truncatingIfNeeded: sp.1)
                }
            }
            return b

        case 0x11: // diskPackInfo (0x1cd bytes = 5 + 8 * 0x39)
            let count = 8
            let stride = 0x39
            var b = [UInt8](repeating: 0, count: 5 + count * stride)
            b[0] = 0x7a; b[1] = 0x11; Wire.putBE16(&b, 2, UInt16(b.count - 4))
            b[4] = UInt8(count)
            let caps: [UInt64] = [12 * tb, 12 * tb, 12 * tb, 12 * tb, 8 * tb, 0, 1 * tb, 1 * tb]
            for i in 0..<count {
                let off = 5 + i * stride
                if caps[i] > 0 {
                    b[off + 1] = 0x39
                    Wire.putBE64(&b, off + 0x2f, caps[i])
                } else {
                    b[off + 2] = 0x80 | UInt8(i)
                }
            }
            return b

        case 0x35: // slotInfo2
            let stride = 0x6c
            var b = [UInt8](repeating: 0, count: 0x0c + 8 * stride)
            b[0] = 0x7a; b[1] = 0x35
            Wire.putBE16(&b, 2, UInt16(b.count - 4))
            b[8] = 8
            b[9] = UInt8(stride)

            let specs: [(UInt8, ESADriveBay.DiskKind, UInt8, String, String, UInt64)] = [
                (0x03, .hdd, 34, "WD Red Plus WD120EFBX", "WD-810A001", 12 * tb),
                (0x03, .hdd, 35, "WD Red Plus WD120EFBX", "WD-810A002", 12 * tb),
                (0x03, .hdd, 36, "WD Red Plus WD120EFBX", "WD-810A003", 12 * tb),
                (0x03, .hdd, 35, "Seagate IronWolf ST12000VN", "ZA29X110", 12 * tb),
                (scenario == .driveFailedCritical ? 0x06 : (scenario == .rebuilding ? 0x04 : 0x03),
                 .hdd, 38, "Seagate IronWolf ST8000VN", "ZA11F892", 8 * tb),
                (0x07, .unknown, 0, "", "", 0),
                (0x03, .ssd, 31, "Samsung SSD 870 EVO 1TB", "S626NJ0R1", 1 * tb),
                (0x03, .ssd, 32, "Samsung SSD 870 EVO 1TB", "S626NJ0R2", 1 * tb)
            ]

            for (idx, sp) in specs.enumerated() {
                let off = 0x0c + idx * stride
                b[off + 0] = UInt8(idx)
                b[off + 1] = sp.0
                Wire.putBE16(&b, off + 2, sp.0 == 0x06 ? 14 : 0)
                b[off + 8] = sp.1.rawValue
                b[off + 9] = sp.2
                b[off + 10] = sp.1 == .ssd ? 98 : 100
                b[off + 11] = sp.5 > 0 ? (sp.1 == .ssd ? 1 : 36) : 0
                let vm = Array(sp.3.utf8.prefix(0x2b))
                b.replaceSubrange((off + 0x0c)..<(off + 0x0c + vm.count), with: vm)
                let fw = Array("85.00A85".utf8)
                b.replaceSubrange((off + 0x38)..<(off + 0x38 + fw.count), with: fw)
                let sn = Array(sp.4.utf8.prefix(0x17))
                b.replaceSubrange((off + 0x44)..<(off + 0x44 + sn.count), with: sn)
                Wire.putBE64(&b, off + 0x5c, sp.5)
                Wire.putBE64(&b, off + 0x64, sp.5)
            }
            return b

        case 0x04: // lunInfo — 0x9d array aggregate (slot 0 = totalProt / 0 when formatted & non-empty)
            let slotRecords = 8
            let recordLen = 0x13
            var b = [UInt8](repeating: 0, count: 5 + slotRecords * recordLen)
            b[0] = 0x7a; b[1] = 0x04
            Wire.putBE16(&b, 2, UInt16(b.count - 4))
            let active = diskPackFormatted && !volumes.isEmpty
            b[4] = active ? 1 : 0
            if active {
                let off = 5
                b[off] = 0x00
                b[off + 1] = 0x11
                b[off + 2] = 0x00
                Wire.putBE64(&b, off + 3, totalProt)
                Wire.putBE64(&b, off + 0x0b, 0)
            }
            return b

        case 0x15: // lunMappingInfo — empty name on FW 2.0.1
            guard let vol = volumes.first else {
                throw ESAError.gortStatusError(status: 2, sense: Self.senseInvalidCDBField)
            }
            return Array(ESAModePageCodec.generateLUNMapping(lunID: vol.lunID, index: vol.uniqueID, name: ""))

        case 0x32: // networkInterfaces
            let defaultLabels = ["Port 1 (iSCSI / Mgmt)", "Port 2 (iSCSI Data)"]
            let infos: [ESANetworkInterfaceInfo] = (0..<2).map { idx in
                let port = networkPorts[idx]
                let active = !port.ipAddress.isEmpty && port.ipAddress != "0.0.0.0"
                return ESANetworkInterfaceInfo(
                    id: idx,
                    ipAddress: active ? port.ipAddress : "0.0.0.0",
                    subnetMask: active ? port.subnetMask : "0.0.0.0",
                    gateway: active ? port.gateway : "0.0.0.0",
                    mtu: active ? UInt32(port.mtu) : 0,
                    macOrName: active ? (port.label.isEmpty ? defaultLabels[idx] : port.label) : ""
                )
            }
            return Array(ESAModePageCodec.generateNetworkInterfaces(infos))

        case 0x33: // systemInfo (0x14 bytes)
            var b = [UInt8](repeating: 0, count: 0x14)
            b[0] = 0x7a; b[1] = 0x33; Wire.putBE16(&b, 2, 0x10)
            b[4] = 0x14; b[6] = 0x01
            Wire.putBE32(&b, 8, 1_209_600)
            Wire.putBE32(&b, 12, 36)
            return b

        case 0x34: // systemPerformance (0x1c bytes)
            var b = [UInt8](repeating: 0, count: 0x1c)
            b[0] = 0x7a; b[1] = 0x34; Wire.putBE16(&b, 2, 0x18)
            b[4] = 0x1c; b[6] = 0x02
            Wire.putBE32(&b, 8, 128)
            Wire.putBE32(&b, 12, 4096)
            Wire.putBE32(&b, 16, 2048)
            b[20] = 0x23
            return b

        case 0x38: // controllerCard (0x55 bytes)
            var b = [UInt8](repeating: 0, count: 0x55)
            b[0] = 0x7a; b[1] = 0x38; b[2] = 0x00; b[3] = 0x51
            b[4] = 0x55; b[6] = 0x01; b[8] = 0x01
            if networkPorts.contains(where: { !$0.ipAddress.isEmpty && $0.ipAddress != "0.0.0.0" }) { b[0x4e] = 0x02 }
            return b

        case 0x82: // kernelInterface no-op
            return []

        default:
            // Reject phantom/unimplemented sub-pages (0x07, 0x0a, 0x0b, 0x12, 0x14, 0x80) and unknowns
            throw ESAError.gortStatusError(status: 2, sense: Self.senseInvalidCDBField)
        }
    }
}
