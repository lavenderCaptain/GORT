//
//  DroboDashboardViews.swift
//  DroboControl
//
//  Primary detail views for DroboControl:
//  - OverviewDashboardView: Health banner, quick-glance SummaryStatPills, physical
//    8-bay B810i bezel, equal-height Protected Pool gauge (with raw-drive equation
//    & segmented capacity breakdown) + Bay Inspector (with DroboSim bay fault menu),
//    Live Device Event Log card (0xea 0x22), and System Telemetry (0x33 / 0x34 / 0x80).
//  - VolumesListView: Thin-provisioned iSCSI LUN management (Add, Rename,
//    Resize, Delete, Single-Initiator / Multi-Host toggle, Copy IQN).
//  - NetworkAndSettingsView: Ethernet/iSCSI portals (TCP 3260, 0x32 MTU at +0x1c,
//    plus 0x31 portal editor), protection & threshold policies (0x30 / 0x31),
//    chassis controls, and Login Item helper.
//  - EventLogSectionView: Dual-tab Drobo Device Log (0xea 0x22) and Application &
//    Safety Log with search, severity filtering, refresh, and clipboard export.
//

import SwiftUI
import AppKit
import ServiceManagement
import DroboKit

// MARK: - Sidebar Navigation Sections

enum SidebarSection: String, CaseIterable, Identifiable {
    case overview = "Overview & Bays"
    case volumes = "iSCSI Volumes"
    case network = "Network & Settings"
    case activity = "Event & Safety Log"

    var id: String { rawValue }

    var icon: String {
        switch self {
        case .overview: return "externaldrive.fill.badge.checkmark"
        case .volumes: return "internaldrive.fill"
        case .network: return "network"
        case .activity: return "checkmark.shield.fill"
        }
    }
}

// MARK: - Overview Section

struct OverviewDashboardView: View {
    let snapshot: DroboSnapshot
    let store: DroboMonitorStore
    var onOpenLog: () -> Void = {}
    @State private var selectedBayID: Int?

    /// Automatically focuses the first bay reporting an alert/rebuild when the user hasn't picked one yet.
    private var defaultBayID: Int {
        snapshot.bays.first(where: {
            $0.led == .redFlash || $0.led == .red || $0.led == .yellow || $0.led == .yellowGreenFlash
        })?.id ?? 0
    }

    private var populatedBays: [ESADriveBay] {
        snapshot.bays.filter(\.isPopulated)
    }

    private var ssdCount: Int {
        populatedBays.filter { $0.diskKind == .ssd }.count
    }

    private var activeInitiatorCount: Int {
        snapshot.volumes.reduce(0) { $0 + $1.connectedInitiators.count }
    }

    private var activePortalCount: Int {
        snapshot.networkInterfaces.filter { $0.ipAddress != "0.0.0.0" && !$0.ipAddress.isEmpty }.count
    }

    var body: some View {
        ScrollView {
            VStack(alignment: .leading, spacing: 18) {
                HealthBannerCard(snapshot: snapshot, store: store)

                // Quick-glance summary strip across bays, LUNs, usable pool, and protection/uptime
                HStack(spacing: 12) {
                    SummaryStatPill(
                        icon: "internaldrive.fill",
                        tint: populatedBays.count == snapshot.bays.count ? .green : .blue,
                        title: "Drive Bays",
                        value: "\(populatedBays.count) / \(snapshot.bays.count) Active",
                        detail: ssdCount > 0
                            ? "\(ssdCount) SSD tier · \(snapshot.bays.count - populatedBays.count) empty"
                            : "\(snapshot.bays.count - populatedBays.count) empty slot\(snapshot.bays.count - populatedBays.count == 1 ? "" : "s")"
                    )

                    SummaryStatPill(
                        icon: "externaldrive.connected.to.line.below.fill",
                        tint: DroboPalette.capacityBlue,
                        title: "iSCSI Volumes",
                        value: "\(snapshot.volumes.count) LUN\(snapshot.volumes.count == 1 ? "" : "s")",
                        detail: activeInitiatorCount > 0
                            ? "\(activeInitiatorCount) active host session\(activeInitiatorCount == 1 ? "" : "s")"
                            : "\(activePortalCount) iSCSI portal\(activePortalCount == 1 ? "" : "s") on 3260"
                    )

                    SummaryStatPill(
                        icon: "chart.pie.fill",
                        tint: snapshot.capacity.usedFraction >= Double(snapshot.options.redThresholdPercent) / 100.0
                            ? .red
                            : (snapshot.capacity.usedFraction >= Double(snapshot.options.yellowThresholdPercent) / 100.0 ? .orange : .green),
                        title: "Usable Pool",
                        value: DroboFormat.exactTerabytes(snapshot.capacity.totalProtected),
                        detail: "\(DroboFormat.percentage(snapshot.capacity.usedFraction)) used · \(DroboFormat.exactTerabytes(snapshot.capacity.freeProtected)) free"
                    )

                    SummaryStatPill(
                        icon: snapshot.systemInfo != nil ? "clock.fill" : "shield.lefthalf.filled",
                        tint: snapshot.options2.dualDiskRedundancy ? .purple : .secondary,
                        title: snapshot.systemInfo != nil ? "Uptime & Protection" : "Protection Policy",
                        value: snapshot.systemInfo.map { compactUptime($0.uptimeSeconds) }
                            ?? (snapshot.options2.dualDiskRedundancy ? "Dual-Disk" : "Single-Disk"),
                        detail: snapshot.options2.dualDiskRedundancy
                            ? "Dual-disk redundancy (2 failures)"
                            : "Single-disk redundancy (1 failure)"
                    )
                }

                B810iChassisCard(
                    snapshot: snapshot,
                    selectedBayID: Binding(
                        get: { selectedBayID ?? defaultBayID },
                        set: { selectedBayID = $0 }
                    )
                )

                // Balanced 2-column detail row: Pool capacity on left, selected Bay Inspector on right
                HStack(alignment: .top, spacing: 16) {
                    CapacityRingCard(snapshot: snapshot)
                        .frame(maxWidth: .infinity, minHeight: 300, maxHeight: .infinity, alignment: .top)

                    let activeID = selectedBayID ?? defaultBayID
                    if let bay = snapshot.bays.first(where: { $0.id == activeID }) ?? snapshot.bays.first {
                        BayInspectorCard(bay: bay, store: store)
                            .frame(maxWidth: .infinity, minHeight: 300, maxHeight: .infinity, alignment: .top)
                    }
                }
                .fixedSize(horizontal: false, vertical: true)

                LiveEventLogCard(store: store, onOpenLog: onOpenLog)

                SystemTelemetryCard(snapshot: snapshot)
            }
            .padding(22)
        }
    }

    private func compactUptime(_ seconds: UInt32) -> String {
        let d = seconds / 86_400
        let h = (seconds % 86_400) / 3_600
        let m = (seconds % 3_600) / 60
        if d > 0 { return "\(d)d \(h)h \(m)m" }
        if h > 0 { return "\(h)h \(m)m" }
        return "\(m)m \(seconds % 60)s"
    }
}

// MARK: - Quick-Glance Summary Pill

/// Compact metric tile in the Overview summary strip.
private struct SummaryStatPill: View {
    let icon: String
    let tint: Color
    let title: String
    let value: String
    let detail: String

    var body: some View {
        VStack(alignment: .leading, spacing: 6) {
            HStack(spacing: 6) {
                Image(systemName: icon)
                    .font(.caption.weight(.semibold))
                    .foregroundStyle(tint)
                Text(title)
                    .font(.caption.weight(.medium))
                    .foregroundStyle(.secondary)
            }

            Text(value)
                .font(.system(.title3, design: .rounded, weight: .semibold))
                .lineLimit(1)
                .minimumScaleFactor(0.85)

            Text(detail)
                .font(.caption2)
                .foregroundStyle(.secondary)
                .lineLimit(1)
        }
        .frame(maxWidth: .infinity, alignment: .leading)
        .droboCard(padding: 13, cornerRadius: 11)
    }
}

// MARK: - Health Status Banner

struct HealthBannerCard: View {
    let snapshot: DroboSnapshot
    let store: DroboMonitorStore

    private var tint: Color {
        switch snapshot.status.severity {
        case .healthy: return .green
        case .rebuilding: return .yellow
        case .warning: return .orange
        case .critical: return .red
        @unknown default: return .secondary
        }
    }

    private var iconName: String {
        switch snapshot.status.severity {
        case .healthy: return "checkmark.circle.fill"
        case .rebuilding: return "arrow.triangle.2.circlepath.circle.fill"
        case .warning: return "exclamationmark.triangle.fill"
        case .critical: return "xmark.octagon.fill"
        @unknown default: return "questionmark.circle.fill"
        }
    }

    private var populatedCount: Int {
        snapshot.bays.filter(\.isPopulated).count
    }

    var body: some View {
        HStack(spacing: 14) {
            Image(systemName: iconName)
                .font(.system(size: 24, weight: .semibold))
                .foregroundStyle(tint)

            VStack(alignment: .leading, spacing: 3) {
                HStack(spacing: 8) {
                    Text(snapshot.status.overallLED.rawValue)
                        .font(.headline)
                    Text("·")
                        .foregroundStyle(.secondary)
                    Text(snapshot.options2.dualDiskRedundancy ? "Dual-Disk Redundancy" : "Single-Disk Redundancy")
                        .font(.subheadline)
                        .foregroundStyle(.secondary)
                    if snapshot.bays.contains(where: { $0.diskKind == .ssd }) {
                        Text("· SSD Tiering")
                            .font(.subheadline)
                            .foregroundStyle(.secondary)
                    }
                }
                Text("\(snapshot.status.summaryMessage) \(populatedCount)/\(snapshot.bays.count) bays populated · \(snapshot.volumes.count) LUN\(snapshot.volumes.count == 1 ? "" : "s").")
                    .font(.subheadline)
                    .foregroundStyle(.secondary)
            }

            Spacer()

            if snapshot.status.statusFlags.contains(.relayoutInProgress) && snapshot.status.relayoutCount > 0 {
                HStack(spacing: 8) {
                    ProgressView()
                        .controlSize(.small)
                    Text("\(snapshot.status.relayoutCount) blocks left")
                        .font(.caption.monospacedDigit().weight(.medium))
                        .foregroundStyle(.secondary)
                }
            }

            Button {
                Task { await store.identifyDrobo() }
            } label: {
                Label("Blink LEDs", systemImage: "light.beacon.max")
            }
            .controlSize(.regular)
            .disabled(store.isReadOnlyLocked)
            .help(store.isReadOnlyLocked ? "Unlock Safe Mode in the toolbar to blink chassis LEDs" : "Flash front-panel LEDs to identify this unit")
        }
        .padding(.horizontal, 16)
        .padding(.vertical, 13)
        .background(tint.opacity(0.08), in: RoundedRectangle(cornerRadius: 12, style: .continuous))
        .overlay(
            RoundedRectangle(cornerRadius: 12, style: .continuous)
                .strokeBorder(tint.opacity(0.26), lineWidth: 1)
        )
    }
}

// MARK: - Protected Storage Pool Card

struct CapacityRingCard: View {
    let snapshot: DroboSnapshot

    private var populatedBays: [ESADriveBay] {
        snapshot.bays.filter(\.isPopulated)
    }

    /// Bays that reported a usable capacity (physical, else managed). Bays
    /// whose firmware left both capacity fields at zero are excluded from the
    /// equation instead of dragging it to "0 B raw" terms.
    private var capacityBays: [ESADriveBay] {
        populatedBays.filter { $0.effectiveCapacity > 0 }
    }

    private var rawDiskSum: UInt64 {
        capacityBays.reduce(0) { $0 + $1.effectiveCapacity }
    }

    /// Formats a human-readable equation summarizing the installed raw drives,
    /// e.g. `"4 × 4.0 TB = 16.0 TB raw"` or `"4 × 12.0 TB + 1 × 8.0 TB + 2 × 1.0 TB = 58.0 TB raw"`.
    /// This is the pool *makeup* (sum of component drives), which is distinct
    /// from the protected-pool utilization shown by the ring below.
    private var drivesEquation: String {
        if capacityBays.isEmpty {
            // Drives are installed but firmware reported no capacities (or the
            // chassis is genuinely empty) — say so plainly instead of a
            // misleading "0 B raw" while the bay bezel shows populated drives.
            guard !populatedBays.isEmpty else { return "No drives installed" }
            return "\(populatedBays.count) drive\(populatedBays.count == 1 ? "" : "s") installed — capacity not reported"
        }
        var counts: [(cap: UInt64, count: Int)] = []
        for bay in capacityBays {
            if let idx = counts.firstIndex(where: { $0.cap == bay.effectiveCapacity }) {
                counts[idx].count += 1
            } else {
                counts.append((bay.effectiveCapacity, 1))
            }
        }
        let terms = counts.map { item in
            let size = DroboFormat.exactTerabytes(item.cap)
            return item.count > 1 ? "\(item.count) × \(size)" : size
        }.joined(separator: " + ")
        return "\(terms) = \(DroboFormat.exactTerabytes(rawDiskSum)) raw"
    }

    /// Per-drive makeup rows for the pool card: one line per bay that reported
    /// a capacity, slot-ordered. Kept visible even when the 0x02 capacity page
    /// is unavailable, since raw pool makeup comes from the slot pages (0x35 /
    /// 0x03), not from the protected-capacity counters.
    private var driveMakeupRows: [(slot: Int, text: String)] {
        capacityBays
            .sorted { $0.slotID < $1.slotID }
            .map { bay in
                (slot: Int(bay.slotID) + 1,
                 text: "Bay \(Int(bay.slotID) + 1) · \(DroboFormat.exactTerabytes(bay.effectiveCapacity))")
            }
    }

    /// Proportional segments across total raw/allocated storage (Used, Free, Redundancy Overhead).
    private var capacityBreakdown: (used: Double, free: Double, overhead: Double) {
        let total = Double(snapshot.capacity.usedProtected)
            + Double(snapshot.capacity.freeProtected)
            + Double(snapshot.capacity.totalUnprotected)
        guard total > 0 else { return (0, 1, 0) }
        return (
            Double(snapshot.capacity.usedProtected) / total,
            Double(snapshot.capacity.freeProtected) / total,
            Double(snapshot.capacity.totalUnprotected) / total
        )
    }

    var body: some View {
        VStack(alignment: .leading, spacing: 12) {
            VStack(alignment: .leading, spacing: 3) {
                Label("Protected Storage Pool", systemImage: "chart.pie.fill")
                    .font(.headline)
                Text(drivesEquation)
                    .font(.caption.monospaced())
                    .foregroundStyle(.secondary)
                    .lineLimit(1)
                    .minimumScaleFactor(0.8)
            }

            // Per-drive pool makeup (raw capacities from 0x35/0x03 slot pages).
            // Independent of the 0x02 protected-capacity counters below, so the
            // "12 TB + 12 TB + …" composition stays visible even if the
            // capacity page hiccups.
            if !driveMakeupRows.isEmpty {
                VStack(alignment: .leading, spacing: 2) {
                    ForEach(driveMakeupRows, id: \.slot) { row in
                        Text(row.text)
                            .font(.caption2.monospaced())
                            .foregroundStyle(.secondary)
                    }
                }
            }

            HStack(spacing: 22) {
                ZStack {
                    Circle()
                        .stroke(Color.primary.opacity(0.08), lineWidth: 12)
                    Circle()
                        .trim(from: 0, to: snapshot.capacity.usedFraction)
                        .stroke(
                            AngularGradient(
                                colors: [DroboPalette.capacityBlue, .cyan, DroboPalette.capacityBlue],
                                center: .center
                            ),
                            style: StrokeStyle(lineWidth: 12, lineCap: .round)
                        )
                        .rotationEffect(.degrees(-90))
                    VStack(spacing: 1) {
                        Text(DroboFormat.percentage(snapshot.capacity.usedFraction))
                            .font(.system(.title3, design: .rounded, weight: .bold))
                        Text("USED")
                            .font(.system(size: 9, weight: .semibold))
                            .foregroundStyle(.secondary)
                    }
                }
                .frame(width: 100, height: 100)

                VStack(alignment: .leading, spacing: 8) {
                    MetricRow(label: "Used Protected", value: DroboFormat.bytes(snapshot.capacity.usedProtected), dot: DroboPalette.capacityBlue)
                    MetricRow(label: "Free Available", value: DroboFormat.bytes(snapshot.capacity.freeProtected), dot: .green)
                    MetricRow(label: "Total Usable", value: DroboFormat.bytes(snapshot.capacity.totalProtected), dot: .secondary)
                    MetricRow(label: "Protection Overhead", value: DroboFormat.bytes(snapshot.capacity.totalUnprotected), dot: .purple)
                }
            }

            Spacer(minLength: 2)

            // Segmented proportional bar across Used / Free / Redundancy Overhead
            VStack(alignment: .leading, spacing: 5) {
                GeometryReader { geo in
                    let b = capacityBreakdown
                    HStack(spacing: 2) {
                        if b.used > 0 {
                            RoundedRectangle(cornerRadius: 3, style: .continuous)
                                .fill(DroboPalette.capacityBlue)
                                .frame(width: max(4, geo.size.width * b.used))
                        }
                        if b.free > 0 {
                            RoundedRectangle(cornerRadius: 3, style: .continuous)
                                .fill(Color.green.opacity(0.85))
                                .frame(width: max(4, geo.size.width * b.free))
                        }
                        if b.overhead > 0 {
                            RoundedRectangle(cornerRadius: 3, style: .continuous)
                                .fill(Color.purple.opacity(0.85))
                                .frame(width: max(4, geo.size.width * b.overhead))
                        }
                    }
                }
                .frame(height: 7)

                HStack(spacing: 12) {
                    Text("Used \(Int((capacityBreakdown.used * 100).rounded()))%")
                    Text("Free \(Int((capacityBreakdown.free * 100).rounded()))%")
                    Text("Redundancy \(Int((capacityBreakdown.overhead * 100).rounded()))%")
                }
                .font(.caption2.monospacedDigit())
                .foregroundStyle(.secondary)
            }

            Divider()

            HStack {
                Text("Yellow Warning at \(Int(snapshot.options.yellowThresholdPercent))%")
                Spacer()
                Text("Red Critical at \(Int(snapshot.options.redThresholdPercent))%")
            }
            .font(.caption)
            .foregroundStyle(.secondary)
        }
        .droboCard()
    }
}

// MARK: - Bay Inspector Card

struct BayInspectorCard: View {
    let bay: ESADriveBay
    let store: DroboMonitorStore

    var body: some View {
        VStack(alignment: .leading, spacing: 14) {
            HStack(spacing: 8) {
                Label("Bay \(bay.id + 1) Inspector", systemImage: "internaldrive.fill")
                    .font(.headline)

                Spacer()

                if store.isConnectedToSimulatorProcess {
                    Menu {
                        Button("Insert 4 TB HDD") { Task { await store.sendSimControl("/bay/\(bay.id + 1)/insert") } }
                        Button("Insert 1 TB SSD") { Task { await store.sendSimControl("/bay/\(bay.id + 1)/ssd") } }
                        Divider()
                        Button("Simulate Rebuild") { Task { await store.sendSimControl("/bay/\(bay.id + 1)/rebuild") } }
                        Button("Simulate Drive Failure") { Task { await store.sendSimControl("/bay/\(bay.id + 1)/fail") } }
                        Button("Pull Drive (Empty Bay)") { Task { await store.sendSimControl("/bay/\(bay.id + 1)/pull") } }
                        Divider()
                        Button("Restore Bay Healthy") { Task { await store.sendSimControl("/bay/\(bay.id + 1)/healthy") } }
                    } label: {
                        Label("Sim Bay", systemImage: "flask")
                    }
                    .controlSize(.small)
                    .help("Inject hardware events into Bay \(bay.id + 1) on the running DroboSim")
                }

                Text(bay.led.rawValue)
                    .font(.caption.weight(.semibold))
                    .padding(.horizontal, 8)
                    .padding(.vertical, 3)
                    .background(DroboPalette.ledColor(bay.led).opacity(0.16), in: RoundedRectangle(cornerRadius: 6, style: .continuous))
                    .foregroundStyle(DroboPalette.ledColor(bay.led))
            }

            if bay.isPopulated {
                Grid(alignment: .leading, horizontalSpacing: 16, verticalSpacing: 8) {
                    InspectorRow(key: "Drive Model", value: bay.manufacturer.isEmpty ? bay.model : bay.manufacturer)
                    InspectorRow(key: "Media Tier", value: bay.diskKind == .ssd ? "2.5\" SATA SSD (Tiering)" : "3.5\" SATA HDD")
                    // Effective capacity: managed fallback when firmware leaves
                    // the physical field at zero on a populated bay.
                    InspectorRow(key: "Raw Capacity", value: DroboFormat.bytes(bay.effectiveCapacity))
                    InspectorRow(key: "Serial Number", value: bay.serialNumber.isEmpty ? "—" : bay.serialNumber, monospaced: true)
                    InspectorRow(key: "Firmware", value: bay.firmwareRevision.isEmpty ? "—" : bay.firmwareRevision, monospaced: true)
                    InspectorRow(key: "Temperature", value: bay.temperatureCelsius > 0 ? "\(bay.temperatureCelsius) °C" : "—")
                    if bay.diskKind == .ssd {
                        InspectorRow(key: "SSD Endurance", value: "\(bay.lifeRemainingPercent)% remaining")
                    }
                    // OEM mapping (DDUtils::GetDriveRotationalSpeed): code × 200
                    // RPM, 0 = "Unknown", 1 = "Non-rotating" — so the live
                    // B810i's code 36 reads 7200 RPM, not 3600.
                    InspectorRow(key: "Spindle Speed", value: bay.rotationalSpeedText, monospaced: true)
                    InspectorRow(key: "I/O Errors", value: String(bay.errorCount))
                }
            } else {
                Spacer(minLength: 0)
                ContentUnavailableView(
                    "Bay \(bay.id + 1) Empty",
                    systemImage: "tray",
                    description: Text("Insert a 3.5\" SATA HDD or 2.5\" SATA SSD to expand protected capacity.")
                )
                Spacer(minLength: 0)
            }
        }
        .droboCard()
    }
}

// MARK: - Live Device Event Log Card (Overview Preview of 0xea 0x22)

/// Displays the most recent records from the device's persistent event log (`0xea 0x22`)
/// right on the Overview screen, with one-click refresh and jump-to-full-log support.
struct LiveEventLogCard: View {
    let store: DroboMonitorStore
    var onOpenLog: () -> Void = {}

    private var recentRecords: [UserEventRecord] {
        guard let records = store.userEventLog?.records else { return [] }
        return Array(records.suffix(5).reversed())
    }

    var body: some View {
        VStack(alignment: .leading, spacing: 12) {
            HStack(spacing: 10) {
                Label("Device Event Log (0xea 0x22)", systemImage: "list.bullet.rectangle.portrait")
                    .font(.headline)

                if let log = store.userEventLog {
                    Text("\(log.records.count) record\(log.records.count == 1 ? "" : "s")")
                        .font(.caption.monospacedDigit().weight(.medium))
                        .padding(.horizontal, 7)
                        .padding(.vertical, 2)
                        .background(Color.primary.opacity(0.06), in: RoundedRectangle(cornerRadius: 5, style: .continuous))
                        .foregroundStyle(.secondary)
                }

                Spacer()

                if store.isFetchingUserEventLog {
                    ProgressView()
                        .controlSize(.small)
                }

                Button {
                    Task { await store.refreshUserEventLog() }
                } label: {
                    Label("Refresh", systemImage: "arrow.clockwise")
                }
                .controlSize(.small)
                .disabled(store.isFetchingUserEventLog || !store.isConnected)

                Button("Full Log…", action: onOpenLog)
                    .controlSize(.small)
            }

            if let err = store.userEventLogError {
                Text(err)
                    .font(.caption)
                    .foregroundStyle(.orange)
            }

            if recentRecords.isEmpty {
                HStack(spacing: 10) {
                    Text(store.isFetchingUserEventLog
                         ? "Streaming event log from device…"
                         : "No device event records loaded yet.")
                        .font(.subheadline)
                        .foregroundStyle(.secondary)
                    Spacer()
                    if !store.isFetchingUserEventLog && store.isConnected {
                        Button("Fetch Device Log") {
                            Task { await store.refreshUserEventLog() }
                        }
                        .controlSize(.small)
                    }
                }
                .padding(.vertical, 4)
            } else {
                VStack(alignment: .leading, spacing: 7) {
                    ForEach(recentRecords) { rec in
                        UserEventRecordRow(record: rec, compact: true)
                    }
                }
            }
        }
        .droboCard()
    }
}

// MARK: - System Telemetry Card (0x33 / 0x34 / 0x80)

struct SystemTelemetryCard: View {
    let snapshot: DroboSnapshot

    private var hasContent: Bool {
        snapshot.systemInfo != nil || snapshot.systemPerformance != nil || snapshot.eventLog != nil
    }

    private func uptimeString(_ seconds: UInt32) -> String {
        let d = seconds / 86_400
        let h = (seconds % 86_400) / 3_600
        let m = (seconds % 3_600) / 60
        let s = seconds % 60
        if d > 0 { return "\(d)d \(h)h \(m)m \(s)s" }
        if h > 0 { return "\(h)h \(m)m \(s)s" }
        return "\(m)m \(s)s"
    }

    var body: some View {
        if hasContent {
            VStack(alignment: .leading, spacing: 14) {
                VStack(alignment: .leading, spacing: 3) {
                    Label("System Telemetry", systemImage: "gauge.with.dots.needle.67percent")
                        .font(.headline)
                    Text("Controller uptime, temperature, and live I/O performance reported by the firmware.")
                        .font(.caption)
                        .foregroundStyle(.secondary)
                }

                HStack(alignment: .top, spacing: 28) {
                    if let info = snapshot.systemInfo {
                        VStack(alignment: .leading, spacing: 7) {
                            // Field identities per DDService64d's diagnostics
                            // formatter (ESADevice::GetSysInfo XML): wire +8 =
                            // <UpTime>, wire +12 = <Temperature>. The third BE32
                            // (wire +16) is never exported by OEM tooling and
                            // reads 0 on fw 2.0.1 — intentionally not shown.
                            Grid(alignment: .leading, horizontalSpacing: 14, verticalSpacing: 7) {
                                InspectorRow(key: "Uptime", value: uptimeString(info.uptimeSeconds), monospaced: true)
                                InspectorRow(key: "Temperature", value: "\(info.temperatureCelsius) °C", monospaced: true)
                            }
                            Text("Uptime is time since the controller last booted. Temperature is the controller's internal sensor reading.")
                                .font(.caption2)
                                .foregroundStyle(.tertiary)
                        }
                        .frame(maxWidth: .infinity, alignment: .leading)
                    }

                    if let perf = snapshot.systemPerformance {
                        VStack(alignment: .leading, spacing: 7) {
                            // Field identities per DDService64d's diagnostics
                            // formatter (ESADevice::GetPerformance XML):
                            // <Iops>, <ReadThroughout>, <WriteThroughout>,
                            // <TierIOps>. A fifth field in the page is never
                            // exported by OEM tooling — intentionally not shown.
                            Grid(alignment: .leading, horizontalSpacing: 14, verticalSpacing: 7) {
                                InspectorRow(key: "IOPS", value: String(perf.iops), monospaced: true)
                                InspectorRow(key: "Read throughput", value: String(perf.readThroughput), monospaced: true)
                                InspectorRow(key: "Write throughput", value: String(perf.writeThroughput), monospaced: true)
                                InspectorRow(key: "Tier IOPS", value: String(perf.tierIops), monospaced: true)
                            }
                            Text("Live I/O rates reported by the firmware — near zero while idle. Tier IOPS counts SSD tier-cache operations.")
                                .font(.caption2)
                                .foregroundStyle(.tertiary)
                        }
                        .frame(maxWidth: .infinity, alignment: .leading)
                    }
                }

                if let page = snapshot.eventLog, !page.entries.isEmpty {
                    Divider()
                    VStack(alignment: .leading, spacing: 6) {
                        Text("Recent Device Events (0x80 · \(page.entries.count) total)")
                            .font(.caption.weight(.medium))
                            .foregroundStyle(.secondary)
                        ForEach(page.entries.suffix(5).reversed(), id: \.index) { entry in
                            let state = entry.state.map { String(format: " state=0x%02x", $0) } ?? ""
                            Text(String(format: "type=0x%02x  eventID=0x%08x%@", entry.type, entry.eventID, state))
                                .font(.caption.monospaced())
                                .foregroundStyle(.secondary)
                        }
                    }
                }
            }
            .droboCard()
        }
    }
}

// MARK: - Volumes Section

struct VolumesListView: View {
    let snapshot: DroboSnapshot
    let store: DroboMonitorStore

    @State private var showAddForm = false
    @State private var confirmDeleteLUN: UInt8?
    @State private var renameTarget: ESALUNVolume?
    @State private var resizeTarget: ESALUNVolume?
    @State private var showOEMResize = false

    var body: some View {
        ScrollView {
            VStack(alignment: .leading, spacing: 16) {
                HStack(alignment: .center) {
                    VStack(alignment: .leading, spacing: 3) {
                        Text("Thin-Provisioned iSCSI Volumes")
                            .font(.title3.weight(.semibold))
                        Text("Target portals serve iSCSI on TCP 3260. Provision, rename, resize, or configure initiator access.")
                            .font(.subheadline)
                            .foregroundStyle(.secondary)
                    }
                    Spacer()
                    Button {
                        showOEMResize = true
                    } label: {
                        Label("OEM Resize…", systemImage: "arrow.up.left.and.arrow.down.right")
                    }
                    .disabled(store.isReadOnlyLocked)
                    .help("OEM-native global LUN resize (sysop 0x0f): retiles every LUN to one size; the device restarts.")
                    Button {
                        showAddForm = true
                    } label: {
                        Label("New Volume…", systemImage: "plus")
                    }
                    .buttonStyle(.borderedProminent)
                    .disabled(store.isReadOnlyLocked)
                }

                if store.isReadOnlyLocked {
                    SafeModeInlineNotice(store: store)
                }

                if snapshot.volumes.isEmpty {
                    ContentUnavailableView(
                        "No Provisioned Volumes",
                        systemImage: "internaldrive",
                        description: Text("Click New Volume… to provision a thin iSCSI LUN from the protected storage pool.")
                    )
                    .padding(.vertical, 36)
                } else {
                    ForEach(snapshot.volumes) { vol in
                        VolumeCard(
                            snapshot: snapshot,
                            store: store,
                            volume: vol,
                            onRename: { renameTarget = vol },
                            onResize: { resizeTarget = vol },
                            onDelete: { confirmDeleteLUN = vol.lunID }
                        )
                    }
                }
            }
            .padding(22)
        }
        .onAppear { confirmDeleteLUN = nil; renameTarget = nil; resizeTarget = nil }
        .confirmationDialog(
            "Delete '\(targetVolumeName)'?",
            isPresented: Binding(
                get: { confirmDeleteLUN != nil },
                set: { if !$0 { confirmDeleteLUN = nil } }
            )
        ) {
            Button("Delete Volume", role: .destructive) {
                guard let id = confirmDeleteLUN else { return }
                confirmDeleteLUN = nil
                Task { await store.deleteVolume(lunID: id) }
            }
            Button("Cancel", role: .cancel) {}
        } message: {
            Text("This removes the volume from the protected pool. Eject any mounted volume on macOS first. This cannot be undone.")
        }
        .sheet(isPresented: $showAddForm) {
            AddVolumeSheet(store: store)
        }
        .sheet(item: $renameTarget) { vol in
            RenameVolumeSheet(initialName: vol.name, lunID: vol.lunID, store: store)
        }
        .sheet(item: $resizeTarget) { vol in
            ResizeVolumeSheet(volume: vol, maxLimitBytes: snapshot.configuration.maxLUNSize, store: store)
        }
        .sheet(isPresented: $showOEMResize) {
            OEMResizeVolumeSheet(snapshot: snapshot, store: store)
        }
    }

    private var targetVolumeName: String {
        if let target = snapshot.volumes.first(where: { $0.lunID == confirmDeleteLUN }),
           !target.name.isEmpty {
            return target.name
        }
        return "LUN \(confirmDeleteLUN ?? 0)"
    }
}

// MARK: - Volume Card & Capacity Bar

/// Sleek horizontal capacity meter that stays visually distinct even when macOS windows lose focus.
private struct CapacityBar: View {
    let fraction: Double
    var tint: Color = DroboPalette.capacityBlue

    var body: some View {
        GeometryReader { geo in
            let clamped = min(1.0, max(0.0, fraction))
            ZStack(alignment: .leading) {
                Capsule(style: .continuous)
                    .fill(Color.primary.opacity(0.08))
                Capsule(style: .continuous)
                    .fill(tint)
                    .frame(width: max(clamped > 0 ? 6 : 0, geo.size.width * clamped))
            }
        }
        .frame(height: 6)
    }
}

struct VolumeCard: View {
    let snapshot: DroboSnapshot
    let store: DroboMonitorStore
    let volume: ESALUNVolume
    let onRename: () -> Void
    let onResize: () -> Void
    let onDelete: () -> Void

    @State private var copiedIQN = false

    private var usedFraction: Double {
        guard volume.maxCapacityBytes > 0 else { return 0 }
        return min(1.0, max(0.0, Double(volume.usedCapacityBytes) / Double(volume.maxCapacityBytes)))
    }

    private var primaryPortal: String {
        snapshot.networkInterfaces.first(where: { $0.ipAddress != "0.0.0.0" })?.ipAddress
            ?? snapshot.options2.port1IPAddress
    }

    var body: some View {
        VStack(alignment: .leading, spacing: 12) {
            HStack(alignment: .center, spacing: 12) {
                Image(systemName: "externaldrive.connected.to.line.below.fill")
                    .font(.title2)
                    .foregroundStyle(DroboPalette.capacityBlue)

                VStack(alignment: .leading, spacing: 2) {
                    Text(volume.name.isEmpty ? "LUN \(volume.lunID)" : volume.name)
                        .font(.headline)
                    // B810i fw 2.0.1 reports per-LUN used as all-ones (→ 0 here):
                    // show "not reported" rather than a misleading "0 B used".
                    Text("LUN \(volume.lunID)  ·  Unique ID \(String(volume.uniqueID))  ·  \(DroboFormat.exactTerabytes(volume.maxCapacityBytes)) provisioned  ·  \(volume.usedCapacityBytes > 0 ? DroboFormat.exactTerabytes(volume.usedCapacityBytes) + " used" : "used not reported")")
                        .font(.caption.monospaced())
                        .foregroundStyle(.secondary)
                }

                Spacer()

                Menu {
                    Button {
                        Task { await store.setSingleInitiator(lunID: volume.lunID, enforce: true) }
                    } label: {
                        HStack {
                            Text("Restrict to Single Initiator")
                            if volume.singleInitiator { Image(systemName: "checkmark") }
                        }
                    }
                    Button {
                        Task { await store.setSingleInitiator(lunID: volume.lunID, enforce: false) }
                    } label: {
                        HStack {
                            Text("Allow Clustered Multi-Host")
                            if !volume.singleInitiator { Image(systemName: "checkmark") }
                        }
                    }
                } label: {
                    Label(
                        volume.singleInitiator ? "Single Initiator" : "Multi-Host",
                        systemImage: volume.singleInitiator ? "lock" : "lock.open"
                    )
                    .font(.caption.weight(.medium))
                }
                .controlSize(.small)
                .disabled(store.isReadOnlyLocked)
                .help("Configure whether multiple iSCSI initiators can mount this LUN concurrently")
            }

            CapacityBar(fraction: usedFraction)

            if !volume.connectedInitiators.isEmpty {
                HStack(alignment: .top, spacing: 8) {
                    Text("Active Session\(volume.connectedInitiators.count == 1 ? "" : "s"):")
                        .font(.caption)
                        .foregroundStyle(.secondary)
                    VStack(alignment: .leading, spacing: 2) {
                        ForEach(volume.connectedInitiators, id: \.self) { initiator in
                            Text(initiator)
                                .font(.caption.monospaced())
                                .foregroundStyle(.green)
                                .textSelection(.enabled)
                        }
                    }
                    Spacer()
                }
            }

            HStack(spacing: 10) {
                if !volume.iSCSITargetName.isEmpty {
                    Text(volume.iSCSITargetName)
                        .font(.caption.monospaced())
                        .foregroundStyle(.secondary)
                        .lineLimit(1)
                        .truncationMode(.middle)
                        .textSelection(.enabled)

                    Text("(\(primaryPortal):3260)")
                        .font(.caption2.monospaced())
                        .foregroundStyle(.tertiary)

                    Button {
                        NSPasteboard.general.clearContents()
                        NSPasteboard.general.setString(volume.iSCSITargetName, forType: .string)
                        copiedIQN = true
                        DispatchQueue.main.asyncAfter(deadline: .now() + 1.5) { copiedIQN = false }
                    } label: {
                        Label(copiedIQN ? "Copied" : "Copy IQN", systemImage: copiedIQN ? "checkmark" : "doc.on.doc")
                            .font(.caption)
                    }
                    .buttonStyle(.borderless)
                }

                Spacer()

                HStack(spacing: 8) {
                    Button("Rename…", action: onRename)
                    Button("Resize…", action: onResize)
                    Button("Delete…", role: .destructive, action: onDelete)
                }
                .controlSize(.small)
                .disabled(store.isReadOnlyLocked)
            }
        }
        .droboCard()
    }
}

// MARK: - Safe Mode Inline Notice

private struct SafeModeInlineNotice: View {
    let store: DroboMonitorStore

    var body: some View {
        HStack(spacing: 10) {
            Image(systemName: "lock.shield.fill")
                .foregroundStyle(.green)
            Text("Read-Only Safe Mode is active. Management writes are blocked until unlocked.")
                .font(.subheadline)
                .foregroundStyle(.secondary)
            Spacer()
            Button("Unlock Writes") {
                Task { await store.setReadOnlySafeMode(false) }
            }
            .controlSize(.small)
        }
        .padding(.horizontal, 14)
        .padding(.vertical, 10)
        .background(Color.green.opacity(0.08), in: RoundedRectangle(cornerRadius: 10, style: .continuous))
        .overlay(
            RoundedRectangle(cornerRadius: 10, style: .continuous)
                .strokeBorder(Color.green.opacity(0.22), lineWidth: 1)
        )
    }
}

// MARK: - Add / Rename / Resize Volume Sheets

struct AddVolumeSheet: View {
    @Environment(\.dismiss) private var dismiss
    let store: DroboMonitorStore

    @State private var name = ""
    @State private var sizeGB: Double = 2000

    var body: some View {
        VStack(alignment: .leading, spacing: 18) {
            VStack(alignment: .leading, spacing: 4) {
                Text("New iSCSI Volume")
                    .font(.title3.weight(.semibold))
                Text("Provisions a thin-provisioned LUN up to the selected maximum capacity.")
                    .font(.caption)
                    .foregroundStyle(.secondary)
            }

            TextField("Volume Name", text: $name)
                .textFieldStyle(.roundedBorder)

            VStack(alignment: .leading, spacing: 8) {
                Text("Maximum Capacity: \(DroboFormat.exactTerabytes(UInt64(sizeGB) * 1_000_000_000))")
                    .font(.subheadline.weight(.medium))
                Slider(value: $sizeGB, in: 100...32_000, step: 100)
                HStack(spacing: 6) {
                    ForEach([250, 1000, 2000, 4000, 8000, 16000], id: \.self) { presetGB in
                        Button(presetGB >= 1000 ? "\(presetGB / 1000) TB" : "\(presetGB) GB") {
                            sizeGB = Double(presetGB)
                        }
                        .controlSize(.small)
                    }
                }
            }

            HStack {
                Button("Cancel") { dismiss() }
                Spacer()
                Button("Add Volume") {
                    let cleanName = name.trimmingCharacters(in: .whitespacesAndNewlines)
                    let bytes = UInt64(sizeGB) * 1_000_000_000
                    dismiss()
                    Task { await store.addVolume(name: cleanName, maxCapacityBytes: bytes) }
                }
                .buttonStyle(.borderedProminent)
                .disabled(store.isReadOnlyLocked || name.trimmingCharacters(in: .whitespacesAndNewlines).isEmpty)
            }
        }
        .padding(24)
        .frame(width: 440)
    }
}

struct RenameVolumeSheet: View {
    @Environment(\.dismiss) private var dismiss
    let initialName: String
    let lunID: UInt8
    let store: DroboMonitorStore

    @State private var name: String = ""

    var body: some View {
        VStack(alignment: .leading, spacing: 18) {
            Text("Rename Volume (LUN \(lunID))")
                .font(.title3.weight(.semibold))

            TextField("Volume Name", text: $name)
                .textFieldStyle(.roundedBorder)
                .onAppear { name = initialName }

            HStack {
                Button("Cancel") { dismiss() }
                Spacer()
                Button("Save") {
                    let clean = name.trimmingCharacters(in: .whitespacesAndNewlines)
                    dismiss()
                    Task { await store.renameVolume(lunID: lunID, to: clean) }
                }
                .buttonStyle(.borderedProminent)
                .disabled(store.isReadOnlyLocked || name.trimmingCharacters(in: .whitespacesAndNewlines).isEmpty)
            }
        }
        .padding(24)
        .frame(width: 400)
    }
}

struct ResizeVolumeSheet: View {
    @Environment(\.dismiss) private var dismiss
    let volume: ESALUNVolume
    let maxLimitBytes: UInt64
    let store: DroboMonitorStore

    @State private var sizeGB: Double = 2000

    private var maxLimitGB: Double {
        max(1000, Double(maxLimitBytes / 1_000_000_000))
    }

    var body: some View {
        VStack(alignment: .leading, spacing: 18) {
            VStack(alignment: .leading, spacing: 4) {
                Text("Resize '\(volume.name.isEmpty ? "LUN \(volume.lunID)" : volume.name)'")
                    .font(.title3.weight(.semibold))
                Text("Current size: \(DroboFormat.exactTerabytes(volume.maxCapacityBytes))")
                    .font(.caption)
                    .foregroundStyle(.secondary)
            }

            VStack(alignment: .leading, spacing: 6) {
                Text("New Maximum Capacity: \(DroboFormat.exactTerabytes(UInt64(sizeGB) * 1_000_000_000))")
                    .font(.subheadline.weight(.medium))
                Slider(value: $sizeGB, in: 100...max(maxLimitGB, 16_000), step: 100)
            }

            HStack {
                Button("Cancel") { dismiss() }
                Spacer()
                Button("Apply Size") {
                    let bytes = UInt64(sizeGB) * 1_000_000_000
                    dismiss()
                    Task { await store.resizeVolume(lunID: volume.lunID, newMaxCapacityBytes: bytes) }
                }
                .buttonStyle(.borderedProminent)
                .disabled(store.isReadOnlyLocked)
            }
        }
        .padding(24)
        .frame(width: 420)
        .onAppear {
            sizeGB = max(100, Double(volume.maxCapacityBytes / 1_000_000_000))
        }
    }
}

/// OEM-native global LUN resize (sysop 0x0f `resizeLUNs`, DDService64d
/// `ESASCSISession::resizeLUNS` @ 0x1000a7f78). The OEM Dashboard never exposed
/// this in a UI; it is reached through the FormatLUN (0x22) flow, whose service
/// side (`ResizePartitionFormat` @ 0x10006b7a2) logs "RESIZING LUN SIZE.
/// EXPECT DROBO RESTART". The payload is a BE32 TiB count applied to ALL LUNs.
struct OEMResizeVolumeSheet: View {
    @Environment(\.dismiss) private var dismiss
    let snapshot: DroboSnapshot
    let store: DroboMonitorStore

    @State private var sizeTiB: Double = 1
    @State private var confirmed = false

    private static let tiB: UInt64 = 1 << 40

    private var maxTiB: Int {
        max(1, Int(snapshot.configuration.maxLUNSize / Self.tiB))
    }

    private var projectedLUNCount: Int {
        let newSize = UInt64(sizeTiB) * Self.tiB
        guard newSize > 0 else { return 0 }
        return Int(snapshot.capacity.totalProtected / newSize)
    }

    var body: some View {
        VStack(alignment: .leading, spacing: 18) {
            VStack(alignment: .leading, spacing: 4) {
                Text("OEM LUN Resize (sysop 0x0f)")
                    .font(.title3.weight(.semibold))
                Text("Firmware re-tiles the protected pool into uniform LUNs of the chosen size, then restarts. The OEM reaches this only through its FormatLUN flow; applying it may require re-adding volumes afterwards.")
                    .font(.caption)
                    .foregroundStyle(.secondary)
                    .fixedSize(horizontal: false, vertical: true)
            }

            VStack(alignment: .leading, spacing: 6) {
                Text("New uniform LUN size: \(Int(sizeTiB)) TiB  →  ~\(projectedLUNCount) LUN(s) of the protected pool")
                    .font(.subheadline.weight(.medium))
                Slider(value: $sizeTiB, in: 1...Double(maxTiB), step: 1)
            }

            Toggle("I understand this re-sizes ALL LUNs and restarts the device", isOn: $confirmed)
                .font(.caption)

            HStack {
                Button("Cancel") { dismiss() }
                Spacer()
                Button("Resize & Restart") {
                    let tib = UInt32(sizeTiB)
                    dismiss()
                    Task { await store.resizeLUNs(newSizeInTiB: tib) }
                }
                .buttonStyle(.borderedProminent)
                .disabled(store.isReadOnlyLocked || !confirmed)
            }
        }
        .padding(24)
        .frame(width: 460)
        .onAppear {
            // Default to the LUN size the most volumes already use, if any.
            let sizes = snapshot.volumes.map { Int($0.maxCapacityBytes / Self.tiB) }
            let tally = Dictionary(grouping: sizes, by: { $0 }).mapValues(\.count)
            if let mode = tally.max(by: { $0.value < $1.value })?.key, mode >= 1 {
                sizeTiB = min(Double(maxTiB), Double(mode))
            }
        }
    }
}

// MARK: - Network & Device Settings Section

struct NetworkAndSettingsView: View {
    let snapshot: DroboSnapshot
    let store: DroboMonitorStore
    @State private var editedName: String = ""
    @State private var brightness: Double = 7
    @State private var yellowPct: Int = 85
    @State private var redPct: Int = 95
    @State private var realtimeCheck: Bool = true
    @State private var dualRedundancy: Bool = true
    @State private var spinDownMinutes: UInt16 = 30
    @State private var menuHelperEnabled: Bool = false
    @State private var helperStatusText: String = ""
    @State private var confirmShutdown = false
    @State private var confirmRestart = false
    @State private var showNetworkEditor = false

    /// Last snapshot the controls were synced from. Without per-field
    /// tracking, re-syncing on every poll would clobber in-progress edits;
    /// never re-syncing (the old host/name-only triggers) froze the toggles
    /// at whatever the first poll happened to contain — e.g. dual-disk and
    /// brightness stuck at fallback defaults even after real values arrived.
    @State private var lastSynced: DroboSnapshot?

    /// Maps the raw sysop-0x21 value to the OEM 1…10 slider position
    /// (firmware reports e.g. raw 15 for position 7 — see ESADimScale).
    private func clampedBrightness(_ level: UInt16) -> Double {
        Double(ESADimScale.position(forRaw: level))
    }

    private func syncFromSnapshot(_ snap: DroboSnapshot, force: Bool = false) {
        guard let last = lastSynced, !force else {
            editedName = snap.settings.name
            brightness = clampedBrightness(snap.ledDimLevel)
            yellowPct = min(98, max(50, Int(snap.options.yellowThresholdPercent)))
            redPct = min(99, max(60, Int(snap.options.redThresholdPercent)))
            realtimeCheck = snap.options.realtimeDataCheck
            dualRedundancy = snap.options2.dualDiskRedundancy
            spinDownMinutes = snap.options2.spinDownDelayMinutes
            lastSynced = snap
            return
        }
        // Field-by-field: adopt the device value only where the user hasn't
        // diverged from what we last synced.
        if editedName == last.settings.name { editedName = snap.settings.name }
        if Int(brightness) == Int(clampedBrightness(last.ledDimLevel)) {
            brightness = clampedBrightness(snap.ledDimLevel)
        }
        if yellowPct == min(98, max(50, Int(last.options.yellowThresholdPercent))) {
            yellowPct = min(98, max(50, Int(snap.options.yellowThresholdPercent)))
        }
        if redPct == min(99, max(60, Int(last.options.redThresholdPercent))) {
            redPct = min(99, max(60, Int(snap.options.redThresholdPercent)))
        }
        if realtimeCheck == last.options.realtimeDataCheck {
            realtimeCheck = snap.options.realtimeDataCheck
        }
        if dualRedundancy == last.options2.dualDiskRedundancy {
            dualRedundancy = snap.options2.dualDiskRedundancy
        }
        if spinDownMinutes == last.options2.spinDownDelayMinutes {
            spinDownMinutes = snap.options2.spinDownDelayMinutes
        }
        lastSynced = snap
    }

    var body: some View {
        ScrollView {
            VStack(alignment: .leading, spacing: 18) {
                if store.isReadOnlyLocked {
                    SafeModeInlineNotice(store: store)
                }

                // Network Interfaces (0x32 ESAModePageB1200NetworkInterfaces)
                VStack(alignment: .leading, spacing: 14) {
                    HStack(alignment: .top) {
                        VStack(alignment: .leading, spacing: 3) {
                            Label("Ethernet & iSCSI Portals (TCP 3260)", systemImage: "network")
                                .font(.headline)
                            // Make editability obvious: values below are read-only
                            // displays; the editor is where changes are made.
                            Text(store.isReadOnlyLocked
                                 ? "Port IP addresses, subnet masks, gateways, and MTUs are editable — unlock Safe Mode in the toolbar, then choose Edit Port Settings."
                                 : "Port IP addresses, subnet masks, gateways, and MTUs are editable.")
                                .font(.caption)
                                .foregroundStyle(.secondary)
                        }
                        Spacer()
                        Button {
                            showNetworkEditor = true
                        } label: {
                            Label("Edit Port Settings…", systemImage: "slider.horizontal.3")
                        }
                        .buttonStyle(.borderedProminent)
                        .controlSize(.small)
                        .disabled(store.isReadOnlyLocked)
                        .help(store.isReadOnlyLocked ? "Unlock Safe Mode in the toolbar to modify network configuration" : "Edit Port 1 & Port 2 IPv4, Subnet, Gateway, and MTU (MODE SELECT 0x31)")
                    }

                    HStack(spacing: 14) {
                        ForEach(snapshot.networkInterfaces.prefix(2)) { iface in
                            let active = iface.ipAddress != "0.0.0.0"
                            VStack(alignment: .leading, spacing: 10) {
                                HStack {
                                    Text(iface.macOrName.isEmpty ? "iSCSI Port \(iface.id + 1)" : iface.macOrName)
                                        .font(.subheadline.weight(.semibold))
                                    Spacer()
                                    Text(active ? "MTU \(String(iface.mtu))" : "Inactive")
                                        .font(.caption2.monospaced().weight(.semibold))
                                        .padding(.horizontal, 7)
                                        .padding(.vertical, 2)
                                        .background((active ? Color.green : Color.secondary).opacity(0.14), in: RoundedRectangle(cornerRadius: 5, style: .continuous))
                                        .foregroundStyle(active ? .green : .secondary)
                                }

                                // Wrapped in Grid so InspectorRow's GridRow aligns keys and values in two columns
                                Grid(alignment: .leading, horizontalSpacing: 16, verticalSpacing: 6) {
                                    InspectorRow(key: "IPv4 Address", value: iface.ipAddress, monospaced: true)
                                    InspectorRow(key: "Subnet Mask", value: iface.subnetMask, monospaced: true)
                                    InspectorRow(key: "Gateway", value: iface.gateway, monospaced: true)
                                }
                            }
                            .padding(14)
                            .frame(maxWidth: .infinity, alignment: .leading)
                            .background(Color.primary.opacity(0.03), in: RoundedRectangle(cornerRadius: 10, style: .continuous))
                            .overlay(
                                RoundedRectangle(cornerRadius: 10, style: .continuous)
                                    .strokeBorder(Color.primary.opacity(0.06), lineWidth: 1)
                            )
                        }
                    }
                }
                .droboCard()

                // Protection & Alert Settings (0x30 ESAOptions / 0x31 ESAOptions2)
                VStack(alignment: .leading, spacing: 14) {
                    Label("Protection & Alert Policy", systemImage: "shield.lefthalf.filled")
                        .font(.headline)

                    Grid(alignment: .leading, horizontalSpacing: 20, verticalSpacing: 12) {
                        GridRow {
                            Text("Data Protection")
                                .font(.subheadline)
                                .foregroundStyle(.secondary)
                            HStack {
                                Toggle("Dual-Disk Redundancy (survives 2 simultaneous drive failures)", isOn: $dualRedundancy)
                                Spacer()
                            }
                        }

                        GridRow {
                            Text("Drive Spin-Down")
                                .font(.subheadline)
                                .foregroundStyle(.secondary)
                            HStack {
                                Picker("", selection: $spinDownMinutes) {
                                    Text("Never").tag(UInt16(0))
                                    if ![0, 15, 30, 60].contains(Int(spinDownMinutes)) {
                                        Text("\(spinDownMinutes) minutes").tag(spinDownMinutes)
                                    }
                                    Text("15 minutes").tag(UInt16(15))
                                    Text("30 minutes").tag(UInt16(30))
                                    Text("60 minutes").tag(UInt16(60))
                                }
                                .labelsHidden()
                                .frame(width: 150)
                                Spacer()
                                Button("Apply Policy") {
                                    Task { await store.updateOptions2(dualDiskRedundancy: dualRedundancy, spinDownMinutes: spinDownMinutes) }
                                }
                            }
                        }
                    }
                    .disabled(store.isReadOnlyLocked)

                    Divider()

                    Grid(alignment: .leading, horizontalSpacing: 20, verticalSpacing: 12) {
                        GridRow {
                            Text("Capacity Alerts")
                                .font(.subheadline)
                                .foregroundStyle(.secondary)
                            HStack(spacing: 18) {
                                Stepper("Yellow: \(yellowPct)%", value: $yellowPct, in: 50...95, step: 5)
                                    .monospacedDigit()
                                Stepper("Red: \(redPct)%", value: $redPct, in: 60...99, step: 1)
                                    .monospacedDigit()
                                Spacer()
                            }
                        }

                        GridRow {
                            Text("Data Integrity")
                                .font(.subheadline)
                                .foregroundStyle(.secondary)
                            HStack {
                                Toggle("Background Data Scrubbing & Verification", isOn: $realtimeCheck)
                                Spacer()
                                Button("Apply Alerts") {
                                    Task {
                                        await store.updateOptions(
                                            yellowPercent: UInt8(yellowPct),
                                            redPercent: UInt8(max(redPct, yellowPct + 1)),
                                            realtimeCheck: realtimeCheck
                                        )
                                    }
                                }
                            }
                        }
                    }
                    .disabled(store.isReadOnlyLocked)
                }
                .droboCard()

                // Chassis Identity, Bezel Brightness, Restart & Standby
                VStack(alignment: .leading, spacing: 14) {
                    Label("Chassis Controls", systemImage: "slider.horizontal.3")
                        .font(.headline)

                    Grid(alignment: .leading, horizontalSpacing: 20, verticalSpacing: 12) {
                        GridRow {
                            Text("Device Name")
                                .font(.subheadline)
                                .foregroundStyle(.secondary)
                            HStack(spacing: 10) {
                                TextField("Drobo Name", text: $editedName)
                                    .textFieldStyle(.roundedBorder)
                                    .frame(maxWidth: 240)
                                Button("Rename") {
                                    Task { await store.renameDevice(editedName) }
                                }
                                .disabled(store.isReadOnlyLocked || editedName.trimmingCharacters(in: .whitespaces).isEmpty)
                                Spacer()
                            }
                        }

                        GridRow {
                            Text("Bezel LEDs")
                                .font(.subheadline)
                                .foregroundStyle(.secondary)
                            HStack(spacing: 12) {
                                Slider(value: $brightness, in: 1...10, step: 1)
                                    .frame(maxWidth: 200)
                                Text("\(Int(brightness))/10")
                                    .font(.caption.monospacedDigit())
                                    .foregroundStyle(.secondary)
                                    .frame(width: 36, alignment: .leading)
                                Button("Apply") {
                                    Task { await store.updateLEDBrightness(UInt16(brightness)) }
                                }
                                Spacer()
                            }
                            .disabled(store.isReadOnlyLocked)
                        }
                    }

                    Divider()

                    HStack(spacing: 12) {
                        VStack(alignment: .leading, spacing: 2) {
                            Text("Power & Restart")
                                .font(.subheadline.weight(.medium))
                            Text("Eject all mounted iSCSI volumes in Finder before restarting or shutting down.")
                                .font(.caption)
                                .foregroundStyle(.secondary)
                        }
                        Spacer()
                        Button {
                            confirmRestart = true
                        } label: {
                            Label("Restart…", systemImage: "arrow.clockwise")
                        }
                        .disabled(store.isReadOnlyLocked)

                        Button(role: .destructive) {
                            confirmShutdown = true
                        } label: {
                            Label("Shutdown…", systemImage: "power")
                        }
                        .disabled(store.isReadOnlyLocked)
                    }
                }
                .droboCard()

                // Menu-Bar Health Monitor Registration
                VStack(alignment: .leading, spacing: 10) {
                    Label("Menu-Bar Health Monitor", systemImage: "menubar.rectangle")
                        .font(.headline)
                    Text("Runs DroboMenuHelper in the macOS menu bar to surface drive failures, rebuilds, and capacity warnings.")
                        .font(.subheadline)
                        .foregroundStyle(.secondary)

                    HStack {
                        Toggle("Start DroboMenuHelper at Login", isOn: $menuHelperEnabled)
                            .onChange(of: menuHelperEnabled) { _, enabled in
                                updateLoginItem(enabled: enabled)
                            }
                        Spacer()
                        if !helperStatusText.isEmpty {
                            Text(helperStatusText)
                                .font(.caption)
                                .foregroundStyle(.secondary)
                        }
                    }
                }
                .droboCard()
            }
            .padding(22)
        }
        .onAppear { syncFromSnapshot(snapshot, force: true) }
        .onChange(of: snapshot) { _, newSnapshot in syncFromSnapshot(newSnapshot) }
        .confirmationDialog("Shut down \(snapshot.settings.name)?", isPresented: $confirmShutdown) {
            Button("Shut Down", role: .destructive) {
                Task { await store.shutdownDrobo() }
            }
            Button("Cancel", role: .cancel) {}
        } message: {
            Text("This powers off the Drobo controller. Make sure all mounted Drobo volumes are ejected on macOS first — data in still-mounted volumes may be lost.")
        }
        .confirmationDialog("Restart \(snapshot.settings.name)?", isPresented: $confirmRestart) {
            Button("Restart Drobo", role: .destructive) {
                Task { await store.restartDrobo() }
            }
            Button("Cancel", role: .cancel) {}
        } message: {
            Text("All active iSCSI sessions will be interrupted.")
        }
        .sheet(isPresented: $showNetworkEditor) {
            NetworkConfigSheet(snapshot: snapshot, store: store)
        }
    }

    private func updateLoginItem(enabled: Bool) {
        let service = SMAppService.loginItem(identifier: "com.droboctl.DroboMenuHelper")
        do {
            if enabled {
                try service.register()
                helperStatusText = "Registered with Login Items"
            } else {
                try service.unregister()
                helperStatusText = "Removed from Login Items"
            }
        } catch {
            helperStatusText = "Embed DroboMenuHelper in Release bundle to register Login Item"
        }
    }
}

// MARK: - Network Port Configuration Sheet (0x31 ESAOptions2)

struct NetworkConfigSheet: View {
    @Environment(\.dismiss) private var dismiss
    let snapshot: DroboSnapshot
    let store: DroboMonitorStore

    @State private var p1IP: String = ""
    @State private var p1Mask: String = ""
    @State private var p1GW: String = ""
    @State private var p1MTU: UInt16 = 1500
    @State private var p2IP: String = ""
    @State private var p2Mask: String = ""
    @State private var p2GW: String = ""
    @State private var p2MTU: UInt16 = 1500

    private func isValidIPv4(_ s: String) -> Bool {
        let parts = s.trimmingCharacters(in: .whitespaces).split(separator: ".", omittingEmptySubsequences: false)
        return parts.count == 4 && parts.allSatisfy { UInt8($0) != nil }
    }

    private var formValid: Bool {
        isValidIPv4(p1IP) && isValidIPv4(p1Mask) && isValidIPv4(p1GW)
            && isValidIPv4(p2IP) && isValidIPv4(p2Mask) && isValidIPv4(p2GW)
    }

    var body: some View {
        VStack(alignment: .leading, spacing: 18) {
            VStack(alignment: .leading, spacing: 4) {
                Text("Configure Ethernet & iSCSI Portals")
                    .font(.title3.weight(.semibold))
                Text("Writes Port 1 & Port 2 IPv4 settings and MTU via MODE SELECT 0x31.")
                    .font(.caption)
                    .foregroundStyle(.secondary)
            }

            HStack(alignment: .top, spacing: 16) {
                VStack(alignment: .leading, spacing: 10) {
                    Text("Port 1 (Management + iSCSI)")
                        .font(.subheadline.weight(.semibold))
                    Grid(alignment: .leading, horizontalSpacing: 10, verticalSpacing: 8) {
                        GridRow {
                            Text("IPv4").font(.caption).foregroundStyle(.secondary)
                            TextField("192.168.10.42", text: $p1IP).textFieldStyle(.roundedBorder).font(.caption.monospaced())
                        }
                        GridRow {
                            Text("Subnet").font(.caption).foregroundStyle(.secondary)
                            TextField("255.255.255.0", text: $p1Mask).textFieldStyle(.roundedBorder).font(.caption.monospaced())
                        }
                        GridRow {
                            Text("Gateway").font(.caption).foregroundStyle(.secondary)
                            TextField("192.168.10.1", text: $p1GW).textFieldStyle(.roundedBorder).font(.caption.monospaced())
                        }
                        GridRow {
                            Text("MTU").font(.caption).foregroundStyle(.secondary)
                            Picker("", selection: $p1MTU) {
                                Text("1500 (Standard)").tag(UInt16(1500))
                                Text("4000").tag(UInt16(4000))
                                Text("9000 (Jumbo)").tag(UInt16(9000))
                            }
                            .labelsHidden()
                        }
                    }
                }
                .droboCard(padding: 12, cornerRadius: 10)

                VStack(alignment: .leading, spacing: 10) {
                    Text("Port 2 (iSCSI Multipath)")
                        .font(.subheadline.weight(.semibold))
                    Grid(alignment: .leading, horizontalSpacing: 10, verticalSpacing: 8) {
                        GridRow {
                            Text("IPv4").font(.caption).foregroundStyle(.secondary)
                            TextField("0.0.0.0", text: $p2IP).textFieldStyle(.roundedBorder).font(.caption.monospaced())
                        }
                        GridRow {
                            Text("Subnet").font(.caption).foregroundStyle(.secondary)
                            TextField("255.255.255.0", text: $p2Mask).textFieldStyle(.roundedBorder).font(.caption.monospaced())
                        }
                        GridRow {
                            Text("Gateway").font(.caption).foregroundStyle(.secondary)
                            TextField("0.0.0.0", text: $p2GW).textFieldStyle(.roundedBorder).font(.caption.monospaced())
                        }
                        GridRow {
                            Text("MTU").font(.caption).foregroundStyle(.secondary)
                            Picker("", selection: $p2MTU) {
                                Text("1500 (Standard)").tag(UInt16(1500))
                                Text("4000").tag(UInt16(4000))
                                Text("9000 (Jumbo)").tag(UInt16(9000))
                            }
                            .labelsHidden()
                        }
                    }
                }
                .droboCard(padding: 12, cornerRadius: 10)
            }

            HStack {
                Button("Cancel") { dismiss() }
                Spacer()
                Button("Apply Network Settings") {
                    dismiss()
                    Task {
                        await store.updateNetworkConfig(
                            port1IP: p1IP.trimmingCharacters(in: .whitespaces),
                            port1Subnet: p1Mask.trimmingCharacters(in: .whitespaces),
                            port1GW: p1GW.trimmingCharacters(in: .whitespaces),
                            port1MTU: p1MTU,
                            port2IP: p2IP.trimmingCharacters(in: .whitespaces),
                            port2Subnet: p2Mask.trimmingCharacters(in: .whitespaces),
                            port2GW: p2GW.trimmingCharacters(in: .whitespaces),
                            port2MTU: p2MTU
                        )
                    }
                }
                .buttonStyle(.borderedProminent)
                .disabled(store.isReadOnlyLocked || !formValid)
            }
        }
        .padding(22)
        .frame(width: 580)
        .onAppear {
            let ifs = snapshot.networkInterfaces
            let o2 = snapshot.options2
            p1IP = ifs.first?.ipAddress ?? o2.port1IPAddress
            p1Mask = ifs.first?.subnetMask ?? o2.port1SubnetMask
            p1GW = ifs.first?.gateway ?? o2.port1Gateway
            let m1 = UInt16(clamping: ifs.first?.mtu ?? UInt32(o2.port1MTU))
            p1MTU = m1 > 0 ? m1 : o2.port1MTU

            p2IP = ifs.count > 1 ? ifs[1].ipAddress : o2.port2IPAddress
            p2Mask = ifs.count > 1 ? ifs[1].subnetMask : o2.port2SubnetMask
            p2GW = ifs.count > 1 ? ifs[1].gateway : o2.port2Gateway
            let m2 = UInt16(clamping: ifs.count > 1 ? ifs[1].mtu : UInt32(o2.port2MTU))
            p2MTU = m2 > 0 ? m2 : o2.port2MTU
        }
    }
}

// MARK: - Device Event Log & Application Safety Log

typealias ActivityLogView = EventLogSectionView

struct EventLogSectionView: View {
    enum LogScope: String, CaseIterable, Identifiable {
        case device = "Drobo Device Log"
        case application = "Application & Safety Log"
        var id: String { rawValue }
    }

    let store: DroboMonitorStore
    @State private var scope: LogScope = .device
    @State private var alertsOnly = false
    @State private var newestFirst = true
    @State private var searchText = ""

    private var filteredDeviceRecords: [UserEventRecord] {
        var recs = store.userEventLog?.records ?? []
        if newestFirst {
            recs = recs.reversed()
        }
        if alertsOnly {
            recs = recs.filter { UserEventRecordRow.severityColor(for: $0) != .green }
        }
        let q = searchText.trimmingCharacters(in: .whitespacesAndNewlines).lowercased()
        if !q.isEmpty {
            recs = recs.filter {
                $0.message.lowercased().contains(q)
                    || $0.timestamp.lowercased().contains(q)
                    || ($0.code.map { String($0).contains(q) } ?? false)
            }
        }
        return recs
    }

    private var filteredActivityEntries: [DroboMonitorStore.ActivityEntry] {
        var entries = alertsOnly ? store.activityLog.filter { $0.severity > .healthy } : store.activityLog
        let q = searchText.trimmingCharacters(in: .whitespacesAndNewlines).lowercased()
        if !q.isEmpty {
            entries = entries.filter { $0.message.lowercased().contains(q) }
        }
        return entries
    }

    var body: some View {
        VStack(spacing: 0) {
            // Top bar: Scope switcher + Search + Actions
            HStack(spacing: 12) {
                Picker("Log Source", selection: $scope) {
                    Text("Device Log (\(store.userEventLog?.records.count ?? 0))").tag(LogScope.device)
                    Text("App & Safety (\(store.activityLog.count))").tag(LogScope.application)
                }
                .pickerStyle(.segmented)
                .frame(maxWidth: 320)

                TextField("Filter log…", text: $searchText)
                    .textFieldStyle(.roundedBorder)
                    .frame(maxWidth: 200)

                Toggle("Alerts Only", isOn: $alertsOnly)
                    .toggleStyle(.checkbox)
                    .font(.caption)

                if scope == .device {
                    Toggle("Newest First", isOn: $newestFirst)
                        .toggleStyle(.checkbox)
                        .font(.caption)
                }

                Spacer()

                if scope == .device {
                    Button {
                        Task { await store.refreshUserEventLog() }
                    } label: {
                        Label(store.isFetchingUserEventLog ? "Fetching…" : "Refresh Log", systemImage: "arrow.clockwise")
                    }
                    .disabled(store.isFetchingUserEventLog || !store.isConnected)
                }

                Button {
                    let lines: String
                    if scope == .device {
                        lines = filteredDeviceRecords.map(\.raw).joined(separator: "\n")
                    } else {
                        lines = filteredActivityEntries
                            .map { "[\($0.timestamp.formatted(date: .omitted, time: .standard))] \($0.message)" }
                            .joined(separator: "\n")
                    }
                    NSPasteboard.general.clearContents()
                    NSPasteboard.general.setString(lines, forType: .string)
                } label: {
                    Label("Copy", systemImage: "doc.on.doc")
                }
                .disabled(scope == .device ? filteredDeviceRecords.isEmpty : filteredActivityEntries.isEmpty)

                if scope == .application {
                    Button {
                        store.clearActivityLog()
                    } label: {
                        Label("Clear", systemImage: "trash")
                    }
                    .disabled(store.activityLog.isEmpty)
                }
            }
            .padding(.horizontal, 20)
            .padding(.vertical, 12)

            if scope == .device, let log = store.userEventLog {
                Divider()
                HStack(spacing: 16) {
                    if let sw = log.software {
                        Label("Firmware / Software: \(sw)", systemImage: "cpu")
                    }
                    if let gen = log.generatedOn {
                        Label("Generated: \(gen)", systemImage: "calendar")
                    }
                    if let decl = log.declaredNumRecords {
                        Text("Declared Records: \(decl)")
                    }
                    Spacer()
                    Text("\(log.totalBytes) bytes via 0xea 0x22")
                        .font(.caption.monospaced())
                        .foregroundStyle(.tertiary)
                }
                .font(.caption)
                .foregroundStyle(.secondary)
                .padding(.horizontal, 20)
                .padding(.vertical, 7)
                .background(Color.primary.opacity(0.025))
            }

            Divider()

            if scope == .device {
                if let err = store.userEventLogError, store.userEventLog == nil {
                    ContentUnavailableView {
                        Label("Unable to Read Device Event Log", systemImage: "exclamationmark.triangle")
                    } description: {
                        Text(err)
                    } actions: {
                        Button("Retry Fetch") {
                            Task { await store.refreshUserEventLog() }
                        }
                        .buttonStyle(.borderedProminent)
                    }
                } else if store.isFetchingUserEventLog && store.userEventLog == nil {
                    VStack(spacing: 12) {
                        ProgressView()
                        Text("Streaming persistent chassis event log via 0xea 0x22…")
                            .font(.subheadline)
                            .foregroundStyle(.secondary)
                    }
                    .frame(maxWidth: .infinity, maxHeight: .infinity)
                } else if filteredDeviceRecords.isEmpty {
                    ContentUnavailableView {
                        Label(
                            store.userEventLog == nil ? "No Device Log Loaded" : "No Matching Device Events",
                            systemImage: "doc.text.magnifyingglass"
                        )
                    } description: {
                        Text(store.userEventLog == nil
                             ? "Click Refresh Log to fetch the persistent event history from the Drobo chassis via 0xea 0x22."
                             : "Try clearing your search or Alerts Only filter.")
                    } actions: {
                        if store.isConnected {
                            Button("Fetch Device Log") {
                                Task { await store.refreshUserEventLog() }
                            }
                            .buttonStyle(.borderedProminent)
                        }
                    }
                } else {
                    List(filteredDeviceRecords) { rec in
                        UserEventRecordRow(record: rec, compact: false)
                            .padding(.vertical, 2)
                    }
                }
            } else {
                if filteredActivityEntries.isEmpty {
                    ContentUnavailableView(
                        alertsOnly ? "No Warnings or Alerts" : "No Activity Yet",
                        systemImage: "checkmark.shield",
                        description: Text("Connection events, safe-mode changes, management writes, and 0x80 state changes appear here.")
                    )
                } else {
                    List(filteredActivityEntries) { entry in
                        HStack(spacing: 12) {
                            Circle()
                                .fill(entry.severity == .critical ? .red : (entry.severity == .warning ? .orange : .green))
                                .frame(width: 7, height: 7)
                            Text(entry.timestamp, style: .time)
                                .font(.caption.monospacedDigit())
                                .foregroundStyle(.secondary)
                                .frame(width: 72, alignment: .leading)
                            Text(entry.message)
                                .font(.subheadline)
                                .textSelection(.enabled)
                        }
                        .padding(.vertical, 2)
                    }
                }
            }
        }
    }
}

/// Renders one parsed record from the device's `0xea 0x22` User Event Log.
private struct UserEventRecordRow: View {
    let record: UserEventRecord
    var compact: Bool = false

    static func severityColor(for record: UserEventRecord) -> Color {
        let lower = record.message.lowercased()
        if lower.contains("fail") || lower.contains("critical") || lower.contains("error") || lower.contains("fault") || lower.contains("removed") || lower.contains("pulled") {
            return .red
        }
        if lower.contains("warn") || lower.contains("low") || lower.contains("rebuild") || lower.contains("relayout") || lower.contains("standby") {
            return .orange
        }
        return .green
    }

    var body: some View {
        HStack(alignment: .firstTextBaseline, spacing: 10) {
            Circle()
                .fill(Self.severityColor(for: record))
                .frame(width: 7, height: 7)
                .alignmentGuide(.firstTextBaseline) { d in d[VerticalAlignment.center] }

            if !record.timestamp.isEmpty {
                Text(record.timestamp)
                    .font((compact ? Font.caption2 : Font.caption).monospacedDigit())
                    .foregroundStyle(.secondary)
                    .frame(minWidth: compact ? 132 : 156, alignment: .leading)
            }

            if let code = record.code {
                Text("#\(code)")
                    .font(.system(size: 10, weight: .semibold, design: .monospaced))
                    .padding(.horizontal, 5)
                    .padding(.vertical, 1.5)
                    .background(Color.primary.opacity(0.06), in: RoundedRectangle(cornerRadius: 4, style: .continuous))
                    .foregroundStyle(.secondary)
            }

            Text(record.message)
                .font(compact ? .caption : .subheadline)
                .lineLimit(compact ? 1 : nil)
                .textSelection(.enabled)

            Spacer(minLength: 0)
        }
    }
}

// MARK: - Shared Key-Value Rows

private struct MetricRow: View {
    let label: String
    let value: String
    let dot: Color

    var body: some View {
        HStack(spacing: 8) {
            Circle()
                .fill(dot)
                .frame(width: 7, height: 7)
            Text(label)
                .font(.caption)
                .foregroundStyle(.secondary)
            Spacer()
            Text(value)
                .font(.caption.monospacedDigit().weight(.semibold))
        }
    }
}

/// Two-column row designed to live inside a SwiftUI `Grid` container.
struct InspectorRow: View {
    let key: String
    let value: String
    var monospaced: Bool = false

    var body: some View {
        GridRow {
            Text(key)
                .font(.caption)
                .foregroundStyle(.secondary)
            Text(value)
                .font(monospaced ? .caption.monospaced() : .caption.weight(.medium))
                .textSelection(.enabled)
        }
    }
}
